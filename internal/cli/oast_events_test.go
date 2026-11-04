package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"anubis/internal/config"
	"anubis/internal/toolchain"
)

func TestSummarizeInteractshEventsDeduplicatesAndDropsRawData(t *testing.T) {
	input := strings.Join([]string{
		`{"protocol":"dns","unique-id":"scanabc123","full-id":"scanabc123.oast.example","q-type":"A","timestamp":"2026-11-01T10:00:00Z","raw-request":"SECRET-RAW-REQUEST","remote-address":"203.0.113.9"}`,
		`{"protocol":"dns","unique-id":"scanabc123","full-id":"scanabc123.oast.example","q-type":"A","timestamp":"2026-11-01T10:00:00Z","raw-request":"duplicate"}`,
		`not-json`,
		`{"protocol":"http","unique-id":"scanabc123","full-id":"scanabc123.oast.example","timestamp":"2026-11-01T10:00:01Z","raw-response":"SECRET-RAW-RESPONSE"}`,
		`{"protocol":"http","unique-id":""}`,
	}, "\n")
	events := summarizeInteractshEvents([]byte(input))
	if len(events) != 2 {
		t.Fatalf("event count = %d, want 2: %+v", len(events), events)
	}
	if events[0].Protocol != "dns" || events[0].UniqueID != "scanabc123" || events[0].QType != "A" || !events[0].Timestamp.Equal(time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("first normalized event = %+v", events[0])
	}
	encoded := events[0].Protocol + events[0].UniqueID + events[0].FullID + events[0].QType
	if strings.Contains(encoded, "SECRET") || strings.Contains(encoded, "203.0.113.9") {
		t.Fatalf("sensitive raw event fields leaked into summary: %s", encoded)
	}
}

func TestSummarizeInteractshEventsBoundsFieldLengths(t *testing.T) {
	input := `{"protocol":"` + strings.Repeat("p", 50) + `","unique-id":"` + strings.Repeat("i", 300) + `","full-id":"` + strings.Repeat("f", 600) + `","q-type":"` + strings.Repeat("q", 50) + `"}`
	events := summarizeInteractshEvents([]byte(input))
	if len(events) != 1 || len(events[0].Protocol) != 32 || len(events[0].UniqueID) != 256 || len(events[0].FullID) != 512 || len(events[0].QType) != 32 {
		t.Fatalf("fields were not bounded: %+v", events)
	}
}

func TestCorrelateInteractshEventsToGeneratedPayloadsExactly(t *testing.T) {
	events := []InteractshEventSummary{
		{Protocol: "dns", UniqueID: "one", FullID: "NONCE.OAST.TEST."},
		{Protocol: "http", UniqueID: "two", FullID: "prefixnonce.oast.test"},
		{Protocol: "dns", UniqueID: "three", FullID: "https://other.oast.test/callback"},
	}
	payloads := []byte("https://nonce.oast.test/path\nother.oast.test\nnonce.oast.test\n")
	got, payloadCount, matched, limited := correlateInteractshPayloads(events, payloads)
	if payloadCount != 3 || matched != 2 || limited {
		t.Fatalf("unexpected payload correlation accounting: count=%d matched=%d limited=%v", payloadCount, matched, limited)
	}
	if got[0].PayloadIndex != 1 || got[1].PayloadIndex != 0 || got[2].PayloadIndex != 2 {
		t.Fatalf("correlation did not require exact canonical host match: %+v", got)
	}
	longLine := bytes.Repeat([]byte{'x'}, 5000)
	_, _, _, limited = correlateInteractshPayloads(nil, longLine)
	if !limited {
		t.Fatal("overlong payload line was not reported as limited")
	}
}

func TestOASTListenWritesBoundedSanitizedSummary(t *testing.T) {
	t.Setenv("ANUBIS_TOOL_HOME", filepath.Join(t.TempDir(), "shared-tools"))
	paths, err := config.Resolve(filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatal(err)
	}
	if err = paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(t.TempDir(), "interactsh-client")
	script := `#!/bin/sh
if [ "$1" = "-version" ]; then echo "interactsh-client test"; exit 0; fi
payload=""; output=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -psf) payload="$2"; shift 2 ;;
    -o) output="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf '%s\n' 'nonce123.oast.test' > "$payload"
printf '%s\n' '{"protocol":"dns","unique-id":"nonce123","full-id":"nonce123.oast.test","timestamp":"2026-11-01T10:00:00Z","raw-request":"SECRET-RAW"}' > "$output"
`
	if err = os.WriteFile(fake, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = (toolchain.Manager{Dir: paths.Tools}).Import(context.Background(), "interactsh-client", fake); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if err = oastCommand(context.Background(), []string{"listen", "--server", "oast.test", "--duration", "1s"}, paths, &stdout, &stderr); err != nil {
		t.Fatalf("oastCommand(): %v; stderr=%s", err, stderr.String())
	}
	dirs, err := os.ReadDir(paths.Artifacts)
	if err != nil {
		t.Fatal(err)
	}
	var summaryPath string
	for _, entry := range dirs {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), "oast-") {
			summaryPath = filepath.Join(paths.Artifacts, entry.Name(), "events-summary.json")
		}
	}
	if summaryPath == "" {
		t.Fatalf("OAST summary missing; stdout=%s", stdout.String())
	}
	data, err := os.ReadFile(summaryPath)
	if err != nil {
		t.Fatal(err)
	}
	var summary struct {
		Status             string                   `json:"status"`
		SchemaVersion      int                      `json:"schema_version"`
		Provider           string                   `json:"provider"`
		Correlation        string                   `json:"correlation"`
		Events             []InteractshEventSummary `json:"events"`
		EventFileTruncated bool                     `json:"event_file_truncated"`
		GeneratedPayloads  int                      `json:"generated_payload_count"`
		MatchedEvents      int                      `json:"matched_payload_events"`
	}
	if err = json.Unmarshal(data, &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Status != "completed" || summary.SchemaVersion != 2 || summary.Provider != "oast.test" || len(summary.Events) != 1 || summary.Events[0].UniqueID != "nonce123" || summary.Events[0].PayloadIndex != 1 || summary.GeneratedPayloads != 1 || summary.MatchedEvents != 1 || summary.EventFileTruncated {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if !strings.Contains(summary.Correlation, "exact event full-id match") || !strings.Contains(summary.Correlation, "no scan/request correlation") || strings.Contains(string(data), "SECRET-RAW") {
		t.Fatalf("summary overstates correlation or retains raw data: %s", data)
	}
	if _, err = os.Stat(filepath.Join(filepath.Dir(summaryPath), ".events-private.jsonl")); !os.IsNotExist(err) {
		t.Fatalf("private raw event file was retained: %v", err)
	}
	info, err := os.Stat(summaryPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("summary permissions = %v err=%v, want 0600", info.Mode().Perm(), err)
	}
}
