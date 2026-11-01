package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"anubis/internal/config"
	"anubis/internal/oast"
)

// writeOASTFixtures builds one live token plus a matching, duplicate and unknown
// callback so the CLI verdict stage can be checked end to end.
func writeOASTFixtures(t *testing.T) (registryPath, hitsPath string) {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()
	token, err := oast.NewToken("scanid", "request:1", "GET", "http://lab.example/fetch?url=1", "url", now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	registry := oast.Registry{SchemaVersion: oast.SchemaVersion, ScanID: "scanid", Callback: "http://127.0.0.1:9", Correlation: oast.CorrelationNote, IssuedAt: now}
	if err = registry.Add(token); err != nil {
		t.Fatal(err)
	}
	registryPath = filepath.Join(dir, "oast-registry.json")
	if err = oast.SaveRegistry(registryPath, registry); err != nil {
		t.Fatal(err)
	}
	hits := oast.Hits{SchemaVersion: oast.SchemaVersion, Listen: "127.0.0.1:9", Hits: []oast.Hit{
		{Token: token.Token, Method: "GET", Path: "fetch", At: now.Add(time.Second)},
		{Token: token.Token, Method: "GET", Path: "fetch", At: now.Add(2 * time.Second)},
		{Token: strings.Repeat("a", oast.TokenLength), Method: "GET", At: now.Add(3 * time.Second)},
	}}
	encoded, err := json.Marshal(hits)
	if err != nil {
		t.Fatal(err)
	}
	hitsPath = filepath.Join(dir, "hits.json")
	if err = os.WriteFile(hitsPath, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	return registryPath, hitsPath
}

func TestOASTCorrelateCommandWritesLeadOnlyFindings(t *testing.T) {
	registryPath, hitsPath := writeOASTFixtures(t)
	outPath := filepath.Join(t.TempDir(), "correlation.json")
	var out, errOut bytes.Buffer
	err := oastCommand(context.Background(), []string{"correlate", "--registry", registryPath, "--hits", hitsPath, "--out", outPath}, config.Paths{}, &out, &errOut)
	if err != nil {
		t.Fatalf("correlate failed: %v (%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "1 matched token(s)") || !strings.Contains(out.String(), "request:1") {
		t.Fatalf("correlation summary missing: %s", out.String())
	}
	if !strings.Contains(out.String(), "does not establish impact") {
		t.Fatalf("correlation must state its limits: %s", out.String())
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		SchemaVersion int `json:"schema_version"`
		Matched       int `json:"matched_tokens"`
		UnknownHits   int `json:"unknown_hits"`
		DuplicateHits int `json:"duplicate_hits"`
		Findings      []struct {
			Title     string `json:"title"`
			Status    string `json:"status"`
			Severity  string `json:"severity"`
			RequestID string `json:"request_id"`
			Parameter string `json:"parameter"`
			HitCount  int    `json:"hit_count"`
		} `json:"findings"`
	}
	if err = json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.SchemaVersion != 1 || payload.Matched != 1 || payload.UnknownHits != 1 || payload.DuplicateHits != 1 {
		t.Fatalf("correlation accounting = %+v", payload)
	}
	if len(payload.Findings) != 1 {
		t.Fatalf("findings = %+v", payload.Findings)
	}
	finding := payload.Findings[0]
	if finding.Status != "potential" || finding.Severity != "medium" || finding.RequestID != "request:1" || finding.Parameter != "url" || finding.HitCount != 2 {
		t.Fatalf("finding = %+v", finding)
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("correlation output mode = %o", info.Mode().Perm())
	}
}

func TestOASTCommandRejectsIncompleteInvocations(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := oastCommand(context.Background(), nil, config.Paths{}, &out, &errOut); err == nil {
		t.Fatal("missing subcommand accepted")
	}
	if err := oastCommand(context.Background(), []string{"correlate", "--registry", "x"}, config.Paths{}, &out, &errOut); err == nil {
		t.Fatal("correlate without hits accepted")
	}
	if err := oastCommand(context.Background(), []string{"serve", "--listen", "0.0.0.0:0", "--duration", "1s"}, config.Paths{Artifacts: t.TempDir()}, &out, &errOut); err == nil {
		t.Fatal("public collector bind accepted")
	}
	if err := oastCommand(context.Background(), []string{"serve", "--duration", "2h"}, config.Paths{Artifacts: t.TempDir()}, &out, &errOut); err == nil {
		t.Fatal("out-of-range duration accepted")
	}
}

func TestOASTServeCommandCollectsACallback(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "hits.json")
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	out := &lockedBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- oastCommand(ctx, []string{"serve", "--listen", "127.0.0.1:0", "--duration", "1s", "--out", outPath}, config.Paths{Artifacts: dir}, out, &lockedBuffer{})
	}()
	// Wait for the announced base, then deliver one callback.
	var base string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		text := out.String()
		if index := strings.Index(text, "OAST collector: http://"); index >= 0 {
			rest := text[index+len("OAST collector: "):]
			base = strings.TrimSpace(strings.SplitN(rest, "\n", 2)[0])
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if base == "" {
		t.Fatalf("collector never announced its base: %q", out.String())
	}
	token, err := oast.NewToken("scan", "request:1", "GET", "http://lab.example/?q=1", "q", time.Now(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Get(oast.CallbackURL(base, token.Token))
	if err != nil {
		t.Fatalf("callback delivery failed: %v", err)
	}
	_ = response.Body.Close()
	if err = <-done; err != nil {
		t.Fatalf("collector returned %v", err)
	}
	hits, err := oast.LoadHits(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits.Hits) != 1 || hits.Hits[0].Token != token.Token {
		t.Fatalf("collected hits = %+v", hits.Hits)
	}
}

// lockedBuffer is a goroutine-safe io.Writer for capturing command output while
// the test polls it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
