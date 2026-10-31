package report

import (
	"bytes"
	"strings"
	"testing"

	"anubis/internal/model"
)

func TestSummaryShowsWordlistAccountingWithoutPayloadValues(t *testing.T) {
	var out bytes.Buffer
	Summary(&out, model.Result{ID: "scan", Status: "partial", WordlistRuns: []model.WordlistRun{{ID: "lfi-path-test", Mode: "path-traversal", SHA256: "abc123", InputEntries: 569, Filtered: 553, Selected: 12, Limited: 4, Tried: 4, Untried: 8, Matches: 1, StopReason: "marker-reproduced"}}})
	got := out.String()
	for _, want := range []string{"Wordlist lfi-path-test sha256=abc123 mode=path-traversal", "entries=569", "filtered=553", "selected=12", "tried=4", "untried=8", "limited=4", "matches=1", "stop=marker-reproduced"} {
		if !strings.Contains(got, want) {
			t.Errorf("summary missing %q: %s", want, got)
		}
	}
	if strings.Contains(got, "root:x") {
		t.Fatalf("summary exposed marker content: %s", got)
	}
}
