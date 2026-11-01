package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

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

func TestSummaryShowsPerToolAllowanceAndUse(t *testing.T) {
	var out bytes.Buffer
	Summary(&out, model.Result{ID: "scan", Status: "partial", ToolRequestLimit: 60,
		ToolRequestLimits: map[string]int{"nuclei": 30, "dalfox": 30},
		RequestsByTool:    map[string]int{"nuclei": 28, "dalfox": 5}})
	got := out.String()
	for _, want := range []string{"External-tool request cap: 60", "External-tool allowance/used:", "dalfox=5/30", "nuclei=28/30"} {
		if !strings.Contains(got, want) {
			t.Errorf("summary missing %q: %s", want, got)
		}
	}
}

func TestSummaryShowsToolRunProvenance(t *testing.T) {
	var out bytes.Buffer
	Summary(&out, model.Result{ID: "scan", Status: "partial", ToolRuns: []model.ToolRun{{Name: "nuclei", Status: "completed", Version: "v3.11.1", BinarySHA256: "binaryhash", TemplateSHA256: "templatehash", Requests: 3, Allowance: 12, Findings: 1, Duration: time.Second}}})
	got := out.String()
	for _, want := range []string{"Tool run nuclei: completed", "version=v3.11.1", "requests=3/12", "binary_sha256=binaryhash", "templates_sha256=templatehash"} {
		if !strings.Contains(got, want) {
			t.Errorf("summary missing %q: %s", want, got)
		}
	}
}
