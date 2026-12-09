package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"anubis/internal/model"
)

func TestExportIncludesRatingInMarkdownAndJSON(t *testing.T) {
	dir := t.TempDir()
	input := model.Result{ID: "scan", Findings: []model.Finding{
		{ID: "candidate", Status: "potential", CVSS: model.AdvisoryCVSS("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "")},
	}}
	if err := Export(dir, input); err != nil {
		t.Fatal(err)
	}
	md, err := os.ReadFile(filepath.Join(dir, "potential-findings.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"Severity: critical", "Confidence: tentative", "**Needs manual check**", "CVSS 3.1 base score: 9.8", "CVSS:3.1/AV:N/"} {
		if !bytes.Contains(md, []byte(text)) {
			t.Errorf("Markdown missing %q", text)
		}
	}
	previous := -1
	for _, heading := range []string{"## Summary", "## Potential findings", "## Coverage gaps and errors", "## Technical details"} {
		index := bytes.Index(md, []byte(heading))
		if index <= previous {
			t.Fatalf("Markdown section missing or out of order: %s", heading)
		}
		previous = index
	}
	data, err := os.ReadFile(filepath.Join(dir, "result.json"))
	if err != nil {
		t.Fatal(err)
	}
	var output model.Result
	if err := json.Unmarshal(data, &output); err != nil {
		t.Fatal(err)
	}
	if f := output.Findings[0]; f.Severity != "critical" || f.Confidence != "tentative" || !f.NeedsManualCheck || f.CVSS == nil {
		t.Fatalf("unexpected exported rating: %+v", f)
	}
	if input.Findings[0].Severity != "" {
		t.Fatal("export mutated caller findings")
	}
}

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

func TestSummaryShowsGlobalRequestCapAndToolUsage(t *testing.T) {
	var out bytes.Buffer
	Summary(&out, model.Result{ID: "scan", Status: "partial", RequestLimit: 60, RequestLimitSet: true,
		RequestsByTool: map[string]int{"nuclei": 55, "katana": 55}})
	got := out.String()
	for _, want := range []string{"Total request cap: 60", "External-tool requests by tool:", "katana=55", "nuclei=55"} {
		if !strings.Contains(got, want) {
			t.Errorf("summary missing %q: %s", want, got)
		}
	}
	if strings.Contains(got, "allowance/used") || strings.Contains(got, "katana=55/") || strings.Contains(got, "nuclei=55/") {
		t.Fatalf("summary still reports per-tool quotas: %s", got)
	}
}

func TestSummaryExplainsUnlimitedDefaultRequestCount(t *testing.T) {
	var out bytes.Buffer
	Summary(&out, model.Result{ID: "scan", Status: "completed", RequestLimitSet: true})
	if !strings.Contains(out.String(), "Total request cap: unlimited (rate and scan duration still apply)") {
		t.Fatalf("unlimited request default was not shown: %s", out.String())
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
