package adapters

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestCoverageIncompleteErrorIsClassifiableWhenWrapped(t *testing.T) {
	coverageErr := &CoverageIncompleteError{Reason: "one source was skipped"}
	if !IsCoverageIncomplete(fmt.Errorf("semgrep: %w", coverageErr)) {
		t.Fatal("wrapped coverage error was not recognized")
	}
	if IsCoverageIncomplete(errors.New("semgrep binary unavailable")) {
		t.Fatal("execution failure was misclassified as a coverage-only error")
	}
}

func TestSemgrepArgumentsUseBoundedPerRuleTimeout(t *testing.T) {
	want := []string{"scan", "--oss-only", "--config", "rules.yaml", "--json", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--timeout", "10", "--max-target-bytes", "1000000", "src"}
	if got := semgrepArguments("rules.yaml", "src"); !reflect.DeepEqual(got, want) {
		t.Fatalf("semgrepArguments() = %#v, want %#v", got, want)
	}
}

func TestSelectSemgrepInputsReportsOversizeAssets(t *testing.T) {
	js := map[string][]byte{
		"https://app.example/small.js": make([]byte, semgrepMaxTargetBytes),
		"https://app.example/large.js": make([]byte, semgrepMaxTargetBytes+1),
	}
	selected, skipped := selectSemgrepInputs(js)
	if len(selected) != 1 || len(selected["https://app.example/small.js"]) != semgrepMaxTargetBytes {
		t.Fatalf("unexpected selected assets: %v", selected)
	}
	if len(skipped) != 1 || skipped[0] != "https://app.example/large.js" {
		t.Fatalf("unexpected skipped assets: %v", skipped)
	}
}

func TestSummarizeSemgrepErrorsMapsPathWithoutLeakingMessageOrQuery(t *testing.T) {
	raw := json.RawMessage(`{"type":["PartialParsing",[{"path":"/tmp/src/abc.js","start":{"line":12,"col":4},"end":{"line":12,"col":9}},{"path":"/tmp/src/abc.js","start":{"line":20,"col":1},"end":{"line":21,"col":2}}]],"path":"/tmp/src/abc.js","message":"secret-token and full source snippet"}`)
	got := summarizeSemgrepErrors([]json.RawMessage{raw}, map[string]string{
		"abc.js": "https://app.example/main.js?token=secret-token",
	}, nil)
	if !strings.Contains(got, "partial parsing at https://app.example/main.js") || !strings.Contains(got, "2 skipped token ranges: 12:4-12:9, 20:1-21:2") || !strings.Contains(got, "coverage is partial") {
		t.Fatalf("expected useful sanitized diagnostic, got %q", got)
	}
	if strings.Contains(got, "secret-token") || strings.Contains(got, "full source snippet") {
		t.Fatalf("diagnostic leaked scanner output or query secret: %q", got)
	}
}
