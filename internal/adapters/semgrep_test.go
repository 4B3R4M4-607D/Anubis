package adapters

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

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
	raw := json.RawMessage(`{"type":["PartialParsing",[{"start":{"line":12}},{"start":{"line":20}}]],"path":"/tmp/src/abc.js","message":"secret-token and full source snippet"}`)
	got := summarizeSemgrepErrors([]json.RawMessage{raw}, map[string]string{
		"abc.js": "https://app.example/main.js?token=secret-token",
	}, nil)
	if !strings.Contains(got, "partial parsing at https://app.example/main.js") || !strings.Contains(got, "2 skipped token ranges") || !strings.Contains(got, "coverage is partial") {
		t.Fatalf("expected useful sanitized diagnostic, got %q", got)
	}
	if strings.Contains(got, "secret-token") || strings.Contains(got, "full source snippet") {
		t.Fatalf("diagnostic leaked scanner output or query secret: %q", got)
	}
}
