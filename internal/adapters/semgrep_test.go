package adapters

import (
	"crypto/sha256"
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

func TestSemgrepInputIdentityKeepsDuplicateSourcesDistinctAndSafe(t *testing.T) {
	contentHash := sha256.Sum256([]byte("same source"))
	a := semgrepInputFilename("https://app.example/app.js.map#anubis-source-0-abcd1234", contentHash)
	b := semgrepInputFilename("https://app.example/app.js.map#anubis-source-1-efgh5678", contentHash)
	if a == b || len(a) != 67 || len(b) != 67 {
		t.Fatalf("source identities collided or were malformed: %q %q", a, b)
	}
	context := semgrepInputContext("https://app.example/app.js.map#anubis-source-12-abcd1234")
	if context == "" || strings.Contains(context, "app.js") {
		t.Fatalf("embedded source identity was not safely described: %q", context)
	}
	identity, ok := SemgrepSourceMapInputIdentity("https://app.example/app.js.map#anubis-source-12-abcd1234")
	if !ok || identity != "anubis-source-12-abcd1234" {
		t.Fatalf("source-map fingerprint identity = %q, %t", identity, ok)
	}
	if semgrepInputContext("https://app.example/app.js.map#anubis-source-12-private/path.js") != "" {
		t.Fatal("untrusted fragment was treated as Anubis source identity")
	}
}

func TestSemgrepAuditSummaryOmitsSourceCodeAndFindingMessages(t *testing.T) {
	raw := `{"version":"1.2.3","results":[{"extra":{"message":"source secret"},"extra.lines":"const token='secret'"}],"errors":[{"message":"parse snippet"}]}`
	got := semgrepAuditSummary(raw)
	if strings.Contains(got, "source secret") || strings.Contains(got, "token=") || strings.Contains(got, "parse snippet") {
		t.Fatalf("Semgrep audit retained source/output content: %q", got)
	}
	if !strings.Contains(got, "results=1") || !strings.Contains(got, "errors=1") {
		t.Fatalf("Semgrep audit summary lost useful counts: %q", got)
	}
}

func TestSemgrepArgumentsUseBoundedPerRuleTimeout(t *testing.T) {
	want := []string{"scan", "--oss-only", "--config", "rules.yaml", "--json", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--timeout", "10", "--max-target-bytes", "8388608", "src"}
	if got := semgrepArguments("rules.yaml", "src"); !reflect.DeepEqual(got, want) {
		t.Fatalf("semgrepArguments() = %#v, want %#v", got, want)
	}
}

func TestSemgrepPerFileLimitStaysWithinAggregateJSBudget(t *testing.T) {
	if semgrepMaxTargetBytes <= 1_242_633 {
		t.Fatalf("Semgrep per-file limit %d still excludes the measured Juice Shop bundle", semgrepMaxTargetBytes)
	}
	if semgrepMaxTargetBytes > 16<<20 {
		t.Fatalf("Semgrep per-file limit %d exceeds aggregate JS budget", semgrepMaxTargetBytes)
	}
}

func TestSemgrepFingerprintOptionsMatchRuntimeLimit(t *testing.T) {
	want := []string{"max-target-bytes=8388608", "timeout=3m", "json-output", "verified-inline-js-sourcemaps=100-files,16MiB"}
	if got := SemgrepFingerprintOptions(); !reflect.DeepEqual(got, want) {
		t.Fatalf("SemgrepFingerprintOptions() = %#v, want %#v", got, want)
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
