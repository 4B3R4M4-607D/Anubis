package cli

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"anubis/internal/adapters"
	"anubis/internal/model"
	"anubis/internal/scope"
)

func TestToolFailureMessageExplainsGatewayBudgetCancellation(t *testing.T) {
	issues := []model.Issue{{Stage: "gateway", Reason: "request budget reserved for built-in verification"}}
	got := toolFailureMessage("dalfox", context.Canceled, issues, 30, 500)
	want := "dalfox stopped after 30 proxied requests (--max-requests: 500, with verifier requests reserved): request budget reserved for built-in verification"
	if got != want {
		t.Fatalf("tool budget cancellation message = %q, want %q", got, want)
	}
}

func TestToolFailureMessagePreservesNonBudgetError(t *testing.T) {
	got := toolFailureMessage("dalfox", context.DeadlineExceeded, nil, 12, 500)
	if got != context.DeadlineExceeded.Error() {
		t.Fatalf("non-budget tool failure changed: %q", got)
	}
}

func TestContentDiscoveryTargetsAreConcreteAndBounded(t *testing.T) {
	got := selectContentDiscoveryTargets([]string{"https://one.example/app", "*.example", "http://127.0.0.1:38103/VulnerableApp", "https://one.example/app"}, 5)
	want := []string{"https://one.example/app/", "http://127.0.0.1:38103/VulnerableApp/"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("content targets = %v, want %v", got, want)
	}
	if got := selectContentDiscoveryTargets([]string{"*.example"}, 5); len(got) != 0 {
		t.Fatalf("wildcard scope was selected for directory discovery: %v", got)
	}
}

func TestLocalLifecycle(t *testing.T) {
	home := filepath.Join(t.TempDir(), "anubis")
	for _, args := range [][]string{{"init"}, {"scans", "list"}, {"doctor", "--json"}} {
		var out, stderr bytes.Buffer
		if e := Run(context.Background(), append([]string{"--home", home}, args...), &out, &stderr); e != nil {
			t.Fatal(args, e, stderr.String())
		}
		if out.Len() == 0 {
			t.Fatal("empty output", args)
		}
	}
}

func TestScopeCheckBatchFileCanBeUsedAsOfflineGate(t *testing.T) {
	dir := t.TempDir()
	include := filepath.Join(dir, "include.txt")
	exclude := filepath.Join(dir, "exclude.txt")
	candidates := filepath.Join(dir, "candidates.txt")
	if err := os.WriteFile(include, []byte("https://app.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exclude, []byte("https://app.example/admin\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(candidates, []byte("https://app.example/\nhttps://app.example/admin/users\nhttps://outside.example/\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	err := Run(context.Background(), []string{"scope", "check", "--targets-file", include, "--oos-file", exclude, "--check-file", candidates, "--require-all"}, &out, &stderr)
	if err == nil || !strings.Contains(err.Error(), "2 of 3 candidate URLs") {
		t.Fatalf("strict batch scope gate should fail on two denied candidates: err=%v output=%s", err, out.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("scope gate must emit one JSON decision per candidate, got %d: %s", len(lines), out.String())
	}
	for i, want := range []string{`"allowed":true`, `"allowed":false`, `"allowed":false`} {
		if !strings.Contains(lines[i], want) {
			t.Fatalf("candidate %d decision mismatch: %s", i, lines[i])
		}
	}
}

func TestScopeCheckBatchFileRejectsAmbiguousInputModes(t *testing.T) {
	file := filepath.Join(t.TempDir(), "candidates.txt")
	if err := os.WriteFile(file, []byte("https://app.example/\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	err := Run(context.Background(), []string{"scope", "check", "--include", "app.example", "--check-file", file, "https://app.example/"}, &out, &stderr)
	if err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("mixed URL input modes should be rejected, got %v", err)
	}
}

func TestAuthenticatedScanHeadersAndArtifacts(t *testing.T) {
	const session = "session-cli-test-5d84e1"
	const token = "token-cli-test-a90c32"
	const custom = "custom-cli-test-1f73a0"
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Cookie") != "sid="+session || r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("X-Custom") != custom {
			t.Error("configured headers were not delivered")
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/.git/HEAD" {
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`<a href="/protected?echo=` + token + `">protected</a>`))
	}))
	defer srv.Close()
	for _, useFile := range []bool{false, true} {
		home := t.TempDir()
		args := []string{"--home", home, "scan", "--builtin-only", "--no-update", "--allow-private", "--rate", "1000", "--max-pages", "5", "--max-requests", "20"}
		lines := []string{"Cookie: sid=" + session, "Authorization: Bearer " + token, "X-Custom: " + custom}
		if useFile {
			path := filepath.Join(t.TempDir(), "headers.txt")
			if err := os.WriteFile(path, []byte(strings.Join(lines, "\r\n")+"\r\n"), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--headers-file", path)
		} else {
			for _, line := range lines {
				args = append(args, "-H", line)
			}
		}
		args = append(args, srv.URL)
		var out, stderr bytes.Buffer
		if err := Run(context.Background(), args, &out, &stderr); err != nil {
			t.Fatal(err, stderr.String())
		}
		for _, secret := range []string{session, token, custom} {
			if strings.Contains(out.String()+stderr.String(), secret) {
				t.Fatal("credential leaked to CLI")
			}
		}
		jsonFound, pocFound := false, false
		err := filepath.WalkDir(home, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, secret := range []string{session, token, custom} {
				if bytes.Contains(b, []byte(secret)) {
					t.Errorf("credential persisted to %s", path)
				}
			}
			if filepath.Base(path) == "result.json" {
				jsonFound = true
				if bytes.Contains(b, []byte("full CVE corpus unavailable")) || bytes.Contains(b, []byte("Nuclei used only")) {
					t.Errorf("builtin-only result reported a Nuclei coverage gap: %s", path)
				}
			}
			if filepath.Base(path) == "verified-findings.md" && bytes.Contains(b, []byte("Authorization: [REDACTED]")) && bytes.Contains(b, []byte("Cookie: [REDACTED]")) {
				pocFound = true
			}
			return nil
		})
		if err != nil || !jsonFound || !pocFound {
			t.Fatal("missing redacted result/PoC", err, jsonFound, pocFound)
		}
	}
	if calls == 0 {
		t.Fatal("no authenticated requests tested")
	}
}

func TestInvalidHeaderDoesNotLeakValue(t *testing.T) {
	var out, stderr bytes.Buffer
	err := Run(context.Background(), []string{"--home", t.TempDir(), "scan", "-H", "Cookie: sensitive-cookie\r\nX: 1", "https://example.com"}, &out, &stderr)
	if err == nil || strings.Contains(err.Error()+out.String()+stderr.String(), "sensitive-cookie") {
		t.Fatal("invalid header accepted or exposed")
	}
}

func TestScopeCheck(t *testing.T) {
	var out, stderr bytes.Buffer
	e := Run(context.Background(), []string{"scope", "check", "--include", "*.example.com", "--exclude", "admin.example.com", "https://admin.example.com"}, &out, &stderr)
	if e != nil || !strings.Contains(out.String(), `"allowed":false`) {
		t.Fatal(out.String(), e)
	}
}

func TestScanRejectsInvalidTarget(t *testing.T) {
	var out, stderr bytes.Buffer
	if e := Run(context.Background(), []string{"--home", t.TempDir(), "scan", "https:///xxx"}, &out, &stderr); e == nil {
		t.Fatal("invalid target accepted")
	}
}

func TestNucleiTemplateSelectorRejectsPaths(t *testing.T) {
	for _, id := range []string{"../all", "*", "Uppercase", "id with spaces", ""} {
		if nucleiTemplateIDPattern.MatchString(id) {
			t.Fatalf("unsafe Nuclei template selector accepted: %q", id)
		}
	}
	if !nucleiTemplateIDPattern.MatchString("owasp-juice-shop-detect") {
		t.Fatal("ordinary pinned template ID rejected")
	}
}

func TestVerifierToolPlanHonorsNucleiSkip(t *testing.T) {
	got := verifierToolPlan(true, true, true, true, false)
	if strings.Join(got, ",") != "sqlmap" {
		t.Fatalf("skipped verifiers retained in tool budget plan: %v", got)
	}
	got = verifierToolPlan(false, false, false, true, true)
	if strings.Join(got, ",") != "katana,nuclei,wpscan,dalfox,sqlmap" {
		t.Fatalf("default phase order changed: %v", got)
	}
}

func TestRequiredScanTools(t *testing.T) {
	if got := requiredScanTools(true, false, false, false, false, false, false, true); len(got) != 0 {
		t.Fatalf("builtin scan required tools = %v", got)
	}
	if got := requiredScanTools(true, true, false, false, false, false, false, false); strings.Join(got, ",") != "semgrep" {
		t.Fatalf("Semgrep resume tools = %v", got)
	}
	got := requiredScanTools(false, false, true, true, true, true, false, true)
	if strings.Join(got, ",") != "semgrep,dom-sast,subfinder,sqlmap" {
		t.Fatalf("selected scan tools = %v", got)
	}
	got = requiredScanTools(false, false, false, false, false, false, false, false)
	if strings.Join(got, ",") != "semgrep,dom-sast,katana,nuclei,dalfox" {
		t.Fatalf("default scan tools = %v", got)
	}
}

func TestToolRunCapturesOnlyApprovedProvenance(t *testing.T) {
	run := makeToolRun("nuclei", "completed", map[string]string{"nuclei": "v3.11.1 sha256:abc123"}, "templates456", 7, 10, 2, time.Second)
	if run.Version != "v3.11.1" || run.BinarySHA256 != "abc123" || run.TemplateSHA256 != "templates456" || run.Requests != 7 || run.Allowance != 10 || run.Findings != 2 {
		t.Fatalf("unexpected tool run record: %+v", run)
	}
}

func TestToolRunStatus(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	if got := runStatus(nil, context.Background()); got != "completed" {
		t.Fatalf("success status = %q", got)
	}
	if got := runStatus(context.DeadlineExceeded, context.Background()); got != "cancelled" {
		t.Fatalf("deadline status = %q", got)
	}
	if got := runStatus(errors.New("tool exited after request denial"), context.Background(), model.Issue{Reason: "request budget reserved for built-in verification"}); got != "cancelled" {
		t.Fatalf("gateway budget status = %q", got)
	}
	cancel()
	if got := runStatus(context.Canceled, ctx); got != "cancelled" {
		t.Fatalf("cancel status = %q", got)
	}
	if got := runStatus(errors.New("bad output"), context.Background()); got != "failed" {
		t.Fatalf("failure status = %q", got)
	}
}

func TestSemgrepStageStatusDistinguishesPartialCoverageFromFailure(t *testing.T) {
	if got := semgrepStageStatus(nil, false); got != "completed" {
		t.Fatalf("clean stage status = %q", got)
	}
	if got := semgrepStageStatus(errors.New("binary unavailable"), false); got != "failed" {
		t.Fatalf("execution error status = %q", got)
	}
	if got := semgrepStageStatus(context.DeadlineExceeded, true); got != "cancelled" {
		t.Fatalf("cancel status = %q", got)
	}
	if got := semgrepStageStatus(&adapters.CoverageIncompleteError{Reason: "partial parse"}, false); got != "partial" {
		t.Fatalf("coverage gap status = %q, want partial", got)
	}
}

func TestPostCrawlToolPlanOnlyAllocatesRunnablePhases(t *testing.T) {
	if got := postCrawlToolPlan(0, 0, true, false); strings.Join(got, ",") != "sqlmap" {
		t.Fatalf("unrunnable Nuclei/Dalfox phases retained: %v", got)
	}
	if got := postCrawlToolPlan(0, 2, true, false); strings.Join(got, ",") != "dalfox,sqlmap" {
		t.Fatalf("explicit Dalfox candidates should not reserve Nuclei: %v", got)
	}
	if got := postCrawlToolPlan(4, 1, false, true); strings.Join(got, ",") != "dalfox" {
		t.Fatalf("skipped Nuclei retained in downstream allocation: %v", got)
	}
	if got := postCrawlToolPlan(4, 0, false, false); strings.Join(got, ",") != "nuclei" {
		t.Fatalf("post-crawl Nuclei stage missing/ordered incorrectly: %v", got)
	}
}

func TestSelectWPScanTargetsUsesExplicitInScopeRootsOnly(t *testing.T) {
	policy, err := scope.New([]string{"https://wp.example/blog", "*.wild.example"}, []string{"https://wp.example/blog/private"})
	if err != nil {
		t.Fatal(err)
	}
	endpoints := []model.Endpoint{{URL: "https://wp.example/blog/index.php"}}
	got := selectWPScanTargets([]string{"https://wp.example/blog", "*.wild.example"}, endpoints, policy)
	if strings.Join(got, ",") != "https://wp.example/blog/" {
		t.Fatalf("WPScan selected non-exact or out-of-scope targets: %v", got)
	}
	if got := selectWPScanTargets([]string{"*.wild.example"}, endpoints, policy); len(got) != 0 {
		t.Fatalf("wildcard-only scope should not auto-select WordPress roots: %v", got)
	}
}

func TestSelectSQLMapTargetIsDeterministicAndAvoidsSensitiveParameters(t *testing.T) {
	policy, err := scope.New([]string{"https://app.example.com/"}, []string{"https://app.example.com/private"})
	if err != nil {
		t.Fatal(err)
	}
	endpoints := []model.Endpoint{
		{Method: "GET", URL: "https://app.example.com/z?id=2"},
		{Method: "GET", URL: "https://app.example.com/a?token=secret&id=1"},
		{Method: "POST", URL: "https://app.example.com/a?item=1"},
		{Method: "GET", URL: "https://app.example.com/private?item=1"},
	}
	gotURL, gotParam, ok := selectSQLMapTarget(endpoints, policy)
	if !ok || gotURL != "https://app.example.com/a?token=secret&id=1" || gotParam != "id" {
		t.Fatalf("selection = (%q, %q, %v)", gotURL, gotParam, ok)
	}
}

func TestSelectSQLMapTargetRejectsUnsafeOrMalformedQuery(t *testing.T) {
	policy, err := scope.New([]string{"https://app.example.com/"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []model.Endpoint{
		{Method: "GET", URL: "https://app.example.com/a?password=x"},
		{Method: "GET", URL: "https://app.example.com/a?id=1&id=2"},
		{Method: "GET", URL: "https://user:pass@app.example.com/a?id=1"},
		{Method: "POST", URL: "https://app.example.com/a?id=1"},
		{Method: "GET", URL: "https://outside.example/a?id=1"},
	} {
		if gotURL, gotParam, ok := selectSQLMapTarget([]model.Endpoint{endpoint}, policy); ok {
			t.Fatalf("unsafe candidate selected: %q %q", gotURL, gotParam)
		}
	}
}

func TestPluginsCommandHasNoToolsAlias(t *testing.T) {
	var out, stderr bytes.Buffer
	if err := Run(context.Background(), []string{"tools", "status"}, &out, &stderr); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("legacy alias remains: %v", err)
	}
	home := t.TempDir()
	if err := Run(context.Background(), []string{"--home", home, "plugins", "status"}, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"status"`) || strings.Contains(out.String(), "version_output") {
		t.Fatalf("unexpected plugin status: %s", out.String())
	}
}

func TestPublicSelfSignedUIRequiresCertificateHost(t *testing.T) {
	var out, stderr bytes.Buffer
	err := Run(context.Background(), []string{"--home", t.TempDir(), "serve", "--listen", "0.0.0.0:6969", "--self-signed"}, &out, &stderr)
	if err == nil || !strings.Contains(err.Error(), "--tls-host is required") {
		t.Fatalf("public self-signed host accepted: %v", err)
	}
}
