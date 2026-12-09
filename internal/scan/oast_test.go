package scan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"anubis/internal/oast"
)

// startCollector runs a loopback collector for the duration of the test.
func startCollector(t *testing.T, out string) *oast.Collector {
	t.Helper()
	collector, err := oast.NewCollector("127.0.0.1:0", out)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = collector.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})
	return collector
}

// ssrfFixture performs one server-side fetch of the supplied URL, like a vulnerable
// fetcher. The control flag makes it ignore the value instead.
func ssrfFixture(t *testing.T, fetch bool) *httptest.Server {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if !fetch {
			fmt.Fprint(w, "<html><body>not available</body></html>")
			return
		}
		target := r.URL.Query().Get("url")
		if response, err := client.Get(target); err == nil {
			_ = response.Body.Close()
			fmt.Fprint(w, "<html><body>fetched</body></html>")
			return
		}
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprint(w, "<html><body>fetch failed</body></html>")
	}))
}

func oastSpec(raw, parameter string) RequestSpec {
	return RequestSpec{URL: raw, Method: http.MethodGet, OASTProbe: &OASTProbeSpec{Parameter: parameter}}
}

func TestOASTProbeCorrelatesTargetFetchedCallback(t *testing.T) {
	hitsPath := t.TempDir() + "/hits.json"
	collector := startCollector(t, hitsPath)
	target := ssrfFixture(t, true)
	defer target.Close()
	probeURL := target.URL + "/fetch?url=placeholder"
	engine, err := New(Options{
		Include: []string{target.URL}, AllowPrivate: true, OASTCallback: collector.Base(),
		Requests: []RequestSpec{oastSpec(probeURL, "url")},
		Threads:  1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	result := engine.Run(context.Background())
	registry := engine.OASTRegistry()
	if len(registry.Tokens) != 1 {
		t.Fatalf("registry tokens = %d, want 1", len(registry.Tokens))
	}
	token := registry.Tokens[0]
	if token.RequestID != "request:1" || token.Parameter != "url" || token.Method != "GET" {
		t.Fatalf("token binding = %#v", token)
	}
	if !strings.Contains(oast.CallbackURL(collector.Base(), token.Token), token.Token) {
		t.Fatal("callback URL does not carry the token")
	}
	if strings.Contains(token.URL, token.Token) {
		t.Fatal("registry URL must not contain the injected value")
	}
	collected, err := oast.WaitForHits(context.Background(), hitsPath, registry, 3*time.Second)
	if err != nil {
		t.Fatalf("collector summary unreadable: %v", err)
	}
	if len(collected.Hits) != 1 || collected.Hits[0].Token != token.Token {
		t.Fatalf("collector hits = %#v", collected.Hits)
	}
	findings, summary := engine.CorrelateOAST(collected, time.Now().UTC())
	if summary.Matched != 1 || summary.Tokens != 1 || summary.Status != "correlated" {
		t.Fatalf("summary = %#v", summary)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %#v", findings)
	}
	finding := findings[0]
	if finding.Status != "potential" || finding.Severity != "medium" || finding.ContextID != "request:1" || finding.Parameter != "url" {
		t.Fatalf("finding = %#v", finding)
	}
	if !strings.Contains(finding.Evidence, "does not establish data access") {
		t.Fatalf("evidence overstates the verdict: %q", finding.Evidence)
	}
	if strings.Contains(finding.URL, token.Token) {
		t.Fatal("finding URL must be the tested request, not the callback URL")
	}
	if len(result.Issues) == 0 {
		t.Fatal("scan should still record its coverage issues")
	}
	// The injected request is recorded once, as an OAST probe surface.
	probes := 0
	for _, endpoint := range result.Endpoints {
		if endpoint.Source == "oast-probe" {
			probes++
		}
	}
	if probes != 1 {
		t.Fatalf("oast probe endpoints = %d, want 1", probes)
	}
}

func TestOASTProbeOnNonFetchingTargetProducesNoFinding(t *testing.T) {
	collector := startCollector(t, t.TempDir()+"/hits.json")
	target := ssrfFixture(t, false)
	defer target.Close()
	engine, err := New(Options{
		Include: []string{target.URL}, AllowPrivate: true, OASTCallback: collector.Base(),
		Requests: []RequestSpec{oastSpec(target.URL+"/fetch?url=placeholder", "url")},
		Threads:  1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	result := engine.Run(context.Background())
	if result.OAST != nil {
		t.Fatalf("engine must not correlate by itself: %#v", result.OAST)
	}
	empty := oast.Hits{SchemaVersion: oast.SchemaVersion}
	findings, summary := engine.CorrelateOAST(empty, time.Now().UTC())
	if len(findings) != 0 || summary.Matched != 0 {
		t.Fatalf("silence became a finding: %#v %#v", findings, summary)
	}
	if summary.Tokens != 1 {
		t.Fatalf("summary = %#v", summary)
	}
}

func TestOASTCorrelationIgnoresUnknownAndExpiredTokens(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>ok</body></html>")
	}))
	defer target.Close()
	engine, err := New(Options{
		Include: []string{target.URL}, AllowPrivate: true, OASTCallback: "http://127.0.0.1:9",
		Requests: []RequestSpec{oastSpec(target.URL+"/fetch?url=placeholder", "url")},
		Threads:  1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	engine.Run(context.Background())
	token := engine.OASTRegistry().Tokens[0]
	hits := oast.Hits{SchemaVersion: oast.SchemaVersion, Hits: []oast.Hit{
		{Token: strings.Repeat("a", oast.TokenLength), Method: "GET", At: time.Now().UTC()},
		{Token: token.Token, Method: "GET", At: token.Issued.Add(time.Second)},
	}}
	// Correlation runs after the token expiry window, so the late hit is rejected
	// instead of being promoted to a lead.
	findings, summary := engine.CorrelateOAST(hits, token.Expires.Add(time.Minute))
	if len(findings) != 0 {
		t.Fatalf("unknown/expired callbacks produced findings: %#v", findings)
	}
	if summary.UnknownHits != 1 || summary.ExpiredHits != 1 || summary.Matched != 0 {
		t.Fatalf("summary = %#v", summary)
	}
}

func TestOASTProbeValidation(t *testing.T) {
	cases := map[string]RequestSpec{
		"sensitive parameter": {URL: "http://lab.example/f?password=1", Method: http.MethodGet, OASTProbe: &OASTProbeSpec{Parameter: "password"}},
		"missing parameter":   {URL: "http://lab.example/f?other=1", Method: http.MethodGet, OASTProbe: &OASTProbeSpec{Parameter: "url"}},
		"duplicate parameter": {URL: "http://lab.example/f?url=1&url=2", Method: http.MethodGet, OASTProbe: &OASTProbeSpec{Parameter: "url"}},
		"combined checks":     {URL: "http://lab.example/f?url=1&q=1", Method: http.MethodGet, OASTProbe: &OASTProbeSpec{Parameter: "url"}, ParameterFuzzing: &ParameterFuzzingSpec{Parameter: "q", Wordlist: "parameter-special-chars", MaxCandidates: 1}},
		"bad ttl":             {URL: "http://lab.example/f?url=1", Method: http.MethodGet, OASTProbe: &OASTProbeSpec{Parameter: "url", TTLSeconds: 90000}},
	}
	for name, spec := range cases {
		if err := validateRequest(spec); err == nil {
			t.Fatalf("%s: validation accepted an unsafe oast probe", name)
		}
	}
	if err := validateRequest(oastSpec("http://lab.example/f?url=1", "url")); err != nil {
		t.Fatalf("valid oast probe rejected: %v", err)
	}
	form := RequestSpec{URL: "http://lab.example/f", Method: http.MethodPost, Body: "url=1", Headers: http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}}, OASTProbe: &OASTProbeSpec{Parameter: "url"}}
	if err := validateRequest(form); err != nil {
		t.Fatalf("valid form oast probe rejected: %v", err)
	}
	jsonBody := RequestSpec{URL: "http://lab.example/f", Method: http.MethodPost, Body: `{"url":"1","other":"x"}`, Headers: http.Header{"Content-Type": []string{"application/json"}}, OASTProbe: &OASTProbeSpec{Parameter: "/url"}}
	if err := validateRequest(jsonBody); err != nil {
		t.Fatalf("valid JSON oast probe rejected: %v", err)
	}
}

func TestOASTProbeRequiresExplicitCallback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>ok</body></html>")
	}))
	defer server.Close()
	engine, err := New(Options{
		Include: []string{server.URL}, AllowPrivate: true,
		Requests: []RequestSpec{oastSpec(server.URL+"/f?url=1", "url")},
		Threads:  1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	result := engine.Run(context.Background())
	for _, finding := range result.Findings {
		if strings.Contains(finding.Title, "OAST") {
			t.Fatalf("oast finding without a callback base: %#v", finding)
		}
	}
	found := false
	for _, issue := range result.Issues {
		if issue.Stage == "oast" && strings.Contains(issue.Reason, "--oast-callback") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing oast coverage issue: %#v", result.Issues)
	}
}

func TestOASTCallbackRejectsUnsafeBase(t *testing.T) {
	for _, base := range []string{"ftp://collector.example", "https://u:p@collector.example", "https://collector.example/?q=1"} {
		if _, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 10, OASTCallback: base}); err == nil {
			t.Fatalf("callback %q accepted", base)
		}
	}
	if _, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 10, OASTCallback: "http://127.0.0.1:9999"}); err != nil {
		t.Fatalf("valid loopback callback rejected: %v", err)
	}
}
