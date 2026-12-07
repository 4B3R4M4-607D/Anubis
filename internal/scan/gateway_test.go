package scan

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestGatewayScopeMethodAndSideEffects(t *testing.T) {
	calls := 0
	e, err := New(Options{Include: []string{"http://lab.example"}, Exclude: []string{"http://lab.example/private"}, Threads: 1, Rate: 1000, MaxPages: 10, MaxRequests: 10, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{engine: e}
	for _, tc := range []struct {
		method, url string
		status      int
	}{{"GET", "http://lab.example/", 200}, {"HEAD", "http://lab.example/", 200}, {"POST", "http://lab.example/", 403}, {"PUT", "http://lab.example/", 403}, {"GET", "http://lab.example/delete", 403}, {"GET", "http://lab.example/private/secret", 502}, {"GET", "http://outside.example/", 502}} {
		r := httptest.NewRequest(tc.method, tc.url, nil)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r.WithContext(context.Background()))
		if w.Code != tc.status {
			t.Fatal(tc, w.Code, w.Body.String())
		}
	}
	if calls != 2 {
		t.Fatal("blocked requests escaped or safe HEAD was not forwarded", calls)
	}
	denialRecorded := false
	for _, issue := range g.Issues() {
		if strings.Contains(issue.Reason, "method/side-effect policy denied: POST") {
			denialRecorded = true
		}
	}
	if !denialRecorded {
		t.Fatal("denied HTTP method was not reported with method detail", g.Issues())
	}
}

func TestGatewayInterceptsKatanaBurpDetectionProbeLocally(t *testing.T) {
	calls := 0
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 10, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("unexpected upstream"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{engine: e, toolName: "katana"}
	r := httptest.NewRequest(http.MethodGet, "http://burpsuite/", nil)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r.WithContext(context.Background()))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "proxy probe intercepted") {
		t.Fatalf("Katana Burp probe was not identified: status=%d body=%s", w.Code, w.Body.String())
	}
	if calls != 0 || len(g.Issues()) != 0 {
		t.Fatalf("probe reached upstream or became a target coverage issue: requests=%d issues=%+v", calls, g.Issues())
	}

	// Only Katana's exact built-in probe is special; ordinary requests for the
	// same out-of-scope host still pass through standard scope-denial reporting.
	other := &Gateway{engine: e, toolName: "nuclei"}
	r = httptest.NewRequest(http.MethodGet, "http://burpsuite/?not-probe", nil)
	w = httptest.NewRecorder()
	other.ServeHTTP(w, r.WithContext(context.Background()))
	if w.Code != http.StatusBadGateway || len(other.Issues()) != 1 || calls != 0 {
		t.Fatalf("non-probe off-scope request bypassed scope reporting: status=%d issues=%+v upstream=%d", w.Code, other.Issues(), calls)
	}
}

func TestGatewayRejectsHEADRequestBody(t *testing.T) {
	calls := 0
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 5, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{engine: e}
	req := httptest.NewRequest(http.MethodHead, "http://lab.example/", strings.NewReader("unexpected"))
	w := httptest.NewRecorder()
	g.ServeHTTP(w, req.WithContext(context.Background()))
	if w.Code != http.StatusForbidden || calls != 0 {
		t.Fatalf("HEAD with a body was not blocked before upstream: status=%d calls=%d", w.Code, calls)
	}
}

func TestGatewayPostRequiresUniqueAuthorizedDiscoveredFields(t *testing.T) {
	action := "http://lab.example/search"
	calls := 0
	e, err := New(Options{Include: []string{"http://lab.example"}, PostForms: []string{action}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 10, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || string(body) != "q=probe" {
			t.Fatalf("unexpected upstream POST: %s %q %q", r.Method, r.Header.Get("Content-Type"), body)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.registerPostFormSchemas([]discoveredForm{{URL: action, Method: http.MethodPost, Body: "q=&submit=yes"}})
	g := &Gateway{engine: e}
	for _, tc := range []struct {
		body   string
		status int
	}{{"q=probe", http.StatusOK}, {"q=probe&admin=true", http.StatusForbidden}} {
		req := httptest.NewRequest(http.MethodPost, action, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, req.WithContext(context.Background()))
		if w.Code != tc.status {
			t.Fatalf("body %q: status %d, want %d", tc.body, w.Code, tc.status)
		}
	}
	if calls != 1 {
		t.Fatalf("gateway sent a POST outside the discovered field schema: %d upstream requests", calls)
	}
	if e.AllowToolPost(action, "application/x-www-form-urlencoded", "q=probe") != true {
		t.Fatal("valid authorized form field was denied")
	}
	ambiguous := "http://lab.example/ambiguous"
	e.options.PostForms = append(e.options.PostForms, ambiguous)
	e.registerPostFormSchemas([]discoveredForm{{URL: ambiguous, Method: http.MethodPost, Body: "q="}, {URL: ambiguous, Method: http.MethodPost, Body: "security_level=0"}})
	if e.AllowToolPost(ambiguous, "application/x-www-form-urlencoded", "q=probe") {
		t.Fatal("ambiguous same-action forms were allowed through gateway")
	}
}

func TestGatewayRefreshesBoundTokenForEveryDalfoxRequest(t *testing.T) {
	tokenReads := 0
	usedTokens := []string{}
	usedParameters := []string{}
	toolRequests := 0
	e, err := New(Options{
		Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000,
		MaxPages: 1, MaxRequests: 20,
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			toolRequests++
			body := "ok"
			if r.URL.Path == "/form" {
				tokenReads++
				body = `<form><input name="csrf" value="fresh-` + strconv.Itoa(tokenReads) + `"></form>`
			} else if r.URL.Path == "/search" {
				usedTokens = append(usedTokens, r.URL.Query().Get("csrf"))
				usedParameters = append(usedParameters, r.URL.Query().Get("q"))
				body = "<p>" + r.URL.Query().Get("q") + "</p>"
			}
			return &http.Response{StatusCode: http.StatusOK,
				Header: http.Header{"Content-Type": []string{"text/html"}},
				Body:   io.NopCloser(strings.NewReader(body))}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	e.SetToolPlan([]string{"dalfox"})
	e.SetToolPhase("dalfox")
	g := &Gateway{engine: e}
	if err := g.RegisterTokenBinding("http://lab.example/search?q=baseline", "http://lab.example/form", "csrf", "q"); err != nil {
		t.Fatal(err)
	}
	toolCtx, finish := g.ToolContext(context.Background())
	defer finish()
	for _, target := range []string{"http://lab.example/search?q=first", "http://lab.example/search?q=second"} {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil).WithContext(toolCtx))
		if w.Code != http.StatusOK {
			t.Fatalf("gateway token-bound request status=%d body=%q", w.Code, w.Body.String())
		}
	}
	if len(usedTokens) != 2 || usedTokens[0] != "fresh-1" || usedTokens[1] != "fresh-2" {
		t.Fatalf("target requests did not each receive a fresh token: %v", usedTokens)
	}
	if strings.Join(usedParameters, ",") != "first,second" {
		t.Fatalf("token injection changed the selected parameter: %v", usedParameters)
	}
	if tokenReads != 2 || toolRequests != 4 || e.ToolStats()["dalfox"] != 4 || e.StageStats()[stageTool] != 4 {
		t.Fatalf("token preflights must consume tool/global budget: token=%d total=%d tool=%v stages=%v", tokenReads, toolRequests, e.ToolStats(), e.StageStats())
	}
	if scrubbed := e.Scrub("fresh-1 fresh-2"); strings.Contains(scrubbed, "fresh-") {
		t.Fatalf("runtime CSRF values were not registered for redaction: %q", scrubbed)
	}
	denied := httptest.NewRecorder()
	g.ServeHTTP(denied, httptest.NewRequest(http.MethodGet, "http://lab.example/search?other=value", nil).WithContext(toolCtx))
	if denied.Code != http.StatusForbidden || toolCtx.Err() == nil || toolRequests != 4 {
		t.Fatalf("token-bound route without its selected parameter was not denied/cancelled before upstream: status=%d cancelled=%v requests=%d", denied.Code, toolCtx.Err() != nil, toolRequests)
	}
}

func TestGatewayTokenBindingRejectsInvalidRoutes(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 10,
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{engine: e}
	for _, tc := range []struct{ target, source, field, parameter string }{
		{"http://outside.example/search?q=x", "http://outside.example/form", "csrf", "q"},
		{"http://lab.example/search?q=x", "http://outside.example/form", "csrf", "q"},
		{"http://lab.example/search", "http://lab.example/form", "csrf", "q"},
		{"http://lab.example/search?q=x&q=y", "http://lab.example/form", "csrf", "q"},
		{"http://lab.example/search?q=x", "http://lab.example/form", "csrf", "--proxy"},
		{"http://user:pass@lab.example/search?q=x", "http://user:pass@lab.example/form", "csrf", "q"},
		{"http://lab.example/search?q=x#fragment", "http://lab.example/form", "csrf", "q"},
	} {
		if err := g.RegisterTokenBinding(tc.target, tc.source, tc.field, tc.parameter); err == nil {
			t.Fatalf("invalid token binding accepted: %+v", tc)
		}
	}
}

func TestGatewayBudgetStopsActiveToolContext(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 1, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.SetToolPlan([]string{"sqlmap"})
	e.SetToolPhase("sqlmap")
	g := &Gateway{engine: e}
	toolCtx, finish := g.ToolContext(context.Background())
	defer finish()
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://lab.example/?q=probe", nil).WithContext(toolCtx))
		if i == 0 && w.Code != http.StatusOK {
			t.Fatalf("first tool request unexpectedly denied: %d", w.Code)
		}
		if i == 1 && w.Code != http.StatusBadGateway {
			t.Fatalf("budget denial status = %d", w.Code)
		}
	}
	if toolCtx.Err() == nil {
		t.Fatal("tool subprocess context was not cancelled after gateway budget denial")
	}
}
