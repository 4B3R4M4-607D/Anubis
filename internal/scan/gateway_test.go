package scan

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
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

func TestGatewayBudgetStopsActiveToolContext(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 3, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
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
