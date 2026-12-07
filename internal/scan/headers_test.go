package scan

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"anubis/internal/model"
)

func TestRequiredHeadersSurviveAuthenticatedPoCRebuild(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, Headers: http.Header{"Authorization": {"Bearer fixture-secret"}}})
	if err != nil {
		t.Fatal(err)
	}
	r := model.Result{Findings: []model.Finding{{URL: "http://lab.example/?id=1", PoC: e.CurlPoC("http://lab.example/?id=1"), RequiredHeaders: []string{"Authorization", "X-Tenant"}}}}
	e.SanitizeResult(&r)
	first := r.Findings[0].PoC
	e.SanitizeResult(&r)
	if first != r.Findings[0].PoC || strings.Count(first, "Authorization: [REDACTED]") != 1 || strings.Count(first, "X-Tenant: [REDACTED]") != 1 || strings.Contains(first, "fixture-secret") {
		t.Fatalf("header placeholders are not stable: %s", r.Findings[0].PoC)
	}
}

func TestHeaderValidation(t *testing.T) {
	for _, line := range []string{"no-colon", "Bad Name: value", "X: secret\r\nInjected: yes", "X: secret\x00", "Host: evil.example", "Connection: close", "Proxy-Authorization: secret", "Content-Length: 5", "Accept-Encoding: br"} {
		if _, err := ParseHeaders([]string{line}); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("invalid header accepted or secret leaked: %q, %v", line, err)
		}
	}
	h, err := ParseHeaders([]string{"Authorization: Bearer abc:def", "X-Custom: first", "x-custom: second", "Cookie: a=b; c=d"})
	if err != nil || h.Get("Authorization") != "Bearer abc:def" || len(h.Values("X-Custom")) != 2 {
		t.Fatal("valid repeated headers were not preserved", err)
	}
}

func TestAuthenticatedSideEffectRoutesStayBlocked(t *testing.T) {
	for _, raw := range []string{"http://lab.example/logout.php", "http://lab.example/rest/user/change-password?current=x&new=y", "http://lab.example/vulnerabilities/csrf/?password_new=x&password_conf=x&Change=Change"} {
		u, _ := url.Parse(raw)
		if safeRoute(u) {
			t.Fatal("state-changing route allowed", raw)
		}
	}
}

func TestHeadersBoundToExplicitOriginAndGateway(t *testing.T) {
	h, _ := ParseHeaders([]string{"Authorization: Bearer token-not-for-other-origins", "Cookie: session=cookie-not-for-other-origins", "X-Custom: first", "X-Custom: second"})
	calls := 0
	e, err := New(Options{Include: []string{"http://lab.example", "*.lab.example"}, Threads: 1, Rate: 1000, MaxPages: 8, MaxDepth: 2, MaxRequests: 20, Headers: h, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		want := origin(r.URL.String()) == "http://lab.example:80"
		if got := r.Header.Get("Authorization") != ""; got != want {
			t.Fatalf("credential boundary: %s got=%v want=%v", r.URL, got, want)
		}
		if (r.Header.Get("Cookie") != "") != want || want && len(r.Header.Values("X-Custom")) != 2 {
			t.Fatal("header forwarding mismatch", r.URL)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	// Mutating caller-owned headers after construction cannot change a session.
	h.Set("Authorization", "wrong-token")
	g := &Gateway{engine: e}
	for _, raw := range []string{"http://lab.example/private", "http://LAB.EXAMPLE:80/private", "https://lab.example/private", "http://lab.example:8080/private", "http://sub.lab.example/private"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", raw, nil)
		r.Header.Set("Authorization", "tool-supplied-must-not-override")
		g.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(raw, w.Code)
		}
	}
	if calls != 5 {
		t.Fatal(calls)
	}
	if strings.Contains(e.CurlPoC("http://lab.example/private"), "token-not") || !strings.Contains(e.CurlPoC("http://lab.example/private"), "Authorization: [REDACTED]") {
		t.Fatal("unsafe/incomplete PoC")
	}
	if strings.Contains(e.CurlPoC("https://lab.example/private"), " -H ") {
		t.Fatal("PoC carries headers to another origin")
	}
}

func TestHeaderRedirectDoesNotCarryCredentials(t *testing.T) {
	h, _ := ParseHeaders([]string{"Authorization: Bearer redirect-secret"})
	second := false
	e, err := New(Options{Include: []string{"http://lab.example", "*.lab.example"}, Headers: h, Threads: 1, Rate: 1000, MaxPages: 4, MaxDepth: 1, MaxRequests: 5, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme == "http" {
			if r.Header.Get("Authorization") != "Bearer redirect-secret" {
				t.Fatal("missing source authorization")
			}
			return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://lab.example/private"}}, Body: http.NoBody}, nil
		}
		second = true
		if r.Header.Get("Authorization") != "" {
			t.Fatal("redirect leaked credentials")
		}
		return &http.Response{StatusCode: 401, Header: http.Header{}, Body: http.NoBody}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	access := false
	for _, issue := range r.Issues {
		access = access || issue.Stage == "access"
	}
	if !second || !access || r.Status != "partial" {
		t.Fatal("access denial was not reported", r)
	}
}

func TestHeaderKnownSecretRedaction(t *testing.T) {
	h, _ := ParseHeaders([]string{"Authorization: Bearer bearer-secret-123", "Cookie: PHPSESSID=session-secret-456; security=low", "X-Api-Key: custom/secret+789", "X-Short: 1"})
	e, err := New(Options{Include: []string{"https://lab.example"}, Headers: h, Threads: 1, Rate: 1, MaxPages: 1, MaxRequests: 1})
	if err != nil {
		t.Fatal(err)
	}
	input := "bearer-secret-123 session-secret-456 custom/secret+789 custom%2Fsecret%2B789 security=low 1"
	r := model.Result{Findings: []model.Finding{{Status: "potential", Severity: "low", URL: "https://lab.example/?echo=bearer-secret-123", Evidence: input}}, Issues: []model.Issue{{Reason: input}}, Endpoints: []model.Endpoint{{URL: "https://lab.example/", ContentType: input}}, Surfaces: []model.Surface{{URL: "https://lab.example/", Inputs: []string{input}}}}
	e.SanitizeResult(&r)
	b, _ := json.Marshal(r)
	for _, secret := range []string{"bearer-secret-123", "session-secret-456", "custom/secret+789", "custom%2Fsecret%2B789"} {
		if strings.Contains(string(b), secret) {
			t.Fatal("secret persisted", secret)
		}
	}
	if r.Findings[0].Severity != "low" || e.Scrub("http://127.0.0.1:38101/lowercase") != "http://127.0.0.1:38101/lowercase" {
		t.Fatal("short value damaged unrelated text")
	}
	if _, err := New(Options{Include: []string{"*.example.com"}, Headers: h, Threads: 1, Rate: 1, MaxPages: 1, MaxRequests: 1}); err == nil {
		t.Fatal("wildcard alone must not authorize credentials")
	}
}
