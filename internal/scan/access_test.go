package scan

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func formNode(t *testing.T, markup string) *html.Node {
	t.Helper()
	root, err := html.Parse(strings.NewReader(markup))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	var form *html.Node
	walk(root, func(n *html.Node) {
		if form == nil && n.Type == html.ElementNode && n.Data == "form" {
			form = n
		}
	})
	if form == nil {
		t.Fatalf("fixture has no form: %s", markup)
	}
	return form
}

func TestRedirectMatchesProbeWithApplicationQuery(t *testing.T) {
	probe := "https://nonce.example.invalid/anubis"
	for _, tc := range []struct {
		location string
		want     bool
	}{
		{probe, true},
		{probe + "?tracking=1", true},
		{probe + "/other", false},
		{"https://nonce.example.invalid.evil/anubis?tracking=1", false},
		{"https://other.example.invalid/anubis", false},
		{"http://nonce.example.invalid/anubis", false},
	} {
		if got := redirectMatchesProbe(tc.location, probe); got != tc.want {
			t.Errorf("redirectMatchesProbe(%q) = %t, want %t", tc.location, got, tc.want)
		}
	}
}

func TestReturnToRedirectVerifierAcceptsAddedQuery(t *testing.T) {
	endpoint := "http://lab.example/redirect?returnTo=%2Flocal"
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000,
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			location := r.URL.Query().Get("returnTo")
			if strings.HasPrefix(location, "https://") {
				location += "?tracking=1"
			}
			return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{location}},
				Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	e.result.ID = "redirecttest"
	e.parameters(context.Background(), endpoint, response{Status: 302, Header: http.Header{"Location": []string{"/local"}}})
	verified := 0
	for _, finding := range e.result.Findings {
		if finding.Status == "verified" && finding.Title == "Parameter-controlled external HTTP redirect" && finding.Parameter == "returnTo" {
			verified++
		}
	}
	if verified != 1 {
		t.Fatalf("returnTo finding count = %d, want 1; findings=%+v", verified, e.result.Findings)
	}
}

// A login form is coverage evidence only. These controls keep the signal narrow:
// POST only, exactly one password field, an identity field, no registration intent.
func TestHasLoginForm(t *testing.T) {
	cases := []struct {
		name   string
		markup string
		base   string
		want   bool
	}{
		{"classic login", `<form method="post" action="/login"><input name="username"><input type="password" name="password"><input type="submit" value="Sign in"></form>`, "http://lab.example/", true},
		{"identity alias and button text", `<form method="POST" action="/auth"><input name="email"><input type="password" name="pw"><button type="submit">Log in</button></form>`, "http://lab.example/", true},
		{"path intent without submit label", `<form method="post" action="/session/login"><input name="user"><input type="password" name="pass"></form>`, "http://lab.example/", true},
		{"relative action resolved against base", `<form method="post" action="login.php"><input name="user"><input type="password" name="pass"><input type="submit" value="Login"></form>`, "http://lab.example/app/", true},
		{"GET form is not a credential submission", `<form method="get" action="/login"><input name="user"><input type="password" name="pass"><input type="submit" value="Login"></form>`, "http://lab.example/", false},
		{"no method attribute", `<form action="/login"><input name="user"><input type="password" name="pass"><input type="submit" value="Login"></form>`, "http://lab.example/", false},
		{"registration intent", `<form method="post" action="/signup"><input name="email"><input type="password" name="password"><input type="submit" value="Create account"></form>`, "http://lab.example/", false},
		{"registration path wins over login label", `<form method="post" action="/register"><input name="email"><input type="password" name="password"><input type="submit" value="Login"></form>`, "http://lab.example/", false},
		{"password without identity field", `<form method="post" action="/login"><input type="password" name="password"><input type="submit" value="Login"></form>`, "http://lab.example/", false},
		{"two password fields is a change form", `<form method="post" action="/login"><input name="user"><input type="password" name="old"><input type="password" name="new"><input type="submit" value="Login"></form>`, "http://lab.example/", false},
		{"disabled password input is not usable", `<form method="post" action="/login"><input name="user"><input type="password" name="password" disabled><input type="submit" value="Login"></form>`, "http://lab.example/", false},
		{"hidden identity only", `<form method="post" action="/login"><input type="hidden" name="user"><input type="password" name="password"><input type="submit" value="Login"></form>`, "http://lab.example/", false},
		{"search field and password is not login", `<form method="post" action="/search"><input name="q"><input type="password" name="password"><input type="submit" value="Search"></form>`, "http://lab.example/", false},
		{"identity subtype", `<form method="post" action="/login"><input type="email" name="identifier"><input type="password" name="password"><input type="submit" value="Continue"></form>`, "http://lab.example/", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasLoginForm(formNode(t, tc.markup), tc.base); got != tc.want {
				t.Fatalf("hasLoginForm = %v, want %v", got, tc.want)
			}
		})
	}
}

// Only concrete database connection failures count. Quoted documentation, JSON
// fields and a bare "error" word must not be treated as an unavailable app.
func TestDatabaseErrorPage(t *testing.T) {
	cases := []struct {
		body string
		want bool
	}{
		{"Connection failed: Unknown database 'bwapp'\n", true},
		{"connection failed: Access denied for user 'app'@'db'", true},
		{"Connection failed: No such file or directory", true},
		{"Connection failed: Connection refused", true},
		{"Connection failed: timeout occurred", false},
		{`{"error":"connection failed: unknown database"}`, false},
		{"<html><body>Connection failed: Unknown database 'x'</body></html>", false},
		{"<p>Documentation: connection failed: unknown database</p>", false},
		{"Error: something went wrong", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := databaseErrorPage([]byte(tc.body)); got != tc.want {
			t.Fatalf("databaseErrorPage(%q) = %v, want %v", tc.body, got, tc.want)
		}
	}
}

// A login form on an HTTP 200 page must never produce a vulnerability finding and
// must be reported as an access/coverage gap instead. Repeated 200 login pages are
// the classic "session silently invalid" trap: HTTP 200 does not prove the
// authenticated workflow was assessed.
func TestLoginFormIsCoverageEvidenceNotFinding(t *testing.T) {
	loginPage := `<html><head><title>Sign in</title></head><body><a href="/dashboard">Dashboard</a><form method="post" action="/login"><input name="username"><input type="password" name="password"><input type="submit" value="Sign in"></form></body></html>`
	transport := roundTrip(func(r *http.Request) (*http.Response, error) {
		status, body, ct := 404, "missing", "text/plain"
		switch r.URL.Path {
		case "/", "/login":
			status, body, ct = 200, loginPage, "text/html"
		case "/dashboard":
			status, body, ct = 200, loginPage, "text/html"
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{ct}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 5, MaxDepth: 1, MaxRequests: 30, Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	for _, f := range r.Findings {
		if f.Status != "observation" {
			t.Fatalf("login page produced a %s finding: %s", f.Status, f.Title)
		}
	}
	access := 0
	for _, i := range r.Issues {
		if i.Stage == "access" && strings.Contains(strings.ToLower(i.Reason), "login form") {
			access++
		}
	}
	if access == 0 {
		t.Fatalf("expected an access coverage issue for the login form, got %+v", r.Issues)
	}
	if r.Status == "completed" {
		t.Fatal("a login-form coverage gap must not leave the scan completed")
	}
	// The sensitive form is inventoried but never scheduled.
	for _, s := range r.Surfaces {
		if s.Method != "GET" && s.Eligible {
			t.Fatalf("sensitive form was scheduled: %+v", s)
		}
	}
}

// A 2xx page that reports a database failure is unavailable in practice: no
// vulnerability conclusion may be drawn from it.
func TestDatabaseErrorBodyBlocksConclusions(t *testing.T) {
	transport := roundTrip(func(r *http.Request) (*http.Response, error) {
		status, body, ct := 404, "missing", "text/plain"
		if r.URL.Path == "/" {
			status, body, ct = 200, "Connection failed: Unknown database 'bwapp'\n", "text/html"
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{ct}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 3, MaxDepth: 1, MaxRequests: 20, Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	if len(r.Findings) != 0 {
		t.Fatalf("database error body produced findings: %+v", r.Findings)
	}
	found := false
	for _, i := range r.Issues {
		if i.Stage == "availability" {
			found = true
		}
	}
	if !found || r.Status == "completed" {
		t.Fatalf("expected an availability gap and non-completed status, got %s %+v", r.Status, r.Issues)
	}
}

// A wrong entrypoint (for example a 404 root) must be recorded as a coverage gap:
// an empty result must never be presented as a clean assessment.
func TestNotFoundSeedIsCoverageGap(t *testing.T) {
	transport := roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 404, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader("<html><body>Not found</body></html>")), Request: r}, nil
	})
	e, err := New(Options{Include: []string{"http://lab.example/wrong"}, Threads: 1, Rate: 1000, MaxPages: 3, MaxDepth: 1, MaxRequests: 20, Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	gap := false
	for _, i := range r.Issues {
		if i.Stage == "coverage" && strings.Contains(i.Reason, "seed URL returned HTTP 404") {
			gap = true
		}
	}
	if !gap {
		t.Fatalf("expected a seed coverage gap, got %+v", r.Issues)
	}
	if r.Status != "partial" {
		t.Fatalf("status = %s, want partial", r.Status)
	}
}
