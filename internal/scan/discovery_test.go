package scan

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func TestHTMLBaseFormsAndRedaction(t *testing.T) {
	d := discoverHTML("https://lab.example/start/page", []byte(`<base href="/app/"><a href="about">A</a><script type="module" src="main.js"></script><form action="find?old=1"><input name="q"><input type="checkbox" name="unused"><input name="disabled" disabled><select name="sort"><option value="old">Old</option><option value="new" selected>New</option></select></form><form method="GET" action="login"><input type="password" name="p" value="private-password"><input type="hidden" name="csrf" value="private-csrf"></form>`))
	if d.Base != "https://lab.example/app/" || len(d.Forms) != 2 || len(d.Links) != 2 {
		t.Fatal(d)
	}
	u, _ := url.Parse(d.Forms[0].URL)
	if u.Path != "/app/find" || u.Query().Get("q") != "anubis" || u.Query().Get("sort") != "new" || u.Query().Has("old") || u.Query().Has("unused") || u.Query().Has("disabled") {
		t.Fatal(d.Forms[0])
	}
	if !d.Forms[1].Sensitive || strings.Contains(d.Forms[1].URL, "private-") {
		t.Fatal("sensitive form data retained", d.Forms[1])
	}
}

func TestHTMLSubmitButtonIsIncludedInGETForm(t *testing.T) {
	d := discoverHTML("https://lab.example/", []byte(`<form action="/search" method="GET"><input name="title"><button type="submit" name="action" value="search">Search</button><button type="button" name="cancel" value="yes">Cancel</button></form>`))
	if len(d.Forms) != 1 {
		t.Fatal(d.Forms)
	}
	u, err := url.Parse(d.Forms[0].URL)
	if err != nil || u.Query().Get("title") != "anubis" || u.Query().Get("action") != "search" || u.Query().Has("cancel") {
		t.Fatal(d.Forms[0])
	}
}

func TestJavaScriptLiteralCases(t *testing.T) {
	for _, tc := range []struct {
		source string
		count  int
		method string
	}{
		{`fetch('/api?q=1')`, 1, "GET"}, {`fetch('/api', {method: 'POST'})`, 1, "POST"},
		{`fetch('/api', options)`, 1, "UNKNOWN"}, {`fetch('/api', {...options})`, 1, "UNKNOWN"},
		{`axios.get('/api')`, 1, "GET"}, {`axios.delete('/api')`, 1, "DELETE"},
		{`xhr.open('GET','/api',true)`, 1, "GET"}, {`import './chunk.js'`, 1, "GET"},
		{`import('./chunk.js')`, 1, "GET"}, {`fetch('/api' + id)`, 0, ""},
		{"fetch(`/api/${id}`)", 0, ""}, {`// fetch('/fake')` + "\n" + `const x="fetch('/fake')";`, 0, ""},
		{`const r=/fetch\('fake'\)/;`, 0, ""}, {`fetch('\x2fapi')`, 1, "GET"},
	} {
		t.Run(tc.source, func(t *testing.T) {
			refs := discoverJS(tc.source)
			if len(refs) != tc.count {
				t.Fatal(refs)
			}
			if len(refs) > 0 && refs[0].Method != tc.method {
				t.Fatal(refs)
			}
		})
	}
}

func TestDiscoverySchedulesOnlyScopedGET(t *testing.T) {
	var mu sync.Mutex
	visited := []string{}
	transport := roundTrip(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		visited = append(visited, r.URL.String())
		mu.Unlock()
		status := 200
		ct := "text/html"
		body := ""
		switch r.URL.Path {
		case "/":
			body = `<form action="/search"><input name="q"></form><form method="post" action="/submit"><input name="text"></form><form action="/login"><input type="password" name="p" value="private-password"></form><script src="/assets/main.js"></script><script>fetch('/inline')</script>`
		case "/assets/main.js":
			ct = "application/javascript"
			body = `fetch('./api?x=1');axios.post('/write');fetch('/outside');import('./chunk.js');fetch('/dynamic',opts)`
		case "/assets/chunk.js":
			ct = "application/javascript"
			body = `fetch('./chunk-api')`
		case "/search":
			body = "<html>" + r.URL.Query().Get("q") + "</html>"
		case "/api", "/inline", "/chunk-api":
			ct = "application/json"
			body = `{"ok":true}`
		default:
			status = 404
			body = "missing"
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{ct}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	e, err := New(Options{Include: []string{"http://lab.example"}, Exclude: []string{"http://lab.example/outside"}, Threads: 2, Rate: 1000, MaxPages: 30, MaxDepth: 4, MaxRequests: 100, Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	all := strings.Join(visited, "\n")
	for _, path := range []string{"/inline", "/api?x=1", "/chunk-api", "/search?q=anubis"} {
		if !strings.Contains(all, "http://lab.example"+path) {
			t.Fatal("discovery miss", path, visited)
		}
	}
	for _, path := range []string{"/submit", "/login", "/write", "/outside", "/dynamic", "/assets/api"} {
		if strings.Contains(all, "http://lab.example"+path) {
			t.Fatal("unexpected fetch", path, visited)
		}
	}
	if len(r.Surfaces) < 6 {
		t.Fatal("surface inventory absent", r.Surfaces)
	}
	for _, f := range r.Findings {
		if f.Title == "Unescaped HTML input reflection" && f.Status != "potential" {
			t.Fatal("reflection incorrectly verified")
		}
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "private-password") {
		t.Fatal("credential value leaked")
	}
}

func TestAuthorizedPOSTFormIsReportedAsEligible(t *testing.T) {
	posts := 0
	e, err := New(Options{
		Include:   []string{"http://lab.example/"},
		PostForms: []string{"http://lab.example/submit"},
		Threads:   1, Rate: 1000, MaxPages: 2, MaxDepth: 1, MaxRequests: 10,
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			body := `<form method="POST" action="/submit"><input name="q"></form>`
			if r.Method == http.MethodPost {
				posts++
				b, _ := io.ReadAll(r.Body)
				body = "<p>" + string(b) + "</p>"
			}
			return &http.Response{StatusCode: http.StatusOK,
				Header: http.Header{"Content-Type": []string{"text/html"}},
				Body:   io.NopCloser(strings.NewReader(body))}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	result := e.Run(context.Background())
	if posts == 0 {
		t.Fatal("explicitly authorized POST form was not exercised")
	}
	for _, surface := range result.Surfaces {
		if surface.Method == http.MethodPost && surface.URL == "http://lab.example/submit" {
			if !surface.Eligible || surface.Reason != "" {
				t.Fatalf("authorized POST form incorrectly reported as ineligible: %+v", surface)
			}
			return
		}
	}
	t.Fatalf("authorized POST form missing from surface inventory: %+v", result.Surfaces)
}
