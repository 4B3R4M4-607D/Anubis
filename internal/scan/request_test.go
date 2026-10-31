package scan

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestGatewayExplicitPostPreservesBody(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example"}, PostForms: []string{"http://lab.example/search"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 10, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || string(b) != "q=fixture" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Fatal("POST changed")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "http://lab.example/search", strings.NewReader("q=fixture"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	(&Gateway{engine: e}).ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	denied := httptest.NewRecorder()
	(&Gateway{engine: e}).ServeHTTP(denied, httptest.NewRequest("POST", "http://lab.example/other", nil))
	if denied.Code != 403 {
		t.Fatal("POST allowlist escaped")
	}
}

func TestPostTransportFailureIsNotRetried(t *testing.T) {
	calls := 0
	e, err := New(Options{Include: []string{"http://lab.example/search"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 20, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		return nil, fmt.Errorf("ambiguous upstream failure")
	})})
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.http.request(context.Background(), RequestSpec{URL: "http://lab.example/search", Method: "POST", Body: "q=probe"}, stageVerify)
	if err == nil || calls != 1 {
		t.Fatal("POST retried", calls, err)
	}
}

func TestPostRequestReflectionAndPoC(t *testing.T) {
	posts := 0
	e, err := New(Options{Include: []string{"http://lab.example/search"}, Headers: http.Header{"Authorization": []string{"Bearer private-token-canary"}}, Requests: []RequestSpec{{URL: "http://lab.example/search", Method: "POST", Headers: http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}}, Body: "q=hello"}}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 10, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		body := "<p>ok</p>"
		if r.Method == "POST" {
			posts++
			b, _ := io.ReadAll(r.Body)
			q, _ := url.ParseQuery(string(b))
			body = "<p>" + q.Get("q") + "</p>"
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	found := false
	for _, f := range r.Findings {
		if f.Title == "Unescaped POST HTML input reflection" {
			found = true
			if !strings.Contains(f.PoC, "--request POST") || !strings.Contains(f.PoC, "--data-raw") || strings.Contains(f.PoC, "private-token-canary") {
				t.Fatal("invalid POST PoC", f.PoC)
			}
		}
	}
	if !found || posts != 2 {
		t.Fatal("POST reflection not tested", posts)
	}
}

func TestDisclosureMalformedControls(t *testing.T) {
	for _, s := range []string{`{"mappings":null,"sources":123}`, `{"version":3,"mappings":"","sources":123}`, `{"version":2,"mappings":"","sources":[]}`} {
		if sourceMapSignature([]byte(s)) {
			t.Fatal("malformed map accepted")
		}
	}
	if gitConfigSignature([]byte(`<html>[core] repositoryformatversion=0</html>`)) {
		t.Fatal("HTML config decoy accepted")
	}
}
