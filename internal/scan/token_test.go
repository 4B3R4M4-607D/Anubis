package scan

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestFreshTokenBeforeEachRequestAndScrub(t *testing.T) {
	nonce := ""
	sources, submitted := 0, 0
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 20, Requests: []RequestSpec{{URL: "http://lab.example/search?q=baseline", Method: "GET", TokenSourceURL: "http://lab.example/form", TokenField: "user_token"}}, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		body := "ok"
		if r.URL.Path == "/form" {
			sources++
			nonce = fmt.Sprintf("private-token-canary-%d", sources)
			body = `<input type="hidden" name="user_token" value="` + nonce + `">`
		}
		if r.URL.Path == "/search" {
			if r.URL.Query().Get("user_token") != nonce || nonce == "" {
				t.Fatal("missing or stale token")
			}
			submitted++
			body = "<p>" + r.URL.Query().Get("q") + "</p>"
			nonce = ""
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.Run(context.Background())
	// Every submitted request must have carried a token that was fetched for it;
	// the exact request count grows as built-in verifiers (SQL comparison) add
	// probes, so the invariant is freshness per submission, not a fixed number.
	if sources < 2 || submitted < 2 || submitted > sources {
		t.Fatal(sources, submitted)
	}
	if strings.Contains(e.Scrub("private-token-canary-1 private-token-canary-2"), "canary") {
		t.Fatal("runtime token leaked")
	}
}
