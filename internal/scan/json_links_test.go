package scan

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDiscoverJSONLinksNestedSameOriginAllowlist(t *testing.T) {
	body := `{"data":{"items":[{"href":"/api/health"},{"url":"http://lab.example/api/status"},{"endpoint":"/api/search?token=secret"},{"link":"https://outside.invalid/private"},{"uri":"//outside.invalid/x"},{"url":"javascript:alert(1)"},{"description":"/api/should-not-be-followed"},{"href":"/api/logout"},{"href":"/api/health"}]}}`
	links, filtered, limited := discoverJSONLinks("http://lab.example/api/index", []byte(body))
	if limited || filtered != 5 || len(links) != 2 || links[0].URL != "http://lab.example/api/health" || links[1].URL != "http://lab.example/api/status" {
		t.Fatalf("unexpected JSON links: links=%+v filtered=%d limited=%t", links, filtered, limited)
	}
}

func TestDiscoverJSONLinksEnforcesLimit(t *testing.T) {
	var body strings.Builder
	body.WriteString(`{"items":[`)
	for i := 0; i < maxJSONAPILinks+20; i++ {
		if i > 0 {
			body.WriteByte(',')
		}
		body.WriteString(`{"href":"/api/health"}`)
	}
	body.WriteString("]}")
	links, filtered, limited := discoverJSONLinks("http://lab.example/api/index", []byte(body.String()))
	if limited || filtered != 0 || len(links) != 1 {
		t.Fatalf("expected duplicate paths to be de-duplicated: links=%d filtered=%d limited=%t", len(links), filtered, limited)
	}

	body.Reset()
	body.WriteString(`{"items":[`)
	for i := 0; i < maxJSONAPILinks+20; i++ {
		if i > 0 {
			body.WriteByte(',')
		}
		fmt.Fprintf(&body, `{"href":"/api/route-%03d"}`, i)
	}
	body.WriteString("]}")
	links, filtered, limited = discoverJSONLinks("http://lab.example/api/index", []byte(body.String()))
	if !limited || filtered != 0 || len(links) != maxJSONAPILinks {
		t.Fatalf("JSON link cap mismatch: count=%d filtered=%d limited=%t", len(links), filtered, limited)
	}
}

func TestCrawlerFollowsOnlySafeJSONLinks(t *testing.T) {
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.RequestURI())
		switch r.URL.Path {
		case "/api/index":
			w.Header().Set("Content-Type", "application/vnd.example+json")
			_, _ = io.WriteString(w, `{"data":{"links":[{"href":"/api/health"},{"url":"/api/health?token=secret"},{"endpoint":"http://outside.invalid/api/private"}]},"description":"/api/not-a-link"}`)
		case "/api/health":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"status":"ok"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	e, err := New(Options{Include: []string{server.URL}, Seeds: []string{server.URL + "/api/index"}, Threads: 1, Rate: 1000, MaxPages: 8, MaxDepth: 2, MaxRequests: 20, AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	result := e.Run(context.Background())
	if !containsRequestPath(requests, "GET /api/health") || containsRequestPath(requests, "GET /api/health?token=secret") || containsRequestPath(requests, "GET /api/not-a-link") {
		t.Fatalf("JSON link safety boundary failed: requests=%v", requests)
	}
	found := false
	for _, endpoint := range result.Endpoints {
		if endpoint.Source == "json-api-link" && strings.HasSuffix(endpoint.URL, "/api/health") {
			found = true
		}
	}
	if !found {
		t.Fatalf("JSON API link provenance missing: %+v", result.Endpoints)
	}
	filteredReported := false
	for _, issue := range result.Issues {
		filteredReported = filteredReported || strings.Contains(issue.Reason, "JSON URL fields were filtered")
	}
	if !filteredReported {
		t.Fatalf("filtered JSON URL fields were not recorded as a coverage gap: %+v", result.Issues)
	}
}

func containsRequestPath(requests []string, target string) bool {
	for _, request := range requests {
		if request == target {
			return true
		}
	}
	return false
}
