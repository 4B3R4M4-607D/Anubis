package scan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"anubis/internal/model"
)

func TestCrawlerPageAndDepthLimitsAreOptIn(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path != "/4" {
			fmt.Fprintf(w, `<a href="/%d">next</a>`, pathLevel(r.URL.Path)+1)
		}
	}))
	defer server.Close()

	run := func(maxPages, maxDepth int) model.Result {
		t.Helper()
		e, err := New(Options{Include: []string{server.URL + "/"}, AllowPrivate: true,
			Threads: 1, Rate: 1000, MaxPages: maxPages, MaxDepth: maxDepth})
		if err != nil {
			t.Fatal(err)
		}
		return e.Run(context.Background())
	}

	result := run(0, 0)
	if got := len(result.Endpoints); got != 5 {
		t.Fatalf("unlimited crawler fetched %d pages, want 5; endpoints=%+v issues=%+v", got, result.Endpoints, result.Issues)
	}
	if result.Status != "completed" {
		t.Fatalf("unlimited scan status = %s, issues: %+v", result.Status, result.Issues)
	}

	pageLimited := run(2, 0)
	if got := len(pageLimited.Endpoints); got != 2 || !hasIssue(pageLimited, "--max-pages") {
		t.Fatalf("explicit page limit result: endpoints=%d issues=%+v", got, pageLimited.Issues)
	}

	depthLimited := run(0, 1)
	if got := len(depthLimited.Endpoints); got != 2 {
		t.Fatalf("explicit depth limit fetched %d pages, want root plus one link", got)
	}
}

func pathLevel(path string) int {
	var n int
	fmt.Sscanf(strings.TrimPrefix(path, "/"), "%d", &n)
	return n
}

func hasIssue(result model.Result, fragment string) bool {
	for _, issue := range result.Issues {
		if strings.Contains(issue.Reason, fragment) {
			return true
		}
	}
	return false
}
