package scan

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestJavaScriptTokenCapReportsPartialDiscovery(t *testing.T) {
	e, err := New(Options{Include: []string{"https://example.test"}, Threads: 1, Rate: 1000})
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("a ", 1000001) + `fetch("/late")`
	e.scriptReferences("https://example.test/app.js", body, nil, 0, func(string, string, int) {})
	found := false
	for _, issue := range e.result.Issues {
		if issue.Stage == "coverage" && strings.Contains(issue.Reason, "1000000 tokens") {
			found = true
		}
	}
	if !found {
		t.Fatalf("token cap was silent: %+v", e.result.Issues)
	}
}

func TestLargeJavaScriptDiscoversReferencePastTwoMiB(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<script src="/app.js"></script>`)
		case "/app.js":
			w.Header().Set("Content-Type", "text/ecmascript")
			_, _ = io.WriteString(w, strings.Repeat(" ", maxBody+1)+`fetch("/late")`)
		case "/late":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	e, err := New(Options{Include: []string{server.URL}, AllowPrivate: true, Threads: 1, Rate: 1000, MaxPages: 3, MaxDepth: 3, MaxRequests: 40})
	if err != nil {
		t.Fatal(err)
	}
	result := e.Run(context.Background())
	late := false
	for _, endpoint := range result.Endpoints {
		if endpoint.URL == server.URL+"/late" && endpoint.StatusCode == http.StatusOK {
			late = true
		}
	}
	if !late {
		t.Fatalf("reference beyond old JavaScript body cap was missed: %+v", result.Endpoints)
	}
	for _, issue := range result.Issues {
		if issue.Stage == "coverage" && issue.URL == server.URL+"/app.js" && strings.Contains(issue.Reason, "body truncated") {
			t.Fatalf("JavaScript was truncated below its new limit: %+v", issue)
		}
	}
}
