package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReservedBudget(t *testing.T) {
	cases := map[int]int{1: 0, 4: 0, 15: 0, 16: 4, 20: 5, 100: 25, 240: 60, 500: 125, 2000: 500, 100000: 500}
	for max, want := range cases {
		if got := reservedBudget(max); got != want {
			t.Fatalf("reservedBudget(%d) = %d, want %d", max, got, want)
		}
	}
}

// Discovery traffic cannot spend the reserved tail; verification traffic can, and
// each overspend is distinguishable so the report never treats it as a clean scan.
func TestVerificationReserveIsElastic(t *testing.T) {
	okTransport := roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/plain"}}, Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
	})
	engine, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 100, MaxRequests: 20, Transport: okTransport})
	if err != nil {
		t.Fatal(err)
	}
	f := engine.http
	if f.reserved != 5 {
		t.Fatalf("reserved = %d, want 5", f.reserved)
	}
	for i := 0; i < 15; i++ {
		if _, err := f.get(context.Background(), fmt.Sprintf("http://lab.example/p%d", i)); err != nil {
			t.Fatalf("crawl request %d: %v", i, err)
		}
	}
	if _, err := f.get(context.Background(), "http://lab.example/over"); !errors.Is(err, errReservedBudget) {
		t.Fatalf("crawl over reserve: %v, want errReservedBudget", err)
	}
	for i := 0; i < 5; i++ {
		if _, err := f.verify(context.Background(), fmt.Sprintf("http://lab.example/v%d?q=anubis", i)); err != nil {
			t.Fatalf("verification request %d: %v", i, err)
		}
	}
	if _, err := f.verify(context.Background(), "http://lab.example/v-over"); !errors.Is(err, errBudgetExhausted) {
		t.Fatalf("verify over total: %v, want errBudgetExhausted", err)
	}
	stages := engine.StageStats()
	if stages[stageCrawl] != 15 || stages[stageVerify] != 5 {
		t.Fatalf("stage stats = %+v", stages)
	}
}

// A discovery flood must not remove the verification phase: the scan stops
// crawling, records a budget gap and keeps deterministic checks funded.
func TestCrawlStopsBeforeVerifierBudget(t *testing.T) {
	links := strings.Builder{}
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&links, `<a href="/p?q=%d">p</a>`, i)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.Path == "/" {
			fmt.Fprint(w, "<html><body>"+links.String()+"</body></html>")
			return
		}
		fmt.Fprint(w, "<html><body>page</body></html>")
	}))
	defer server.Close()
	engine, err := New(Options{Include: []string{server.URL}, AllowPrivate: true, Threads: 2, Rate: 1000, MaxPages: 100, MaxDepth: 2, MaxRequests: 20})
	if err != nil {
		t.Fatal(err)
	}
	r := engine.Run(context.Background())
	if r.Requests > 20 {
		t.Fatalf("budget exceeded: %d", r.Requests)
	}
	budgetGap := false
	for _, issue := range r.Issues {
		if issue.Stage == "budget" {
			budgetGap = true
		}
	}
	if !budgetGap {
		t.Fatalf("expected a budget coverage gap, got %+v", r.Issues)
	}
	if r.Status != "partial" {
		t.Fatalf("status = %s, want partial", r.Status)
	}
	if got := r.RequestsByStage[stageVerify]; got == 0 {
		t.Fatalf("verification stage was starved: %+v", r.RequestsByStage)
	}
	if want := r.RequestsByStage[stageCrawl] + r.RequestsByStage[stageVerify] + r.RequestsByStage[stageTool]; want != r.Requests {
		t.Fatalf("stage totals %d do not match requests %d: %+v", want, r.Requests, r.RequestsByStage)
	}
}

// A path-scoped target must still get disclosure probes under its own prefix, and
// the unassessed origin root must be recorded instead of silently skipped.
func TestPathScopedExposureProbes(t *testing.T) {
	reached := []string{}
	transport := roundTrip(func(r *http.Request) (*http.Response, error) {
		status, body, ct := 404, "missing", "text/plain"
		switch r.URL.Path {
		case "/app", "/app/":
			status, body, ct = 200, "<html><body>app</body></html>", "text/html"
		case "/app/.env":
			status, body, ct = 200, "A=1\nB=2\n", "text/plain"
		}
		reached = append(reached, r.URL.Path)
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{ct}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	e, err := New(Options{Include: []string{"http://lab.example/app/"}, Threads: 1, Rate: 1000, MaxPages: 5, MaxDepth: 1, MaxRequests: 40, Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	found := false
	for _, f := range r.Findings {
		if f.Status == "observation" && strings.Contains(f.Title, "Environment configuration file exposed") {
			found = true
		}
	}
	if !found {
		t.Fatalf("path-scoped probe did not run: %v findings, reached %v", r.Findings, reached)
	}
	for _, path := range reached {
		// The seed page itself is /app; every probe must stay under /app/.
		if path != "/app" && !strings.HasPrefix(path, "/app/") {
			t.Fatalf("probe escaped the path scope: %s", path)
		}
	}
	gap := false
	for _, i := range r.Issues {
		if i.Stage == "coverage" && strings.Contains(i.Reason, "origin-root file probes are outside") {
			gap = true
		}
	}
	if !gap {
		t.Fatalf("root-scope limitation was not recorded: %+v", r.Issues)
	}
}
