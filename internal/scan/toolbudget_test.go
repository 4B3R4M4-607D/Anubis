package scan

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func TestToolSharesLeaveLaterAdapterAndCrawlerBudget(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 30, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.SetToolPlan([]string{"first", "second"})
	e.SetToolPhase("first")
	for i := 0; i < 5; i++ {
		if _, err := e.http.tool(context.Background(), "http://lab.example/"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.http.tool(context.Background(), "http://lab.example/"); err == nil {
		t.Fatal("first adapter exceeded share")
	}
	e.SetToolPhase("second")
	if _, err := e.http.tool(context.Background(), "http://lab.example/"); err != nil {
		t.Fatal("second adapter starved", err)
	}
	if _, err := e.http.get(context.Background(), "http://lab.example/"); err != nil {
		t.Fatal("crawler starved", err)
	}
	stats := e.ToolStats()
	if stats["first"] != 5 || stats["second"] != 1 {
		t.Fatal(stats)
	}
	if e.result.ToolRequestLimits["first"] != 5 || e.result.ToolRequestLimits["second"] != 5 {
		t.Fatalf("phase allowance history = %v", e.result.ToolRequestLimits)
	}
}

func TestConfiguredToolLimitRespectsVerifierReserveAndPhaseFairness(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 90, ToolMaxRequests: 60, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	if e.result.ToolRequestLimit != 60 {
		t.Fatalf("recorded tool limit = %d", e.result.ToolRequestLimit)
	}
	e.SetToolPlan([]string{"one", "two"})
	e.SetToolPhase("one")
	for i := 0; i < 30; i++ {
		if _, err := e.http.tool(context.Background(), "http://lab.example/"); err != nil {
			t.Fatalf("first phase request %d: %v", i, err)
		}
	}
	if _, err := e.http.tool(context.Background(), "http://lab.example/"); err == nil {
		t.Fatal("first phase exceeded half of configured allowance")
	}
	e.SetToolPhase("two")
	for i := 0; i < 30; i++ {
		if _, err := e.http.tool(context.Background(), "http://lab.example/"); err != nil {
			t.Fatalf("second phase request %d: %v", i, err)
		}
	}
	if _, err := e.http.tool(context.Background(), "http://lab.example/"); err == nil {
		t.Fatal("tool traffic exceeded configured cap")
	}
	if got := e.StageStats()[stageTool]; got != 60 {
		t.Fatalf("tool request count = %d", got)
	}
	if got := e.StageStats()[stageVerify]; got != 0 {
		t.Fatal("test unexpectedly issued verification traffic")
	}
	if e.result.ToolRequestLimits["one"] != 30 || e.result.ToolRequestLimits["two"] != 30 {
		t.Fatalf("custom phase allocations = %v", e.result.ToolRequestLimits)
	}
}

func TestConcurrentToolPlanKeepsPerToolBudgetsIndependent(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 90, ToolMaxRequests: 60, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.SetConcurrentToolPlan([]string{"nuclei", "wpscan"})
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, name := range []string{"nuclei", "wpscan"} {
		name := name
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				if _, requestErr := e.http.request(context.Background(), RequestSpec{URL: "http://lab.example/", Method: "GET"}, stageTool, name); requestErr != nil {
					errs <- fmt.Errorf("%s request %d: %w", name, i, requestErr)
					return
				}
			}
			if _, requestErr := e.http.request(context.Background(), RequestSpec{URL: "http://lab.example/", Method: "GET"}, stageTool, name); requestErr == nil {
				errs <- fmt.Errorf("%s exceeded its fixed parallel share", name)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for requestErr := range errs {
		t.Error(requestErr)
	}
	stats := e.ToolStats()
	if stats["nuclei"] != 30 || stats["wpscan"] != 30 || e.StageStats()[stageTool] != 60 {
		t.Fatalf("parallel request accounting is unstable: tools=%v stages=%v", stats, e.StageStats())
	}
	limits := e.ToolRequestLimits()
	if limits["nuclei"] != 30 || limits["wpscan"] != 30 {
		t.Fatalf("parallel shares are not recorded: %v", limits)
	}
}

func TestConfiguredToolLimitClampsBeforeVerifierReserve(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 30, ToolMaxRequests: 100, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := e.result.ToolRequestLimit, 23; got != want {
		t.Fatalf("effective tool cap = %d, want %d (30 global minus 7 reserve)", got, want)
	}
}

func TestEmptyToolPlanDoesNotReportUnusedExternalCap(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1, MaxPages: 1, MaxRequests: 90})
	if err != nil {
		t.Fatal(err)
	}
	e.SetToolPlan(nil)
	if e.result.ToolRequestLimit != 0 {
		t.Fatalf("empty tool plan reported cap %d", e.result.ToolRequestLimit)
	}
}
