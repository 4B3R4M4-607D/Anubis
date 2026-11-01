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

func TestSequentialToolsUseOneSharedBudgetWithoutPhaseQuotas(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 90, ToolMaxRequests: 60, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.SetToolPlan([]string{"first", "second"})
	e.SetToolPhase("first")
	for i := 0; i < 40; i++ {
		if _, err := e.http.tool(context.Background(), "http://lab.example/"); err != nil {
			t.Fatal(err)
		}
	}
	e.SetToolPhase("second")
	for i := 0; i < 20; i++ {
		if _, err := e.http.tool(context.Background(), "http://lab.example/"); err != nil {
			t.Fatalf("second tool was denied before the shared pool filled: %v", err)
		}
	}
	if _, err := e.http.tool(context.Background(), "http://lab.example/"); err == nil {
		t.Fatal("external tools exceeded their shared global cap")
	}
	if _, err := e.http.get(context.Background(), "http://lab.example/"); err != nil {
		t.Fatal("crawler starved", err)
	}
	stats := e.ToolStats()
	if stats["first"] != 40 || stats["second"] != 20 {
		t.Fatal(stats)
	}
	if len(e.ToolRequestLimits()) != 0 {
		t.Fatalf("unexpected per-tool quotas recorded: %v", e.ToolRequestLimits())
	}
}

func TestDefaultExternalToolsHaveNoDedicatedCap(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 90, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	if e.result.ToolRequestLimit != 0 {
		t.Fatalf("default unexpectedly installed an external-tool cap: %d", e.result.ToolRequestLimit)
	}
	for i := 0; i < 68; i++ {
		if _, err := e.http.request(context.Background(), RequestSpec{URL: "http://lab.example/", Method: "GET"}, stageTool, "nuclei"); err != nil {
			t.Fatalf("tool request %d denied without an operator cap: %v", i, err)
		}
	}
	if _, err := e.http.request(context.Background(), RequestSpec{URL: "http://lab.example/", Method: "GET"}, stageTool, "nuclei"); err == nil {
		t.Fatal("tool bypassed the scan-wide request budget/verifier reserve")
	}
}

func TestConfiguredSharedToolLimitRespectsVerifierReserve(t *testing.T) {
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
	for i := 0; i < 50; i++ {
		if _, err := e.http.tool(context.Background(), "http://lab.example/"); err != nil {
			t.Fatalf("first phase request %d: %v", i, err)
		}
	}
	e.SetToolPhase("two")
	for i := 0; i < 10; i++ {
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
	if len(e.ToolRequestLimits()) != 0 {
		t.Fatalf("fixed per-tool allocations were retained: %v", e.ToolRequestLimits())
	}
}

func TestConcurrentToolsSharePoolWithoutFixedPerToolBudgets(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 90, ToolMaxRequests: 60, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.SetConcurrentToolPlan([]string{"nuclei", "wpscan"})
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, job := range []struct {
		name  string
		count int
	}{{"nuclei", 45}, {"wpscan", 15}} {
		job := job
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < job.count; i++ {
				if _, requestErr := e.http.request(context.Background(), RequestSpec{URL: "http://lab.example/", Method: "GET"}, stageTool, job.name); requestErr != nil {
					errs <- fmt.Errorf("%s request %d: %w", job.name, i, requestErr)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for requestErr := range errs {
		t.Error(requestErr)
	}
	stats := e.ToolStats()
	if stats["nuclei"] != 45 || stats["wpscan"] != 15 || e.StageStats()[stageTool] != 60 {
		t.Fatalf("parallel request accounting is unstable: tools=%v stages=%v", stats, e.StageStats())
	}
	if len(e.ToolRequestLimits()) != 0 {
		t.Fatalf("per-tool quotas were recorded: %v", e.ToolRequestLimits())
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
