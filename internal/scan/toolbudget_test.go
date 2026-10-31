package scan

import (
	"context"
	"io"
	"net/http"
	"strings"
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
}
