package scan

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestRequestCountIsUnlimitedByDefault(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	if e.result.RequestLimit != 0 || !e.result.RequestLimitSet {
		t.Fatalf("default request cap state = limit:%d set:%v", e.result.RequestLimit, e.result.RequestLimitSet)
	}
	for i := 0; i < 520; i++ {
		if _, err := e.http.request(context.Background(), RequestSpec{URL: "http://lab.example/", Method: "GET"}, stageTool, "nuclei"); err != nil {
			t.Fatalf("request %d denied without --max-requests: %v", i+1, err)
		}
	}
	if got := e.StageStats()[stageTool]; got != 520 {
		t.Fatalf("tool requests = %d, want 520", got)
	}
}

func TestExplicitMaxRequestsCapsSharedScanAndPreservesVerifierTail(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 16, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ { // 16 total, 4 held for built-in verification.
		if _, err := e.http.request(context.Background(), RequestSpec{URL: "http://lab.example/", Method: "GET"}, stageTool, "katana"); err != nil {
			t.Fatalf("tool request %d denied before verifier reserve: %v", i+1, err)
		}
	}
	if _, err := e.http.request(context.Background(), RequestSpec{URL: "http://lab.example/", Method: "GET"}, stageTool, "nuclei"); err == nil {
		t.Fatal("tool traffic exceeded the shared non-verifier budget")
	}
	for i := 0; i < 4; i++ {
		if _, err := e.http.request(context.Background(), RequestSpec{URL: "http://lab.example/", Method: "GET"}, stageVerify); err != nil {
			t.Fatalf("verifier request %d could not use its reserve: %v", i+1, err)
		}
	}
	if _, err := e.http.request(context.Background(), RequestSpec{URL: "http://lab.example/", Method: "GET"}, stageVerify); err == nil {
		t.Fatal("scan exceeded explicit --max-requests total")
	}
	if got := e.StageStats()[stageTool] + e.StageStats()[stageVerify]; got != 16 {
		t.Fatalf("total requests = %d, want 16", got)
	}
}

func TestNegativeMaxRequestsRejected(t *testing.T) {
	if _, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1, MaxPages: 1, MaxRequests: -1}); err == nil {
		t.Fatal("negative request limit accepted")
	}
}
