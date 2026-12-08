package scan

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestDiscoveryCacheNeverSatisfiesVerifierOrOtherSession(t *testing.T) {
	calls := 0
	opts := Options{Include: []string{"http://lab.example"}, Headers: http.Header{"Authorization": []string{"Bearer first-session"}}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 20, DiscoveryCache: true, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/javascript"}}, Body: io.NopCloser(strings.NewReader(r.Header.Get("Authorization")))}, nil
	})}
	e, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	first, err := e.http.get(context.Background(), "http://lab.example/app.js")
	if err != nil {
		t.Fatal(err)
	}
	first.Body[0] = 'X'
	second, err := e.http.get(context.Background(), "http://lab.example/app.js")
	if err != nil || !second.Cached || strings.HasPrefix(string(second.Body), "X") {
		t.Fatal("cache cloning failed", err)
	}
	for i := 0; i < 2; i++ {
		if _, err = e.http.verify(context.Background(), "http://lab.example/app.js"); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 3 {
		t.Fatal("verifier reused cached response", calls)
	}
	opts.Headers.Set("Authorization", "Bearer second-session")
	other, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	value, err := other.http.get(context.Background(), "http://lab.example/app.js")
	if err != nil || value.Cached || string(value.Body) != "Bearer second-session" {
		t.Fatal("cache crossed session", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = e.http.get(ctx, "http://lab.example/app.js"); err == nil {
		t.Fatal("cached result ignored cancellation")
	}
}

func TestDiscoveryCacheDoesNotReuseVaryResponse(t *testing.T) {
	calls := 0
	opts := Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxRequests: 10, DiscoveryCache: true,
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: 200, Header: http.Header{
				"Content-Type": []string{"application/javascript"}, "Vary": []string{"Cookie"}},
				Body: io.NopCloser(strings.NewReader("version")), Request: r}, nil
		})}
	e, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		got, err := e.http.get(context.Background(), "http://lab.example/app.js")
		if err != nil || got.Cached {
			t.Fatalf("vary response reused: cached=%v err=%v", got.Cached, err)
		}
	}
	if calls != 2 {
		t.Fatalf("expected two network requests, got %d", calls)
	}
}
