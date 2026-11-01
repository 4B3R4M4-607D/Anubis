package scan

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"anubis/internal/scope"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRequestFileAcceptOverridesDefaultNegotiation(t *testing.T) {
	p, _ := scope.New([]string{"http://lab.example"}, nil)
	var got string
	f := newFetcher(p, Options{Rate: 1000, MaxRequests: 2, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		got = r.Header.Get("Accept")
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
	})})
	if _, err := f.request(context.Background(), RequestSpec{URL: "http://lab.example/", Method: http.MethodGet, Headers: http.Header{"Accept": []string{"application/json"}}}, stageCrawl); err != nil {
		t.Fatal(err)
	}
	if got != "application/json" {
		t.Fatalf("explicit Accept header was overwritten by default: %q", got)
	}
}

func TestThrottleRetryAndBudget(t *testing.T) {
	p, _ := scope.New([]string{"http://lab.example"}, nil)
	calls := 0
	f := newFetcher(p, Options{Rate: 1000, MaxRequests: 4, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		status := 200
		if calls == 1 {
			status = 429
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Retry-After": []string{"0"}}, Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
	})})
	if _, err := f.get(context.Background(), "http://lab.example/"); err != nil {
		t.Fatal(err)
	}
	if f.requests != 2 || f.retries != 1 {
		t.Fatal(f.requests, f.retries)
	}
	if _, err := f.get(context.Background(), "http://outside.example/"); err == nil || calls != 2 {
		t.Fatal("scope escape", calls, err)
	}
	f.get(context.Background(), "http://lab.example/")
	f.get(context.Background(), "http://lab.example/")
	if _, err := f.get(context.Background(), "http://lab.example/"); err == nil || calls != 4 {
		t.Fatal("budget not enforced")
	}
}

func TestPublicAddressPolicy(t *testing.T) {
	for _, raw := range []string{"127.0.0.1", "10.1.2.3", "169.254.169.254", "100.64.0.1", "192.0.2.1", "::1", "fc00::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::"} {
		if publicIP(netip.MustParseAddr(raw)) {
			t.Fatal("allowed", raw)
		}
	}
	if !publicIP(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("public rejected")
	}
}

func TestCancellation(t *testing.T) {
	p, _ := scope.New([]string{"http://lab.example"}, nil)
	f := newFetcher(p, Options{Rate: 1, MaxRequests: 10, Transport: roundTrip(func(r *http.Request) (*http.Response, error) { t.Fatal("cancelled request executed"); return nil, nil })})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := f.get(ctx, "http://lab.example/"); e == nil {
		t.Fatal("cancel ignored")
	}
}
