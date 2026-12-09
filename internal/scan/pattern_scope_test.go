package scan

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestHostPatternNeedsConcreteSeedAndDoesNotDialLiteralWildcard(t *testing.T) {
	calls := 0
	e, err := New(Options{Include: []string{"https://api.*.example.org"}, Threads: 1, Rate: 1000, MaxPages: 5, MaxRequests: 10, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	result := e.Run(context.Background())
	if calls != 0 {
		t.Fatalf("literal pattern was requested %d times", calls)
	}
	if !hasIssue(result, "only concrete supplied or discovered assets") {
		t.Fatalf("missing coverage gap: %+v", result.Issues)
	}
	if origin("https://api.*.example.org") != "" {
		t.Fatal("wildcard URL authorized header forwarding")
	}
}
