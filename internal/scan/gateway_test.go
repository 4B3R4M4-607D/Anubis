package scan

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGatewayScopeMethodAndSideEffects(t *testing.T) {
	calls := 0
	e, err := New(Options{Include: []string{"http://lab.example"}, Exclude: []string{"http://lab.example/private"}, Threads: 1, Rate: 1000, MaxPages: 10, MaxRequests: 10, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{engine: e}
	for _, tc := range []struct {
		method, url string
		status      int
	}{{"GET", "http://lab.example/", 200}, {"POST", "http://lab.example/", 403}, {"GET", "http://lab.example/delete", 403}, {"GET", "http://lab.example/private/secret", 502}, {"GET", "http://outside.example/", 502}} {
		r := httptest.NewRequest(tc.method, tc.url, nil)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r.WithContext(context.Background()))
		if w.Code != tc.status {
			t.Fatal(tc, w.Code, w.Body.String())
		}
	}
	if calls != 1 {
		t.Fatal("blocked requests escaped", calls)
	}
}
