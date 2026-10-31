package scan

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestCookieHygieneIsObservationNotVulnerability(t *testing.T) {
	cases := []struct {
		name, scheme string
		cookies      []string
		want         int
	}{
		{"https-session-missing-both", "https", []string{"session=private-fixture"}, 2},
		{"proper-session-flags", "https", []string{"session=private-fixture; Secure; HttpOnly; SameSite=Lax"}, 0},
		{"samesite-none-without-secure", "https", []string{"sid=private-fixture; SameSite=None"}, 3},
		{"proper-samesite-none", "https", []string{"sid=private-fixture; Secure; HttpOnly; SameSite=None"}, 0},
		{"analytics-not-assumed-session", "https", []string{"analytics=private-fixture; Secure"}, 0},
		{"insecure-preference-cookie", "https", []string{"preference=private-fixture"}, 1},
		{"http-session-flags", "http", []string{"PHPSESSID=private-fixture"}, 1},
		{"expires-comma-parsing", "https", []string{"JSESSIONID=private-fixture; Expires=Wed, 09 Jun 2027 10:18:14 GMT; Secure; HttpOnly"}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			transport := roundTrip(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}, "Set-Cookie": tc.cookies}, Body: io.NopCloser(strings.NewReader(`{"public":true}`))}, nil
			})
			e, err := New(Options{Include: []string{tc.scheme + "://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 10, Transport: transport})
			if err != nil {
				t.Fatal(err)
			}
			r := e.Run(context.Background())
			if len(r.Findings) != tc.want {
				t.Fatalf("want %d observations, got %+v", tc.want, r.Findings)
			}
			for _, f := range r.Findings {
				if f.Status != "observation" || f.Severity != "info" {
					t.Fatal("hygiene promoted to vulnerability", f)
				}
				if strings.Contains(f.Evidence, "private-fixture") || strings.Contains(f.PoC, "private-fixture") {
					t.Fatal("cookie value leaked", f)
				}
			}
		})
	}
}
