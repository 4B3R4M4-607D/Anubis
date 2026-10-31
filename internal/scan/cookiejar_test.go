package scan

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestImportedCookieScopeEvidenceAndPoC(t *testing.T) {
	jar, err := ParseCookies([]byte("example.com\tFALSE\t/private\tFALSE\t\tsid\tlong-cookie-canary\n"))
	if err != nil {
		t.Fatal(err)
	}
	delivered := false
	e, err := New(Options{Include: []string{"http://example.com/private", "*.example.com"}, Cookies: jar, Threads: 1, Rate: 1000, MaxPages: 2, MaxRequests: 10, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Hostname() == "example.com" && strings.HasPrefix(r.URL.Path, "/private") {
			if r.Header.Get("Cookie") != "sid=long-cookie-canary" {
				t.Fatal("missing cookie")
			}
			delivered = true
		} else if r.Header.Get("Cookie") != "" {
			t.Fatal("cookie crossed origin")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/plain"}}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	e.issue("test", "", "long-cookie-canary")
	r = e.result
	e.SanitizeResult(&r)
	b, _ := json.Marshal(r)
	if !delivered || strings.Contains(string(b), "long-cookie-canary") {
		t.Fatal("cookie delivery or redaction failed")
	}
	if !strings.Contains(e.CurlPoC("http://example.com/private"), "--cookie") || strings.Contains(e.CurlPoC("http://sub.example.com/private"), "--cookie") {
		t.Fatal("invalid cookie PoC boundary")
	}
}

func TestMetadataDiscoveryDoesNotEscapeScope(t *testing.T) {
	seen := map[string]bool{}
	e, err := New(Options{Include: []string{"http://example.com"}, Robots: true, Sitemap: true, Threads: 1, Rate: 1000, MaxPages: 10, MaxDepth: 2, MaxRequests: 30, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Hostname() != "example.com" {
			t.Fatal("scope escaped")
		}
		seen[r.URL.Path] = true
		body := "ok"
		status := 200
		switch r.URL.Path {
		case "/robots.txt":
			body = "Disallow: /hidden\nSitemap: https://outside.invalid/map.xml\n"
		case "/sitemap.xml":
			body = `<urlset><url><loc>/from-map</loc></url><url><loc>/logout</loc></url></urlset>`
		case "/hidden", "/from-map", "/":
		default:
			status = 404
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"text/plain"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.Run(context.Background())
	if !seen["/hidden"] || !seen["/from-map"] || seen["/logout"] {
		t.Fatal(seen)
	}
}

func TestNetscapeCookieBoundaries(t *testing.T) {
	jar, err := ParseCookies([]byte("# Netscape HTTP Cookie File\n#HttpOnly_example.com\tFALSE\t/private\tTRUE\t0\tsid\tprivate-session-canary\n.example.com\tTRUE\t/\tFALSE\t1\texpired\told\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		url   string
		count int
	}{{"https://example.com/private/x", 1}, {"http://example.com/private/x", 0}, {"https://sub.example.com/private/x", 0}, {"https://example.com/public", 0}} {
		u, _ := url.Parse(tc.url)
		if got := len(jar.Cookies(u)); got != tc.count {
			t.Fatal(tc.url, got)
		}
	}
	for _, bad := range []string{"bad-secret-line", ".com\tTRUE\t/\tFALSE\t0\tsid\tleak-canary", "example.com\tFALSE\t/\tFALSE\t-1\tsid\tleak-canary"} {
		_, err := ParseCookies([]byte(bad))
		if err == nil || strings.Contains(err.Error(), "canary") {
			t.Fatal("invalid cookie accepted or leaked")
		}
	}
}

func TestSitemapBoundaries(t *testing.T) {
	loc, index, err := sitemapLocations([]byte(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>/a?x=1&amp;y=2</loc></url></urlset>`))
	if err != nil || index || len(loc) != 1 || loc[0] != "/a?x=1&y=2" {
		t.Fatal(loc, index, err)
	}
	for _, body := range []string{`<!DOCTYPE a><urlset/>`, `<html/>`, `<urlset><url>`} {
		if _, _, err := sitemapLocations([]byte(body)); err == nil {
			t.Fatal("invalid XML accepted")
		}
	}
}

func TestNetscapeLoopbackCookie(t *testing.T) {
	jar, err := ParseCookies([]byte("127.0.0.1\tFALSE\t/\tFALSE\t\tsid\tloopback-fixture\n"))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("http://127.0.0.1:38102/")
	if len(jar.Cookies(u)) != 1 {
		t.Fatal("loopback cookie omitted")
	}
}
