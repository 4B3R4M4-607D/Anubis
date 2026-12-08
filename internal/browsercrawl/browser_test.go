package browsercrawl_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"anubis/internal/browsercrawl"
	"anubis/internal/scan"
)

func TestBrowserDiscoveryStaysBehindGateway(t *testing.T) {
	if os.Getenv("ANUBIS_TEST_BROWSER") != "1" {
		t.Skip("set ANUBIS_TEST_BROWSER=1 for Chromium gateway integration")
	}
	binary, err := browsercrawl.FindBinary()
	if err != nil {
		t.Skip(err)
	}
	var outsideRequests, unsafeRequests atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outsideRequests.Add(1)
		w.WriteHeader(200)
	}))
	defer outside.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/delete" {
			unsafeRequests.Add(1)
		}
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			fmt.Fprintf(w, `<html><script>setTimeout(()=>{let a=document.createElement('a');a.href='/spa';document.body.append(a);let b=document.createElement('a');b.href='/delete';document.body.append(b)},100)</script><img src="%s/outside"></html>`, outside.URL)
		} else {
			fmt.Fprint(w, `<html><h1>SPA route</h1></html>`)
		}
	}))
	defer target.Close()
	e, err := scan.New(scan.Options{Include: []string{target.URL}, Threads: 1, Rate: 100, MaxPages: 5, MaxDepth: 2, MaxRequests: 60, AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	gateway, err := e.StartToolGateway(ctx, t.TempDir(), "browser")
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	result, err := browsercrawl.Crawl(ctx, browsercrawl.Options{Binary: binary, Proxy: gateway.URL, Scratch: t.TempDir(), Seeds: []string{target.URL}, Allow: e.AllowBrowserURL, MaxPages: 3, MaxDepth: 1})
	if err != nil {
		t.Fatal(err)
	}
	if result.Visited < 2 || !contains(result.URLs, target.URL+"/spa") {
		t.Fatalf("rendered link was not discovered: %+v", result)
	}
	if contains(result.URLs, target.URL+"/delete") || unsafeRequests.Load() != 0 || outsideRequests.Load() != 0 {
		t.Fatalf("browser escaped route/scope policy: urls=%v unsafe=%d outside=%d", result.URLs, unsafeRequests.Load(), outsideRequests.Load())
	}
	if e.ToolStats()["browser"] == 0 {
		t.Fatal("browser traffic did not consume the gateway request ledger")
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if strings.TrimSuffix(value, "/") == strings.TrimSuffix(want, "/") {
			return true
		}
	}
	return false
}
