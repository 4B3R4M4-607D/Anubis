package scan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestWebInventoryUsesExactOriginAndNavigation(t *testing.T) {
	var requests []string
	var mu sync.Mutex
	seen := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), requests...)
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/about">About</a><a href="/about#intro">Duplicate</a>
<a href="/excluded">Excluded</a><a href="/logout">Logout</a><a href="/query?q=x">Query</a>
<a href="https://outside.invalid/">External</a><script src="/asset"></script>
<form action="/action"><button>Save</button></form>`)
		case "/about":
			http.Redirect(w, r, "/redirect", http.StatusFound)
		default:
			t.Errorf("unexpected request: %s", r.URL)
		}
	}))
	defer site.Close()

	ctx := context.Background()
	if _, err := InspectWeb(ctx, site.URL, WebInventoryOptions{}); err == nil || len(seen()) != 0 {
		t.Fatalf("private origin was not blocked: requests=%v err=%v", seen(), err)
	}
	pages, err := InspectWeb(ctx, site.URL, WebInventoryOptions{AllowPrivate: true})
	if err != nil || len(pages) != 1 || pages[0].StatusCode != http.StatusOK {
		t.Fatalf("HTTP inventory: pages=%+v err=%v", pages, err)
	}

	opts := WebInventoryOptions{AllowPrivate: true, MaxPages: 5, Exclude: []string{site.URL + "/excluded"}}
	pages, err = InspectWeb(ctx, site.URL, opts)
	if err != nil || len(pages) != 2 || pages[1].StatusCode != http.StatusFound {
		t.Fatalf("link inventory: pages=%+v err=%v", pages, err)
	}
	if got, want := seen(), []string{"HEAD /", "GET /", "GET /about"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("requests = %v, want %v", got, want)
	}
	opts.MaxPages = 1
	pages, err = InspectWeb(ctx, site.URL, opts)
	if len(pages) != 1 || err == nil || !strings.Contains(err.Error(), "limit reached") {
		t.Fatalf("limited inventory: pages=%+v err=%v", pages, err)
	}
}

func TestHTTPInventoryTitleUsesOneGETWithoutFollowingLinks(t *testing.T) {
	var requests atomic.Int32
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<title>Anubis &amp;   Test</title><a href="/unvisited">Link</a>`)
	}))
	defer site.Close()
	pages, err := InspectWeb(context.Background(), site.URL, WebInventoryOptions{Title: true, AllowPrivate: true})
	if err != nil || len(pages) != 1 || pages[0].Title != "Anubis & Test" || requests.Load() != 1 {
		t.Fatalf("pages=%+v requests=%d err=%v", pages, requests.Load(), err)
	}
}
