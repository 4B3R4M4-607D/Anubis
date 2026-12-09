package scan

import (
	"compress/gzip"
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// writeServerCAPEM stores the test server's self-signed certificate as a PEM
// bundle so the operator-supplied-CA path can be exercised for real.
func writeServerCAPEM(t *testing.T, server *httptest.Server) string {
	t.Helper()
	der := server.Certificate().Raw
	path := filepath.Join(t.TempDir(), "lab-root-ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func htmlServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		fmt.Fprint(w, body)
	}))
}

// A private-PKI target must fail closed by default and succeed only through an
// explicit trust decision that is recorded in the result.
func TestTLSSelfSignedTrustIsExplicitAndRecorded(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		fmt.Fprint(w, "<html><body>private pki</body></html>")
	}))
	defer server.Close()
	base := Options{Include: []string{server.URL}, AllowPrivate: true, Threads: 1, Rate: 1000, MaxPages: 2, MaxDepth: 0, MaxRequests: 12}

	// 1. Default: verification on, system roots only -> coverage gap, no finding.
	engine, err := New(base)
	if err != nil {
		t.Fatal(err)
	}
	result := engine.Run(context.Background())
	if len(result.Endpoints) != 0 || len(result.Findings) != 0 {
		t.Fatalf("untrusted TLS peer produced endpoints/findings: %#v %#v", result.Endpoints, result.Findings)
	}
	fetchIssue := false
	for _, issue := range result.Issues {
		if issue.Stage == "fetch" && strings.Contains(strings.ToLower(issue.Reason), "certificate") {
			fetchIssue = true
		}
	}
	if !fetchIssue {
		t.Fatalf("untrusted TLS peer did not record a certificate coverage issue: %#v", result.Issues)
	}

	// 2. Explicit private root CA.
	caPath := writeServerCAPEM(t, server)
	opts := base
	opts.TLSCAFile = caPath
	engine, err = New(opts)
	if err != nil {
		t.Fatal(err)
	}
	result = engine.Run(context.Background())
	if len(result.Endpoints) != 1 || result.Endpoints[0].StatusCode != 200 {
		t.Fatalf("custom CA scan did not reach the target: %#v", result.Endpoints)
	}
	if !result.TLSCustomCA || result.TLSVerificationDisabled {
		t.Fatalf("custom CA provenance not recorded: custom=%v insecure=%v", result.TLSCustomCA, result.TLSVerificationDisabled)
	}

	// 3. Explicit verification bypass, recorded as degraded evidence.
	opts = base
	opts.TLSInsecure = true
	engine, err = New(opts)
	if err != nil {
		t.Fatal(err)
	}
	result = engine.Run(context.Background())
	if len(result.Endpoints) != 1 {
		t.Fatalf("insecure scan did not reach the target: %#v", result.Endpoints)
	}
	if !result.TLSVerificationDisabled {
		t.Fatal("TLS verification bypass was not recorded in the result")
	}
	noted := false
	for _, issue := range result.Issues {
		if issue.Stage == "tls" {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("verification bypass produced no tls issue: %#v", result.Issues)
	}
}

func TestScopedTransportUsesHTTP2WithCustomCA(t *testing.T) {
	var protocol atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		protocol.Store(int32(r.ProtoMajor))
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "ok")
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	e, err := New(Options{Include: []string{server.URL}, AllowPrivate: true, TLSCAFile: writeServerCAPEM(t, server), Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 8})
	if err != nil {
		t.Fatal(err)
	}
	result := e.Run(context.Background())
	if len(result.Endpoints) != 1 || result.Endpoints[0].StatusCode != http.StatusOK || protocol.Load() != 2 {
		t.Fatalf("scoped HTTP/2 target was not reached through the trusted transport: endpoints=%+v proto=%d issues=%+v", result.Endpoints, protocol.Load(), result.Issues)
	}
}

func TestTLSConfigRejectsUnusableInput(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, []byte("not a certificate\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := buildTLSConfig(empty, false); err == nil {
		t.Fatal("unusable CA file accepted")
	}
	if _, _, err := buildTLSConfig(filepath.Join(dir, "missing.pem"), false); err == nil {
		t.Fatal("missing CA file accepted")
	}
	if _, custom, err := buildTLSConfig("", true); err != nil || custom {
		t.Fatalf("insecure-only config: custom=%v err=%v", custom, err)
	}
	if cfg, custom, err := buildTLSConfig("", false); err != nil || cfg != nil || custom {
		t.Fatalf("default config must stay nil: cfg=%v custom=%v err=%v", cfg, custom, err)
	}
}

// In-scope redirects are followed to the depth limit; an out-of-scope redirect is
// recorded and never fetched.
func TestRedirectPolicyFollowsScopeOnly(t *testing.T) {
	var escaped atomic.Int32
	outside := htmlServer(t, "<html><body>outside</body></html>")
	defer outside.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/hop1", http.StatusFound)
	})
	mux.HandleFunc("/hop1", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusFound)
	})
	mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		fmt.Fprint(w, "<html><body>landed</body></html>")
	})
	mux.HandleFunc("/escape", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, outside.URL+"/steal", http.StatusFound)
	})
	inside := httptest.NewServer(mux)
	defer inside.Close()

	// Origin-level scope is what a crawler needs; a path-scoped include would
	// legitimately block sibling redirect targets.
	engine, err := New(Options{Include: []string{inside.URL}, Seeds: []string{inside.URL + "/start", inside.URL + "/escape"},
		AllowPrivate: true, Threads: 1, Rate: 1000, MaxPages: 10, MaxDepth: 3, MaxRequests: 30})
	if err != nil {
		t.Fatal(err)
	}
	result := engine.Run(context.Background())
	seen := map[string]bool{}
	for _, endpoint := range result.Endpoints {
		seen[endpoint.URL] = true
	}
	if !seen[inside.URL+"/hop1"] || !seen[inside.URL+"/final"] {
		t.Fatalf("in-scope redirect chain was not followed: %v", seen)
	}
	if escaped.Load() != 0 {
		t.Fatal("out-of-scope redirect target received a request")
	}
	outOfScope := false
	for _, issue := range result.Issues {
		if issue.Stage == "redirect" && strings.Contains(issue.Reason, "out-of-scope") {
			outOfScope = true
		}
	}
	if !outOfScope {
		t.Fatalf("out-of-scope redirect was not recorded: %#v", result.Issues)
	}
}

// A 429 with Retry-After is retried within the bounded attempt budget and counted.
func TestRateLimitRetryIsBoundedAndCounted(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		fmt.Fprint(w, "<html><body>after limit</body></html>")
	}))
	defer server.Close()
	engine, err := New(Options{Include: []string{server.URL}, AllowPrivate: true, Threads: 1, Rate: 1000, MaxPages: 2, MaxDepth: 0, MaxRequests: 12})
	if err != nil {
		t.Fatal(err)
	}
	result := engine.Run(context.Background())
	if len(result.Endpoints) != 1 || result.Endpoints[0].StatusCode != 200 {
		t.Fatalf("rate-limited request was not retried: %#v", result.Endpoints)
	}
	if result.Retries < 1 {
		t.Fatalf("retry accounting missing: retries=%d", result.Retries)
	}
	if hits.Load() < 2 {
		t.Fatalf("server saw %d requests, expected a retry", hits.Load())
	}
}

// A body above the 2 MiB cap is truncated, recorded as a coverage gap and still
// parsed for discovery up to the cap.
func TestOversizeBodyTruncatedAndRecorded(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<html><body>"))
		chunk := strings.Repeat("A", 64*1024)
		for i := 0; i < 140; i++ {
			if _, err := w.Write([]byte(chunk)); err != nil {
				return
			}
		}
		_, _ = w.Write([]byte("</body></html>"))
	}))
	defer server.Close()
	engine, err := New(Options{Include: []string{server.URL}, AllowPrivate: true, Threads: 1, Rate: 1000, MaxPages: 2, MaxDepth: 0, MaxRequests: 12})
	if err != nil {
		t.Fatal(err)
	}
	result := engine.Run(context.Background())
	if len(result.Endpoints) != 1 {
		t.Fatalf("oversize response was not recorded: %#v", result.Endpoints)
	}
	truncated := false
	for _, issue := range result.Issues {
		if issue.Stage == "coverage" && strings.Contains(issue.Reason, "truncated") {
			truncated = true
		}
	}
	if !truncated {
		t.Fatalf("body truncation was not recorded: %#v", result.Issues)
	}
}

func TestJavaScriptUsesLargerBoundedBodyLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app.js" {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		} else if r.URL.Path == "/legacy.js" {
			w.Header().Set("Content-Type", "text/ecmascript; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
		size := 3 << 20
		if r.URL.Path == "/too-big.js" {
			w.Header().Set("Content-Type", "application/javascript")
			size = maxJavaScriptBody + 1
		} else if r.URL.Path == "/page" {
			size = maxBody + 1
		}
		_, _ = io.WriteString(w, strings.Repeat("x", size))
	}))
	defer server.Close()
	e, err := New(Options{Include: []string{server.URL}, AllowPrivate: true, Threads: 1, Rate: 1000, MaxRequests: 10})
	if err != nil {
		t.Fatal(err)
	}
	script, err := e.http.get(context.Background(), server.URL+"/app.js")
	if err != nil || script.Truncated || len(script.Body) != 3<<20 || script.BodyLimit != maxJavaScriptBody {
		t.Fatalf("JavaScript body was unexpectedly truncated: len=%d limit=%d truncated=%v err=%v", len(script.Body), script.BodyLimit, script.Truncated, err)
	}
	legacy, err := e.http.get(context.Background(), server.URL+"/legacy.js")
	if err != nil || legacy.Truncated || len(legacy.Body) != 3<<20 || legacy.BodyLimit != maxJavaScriptBody {
		t.Fatalf("ECMAScript body was unexpectedly truncated: len=%d limit=%d truncated=%v err=%v", len(legacy.Body), legacy.BodyLimit, legacy.Truncated, err)
	}
	oversize, err := e.http.get(context.Background(), server.URL+"/too-big.js")
	if err != nil || !oversize.Truncated || len(oversize.Body) != maxJavaScriptBody || oversize.BodyLimit != maxJavaScriptBody {
		t.Fatalf("JavaScript body cap was not enforced: len=%d limit=%d truncated=%v err=%v", len(oversize.Body), oversize.BodyLimit, oversize.Truncated, err)
	}
	html, err := e.http.get(context.Background(), server.URL+"/page")
	if err != nil || !html.Truncated || len(html.Body) != maxBody || html.BodyLimit != maxBody {
		t.Fatalf("HTML body limit changed: len=%d limit=%d truncated=%v err=%v", len(html.Body), html.BodyLimit, html.Truncated, err)
	}
}

// Compressed responses are decoded transparently, so link discovery still works.
func TestGzipResponseStillDrivesDiscovery(t *testing.T) {
	var linked atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Encoding", "gzip")
		writer := gzip.NewWriter(w)
		fmt.Fprint(writer, `<html><body><a href="/linked">L</a></body></html>`)
		_ = writer.Close()
	})
	mux.HandleFunc("/linked", func(w http.ResponseWriter, r *http.Request) {
		linked.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		fmt.Fprint(w, "<html><body>linked</body></html>")
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	engine, err := New(Options{Include: []string{server.URL}, AllowPrivate: true, Threads: 1, Rate: 1000, MaxPages: 5, MaxDepth: 2, MaxRequests: 20})
	if err != nil {
		t.Fatal(err)
	}
	engine.Run(context.Background())
	if linked.Load() != 1 {
		t.Fatalf("gzip HTML did not drive discovery: linked=%d", linked.Load())
	}
}

// A WAF-style 403 is an access coverage gap, never a vulnerability.
func TestForbiddenPageIsCoverageNotFinding(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "<html><body>Request blocked by security policy</body></html>")
	}))
	defer server.Close()
	engine, err := New(Options{Include: []string{server.URL}, AllowPrivate: true, Threads: 1, Rate: 1000, MaxPages: 2, MaxDepth: 0, MaxRequests: 12})
	if err != nil {
		t.Fatal(err)
	}
	result := engine.Run(context.Background())
	if len(result.Findings) != 0 {
		t.Fatalf("403 page produced findings: %#v", result.Findings)
	}
	if result.Status != "partial" {
		t.Fatalf("blocked seed should make the scan partial, got %q", result.Status)
	}
}

// A hanging handler is bounded by the scan deadline instead of stalling the run.
func TestHangingHandlerIsBoundedByDeadline(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-time.After(10 * time.Second):
		}
		fmt.Fprint(w, "<html><body>late</body></html>")
	}))
	defer server.Close()
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	engine, err := New(Options{Include: []string{server.URL}, AllowPrivate: true, Threads: 1, Rate: 1000, MaxPages: 2, MaxDepth: 0, MaxRequests: 12})
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	result := engine.Run(ctx)
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("deadline did not bound a hanging handler: %s", elapsed)
	}
	if result.Status != "cancelled" {
		t.Fatalf("deadline run status = %q", result.Status)
	}
}

// The trust decision must also cover the tool gateway, because external tools are
// re-originated through the same fetcher.
func TestTLSConfigCarriesIntoGatewayFetcher(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<html><body>gateway target</body></html>")
	}))
	defer server.Close()
	engine, err := New(Options{Include: []string{server.URL}, AllowPrivate: true, TLSCAFile: writeServerCAPEM(t, server),
		Threads: 1, Rate: 1000, MaxPages: 2, MaxDepth: 0, MaxRequests: 12})
	if err != nil {
		t.Fatal(err)
	}
	transport, ok := engine.http.client.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil || transport.TLSClientConfig.RootCAs == nil {
		t.Fatal("custom CA was not applied to the shared fetcher transport")
	}
	// Tool traffic goes through the same fetcher, so the same trust decision applies.
	response, err := engine.http.tool(context.Background(), server.URL+"/")
	if err != nil {
		t.Fatalf("gateway fetcher rejected the trusted peer: %v", err)
	}
	if response.Status != 200 {
		t.Fatalf("gateway fetcher status = %d", response.Status)
	}
}
