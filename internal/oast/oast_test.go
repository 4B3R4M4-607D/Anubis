package oast

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestToken(t *testing.T, scanID, requestID string, issued time.Time, ttl time.Duration) Token {
	t.Helper()
	token, err := NewToken(scanID, requestID, http.MethodGet, "https://app.example/search?q=1", "q", issued, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestValidateCallbackRejectsUnsafeForms(t *testing.T) {
	for _, raw := range []string{
		"",
		"ftp://collector.example",
		"https://user:pass@collector.example",
		"https://collector.example/?a=1",
		"https://collector.example/#frag",
		"https://collector.example\r\nX: y",
		"collector.example",
	} {
		if _, err := ValidateCallback(raw); err == nil {
			t.Fatalf("callback %q should be rejected", raw)
		}
	}
	base, err := ValidateCallback("https://oast.example/prefix/")
	if err != nil {
		t.Fatalf("valid callback rejected: %v", err)
	}
	if base != "https://oast.example/prefix" {
		t.Fatalf("callback not normalized: %q", base)
	}
	token := newTestToken(t, "scan", "request:1", time.Now(), time.Minute)
	if got := CallbackURL(base, token.Token); got != base+"/"+token.Token {
		t.Fatalf("callback URL = %q", got)
	}
	if parsed, prefix, ok := ParseToken("/" + token.Token + "/landing?x=1"); !ok || parsed != token.Token || prefix != "landing" {
		t.Fatalf("ParseToken = %q %q %v", parsed, prefix, ok)
	}
	for _, bad := range []string{"/", "/short", "/" + strings.Repeat("z", TokenLength), "/" + strings.Repeat("a", TokenLength) + "-extra"} {
		if _, _, ok := ParseToken(bad); ok {
			t.Fatalf("path %q should not parse as a token", bad)
		}
	}
}

func TestRegistryBoundsAndExpiry(t *testing.T) {
	now := time.Now().UTC()
	registry := Registry{SchemaVersion: SchemaVersion, ScanID: "scan"}
	token := newTestToken(t, "scan", "request:1", now, time.Minute)
	if err := registry.Add(token); err != nil {
		t.Fatal(err)
	}
	if err := registry.Add(token); err == nil {
		t.Fatal("duplicate token accepted")
	}
	if _, live, expired := registry.Lookup(token.Token, now.Add(30*time.Second)); !live || expired {
		t.Fatal("live token not readable")
	}
	if _, live, expired := registry.Lookup(token.Token, now.Add(2*time.Minute)); live || !expired {
		t.Fatal("expired token not classified")
	}
	if _, live, expired := registry.Lookup(strings.Repeat("0", TokenLength), now); live || expired {
		t.Fatal("unknown token not classified")
	}
	limited := Registry{SchemaVersion: SchemaVersion}
	for i := 0; i < MaxTokens; i++ {
		if err := limited.Add(newTestToken(t, "scan", "request:1", now, time.Minute)); err != nil {
			t.Fatalf("token %d: %v", i, err)
		}
	}
	if err := limited.Add(newTestToken(t, "scan", "request:1", now, time.Minute)); err == nil {
		t.Fatal("registry token cap not enforced")
	}
}

func TestCorrelateAggregatesDuplicatesAndSeparatesExpired(t *testing.T) {
	now := time.Now().UTC()
	live := newTestToken(t, "scan", "request:1", now.Add(-time.Minute), 10*time.Minute)
	expired := newTestToken(t, "scan", "request:2", now.Add(-time.Hour), time.Minute)
	registry := Registry{SchemaVersion: SchemaVersion, ScanID: "scan"}
	if err := registry.Add(live); err != nil {
		t.Fatal(err)
	}
	if err := registry.Add(expired); err != nil {
		t.Fatal(err)
	}
	hits := Hits{SchemaVersion: SchemaVersion, Hits: []Hit{
		{Token: live.Token, Method: "GET", At: now.Add(-30 * time.Second)},
		{Token: strings.ToUpper(live.Token), Method: "POST", At: now.Add(-20 * time.Second)},
		{Token: expired.Token, Method: "GET", At: now.Add(-50 * time.Minute)},
		{Token: strings.Repeat("f", TokenLength), Method: "GET", At: now},
	}}
	result := Correlate(registry, hits, now)
	if len(result.Matched) != 1 || result.Matched[0].Token.Token != live.Token {
		t.Fatalf("match set = %#v", result.Matched)
	}
	if result.Matched[0].HitCount != 2 || result.DuplicateHits != 1 {
		t.Fatalf("duplicate aggregation = %#v", result)
	}
	if len(result.Matched[0].Methods) != 2 || result.Matched[0].Methods[0] != "GET" || result.Matched[0].Methods[1] != "POST" {
		t.Fatalf("methods = %#v", result.Matched[0].Methods)
	}
	if result.ExpiredHits != 1 || result.UnknownHits != 1 || result.ExpiredTokens != 1 {
		t.Fatalf("expired/unknown accounting = %#v", result)
	}
}

func TestCollectorRecordsOnlyBoundedMetadata(t *testing.T) {
	out := filepath.Join(t.TempDir(), "hits.json")
	collector, err := NewCollector("127.0.0.1:0", out)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = collector.Serve(ctx)
	}()
	token := newTestToken(t, "scan", "request:1", time.Now(), time.Minute)
	base := collector.Base()
	if !strings.HasPrefix(base, "http://127.0.0.1:") {
		t.Fatalf("collector base = %q", base)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Get(CallbackURL(base, token.Token) + "/landing?secret=canary-value&nonce=2")
	if err != nil {
		t.Fatalf("callback request failed: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("callback status = %d", response.StatusCode)
	}
	missing, err := client.Get(base + "/not-a-token")
	if err != nil {
		t.Fatal(err)
	}
	_ = missing.Body.Close()
	if missing.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown route status = %d", missing.StatusCode)
	}
	cancel()
	wg.Wait()
	hits, err := LoadHits(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits.Hits) != 1 {
		t.Fatalf("recorded hits = %#v", hits.Hits)
	}
	hit := hits.Hits[0]
	if hit.Token != token.Token || hit.Path != "landing" || hit.Method != "GET" {
		t.Fatalf("hit metadata = %#v", hit)
	}
	if len(hit.QueryKeys) != 2 || hit.QueryKeys[0] != "nonce" || hit.QueryKeys[1] != "secret" {
		t.Fatalf("query keys = %#v", hit.QueryKeys)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("hit summary mode = %o", info.Mode().Perm())
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"canary-value", "127.0.0.1/landing"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("hit summary leaked %q", forbidden)
		}
	}
	if strings.Contains(string(raw), "secret=") {
		t.Fatal("hit summary leaked a query value")
	}
	var decoded Hits
	if err = json.Unmarshal(raw, &decoded); err != nil || decoded.SchemaVersion != SchemaVersion {
		t.Fatalf("hit summary schema: %v %#v", err, decoded)
	}
}

func TestCollectorRefusesNonLoopbackBinding(t *testing.T) {
	if _, err := NewCollector("0.0.0.0:0", ""); err == nil {
		t.Fatal("public binding should be refused")
	}
	if _, err := NewCollector("not-an-address", ""); err == nil {
		t.Fatal("malformed address should be refused")
	}
}

func TestCollectorUnavailableAndTimeoutAndCancellation(t *testing.T) {
	_, err := LoadHits(filepath.Join(t.TempDir(), "missing.json"))
	if err == nil {
		t.Fatal("missing hit summary should be an error")
	}
	out := filepath.Join(t.TempDir(), "hits.json")
	token := newTestToken(t, "scan", "request:1", time.Now(), time.Minute)
	registry := Registry{SchemaVersion: SchemaVersion, ScanID: "scan", Tokens: []Token{token}}
	started := time.Now()
	if _, err = WaitForHits(t.Context(), out, registry, 300*time.Millisecond); err == nil {
		t.Fatal("missing collector file should be reported")
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("wait exceeded its bound: %s", elapsed)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, err = WaitForHits(ctx, out, registry, 10*time.Second); err == nil {
		t.Fatal("cancelled wait should report the error")
	}
}

func TestCollectorHitLimitIsBounded(t *testing.T) {
	collector, err := NewCollector("127.0.0.1:0", "")
	if err != nil {
		t.Fatal(err)
	}
	defer collector.Close()
	token := newTestToken(t, "scan", "request:1", time.Now(), time.Minute)
	server := &http.Server{Handler: http.HandlerFunc(collector.handle)}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	client := &http.Client{Timeout: 5 * time.Second}
	for i := 0; i < MaxHitsPerToken+5; i++ {
		response, requestErr := client.Get("http://" + listener.Addr().String() + "/" + token.Token + "/x")
		if requestErr != nil {
			t.Fatalf("hit %d: %v", i, requestErr)
		}
		_ = response.Body.Close()
	}
	hits := collector.Snapshot()
	if len(hits.Hits) != MaxHitsPerToken {
		t.Fatalf("per-token cap not enforced: %d", len(hits.Hits))
	}
	if !hits.Truncated {
		t.Fatal("truncation not reported")
	}
}

func TestSaveAndLoadRegistryRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "oast-registry.json")
	registry := Registry{SchemaVersion: SchemaVersion, ScanID: "scan", Callback: "http://127.0.0.1:1", Correlation: CorrelationNote, IssuedAt: time.Now().UTC()}
	if err := registry.Add(newTestToken(t, "scan", "request:1", time.Now(), time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := SaveRegistry(path, registry); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("registry mode = %o", info.Mode().Perm())
	}
	loaded, err := LoadRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Tokens) != 1 || loaded.Tokens[0].Token != registry.Tokens[0].Token {
		t.Fatalf("registry round trip = %#v", loaded.Tokens)
	}
	if err = os.WriteFile(path, []byte(`{"schema_version":99}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadRegistry(path); err == nil {
		t.Fatal("unsupported schema should be rejected")
	}
}
