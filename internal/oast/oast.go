// Package oast implements a bounded out-of-band application security testing
// (OAST) callback collector, an injection registry with unique tokens, and a
// separate correlation step. Collection never implies a vulnerability verdict;
// correlation produces leads only.
package oast

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// SchemaVersion covers the registry and hit-summary files.
	SchemaVersion = 1
	// TokenLength is the hex length of one random nonce (128 bits).
	TokenLength = 32
	// DefaultTTL bounds how long an injected token stays correlatable.
	DefaultTTL = 10 * time.Minute
	// MaxTokens bounds one scan's registry.
	MaxTokens = 256
	// MaxHits bounds one collector summary.
	MaxHits = 4096
	// MaxHitsPerToken bounds one token so a noisy target cannot crowd the file.
	MaxHitsPerToken = 64
)

// Token binds one unique callback nonce to the exact scan request that carried it.
type Token struct {
	Token     string    `json:"token"`
	ScanID    string    `json:"scan_id"`
	RequestID string    `json:"request_id"`
	Method    string    `json:"method"`
	URL       string    `json:"url"`
	Parameter string    `json:"parameter"`
	Issued    time.Time `json:"issued"`
	Expires   time.Time `json:"expires"`
}

// Registry is the private record of injected tokens for one scan.
type Registry struct {
	SchemaVersion int       `json:"schema_version"`
	ScanID        string    `json:"scan_id"`
	Callback      string    `json:"callback"`
	Correlation   string    `json:"correlation"`
	Tokens        []Token   `json:"tokens"`
	IssuedAt      time.Time `json:"issued_at"`
}

// Hit is one received callback. Query values, headers and bodies are never kept.
type Hit struct {
	Token     string    `json:"token"`
	Method    string    `json:"method"`
	Path      string    `json:"path_prefix,omitempty"`
	QueryKeys []string  `json:"query_keys,omitempty"`
	Remote    string    `json:"remote,omitempty"`
	At        time.Time `json:"at"`
}

// Hits is the collector summary file shared by collectors and the verdict step.
type Hits struct {
	SchemaVersion int    `json:"schema_version"`
	Listen        string `json:"listen"`
	Truncated     bool   `json:"truncated"`
	HitLimit      int    `json:"hit_limit"`
	Hits          []Hit  `json:"hits"`
}

// MatchedToken aggregates the hits that belong to one injected request.
type MatchedToken struct {
	Token    Token     `json:"token"`
	HitCount int       `json:"hit_count"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Methods  []string  `json:"methods"`
}

// Correlation is the verdict-stage output. It never claims impact.
type Correlation struct {
	Matched       []MatchedToken `json:"matched"`
	ExpiredTokens int            `json:"expired_tokens"`
	UnknownHits   int            `json:"unknown_hits"`
	ExpiredHits   int            `json:"expired_hits"`
	DuplicateHits int            `json:"duplicate_hits"`
	OutsideWindow int            `json:"outside_window_hits"`
	Truncated     bool           `json:"truncated"`
}

// CorrelationNote is recorded next to every registry so evidence cannot be read
// as an exploitability proof.
const CorrelationNote = "unique token to injected request only; callback reception proves an out-of-band request arrived and does not establish impact, data access or exploitability"

// NewToken creates one random nonce bound to an explicit scan request.
func NewToken(scanID, requestID, method, rawURL, parameter string, issued time.Time, ttl time.Duration) (Token, error) {
	if ttl <= 0 || ttl > 24*time.Hour {
		return Token{}, fmt.Errorf("oast token ttl must be 1s..24h")
	}
	buf := make([]byte, TokenLength/2)
	if _, err := rand.Read(buf); err != nil {
		return Token{}, err
	}
	return Token{
		Token:     hex.EncodeToString(buf),
		ScanID:    scanID,
		RequestID: requestID,
		Method:    method,
		URL:       rawURL,
		Parameter: parameter,
		Issued:    issued.UTC(),
		Expires:   issued.Add(ttl).UTC(),
	}, nil
}

// ValidateCallback accepts an http(s) callback base without credentials, query or
// fragment. A path prefix is allowed because some providers use one.
func ValidateCallback(raw string) (string, error) {
	if raw == "" || len(raw) > 512 || strings.ContainsAny(raw, " \t\r\n\x00") {
		return "", fmt.Errorf("oast callback must be a bounded http(s) URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("oast callback must be an http(s) base URL without credentials, query or fragment")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("oast callback must use http or https")
	}
	base := strings.TrimSuffix(u.String(), "/")
	if len(base)+1+TokenLength > 2048 {
		return "", fmt.Errorf("oast callback is too long to carry a token")
	}
	return base, nil
}

// CallbackURL appends the unique token to the validated callback base.
func CallbackURL(base, token string) string {
	return strings.TrimSuffix(base, "/") + "/" + token
}

// ParseToken extracts a token from a callback request path. It accepts only the
// first path segment and requires the exact hex form Anubis generates.
func ParseToken(rawPath string) (token, prefix string, ok bool) {
	path := rawPath
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	path = strings.TrimPrefix(path, "/")
	segment, rest, _ := strings.Cut(path, "/")
	if !ValidToken(segment) {
		return "", "", false
	}
	if len(rest) > 128 {
		rest = rest[:128]
	}
	return strings.ToLower(segment), rest, true
}

// ValidToken reports whether value is a token Anubis could have generated.
func ValidToken(value string) bool {
	if len(value) != TokenLength {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') && !(c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// Add appends a token to the registry under the bounded token count.
func (r *Registry) Add(token Token) error {
	if !ValidToken(token.Token) {
		return fmt.Errorf("oast registry rejected an invalid token")
	}
	if len(r.Tokens) >= MaxTokens {
		return fmt.Errorf("oast registry token limit (%d) reached", MaxTokens)
	}
	for _, existing := range r.Tokens {
		if existing.Token == token.Token {
			return fmt.Errorf("oast registry duplicate token")
		}
	}
	r.Tokens = append(r.Tokens, token)
	return nil
}

// Lookup returns the token record when it is registered and unexpired.
func (r Registry) Lookup(token string, now time.Time) (Token, bool, bool) {
	for _, candidate := range r.Tokens {
		if candidate.Token != token {
			continue
		}
		if now.After(candidate.Expires) {
			return candidate, false, true
		}
		return candidate, true, false
	}
	return Token{}, false, false
}

// Correlate maps received hits to injected tokens. Duplicate deliveries of the
// same token are aggregated, not reported as separate findings.
func Correlate(registry Registry, hits Hits, now time.Time) Correlation {
	result := Correlation{Truncated: hits.Truncated}
	seen := map[string]bool{}
	index := map[string]int{}
	methods := map[string]map[string]bool{}
	for _, hit := range hits.Hits {
		token := strings.ToLower(hit.Token)
		record, live, expired := registry.Lookup(token, now)
		switch {
		case expired:
			result.ExpiredHits++
			continue
		case !live:
			result.UnknownHits++
			continue
		}
		if seen[token] {
			result.DuplicateHits++
		} else {
			seen[token] = true
			index[token] = len(result.Matched)
			methods[token] = map[string]bool{}
			result.Matched = append(result.Matched, MatchedToken{Token: record, First: hit.At, Last: hit.At})
		}
		position := index[token]
		match := &result.Matched[position]
		match.HitCount++
		if !hit.At.IsZero() {
			if hit.At.Before(match.First) {
				match.First = hit.At
			}
			if hit.At.After(match.Last) {
				match.Last = hit.At
			}
		}
		if hit.Method != "" {
			methods[token][strings.ToUpper(hit.Method)] = true
		}
		if hit.At.Before(record.Issued) || hit.At.After(record.Expires) {
			result.OutsideWindow++
		}
	}
	for token, found := range methods {
		for method := range found {
			match := &result.Matched[index[token]]
			match.Methods = append(match.Methods, method)
		}
		sort.Strings(result.Matched[index[token]].Methods)
	}
	// A registered token that expired without any callback is a bounded coverage
	// fact, not a finding; live tokens may still be called back later.
	for _, candidate := range registry.Tokens {
		if _, hit := seen[candidate.Token]; hit {
			continue
		}
		if now.After(candidate.Expires) {
			result.ExpiredTokens++
		}
	}
	sort.SliceStable(result.Matched, func(i, j int) bool { return result.Matched[i].Token.Token < result.Matched[j].Token.Token })
	return result
}

// Collector is a bounded loopback callback receiver. It writes a private hit
// summary and never stores request bodies, headers or query values.
type Collector struct {
	listener net.Listener
	base     string
	out      string
	server   *http.Server

	mu        sync.Mutex
	hits      []Hit
	perToken  map[string]int
	truncated bool
	writeErr  error
}

// NewCollector listens on addr. Only loopback addresses are accepted so a lab or
// desktop run cannot expose an unauthenticated callback endpoint.
func NewCollector(addr, outPath string) (*Collector, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("oast listen address must be host:port: %w", err)
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, fmt.Errorf("oast collector only binds loopback addresses; use an external provider for public callbacks")
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("oast collector cannot listen: %w", err)
	}
	c := &Collector{
		listener: listener,
		base:     "http://" + listener.Addr().String(),
		out:      outPath,
		perToken: map[string]int{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", c.handle)
	c.server = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	return c, nil
}

// Base returns the callback base URL to supply to a scan.
func (c *Collector) Base() string { return c.base }

// Listen returns the bound host:port.
func (c *Collector) Listen() string { return c.listener.Addr().String() }

func (c *Collector) handle(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodPost, http.MethodHead, http.MethodPut, http.MethodOptions:
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	token, prefix, ok := ParseToken(r.URL.Path)
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	keys := make([]string, 0, 8)
	if r.URL.RawQuery != "" {
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err == nil {
			for key := range query {
				if len(keys) >= 100 {
					break
				}
				keys = append(keys, boundedText(strings.ToLower(key), 64))
			}
			sort.Strings(keys)
		}
	}
	hit := Hit{Token: token, Method: r.Method, Path: prefix, QueryKeys: keys, Remote: remoteHost(r.RemoteAddr), At: time.Now().UTC()}
	c.mu.Lock()
	if len(c.hits) >= MaxHits || c.perToken[token] >= MaxHitsPerToken {
		c.truncated = true
	} else {
		c.hits = append(c.hits, hit)
		c.perToken[token]++
		c.writeErr = c.writeLocked()
	}
	c.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte("ok\n"))
	}
}

// Snapshot returns the current bounded hit summary.
func (c *Collector) Snapshot() Hits {
	c.mu.Lock()
	defer c.mu.Unlock()
	hits := append([]Hit(nil), c.hits...)
	return Hits{SchemaVersion: SchemaVersion, Listen: c.Listen(), Truncated: c.truncated, HitLimit: MaxHits, Hits: hits}
}

// Err reports the last summary write failure, if any.
func (c *Collector) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writeErr
}

// Serve answers callbacks until ctx is done, writing the summary on every hit and
// once more on shutdown.
func (c *Collector) Serve(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = c.server.Shutdown(shutdownCtx)
			cancel()
		case <-done:
		}
	}()
	err := c.server.Serve(c.listener)
	close(done)
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	c.mu.Lock()
	writeErr := c.writeLocked()
	c.mu.Unlock()
	if err == nil && writeErr != nil {
		err = writeErr
	}
	if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(ctxErr, context.Canceled) && !errors.Is(ctxErr, context.DeadlineExceeded) {
		return ctxErr
	}
	return err
}

// Close stops the collector and releases the listening socket.
func (c *Collector) Close() error {
	return c.server.Close()
}

func (c *Collector) writeLocked() error {
	if c.out == "" {
		return nil
	}
	summary := Hits{SchemaVersion: SchemaVersion, Listen: c.Listen(), Truncated: c.truncated, HitLimit: MaxHits, Hits: append([]Hit(nil), c.hits...)}
	encoded, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if err = os.MkdirAll(filepath.Dir(c.out), 0700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(c.out), ".oast-hits-")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer os.Remove(name)
	if err = temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err = temporary.Write(encoded); err != nil {
		_ = temporary.Close()
		return err
	}
	if err = temporary.Close(); err != nil {
		return err
	}
	return os.Rename(name, c.out)
}

// LoadRegistry reads a private registry file produced by a scan.
func LoadRegistry(path string) (Registry, error) {
	var registry Registry
	data, err := os.ReadFile(path)
	if err != nil {
		return registry, err
	}
	if err = json.Unmarshal(data, &registry); err != nil {
		return registry, fmt.Errorf("oast registry is not valid JSON: %w", err)
	}
	if registry.SchemaVersion != SchemaVersion {
		return registry, fmt.Errorf("oast registry schema %d is not supported", registry.SchemaVersion)
	}
	return registry, nil
}

// LoadHits reads a collector summary file.
func LoadHits(path string) (Hits, error) {
	var hits Hits
	data, err := os.ReadFile(path)
	if err != nil {
		return hits, err
	}
	if err = json.Unmarshal(data, &hits); err != nil {
		return hits, fmt.Errorf("oast hit summary is not valid JSON: %w", err)
	}
	if hits.SchemaVersion != SchemaVersion {
		return hits, fmt.Errorf("oast hit summary schema %d is not supported", hits.SchemaVersion)
	}
	return hits, nil
}

// SaveRegistry writes the registry with private permissions.
func SaveRegistry(path string, registry Registry) error {
	encoded, err := json.MarshalIndent(registry, "", "  ")
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return os.WriteFile(path, append(encoded, '\n'), 0600)
}

// WaitForHits polls path until a callback matches a live token, the bounded wait
// elapses, or the context ends. It returns the last readable summary.
func WaitForHits(ctx context.Context, path string, registry Registry, wait time.Duration) (Hits, error) {
	if wait <= 0 {
		return LoadHits(path)
	}
	deadline := time.Now().Add(wait)
	var last Hits
	var lastErr error
	for {
		hits, err := LoadHits(path)
		if err == nil {
			last, lastErr = hits, nil
			if len(Correlate(registry, hits, time.Now()).Matched) > 0 {
				return hits, nil
			}
		} else {
			lastErr = err
		}
		if !time.Now().Before(deadline) {
			if lastErr != nil {
				return Hits{}, lastErr
			}
			return last, nil
		}
		select {
		case <-ctx.Done():
			if lastErr == nil {
				return last, nil
			}
			return Hits{}, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func remoteHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return boundedText(addr, 64)
	}
	return boundedText(host, 64)
}

func boundedText(value string, maxLen int) string {
	if len(value) > maxLen {
		return value[:maxLen]
	}
	return value
}
