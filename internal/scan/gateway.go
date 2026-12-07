package scan

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"anubis/internal/model"
	"anubis/internal/redact"
)

// Gateway applies scope, rate, retry and method/side-effect policy to tool HTTP.
// It is an application proxy, not a kernel egress sandbox for arbitrary binaries.
type Gateway struct {
	URL, CAFile string
	engine      *Engine
	ca          *x509.Certificate
	key         ed25519.PrivateKey
	server      *http.Server
	listener    net.Listener
	dir         string
	toolName    string
	mu          sync.Mutex
	issues      []model.Issue
	connections map[net.Conn]bool
	activeTool  *activeToolContext
	tokenMu     sync.RWMutex
	tokenRoutes map[string]*tokenRouteBinding
	ctx         context.Context
	cancel      context.CancelFunc
}

type tokenRouteBinding struct {
	sourceURL  string
	field      string
	parameters map[string]bool
}

// RegisterTokenBinding lets the gateway refresh a per-request form token for
// narrowly selected GET routes used by an external verifier. The token fetch is
// performed by Anubis's scoped fetcher and consumes the same tool/request budget.
func (g *Gateway) RegisterTokenBinding(targetURL, sourceURL, field, parameter string) error {
	if g == nil || g.engine == nil || !parameterFuzzNamePattern.MatchString(parameter) {
		return fmt.Errorf("invalid token route binding")
	}
	spec := RequestSpec{URL: targetURL, Method: http.MethodGet, TokenSourceURL: sourceURL, TokenField: field}
	if err := validateRequest(spec); err != nil {
		return fmt.Errorf("invalid token route binding: %w", err)
	}
	if ok, reason := g.engine.policy.Allows(targetURL); !ok {
		return fmt.Errorf("token route target outside scope: %s", reason)
	}
	if ok, reason := g.engine.policy.Allows(sourceURL); !ok {
		return fmt.Errorf("token route source outside scope: %s", reason)
	}
	u, _ := url.Parse(targetURL)
	source, _ := url.Parse(sourceURL)
	if u.User != nil || source.User != nil || u.Fragment != "" || source.Fragment != "" {
		return fmt.Errorf("token route target/source cannot contain userinfo or fragments")
	}
	values, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(values[parameter]) != 1 {
		return fmt.Errorf("token route target must contain one scalar selected parameter")
	}
	key := tokenRouteKey(u)
	g.tokenMu.Lock()
	defer g.tokenMu.Unlock()
	if g.tokenRoutes == nil {
		g.tokenRoutes = map[string]*tokenRouteBinding{}
	}
	binding := g.tokenRoutes[key]
	if binding != nil && (binding.sourceURL != sourceURL || binding.field != field) {
		return fmt.Errorf("conflicting token route binding")
	}
	if binding == nil {
		binding = &tokenRouteBinding{sourceURL: sourceURL, field: field, parameters: map[string]bool{}}
		g.tokenRoutes[key] = binding
	}
	binding.parameters[parameter] = true
	return nil
}

func tokenRouteKey(u *url.URL) string {
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return origin(u.String()) + path
}

func (g *Gateway) tokenBinding(raw string) (tokenRouteBinding, bool, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return tokenRouteBinding{}, false, false
	}
	g.tokenMu.RLock()
	binding := g.tokenRoutes[tokenRouteKey(u)]
	if binding == nil {
		g.tokenMu.RUnlock()
		return tokenRouteBinding{}, false, false
	}
	values, err := url.ParseQuery(u.RawQuery)
	matched := false
	if err == nil {
		for name := range binding.parameters {
			if len(values[name]) == 1 {
				matched = true
				break
			}
		}
	}
	copyBinding := tokenRouteBinding{sourceURL: binding.sourceURL, field: binding.field}
	g.tokenMu.RUnlock()
	return copyBinding, true, matched
}

type activeToolContext struct {
	cancel context.CancelFunc
}

// ToolContext binds one subprocess to the gateway budget. If the gateway denies
// traffic for a spent tool/request budget, the subprocess is stopped instead of
// repeatedly generating requests that cannot be sent.
func (g *Gateway) ToolContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	active := &activeToolContext{cancel: cancel}
	g.mu.Lock()
	g.activeTool = active
	g.mu.Unlock()
	finish := func() {
		g.mu.Lock()
		if g.activeTool == active {
			g.activeTool = nil
		}
		g.mu.Unlock()
		cancel()
	}
	return ctx, finish
}

func (g *Gateway) cancelActiveTool() {
	g.mu.Lock()
	active := g.activeTool
	g.activeTool = nil
	g.mu.Unlock()
	if active != nil {
		active.cancel()
	}
}

func (e *Engine) StartGateway(ctx context.Context, dir string) (*Gateway, error) {
	return e.startGateway(ctx, dir, "")
}

// StartToolGateway creates an independent proxy lifecycle for one concurrently
// running external tool while sharing the engine scope and request ledger.
func (e *Engine) StartToolGateway(ctx context.Context, dir, toolName string) (*Gateway, error) {
	if toolName == "" {
		return nil, fmt.Errorf("tool gateway requires a name")
	}
	return e.startGateway(ctx, dir, toolName)
}

func (e *Engine) startGateway(ctx context.Context, dir, toolName string) (*Gateway, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Gateway, error) { l.Close(); return nil, err }
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fail(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "Anubis ephemeral tool proxy"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		return fail(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		return fail(err)
	}
	tmp, err := os.MkdirTemp(dir, ".gateway-")
	if err != nil {
		return fail(err)
	}
	g := &Gateway{URL: "http://" + l.Addr().String(), CAFile: filepath.Join(tmp, "ca.pem"), engine: e, ca: ca, key: key, listener: l, dir: tmp, toolName: toolName, connections: map[net.Conn]bool{}}
	g.ctx, g.cancel = context.WithCancel(ctx)
	if err = os.WriteFile(g.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		os.RemoveAll(tmp)
		return fail(err)
	}
	g.server = &http.Server{Handler: g, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 32 << 10, BaseContext: func(net.Listener) context.Context { return g.ctx }}
	go func() { _ = g.server.Serve(l) }()
	return g, nil
}

func (g *Gateway) Close() {
	g.cancel()
	g.cancelActiveTool()
	_ = g.server.Close()
	g.mu.Lock()
	for c := range g.connections {
		_ = c.Close()
	}
	g.mu.Unlock()
	_ = os.RemoveAll(g.dir)
}
func (g *Gateway) Issues() []model.Issue {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]model.Issue(nil), g.issues...)
}
func (g *Gateway) issue(raw, reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if strings.Contains(reason, "budget") {
		for i := range g.issues {
			if g.issues[i].Reason == reason {
				g.issues[i].Count++
				return
			}
		}
	}
	if len(g.issues) < 1000 {
		g.issues = append(g.issues, model.Issue{Count: 1, Stage: "gateway", URL: g.engine.Scrub(redact.URL(raw)), Reason: g.engine.Scrub(reason)})
	}
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		g.connect(w, r)
		return
	}
	raw := r.URL.String()
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() {
		http.Error(w, "absolute proxy URL required", 400)
		return
	}
	// Katana's proxy setup probes http://burpsuite/ to identify Burp and
	// adjust TLS behavior. The probe is not a target URL; intercept this exact
	// request locally so it neither becomes a misleading scope issue nor reaches
	// the shared fetcher. Katana v1.8.0 calls utils/proxy.IsBurp(), which issues
	// this exact URL (see github.com/projectdiscovery/katana/blob/v1.8.0/pkg/engine/common/http.go
	// and github.com/projectdiscovery/utils/blob/v0.11.6/proxy/burp.go).
	if g.toolName == "katana" && r.Method == http.MethodGet && isKatanaBurpProbe(u) {
		http.Error(w, "Anubis gateway: Katana proxy probe intercepted", http.StatusForbidden)
		return
	}
	if (r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost) || !safeRoute(u) {
		g.issue(raw, "method/side-effect policy denied: "+r.Method)
		http.Error(w, "method/side-effect policy denied", 403)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 65537))
	if err != nil || len(body) > 65536 {
		http.Error(w, "body limit exceeded", 413)
		return
	}
	if r.Method == http.MethodHead && len(body) != 0 {
		g.issue(raw, "method/side-effect policy denied: HEAD request body")
		http.Error(w, "method/side-effect policy denied", 403)
		return
	}
	if r.Method == http.MethodPost && !g.engine.AllowToolPost(raw, r.Header.Get("Content-Type"), string(body)) {
		g.issue(raw, "method/side-effect policy denied: POST form not a unique authorized discovered action/field set")
		http.Error(w, "method/side-effect policy denied", 403)
		return
	}
	headers := http.Header{}
	for _, name := range []string{"Content-Type", "Origin", "Referer", "Accept"} {
		if value := r.Header.Get(name); value != "" {
			headers.Set(name, value)
		}
	}
	spec := RequestSpec{URL: raw, Method: r.Method, Headers: headers, Body: string(body)}
	boundToken := false
	if r.Method == http.MethodGet {
		if binding, boundRoute, validParameter := g.tokenBinding(raw); boundRoute {
			if !validParameter {
				g.cancelActiveTool()
				g.issue(raw, "token-bound Dalfox route request omitted or duplicated its selected parameter")
				http.Error(w, "Anubis gateway: token-bound route requires its selected parameter once", http.StatusForbidden)
				return
			}
			spec.TokenSourceURL = binding.sourceURL
			spec.TokenField = binding.field
			boundToken = true
		}
	}
	var res response
	var requestErr error
	if g.toolName == "" {
		res, requestErr = g.engine.http.request(r.Context(), spec, stageTool)
	} else {
		res, requestErr = g.engine.http.request(r.Context(), spec, stageTool, g.toolName)
	}
	if requestErr != nil {
		if errors.Is(requestErr, errReservedBudget) || errors.Is(requestErr, errBudgetExhausted) {
			g.cancelActiveTool()
		}
		if boundToken {
			g.cancelActiveTool()
			g.issue(raw, "per-request token refresh failed; Dalfox stopped")
			http.Error(w, "Anubis gateway: per-request token refresh failed", http.StatusBadGateway)
			return
		}
		g.issue(raw, requestErr.Error())
		http.Error(w, "Anubis gateway: request denied or upstream failure", 502)
		return
	}
	if res.Status == 401 || res.Status == 403 {
		g.issue(raw, fmt.Sprintf("HTTP %d: access denied; header/session validity or permission requires operator review", res.Status))
	}
	for k, vs := range res.Header {
		switch strings.ToLower(k) {
		case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "content-length", "content-encoding":
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	// Body may have been decompressed or truncated by net/http; never reuse its length/encoding.
	w.Header().Set("Connection", "close")
	w.WriteHeader(res.Status)
	_, _ = w.Write(res.Body)
}

func isKatanaBurpProbe(u *url.URL) bool {
	return u != nil && u.Scheme == "http" && u.Host == "burpsuite" && u.Path == "/" && u.RawQuery == "" && u.Fragment == ""
}

func (g *Gateway) connect(w http.ResponseWriter, r *http.Request) {
	address := r.Host
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		http.Error(w, "invalid CONNECT authority", 400)
		return
	}
	base := &url.URL{Scheme: "https", Host: net.JoinHostPort(host, port), Path: "/"}
	// Path-specific scope is checked on each decrypted request below.
	allowedHost := false
	for _, rule := range g.engine.policy.Include {
		if (host == rule.Host || rule.Wildcard && strings.HasSuffix(host, "."+rule.Host)) && (rule.Scheme == "" || rule.Scheme == "https" && rule.Port == port) {
			allowedHost = true
		}
	}
	if !allowedHost {
		g.issue(base.String(), "CONNECT host outside scope")
		http.Error(w, "outside scope", 403)
		return
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		http.Error(w, "certificate failure", 500)
		return
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: host}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{host}}
	if ip := net.ParseIP(host); ip != nil {
		cert.DNSNames = nil
		cert.IPAddresses = []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, g.ca, pub, g.key)
	if err != nil {
		http.Error(w, "certificate failure", 500)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unavailable", 500)
		return
	}
	conn, rw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	g.mu.Lock()
	g.connections[conn] = true
	g.mu.Unlock()
	defer func() { g.mu.Lock(); delete(g.connections, conn); g.mu.Unlock() }()
	if _, err = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err = rw.Flush(); err != nil {
		return
	}
	tlsConn := tls.Server(conn, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der, g.ca.Raw}, PrivateKey: key}}, NextProtos: []string{"http/1.1"}})
	_ = tlsConn.SetDeadline(time.Now().Add(30 * time.Second))
	if err = tlsConn.Handshake(); err != nil {
		g.issue(base.String(), "tool TLS handshake failed")
		return
	}
	req, err := http.ReadRequest(bufio.NewReader(tlsConn))
	if err != nil {
		return
	}
	defer req.Body.Close()
	if req.Host != address && !(port == "443" && req.Host == host) {
		g.issue(base.String(), "CONNECT authority mismatch")
		return
	}
	if req.URL.IsAbs() {
		return
	}
	req.URL.Scheme = "https"
	req.URL.Host = address
	// Each connection serves one request, simplifying bounded lifetime/cancellation.
	writer := &connectionWriter{conn: tlsConn, header: http.Header{}}
	parent := g.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 25*time.Second)
	defer cancel()
	g.ServeHTTP(writer, req.WithContext(ctx))
	writer.finish()
}

type connectionWriter struct {
	conn   net.Conn
	header http.Header
	status int
	body   strings.Builder
}

func (w *connectionWriter) Header() http.Header { return w.header }
func (w *connectionWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}
func (w *connectionWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	return w.body.Write(p)
}
func (w *connectionWriter) finish() {
	if w.status == 0 {
		w.status = 200
	}
	r := &http.Response{StatusCode: w.status, Status: fmt.Sprintf("%d %s", w.status, http.StatusText(w.status)), ProtoMajor: 1, ProtoMinor: 1, Header: w.header, Body: http.NoBody, ContentLength: int64(w.body.Len()), Close: true}
	r.Body = readCloser{strings.NewReader(w.body.String())}
	_ = r.Write(w.conn)
}

type readCloser struct{ *strings.Reader }

func (readCloser) Close() error { return nil }

func (e *Engine) HTTPStats() (int, int) {
	e.http.mu.Lock()
	defer e.http.mu.Unlock()
	return e.http.requests, e.http.retries
}

// StageStats reports how the request budget was spent per class, so a scan can
// show whether verification traffic was actually exercised.
func (e *Engine) StageStats() map[string]int {
	e.http.mu.Lock()
	defer e.http.mu.Unlock()
	out := make(map[string]int, len(e.http.stages))
	for stage, n := range e.http.stages {
		out[stage] = n
	}
	return out
}
