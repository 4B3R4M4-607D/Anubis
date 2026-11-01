package scan

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"anubis/internal/scope"
)

const maxBody = 2 << 20

// Budget outcomes are distinguishable: a reserved-budget denial means crawl or
// tool traffic stopped early so deterministic verifiers still had room to run.
// Neither error may be reported as a vulnerability or as a clean scan.
var (
	errBudgetExhausted = errors.New("request budget exhausted")
	errReservedBudget  = errors.New("request budget reserved for built-in verification")
)

// Request stages keep the budget auditable. Verification traffic (built-in
// checks) may spend the reserved tail; crawl and tool traffic may not.
const (
	stageCrawl  = "crawl"
	stageVerify = "verify"
	stageTool   = "tool"
)

// reservedBudget keeps a deterministic verifier tail inside the total budget.
// A page budget that consumes every request leaves no room for the built-in
// checks, which would silently turn verifier coverage into a false negative.
func reservedBudget(maxRequests int) int {
	if maxRequests < 16 {
		return 0
	}
	return min(max(maxRequests/4, 4), 50)
}

type response struct {
	Cached    bool
	Status    int
	Header    http.Header
	Body      []byte
	Truncated bool
}
type fetcher struct {
	cacheEnabled                   bool
	cache                          map[string]cacheEntry
	cacheBytes, cacheHits          int
	cacheSequence                  uint64
	slots                          chan struct{}
	policy                         scope.Policy
	client                         *http.Client
	mu                             sync.Mutex
	next                           time.Time
	interval                       time.Duration
	requests, retries, maxRequests int
	toolMaxRequests                int
	reserved                       int
	stages                         map[string]int
	toolPlan                       []string
	activeTool                     string
	toolLimit, phaseRequests       int
	toolParallel                   bool
	toolLimits                     map[string]int
	tools                          map[string]int
	dynamicSecrets                 []string
	cookies                        *SessionCookies
	headers                        http.Header
	headerOrigins                  map[string]bool
}

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, block := range []string{"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "2001::/32", "2002::/16", "64:ff9b::/96"} {
		if netip.MustParsePrefix(block).Contains(ip) {
			return false
		}
	}
	return true
}

// Resolve, validate and dial the same IP. No second resolver pass is allowed.
// tlsConfig may be nil (system roots, verification on).
func safeTransport(allowPrivate bool, tlsConfig *tls.Config) *http.Transport {
	return &http.Transport{Proxy: nil, TLSClientConfig: tlsConfig, MaxIdleConns: 20, MaxIdleConnsPerHost: 4, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, e := net.SplitHostPort(address)
			if e != nil {
				return nil, e
			}
			ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if e != nil {
				return nil, e
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no addresses")
			}
			for _, ip := range ips {
				if !allowPrivate && !publicIP(ip) {
					return nil, fmt.Errorf("blocked non-public address")
				}
			}
			var last error
			for _, ip := range ips {
				c, e := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if e == nil {
					return c, nil
				}
				last = e
			}
			return nil, last
		},
	}
}

func newFetcher(p scope.Policy, opts Options) *fetcher {
	transport := opts.Transport
	if transport == nil {
		transport = safeTransport(opts.AllowPrivate, opts.tlsConfig)
	}
	origins := map[string]bool{}
	for _, raw := range opts.Include {
		if o := origin(raw); o != "" {
			origins[o] = true
		}
	}
	reserved := reservedBudget(opts.MaxRequests)
	toolLimit := opts.ToolMaxRequests
	if toolLimit <= 0 {
		toolLimit = max(1, opts.MaxRequests/3)
	}
	toolLimit = min(toolLimit, max(0, opts.MaxRequests-reserved))
	return &fetcher{cacheEnabled: opts.DiscoveryCache, cache: map[string]cacheEntry{}, slots: make(chan struct{}, max(1, opts.Threads)), policy: p, client: &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, interval: time.Second / time.Duration(opts.Rate), maxRequests: opts.MaxRequests, reserved: reserved, toolMaxRequests: toolLimit, stages: map[string]int{}, tools: map[string]int{}, cookies: opts.Cookies, headers: opts.Headers, headerOrigins: origins}
}

func pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// get issues crawl/discovery traffic, which may not spend the reserved tail.
func (f *fetcher) get(ctx context.Context, raw string) (response, error) {
	return f.do(ctx, raw, stageCrawl)
}

// verify issues built-in verification traffic: it may spend the whole budget so a
// discovery queue cannot starve the deterministic checks.
func (f *fetcher) verify(ctx context.Context, raw string) (response, error) {
	return f.do(ctx, raw, stageVerify)
}

// tool issues external-scanner gateway traffic, which is discovery-grade.
func (f *fetcher) tool(ctx context.Context, raw string) (response, error) {
	return f.do(ctx, raw, stageTool)
}

func (f *fetcher) do(ctx context.Context, raw, stage string) (response, error) {
	return f.request(ctx, RequestSpec{URL: raw, Method: "GET"}, stage)
}

func (f *fetcher) request(ctx context.Context, spec RequestSpec, stage string, toolName ...string) (response, error) {
	raw := spec.URL
	if ok, reason := f.policy.Allows(raw); !ok {
		return response{}, fmt.Errorf("scope blocked: %s", reason)
	}
	if ctx.Err() != nil {
		return response{}, ctx.Err()
	}
	if spec.Method != "GET" {
		f.mu.Lock()
		f.cache = map[string]cacheEntry{}
		f.cacheBytes = 0
		f.mu.Unlock()
	}
	cacheable := f.cacheEnabled && cacheEligible(spec, stage)
	if cacheable {
		if value, ok := f.cacheGet(raw); ok {
			return value, nil
		}
	}
	if spec.TokenSourceURL != "" {
		updated, err := f.withFreshToken(ctx, spec, stage)
		if err != nil {
			return response{}, err
		}
		spec = updated
		raw = spec.URL
	}
	if ctx.Err() != nil {
		return response{}, ctx.Err()
	}
	select {
	case f.slots <- struct{}{}:
		defer func() { <-f.slots }()
	case <-ctx.Done():
		return response{}, ctx.Err()
	}
	for attempt := 0; attempt < 3; attempt++ {
		for {
			if ctx.Err() != nil {
				return response{}, ctx.Err()
			}
			f.mu.Lock()
			limit := f.maxRequests
			if stage != stageVerify {
				limit -= f.reserved
			}
			if stage == stageTool {
				denied := f.stages[stageTool] >= f.toolMaxRequests
				if f.toolParallel {
					denied = denied || len(toolName) == 0 || f.tools[toolName[0]] >= f.toolLimits[toolName[0]]
				} else {
					denied = denied || len(f.toolPlan) > 0 && f.phaseRequests >= f.toolLimit
				}
				if denied {
					f.mu.Unlock()
					return response{}, errReservedBudget
				}
			}
			if f.requests >= limit {
				exhausted := f.requests >= f.maxRequests
				f.mu.Unlock()
				if exhausted {
					return response{}, errBudgetExhausted
				}
				return response{}, errReservedBudget
			}
			now := time.Now()
			delay := time.Until(f.next)
			if delay > 0 {
				f.mu.Unlock()
				if err := pause(ctx, delay); err != nil {
					return response{}, err
				}
				continue
			}
			f.next = now.Add(f.interval)
			f.requests++
			f.stages[stage]++
			if stage == stageTool {
				f.phaseRequests++
				name := f.activeTool
				if len(toolName) > 0 {
					name = toolName[0]
				}
				f.tools[name]++
			}
			if attempt > 0 {
				f.retries++
			}
			f.mu.Unlock()
			break
		}
		req, e := http.NewRequestWithContext(ctx, spec.Method, raw, strings.NewReader(spec.Body))
		if e != nil {
			return response{}, e
		}
		req.Header.Set("Accept", "text/html,application/javascript,application/json;q=0.8,*/*;q=0.1")
		for k, vs := range spec.Headers {
			req.Header[k] = append([]string(nil), vs...)
		}
		req.Header.Set("User-Agent", "Anubis/0.2 (+authorized-assessment)")
		if f.headerOrigins[origin(raw)] && f.cookies != nil {
			for _, c := range f.cookies.Cookies(req.URL) {
				req.AddCookie(c)
			}
		}
		if f.headerOrigins[origin(raw)] {
			for name, values := range f.headers {
				req.Header[name] = append([]string(nil), values...)
			}
		}
		r, e := f.client.Do(req)
		if e != nil {
			if ctx.Err() != nil {
				return response{}, ctx.Err()
			}
			if spec.Method != "GET" || attempt == 2 {
				return response{}, e
			}
			if e = pause(ctx, time.Duration(1<<attempt)*time.Second); e != nil {
				return response{}, e
			}
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
		r.Body.Close()
		if readErr != nil {
			return response{}, readErr
		}
		truncated := len(body) > maxBody
		if truncated {
			body = body[:maxBody]
		}
		if r.StatusCode == 429 || r.StatusCode == 503 {
			if spec.Method != "GET" || attempt == 2 {
				return response{}, fmt.Errorf("HTTP %d after bounded retries", r.StatusCode)
			}
			delay := time.Duration(1<<attempt) * time.Second
			if sec, e := strconv.Atoi(strings.TrimSpace(r.Header.Get("Retry-After"))); e == nil && sec >= 0 {
				delay = time.Duration(min(sec, 60)) * time.Second
			} else if date, e := http.ParseTime(r.Header.Get("Retry-After")); e == nil {
				delay = max(time.Duration(0), min(time.Until(date), 60*time.Second))
			}
			f.mu.Lock()
			f.next = maxTime(f.next, time.Now().Add(delay))
			f.mu.Unlock()
			continue
		}
		value := response{Status: r.StatusCode, Header: r.Header, Body: body, Truncated: truncated}
		if cacheable {
			f.cachePut(raw, value)
		}
		return value, nil
	}
	return response{}, fmt.Errorf("retry exhausted")
}
func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
