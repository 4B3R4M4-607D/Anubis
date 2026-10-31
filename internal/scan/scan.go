package scan

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"anubis/internal/model"
	"anubis/internal/redact"
	"anubis/internal/scope"
)

type Options struct {
	Include, Exclude                               []string
	Threads, Rate, MaxPages, MaxDepth, MaxRequests int
	AllowPrivate                                   bool
	Transport                                      http.RoundTripper // Test seam; never exposed through CLI.
	Progress                                       func(string)
	Seeds                                          []string
	Discovered                                     map[string]bool
	Headers                                        http.Header // Runtime only; never persisted.
}

type Engine struct {
	options        Options
	policy         scope.Policy
	http           *fetcher
	result         model.Result
	seenFindings   map[string]bool
	JavaScript     map[string][]byte
	jsBytes        int
	scriptBases    map[string]map[string]bool
	seenSurfaces   map[string]bool
	surfaceLimited bool
	secrets        []string
}
type page struct {
	url, source string
	depth       int
}

var gitHEAD = regexp.MustCompile(`^(ref: refs/heads/[A-Za-z0-9._/-]+|[a-f0-9]{40}|[a-f0-9]{64})\r?\n?$`)

func New(opts Options) (*Engine, error) {
	if opts.Threads < 1 || opts.Threads > 128 || opts.Rate < 1 || opts.Rate > 1000 || opts.MaxPages < 1 || opts.MaxDepth < 0 || opts.MaxRequests < 1 {
		return nil, fmt.Errorf("threads must be 1..128, rate 1..1000; page/request budgets must be positive and depth non-negative")
	}
	p, e := scope.New(opts.Include, opts.Exclude)
	if e != nil {
		return nil, e
	}
	headerLines := []string{}
	for name, values := range opts.Headers {
		for _, value := range values {
			headerLines = append(headerLines, name+":"+value)
		}
	}
	opts.Headers, e = ParseHeaders(headerLines)
	if e != nil {
		return nil, e
	}
	if len(opts.Headers) > 0 {
		explicit := false
		for _, raw := range opts.Include {
			explicit = explicit || origin(raw) != ""
		}
		if !explicit {
			return nil, fmt.Errorf("custom headers require at least one explicit http(s) target URL; domain/wildcard discovery alone cannot authorize credential forwarding")
		}
	}
	id := make([]byte, 12)
	if _, e = rand.Read(id); e != nil {
		return nil, e
	}
	return &Engine{options: opts, policy: p, http: newFetcher(p, opts), secrets: headerSecrets(opts.Headers), result: model.Result{ID: hex.EncodeToString(id), Started: time.Now().UTC(), Status: "running", Endpoints: []model.Endpoint{}, Findings: []model.Finding{}, Issues: []model.Issue{}, Toolchain: map[string]string{"builtin": "0.2.0"}}, seenFindings: map[string]bool{}, JavaScript: map[string][]byte{}, scriptBases: map[string]map[string]bool{}, seenSurfaces: map[string]bool{}}, nil
}

func (e *Engine) ID() string              { return e.result.ID }
func (e *Engine) AddSeeds(seeds []string) { e.options.Seeds = append(e.options.Seeds, seeds...) }
func (e *Engine) Policy() scope.Policy    { return e.policy }
func (e *Engine) DiscoveryCompleted(root string) {
	if e.options.Discovered == nil {
		e.options.Discovered = map[string]bool{}
	}
	e.options.Discovered[root] = true
}
func (e *Engine) issue(stage, raw, reason string) {
	e.result.Issues = append(e.result.Issues, model.Issue{Stage: stage, URL: e.Scrub(redact.URL(raw)), Reason: e.Scrub(reason)})
}
func (e *Engine) add(status, severity, title, raw, param, evidence string) {
	u, _ := url.Parse(raw)
	keyURL := raw
	if u != nil {
		q := u.Query()
		for k := range q {
			q.Set(k, "")
		}
		u.RawQuery = q.Encode()
		keyURL = u.String()
	}
	sum := sha256.Sum256([]byte(title + "|" + keyURL + "|" + param))
	id := hex.EncodeToString(sum[:16])
	if e.seenFindings[id] {
		return
	}
	e.seenFindings[id] = true
	e.result.Findings = append(e.result.Findings, model.Finding{ID: id, Status: status, Severity: severity, Title: e.Scrub(title), URL: e.Scrub(redact.URL(raw)), Parameter: e.Scrub(param), Tool: "anubis-builtin/0.2", Evidence: e.Scrub(evidence), PoC: e.CurlPoC(raw)})
}

func (e *Engine) Run(ctx context.Context) model.Result {
	queue := []page{}
	seen := map[string]bool{}
	push := func(raw, source string, depth int) {
		u, err := url.Parse(raw)
		if err != nil {
			return
		}
		u.Fragment = ""
		if u.Path == "" {
			u.Path = "/"
		}
		raw = u.String()
		if ok, reason := e.policy.Allows(raw); !ok {
			e.issue("scope", raw, reason)
			return
		}
		if !safeRoute(u) {
			e.issue("policy", raw, "skipped route with potential side effects")
			return
		}
		if !seen[raw] {
			seen[raw] = true
			queue = append(queue, page{raw, source, depth})
		}
	}
	for _, r := range e.policy.Include {
		if r.Scheme != "" {
			u := url.URL{Scheme: r.Scheme, Host: r.Host, Path: r.Path}
			if r.Port != "443" && r.Scheme == "https" || r.Port != "80" && r.Scheme == "http" {
				u.Host = r.Host + ":" + r.Port
			}
			if strings.Contains(r.Host, ":") {
				u.Host = "[" + r.Host + "]"
				if r.Port != "443" && r.Scheme == "https" || r.Port != "80" && r.Scheme == "http" {
					u.Host += ":" + r.Port
				}
			}
			push(u.String(), "seed", 0)
		} else {
			h := r.Host
			if strings.Contains(h, ":") {
				h = "[" + h + "]"
			}
			push("https://"+h, "seed", 0)
			push("http://"+h, "seed", 0)
		}
		if r.Wildcard && !e.options.Discovered[r.Host] {
			e.issue("discovery", r.Host, "wildcard root seeded; subdomain discovery requires the managed Subfinder adapter")
		}
	}
	for _, seed := range e.options.Seeds {
		push(seed, "external-discovery", 0)
	}
	tested := 0
	for len(queue) > 0 && ctx.Err() == nil && tested < e.options.MaxPages {
		n := min(len(queue), e.options.Threads, e.options.MaxPages-tested)
		batch := queue[:n]
		queue = queue[n:]
		type outcome struct {
			p   page
			r   response
			err error
		}
		results := make([]outcome, n)
		var wg sync.WaitGroup
		for i, p := range batch {
			wg.Add(1)
			go func(i int, p page) {
				defer wg.Done()
				r, err := e.http.get(ctx, p.url)
				results[i] = outcome{p, r, err}
			}(i, p)
		}
		wg.Wait()
		for _, o := range results {
			tested++
			if e.options.Progress != nil {
				e.options.Progress(e.Scrub(redact.URL(o.p.url)))
			}
			if o.err != nil {
				e.issue("fetch", o.p.url, o.err.Error())
				continue
			}
			e.result.Endpoints = append(e.result.Endpoints, model.Endpoint{URL: redact.URL(o.p.url), StatusCode: o.r.Status, ContentType: o.r.Header.Get("Content-Type"), Source: o.p.source})
			if o.r.Truncated {
				e.issue("coverage", o.p.url, "body truncated at 2 MiB")
			}
			if o.r.Status >= 300 && o.r.Status < 400 {
				e.parameters(ctx, o.p.url, o.r)
				if loc, err := resolve(o.p.url, o.r.Header.Get("Location")); err == nil {
					if ok, _ := e.policy.Allows(loc); !ok {
						e.issue("redirect", loc, "not-followed-out-of-scope")
					} else if o.p.depth < e.options.MaxDepth {
						push(loc, "redirect", o.p.depth+1)
					}
				}
				continue
			}
			if o.r.Status < 200 || o.r.Status >= 300 {
				if o.r.Status == 401 || o.r.Status == 403 {
					e.issue("access", o.p.url, fmt.Sprintf("HTTP %d: access denied; supplied headers do not prove a valid session or sufficient permission", o.r.Status))
				}
				if o.r.Status >= 500 {
					e.issue("availability", o.p.url, fmt.Sprintf("HTTP %d: backend/application unavailable; no vulnerability conclusion", o.r.Status))
				}
				continue
			}
			ct := strings.ToLower(o.r.Header.Get("Content-Type"))
			e.cookies(o.p.url, o.r)
			if strings.Contains(ct, "text/html") {
				e.passive(o.p.url, o.r)
				doc := discoverHTML(o.p.url, o.r.Body)
				if doc.Limited {
					e.issue("coverage", o.p.url, "HTML discovery limit reached")
				}
				for _, form := range doc.Forms {
					reason := ""
					if form.Sensitive {
						reason = "credential/token-bearing form not scheduled"
					}
					if o.p.depth >= e.options.MaxDepth {
						reason = "crawl depth reached"
					}
					if e.surface(form.Method, form.URL, "html-form", form.Inputs, reason) {
						push(form.URL, "html-form", o.p.depth+1)
					}
				}
				if o.p.depth < e.options.MaxDepth {
					for _, link := range doc.Links {
						if len(seen) > e.options.MaxPages*4 {
							e.issue("coverage", o.p.url, "discovery queue limit reached")
							break
						}
						if link.Kind == "script" || link.Kind == "module" {
							e.scriptBase(link.URL, doc.Base)
						}
						push(link.URL, link.Kind, o.p.depth+1)
					}
				}
				for _, script := range doc.Scripts {
					e.staticJS(o.p.url, script)
					e.scriptReferences(o.p.url, script, []string{doc.Base}, o.p.depth, push)
				}
				if o.p.depth == 0 {
					e.exposures(ctx, o.p.url)
				}
			}
			if strings.Contains(ct, "javascript") {
				e.staticJS(o.p.url, string(o.r.Body))
				bases := []string{}
				for base := range e.scriptBases[o.p.url] {
					bases = append(bases, base)
				}
				sort.Strings(bases)
				e.scriptReferences(o.p.url, string(o.r.Body), bases, o.p.depth, push)
				if e.jsBytes+len(o.r.Body) <= 16<<20 {
					e.JavaScript[o.p.url] = o.r.Body
					e.jsBytes += len(o.r.Body)
				} else {
					e.issue("coverage", o.p.url, "static JavaScript budget of 16 MiB reached")
				}
			}
			e.parameters(ctx, o.p.url, o.r)
		}
	}
	if len(queue) > 0 {
		e.issue("coverage", "", fmt.Sprintf("%d queued URLs not fetched: page budget or cancellation", len(queue)))
	}
	e.result.Status = "completed"
	for _, i := range e.result.Issues {
		if i.Stage != "scope" && i.Stage != "redirect" {
			e.result.Status = "partial"
		}
	}
	if ctx.Err() != nil {
		e.result.Status = "cancelled"
		e.issue("scan", "", ctx.Err().Error())
	}
	e.result.Requests, e.result.Retries = e.HTTPStats()
	if len(e.options.Headers) > 0 {
		for name := range e.options.Headers {
			e.result.RequestHeaders = append(e.result.RequestHeaders, name)
		}
		for o := range e.http.headerOrigins {
			e.result.HeaderOrigins = append(e.result.HeaderOrigins, o)
		}
		sort.Strings(e.result.RequestHeaders)
		sort.Strings(e.result.HeaderOrigins)
	}
	e.result.Duration = time.Since(e.result.Started)
	sort.Slice(e.result.Findings, func(i, j int) bool { return e.result.Findings[i].ID < e.result.Findings[j].ID })
	e.SanitizeResult(&e.result)
	return e.result
}

func resolve(base, ref string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	v, err := url.Parse(ref)
	if err != nil {
		return "", err
	}
	v = u.ResolveReference(v)
	v.Fragment = ""
	return v.String(), nil
}

func safeRoute(u *url.URL) bool {
	compactPath := strings.NewReplacer("-", "", "_", "", "/", "").Replace(strings.ToLower(u.Path))
	if strings.Contains(compactPath, "changepassword") || strings.Contains(compactPath, "passwordchange") {
		return false
	}
	for _, part := range strings.FieldsFunc(strings.ToLower(u.Path), func(r rune) bool { return r == '/' || r == '-' || r == '_' || r == '.' }) {
		for _, word := range []string{"logout", "delete", "remove", "reset", "checkout", "purchase", "unsubscribe", "register", "invite", "sendmail", "sendemail"} {
			if part == word {
				return false
			}
		}
	}
	q := u.Query()
	for key := range q {
		switch strings.ToLower(key) {
		case "password_new", "password_conf", "new_password", "newpassword", "password_confirm":
			return false
		}
	}
	for _, key := range []string{"action", "do", "operation"} {
		for _, v := range q[key] {
			switch strings.ToLower(v) {
			case "delete", "remove", "reset", "logout", "purchase", "send", "register":
				return false
			}
		}
	}
	return true
}

func (e *Engine) passive(raw string, r response) {
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options"} {
		if r.Header.Get(h) == "" {
			e.add("observation", "info", "Missing "+h, raw, "", "Header absent on this HTML response; absence alone is not an exploitable vulnerability.")
		}
	}
}

// Flags are observations: a cookie name does not establish authentication impact.
func (e *Engine) cookies(raw string, r response) {
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	for _, cookie := range (&http.Response{Header: r.Header}).Cookies() {
		name := cookie.Name
		l := strings.ToLower(name)
		if u.Scheme == "https" && !cookie.Secure {
			e.add("observation", "info", "Cookie missing Secure", raw, name, "Cookie "+name+" was issued on HTTPS without Secure. Value omitted. Authentication meaning and impact require manual review.")
		}
		if !cookie.HttpOnly && (strings.Contains(l, "session") || l == "sid" || l == "phpsessid" || l == "jsessionid") {
			e.add("observation", "info", "Session-like cookie missing HttpOnly", raw, name, "Cookie "+name+" lacks HttpOnly. Its name suggests session use, but this has not been proven. Value omitted.")
		}
		if cookie.SameSite == http.SameSiteNoneMode && !cookie.Secure {
			e.add("observation", "info", "Cookie SameSite=None without Secure", raw, name, "Cookie "+name+" has SameSite=None without Secure; browsers can reject this configuration. This does not prove cross-site session compromise. Value omitted.")
		}
	}
}

func (e *Engine) exposures(ctx context.Context, base string) {
	u, _ := url.Parse(base)
	u.Path = "/.git/HEAD"
	u.RawPath = ""
	u.RawQuery = ""
	if ok, _ := e.policy.Allows(u.String()); !ok {
		return
	}
	r, err := e.http.get(ctx, u.String())
	if err != nil {
		e.issue("exposure", u.String(), err.Error())
		return
	}
	if r.Status != 200 || !gitHEAD.Match(r.Body) || len(r.Body) > 256 {
		return
	}
	control := *u
	control.Path = "/anubis-missing-" + e.result.ID
	c, err := e.http.get(ctx, control.String())
	if err != nil {
		e.issue("verification", u.String(), err.Error())
		return
	}
	if string(c.Body) == string(r.Body) {
		return
	}
	confirm, err := e.http.get(ctx, u.String())
	if err != nil {
		e.issue("verification", u.String(), err.Error())
		return
	}
	if confirm.Status == 200 && string(confirm.Body) == string(r.Body) {
		evidence := "Repeated GET returned a Git HEAD; random nonexistent path returned different content. This verifies HEAD exposure in the current request context, not full repository download."
		if len(e.headerNames(u.String())) > 0 {
			evidence += " Operator-supplied headers were used; anonymous access has not been established."
		}
		e.add("verified", "medium", "Git HEAD disclosure", u.String(), "", evidence)
	}
}

func (e *Engine) staticJS(raw, body string) {
	for _, sink := range []string{".innerHTML", "document.write(", "eval(", "new Function("} {
		if strings.Contains(body, sink) {
			e.add("observation", "info", "JavaScript sink: "+sink, raw, "", "Static pattern only; input control, sanitization, reachability and execution have not been established.")
		}
	}
}

func (e *Engine) parameters(ctx context.Context, raw string, baseline response) {
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	q := u.Query()
	keys := []string{}
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > 10 {
		e.issue("coverage", raw, "parameter checks limited to first 10 keys")
		keys = keys[:10]
	}
	for _, key := range keys {
		if ctx.Err() != nil {
			return
		}
		v := *u
		marker := "anubis" + e.result.ID + "<b>probe</b>"
		test := v.Query()
		test.Set(key, marker)
		v.RawQuery = test.Encode()
		r, er := e.http.get(ctx, v.String())
		if er != nil {
			e.issue("parameter", raw, er.Error())
			continue
		}
		if r.Status == 200 && strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "text/html") && strings.Contains(string(r.Body), marker) && !strings.Contains(string(baseline.Body), marker) {
			e.add("potential", "medium", "Unescaped HTML input reflection", v.String(), key, "Unique input containing HTML markup was reflected unchanged in an HTML response. Browser execution and context safety are unverified; do not report this as confirmed XSS.")
		}
		l := strings.ToLower(key)
		if !(strings.Contains(l, "redirect") || l == "next" || l == "url" || l == "return" || l == "continue") {
			continue
		}
		v = *u
		test = v.Query()
		external := "https://" + e.result.ID + ".example.invalid/anubis"
		test.Set(key, external)
		v.RawQuery = test.Encode()
		r, er = e.http.get(ctx, v.String())
		if er != nil {
			e.issue("redirect-check", raw, er.Error())
			continue
		}
		location, er := resolve(v.String(), r.Header.Get("Location"))
		if er != nil || location != external || r.Status < 300 || r.Status >= 400 {
			continue
		}
		control := *u
		cq := control.Query()
		cq.Set(key, "/anubis-control-"+e.result.ID)
		control.RawQuery = cq.Encode()
		c, er := e.http.get(ctx, control.String())
		if er != nil {
			e.issue("verification", raw, er.Error())
			continue
		}
		if c.Header.Get("Location") == external {
			continue
		}
		confirm, er := e.http.get(ctx, v.String())
		if er != nil {
			e.issue("verification", raw, er.Error())
			continue
		}
		if confirm.Status == r.Status && confirm.Header.Get("Location") == r.Header.Get("Location") {
			e.add("verified", "low", "Parameter-controlled external HTTP redirect", v.String(), key, fmt.Sprintf("Two requests returned HTTP %d with Location %s; a relative-value control did not redirect there. External destination was never fetched.", r.Status, external))
		}
	}
}
