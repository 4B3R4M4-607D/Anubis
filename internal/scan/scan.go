package scan

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"anubis/internal/model"
	"anubis/internal/oast"
	"anubis/internal/redact"
	"anubis/internal/scope"
)

type Options struct {
	ResumeCursor                                   string
	ResumeIncomplete                               bool
	DiscoveryCache                                 bool
	ResumeFrom                                     string
	ResumeTasks                                    []model.PendingRequest
	Visited                                        []string
	Checkpoint                                     func(model.Result) error
	Workflows                                      []WorkflowSpec
	PostForms                                      []string
	Requests                                       []RequestSpec
	WordlistsDir                                   string
	WordlistSource                                 WordlistCandidateSource
	Robots, Sitemap                                bool
	APICatalog                                     bool
	OASTCallback                                   string
	Cookies                                        *SessionCookies
	Include, Exclude                               []string
	Threads, Rate, MaxPages, MaxDepth, MaxRequests int
	AllowPrivate                                   bool
	TLSCAFile                                      string
	TLSInsecure                                    bool
	Transport                                      http.RoundTripper // Test seam; never exposed through CLI.
	Progress                                       func(string)
	Seeds                                          []string
	Discovered                                     map[string]bool
	Headers                                        http.Header // Runtime only; never persisted.
	RuntimeSecrets                                 []string    // Scrubbed from tool output and evidence.

	tlsConfig *tls.Config // Derived by New; never set by callers.
}

type Engine struct {
	options          Options
	policy           scope.Policy
	http             *fetcher
	postFormMu       sync.RWMutex
	postFormSchemas  map[string]postFormSchema
	result           model.Result
	seenFindings     map[string]bool
	JavaScript       map[string][]byte
	jsBytes          int
	scriptBases      map[string]map[string]bool
	seenSurfaces     map[string]bool
	exposed          map[string]bool
	pendingFailed    []page
	frontierWarned   bool
	requestSequence  int
	pendingWordlists []*wordlistTraversalJob
	dalfoxCandidates []DalfoxCandidate
	surfaceLimited   bool
	secrets          []string
	sqlProbes        int
	sqlLimitNoted    bool
	sqlBudgetNoted   bool
	sqlSeen          map[string]bool
	oastBase         string
	oastRegistry     oast.Registry
	tlsCustomCA      bool
	tlsInsecure      bool

	tlsConfig *tls.Config
}

type DalfoxCandidate struct {
	URL            string
	Parameter      string
	TokenSourceURL string
	TokenField     string
}

// DalfoxCandidates returns scoped GET URL/parameter pairs nominated by explicit,
// stable parameter-value fuzzing. Token bindings are transient and not persisted.
func (e *Engine) DalfoxCandidates() []DalfoxCandidate {
	return append([]DalfoxCandidate(nil), e.dalfoxCandidates...)
}

type page struct {
	url, source string
	depth       int
}

type postFormSchema struct {
	fields    map[string]bool
	ambiguous bool
	sensitive bool
}

func (e *Engine) registerPostFormSchemas(forms []discoveredForm) {
	counts := map[string]int{}
	for _, form := range forms {
		if form.Method == http.MethodPost {
			counts[form.URL]++
		}
	}
	e.postFormMu.Lock()
	defer e.postFormMu.Unlock()
	for _, form := range forms {
		if form.Method != http.MethodPost {
			continue
		}
		schema, exists := e.postFormSchemas[form.URL]
		if !exists {
			schema = postFormSchema{fields: map[string]bool{}}
		} else {
			schema.ambiguous = true
		}
		if counts[form.URL] > 1 || form.Sensitive {
			schema.ambiguous = schema.ambiguous || counts[form.URL] > 1
			schema.sensitive = schema.sensitive || form.Sensitive
		}
		values, err := url.ParseQuery(form.Body)
		if err != nil {
			schema.ambiguous = true
		} else {
			for name := range values {
				schema.fields[name] = true
			}
		}
		e.postFormSchemas[form.URL] = schema
	}
}

// AllowToolPost constrains external-tool POSTs to one unambiguous, discovered,
// operator-authorized urlencoded form action and to that form's field names.
// Explicit request-file POSTs use the core request path and do not use this API.
func (e *Engine) AllowToolPost(rawURL, contentType, body string) bool {
	authorized := false
	for _, action := range e.options.PostForms {
		if action == rawURL {
			authorized = true
			break
		}
	}
	if !authorized || !strings.HasPrefix(strings.ToLower(contentType), "application/x-www-form-urlencoded") || len(body) > 65536 {
		return false
	}
	values, err := url.ParseQuery(body)
	if err != nil || len(values) == 0 {
		return false
	}
	e.postFormMu.RLock()
	schema, ok := e.postFormSchemas[rawURL]
	if !ok || schema.ambiguous || schema.sensitive {
		e.postFormMu.RUnlock()
		return false
	}
	for name := range values {
		if !schema.fields[name] {
			e.postFormMu.RUnlock()
			return false
		}
	}
	e.postFormMu.RUnlock()
	return true
}

var gitHEAD = regexp.MustCompile(`^(ref: refs/heads/[A-Za-z0-9._/-]+|[a-f0-9]{40}|[a-f0-9]{64})\r?\n?$`)

func New(opts Options) (*Engine, error) {
	if opts.Threads < 1 || opts.Threads > 128 || opts.Rate < 1 || opts.Rate > 1000 || opts.MaxPages < 0 || opts.MaxDepth < 0 || opts.MaxRequests < 0 {
		return nil, fmt.Errorf("threads must be 1..128, rate 1..1000; request, page, and depth limits must be non-negative")
	}
	if len(opts.Workflows) > 10 {
		return nil, fmt.Errorf("workflow limit is 10")
	}
	for _, w := range opts.Workflows {
		if len(w.Steps) == 0 || len(w.Steps) > 50 || len(w.Variables) > 100 {
			return nil, fmt.Errorf("workflow limits exceeded")
		}
		for _, value := range w.Variables {
			if len(value) > 4096 {
				return nil, fmt.Errorf("workflow variable exceeds 4096 bytes")
			}
		}
		for _, step := range w.Steps {
			if step.ExpectedStatus < 100 || step.ExpectedStatus > 599 {
				return nil, fmt.Errorf("workflow expected_status is required")
			}
		}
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
	if opts.Cookies != nil && opts.Headers.Get("Cookie") != "" {
		return nil, fmt.Errorf("cookies-file conflicts with raw Cookie header")
	}
	if len(opts.Headers) > 0 || opts.Cookies != nil {
		explicit := false
		for _, raw := range opts.Include {
			explicit = explicit || origin(raw) != ""
		}
		if !explicit {
			return nil, fmt.Errorf("custom headers require at least one explicit http(s) target URL; domain/wildcard discovery alone cannot authorize credential forwarding")
		}
	}
	secrets := headerSecrets(opts.Headers)
	for _, secret := range opts.RuntimeSecrets {
		if secret != "" {
			secrets = append(secrets, secret)
		}
	}
	if opts.Cookies != nil {
		secrets = append(secrets, headerSecrets(http.Header{"Cookie": opts.Cookies.values})...)
	}
	enumerationProbes := 0
	objectAccessProbes := 0
	for i, spec := range opts.Requests {
		if err := validateRequest(spec); err != nil {
			return nil, err
		}
		if spec.EnumerationProbe != nil {
			enumerationProbes++
			if enumerationProbes > 3 {
				return nil, fmt.Errorf("enumeration probes limited to three explicit login requests")
			}
			secrets = append(secrets, spec.EnumerationProbe.AbsentValue)
			var body map[string]any
			_ = json.Unmarshal([]byte(spec.Body), &body)
			segments, _ := parseJSONPointer(spec.EnumerationProbe.IdentityField)
			secrets = append(secrets, body[segments[0]].(string))
		}
		if spec.ObjectAccessProbe != nil {
			objectAccessProbes++
			if allowed, _ := p.Allows(spec.ObjectAccessProbe.SessionCheckURL); !allowed {
				return nil, fmt.Errorf("object access session check URL is outside scope")
			}
			if objectAccessProbes > 3 || opts.Cookies != nil || opts.Headers.Get("Authorization") != "" || opts.Headers.Get("Cookie") != "" {
				return nil, fmt.Errorf("object access probes require at most three explicit session pairs without global credentials")
			}
			alternateLines := []string{}
			for name, values := range spec.ObjectAccessProbe.AlternateHeaders {
				for _, value := range values {
					alternateLines = append(alternateLines, name+":"+value)
				}
			}
			alternate, _ := ParseHeaders(alternateLines)
			copyProbe := *spec.ObjectAccessProbe
			copyProbe.AlternateHeaders = alternate
			opts.Requests[i].ObjectAccessProbe = &copyProbe
			secrets = append(secrets, headerSecrets(alternate)...)
			secrets = append(secrets, spec.ObjectAccessProbe.Marker)
			secrets = append(secrets, spec.ObjectAccessProbe.OwnerIdentity, spec.ObjectAccessProbe.OtherIdentity)
		}
		lines := []string{}
		for k, vs := range spec.Headers {
			for _, v := range vs {
				lines = append(lines, k+":"+v)
			}
		}
		headers, _ := ParseHeaders(lines)
		opts.Requests[i].Headers = headers
		secrets = append(secrets, headerSecrets(headers)...)
		values, _ := url.ParseQuery(spec.Body)
		for _, vs := range values {
			secrets = append(secrets, headerSecrets(http.Header{"X-Body": vs})...)
		}
		if strings.HasPrefix(strings.ToLower(spec.Headers.Get("Content-Type")), "application/json") {
			secrets = append(secrets, jsonRequestSecrets(spec.Body, spec.TokenField)...)
		}
	}
	id := make([]byte, 12)
	if _, e = rand.Read(id); e != nil {
		return nil, e
	}
	oastBase := ""
	if opts.OASTCallback != "" {
		if oastBase, e = oast.ValidateCallback(opts.OASTCallback); e != nil {
			return nil, e
		}
	}
	tlsConfig, tlsCustomCA, tlsErr := buildTLSConfig(opts.TLSCAFile, opts.TLSInsecure)
	if tlsErr != nil {
		return nil, tlsErr
	}
	opts.tlsConfig = tlsConfig
	f := newFetcher(p, opts)
	return &Engine{options: opts, policy: p, http: f, secrets: secrets, oastBase: oastBase, oastRegistry: oast.Registry{SchemaVersion: oast.SchemaVersion}, tlsCustomCA: tlsCustomCA, tlsInsecure: opts.TLSInsecure, result: model.Result{ID: hex.EncodeToString(id), Started: time.Now().UTC(), Status: "running", RequestLimit: opts.MaxRequests, RequestLimitSet: true, Endpoints: []model.Endpoint{}, Findings: []model.Finding{}, Issues: []model.Issue{}, Toolchain: map[string]string{"builtin": "0.2.0"}}, seenFindings: map[string]bool{}, JavaScript: map[string][]byte{}, scriptBases: map[string]map[string]bool{}, seenSurfaces: map[string]bool{}, exposed: map[string]bool{}, postFormSchemas: map[string]postFormSchema{}}, nil
}

func (e *Engine) ID() string { return e.result.ID }

// depthAllowed treats zero as no configured crawl-depth limit.
func (e *Engine) depthAllowed(depth int) bool {
	return e.options.MaxDepth == 0 || depth < e.options.MaxDepth
}
func (e *Engine) AddSeeds(seeds []string) { e.options.Seeds = append(e.options.Seeds, seeds...) }
func (e *Engine) Policy() scope.Policy    { return e.policy }

// AllowBrowserURL applies the same URL and side-effect rules before a browser
// navigates a discovered link. Its gateway repeats these checks for every
// document and subresource request.
func (e *Engine) AllowBrowserURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || !safeRoute(u) {
		return false
	}
	ok, _ := e.policy.Allows(raw)
	return ok
}
func (e *Engine) DiscoveryCompleted(root string) {
	if e.options.Discovered == nil {
		e.options.Discovered = map[string]bool{}
	}
	e.options.Discovered[root] = true
}
func (e *Engine) issue(stage, raw, reason string) {
	if stage == "budget" {
		for i := range e.result.Issues {
			if e.result.Issues[i].Stage == stage && e.result.Issues[i].Reason == e.Scrub(reason) {
				e.result.Issues[i].Count++
				return
			}
		}
	}
	e.result.Issues = append(e.result.Issues, model.Issue{Count: 1, Stage: stage, URL: e.Scrub(redact.URL(raw)), Reason: e.Scrub(reason)})
}

// fetchIssue separates a budget limitation from a network/scope failure. Budget
// exhaustion is a coverage gap in its own stage so it is never read as a clean
// result and never counted as a detector outcome.
func (e *Engine) fetchIssue(stage, raw string, err error) {
	if errors.Is(err, errBudgetExhausted) || errors.Is(err, errReservedBudget) {
		e.issue("budget", raw, stage+": "+err.Error())
		return
	}
	e.issue(stage, raw, err.Error())
}
func (e *Engine) add(status, severity, title, raw, param, evidence string) {
	e.addContext("scan", status, severity, title, raw, param, evidence)
}
func (e *Engine) addContext(contextID, status, severity, title, raw, param, evidence string) {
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
	sum := sha256.Sum256([]byte(contextID + "|" + title + "|" + keyURL + "|" + param))
	id := hex.EncodeToString(sum[:16])
	if e.seenFindings[id] {
		return
	}
	e.seenFindings[id] = true
	e.result.Findings = append(e.result.Findings, model.Finding{ContextID: contextID, ID: id, Status: status, Severity: severity, Title: e.Scrub(title), URL: e.Scrub(redact.URL(raw)), Parameter: e.Scrub(param), Tool: "anubis-builtin/0.2", Evidence: e.Scrub(evidence), PoC: e.CurlPoC(raw)})
}

func (e *Engine) Run(ctx context.Context) model.Result {
	automaticContent := []RequestSpec{}
	requestSpecs := e.options.Requests
	e.options.Requests = make([]RequestSpec, 0, len(requestSpecs))
	for _, spec := range requestSpecs {
		if spec.ContentDiscovery != nil && spec.ContentDiscovery.Automatic {
			automaticContent = append(automaticContent, spec)
		} else {
			e.options.Requests = append(e.options.Requests, spec)
		}
	}
	if e.options.ResumeIncomplete {
		e.issue("coverage", "", "parent frontier was capped or contained redacted URLs; continuation is not full recovery")
	}
	e.runWorkflows(ctx)
	e.runRequests(ctx)
	e.options.Requests = requestSpecs
	e.result.CrawlCursor = e.options.ResumeCursor
	frontier := newCrawlFrontier()
	seen := map[string]bool{}
	for _, raw := range e.options.Visited {
		seen[raw] = true
	}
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
			frontier.push(page{raw, source, depth})
		}
	}
	if e.options.Robots || e.options.Sitemap {
		e.discoverMetadata(ctx, push)
	}
	if e.options.APICatalog {
		e.discoverAPICatalogs(ctx, push)
	}
	if e.options.ResumeFrom == "" {
		for _, r := range e.policy.Include {
			if r.Pattern {
				e.issue("coverage", r.Host, "host pattern is a scope filter; only concrete supplied or discovered assets can be assessed")
				continue
			}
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
	}
	for _, task := range e.options.ResumeTasks {
		if task.ResumeAllowed {
			push(task.URL, "resume:"+task.Source, task.Depth)
		}
	}
	for _, seed := range e.options.Seeds {
		push(seed, "external-discovery", 0)
	}
	e.checkpoint(frontier.snapshot())
	lastCheckpoint := time.Now()
	batchesSinceCheckpoint := 0
	firstBatch := true
	contentResults := make(chan model.Result, len(automaticContent))
	scanID := e.result.ID
	for i, spec := range automaticContent {
		i, spec := i, spec
		go func() {
			child := &Engine{options: e.options, policy: e.policy, http: e.http, secrets: e.secrets,
				result: model.Result{ID: scanID, Findings: []model.Finding{}, Issues: []model.Issue{}, Endpoints: []model.Endpoint{}, WordlistRuns: []model.WordlistRun{}}}
			child.discoverContentPaths(ctx, fmt.Sprintf("content-discovery:%d", i+1), spec)
			contentResults <- child.result
		}()
	}
	tested := 0
	// crawlBudget stops queueing new pages once only the verifier reserve remains.
	crawlBudget := false
	for frontier.len() > 0 && ctx.Err() == nil && !crawlBudget && (e.options.MaxPages == 0 || tested < e.options.MaxPages) {
		n := min(frontier.len(), e.options.Threads)
		if e.options.MaxPages > 0 {
			n = min(n, e.options.MaxPages-tested)
		}
		batch, cursor := frontier.take(n, e.result.CrawlCursor)
		e.result.CrawlCursor = cursor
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
				e.pendingFailed = append(e.pendingFailed, o.p)
				if errors.Is(o.err, errReservedBudget) || errors.Is(o.err, errBudgetExhausted) {
					if !crawlBudget {
						crawlBudget = true
						e.issue("budget", "", "crawl stopped early: the remaining request budget is reserved for built-in verification of the pages already fetched")
					}
					continue
				}
				e.fetchIssue("fetch", o.p.url, o.err)
				continue
			}
			e.result.Endpoints = append(e.result.Endpoints, model.Endpoint{URL: redact.URL(o.p.url), Cached: o.r.Cached, StatusCode: o.r.Status, ContentType: o.r.Header.Get("Content-Type"), Source: o.p.source})
			if o.r.Truncated {
				limit := o.r.BodyLimit
				if limit == 0 {
					limit = maxBody
				}
				e.issue("coverage", o.p.url, fmt.Sprintf("body truncated at %d MiB", limit>>20))
			}
			if o.r.Status >= 300 && o.r.Status < 400 {
				e.parameters(ctx, o.p.url, o.r)
				if loc, err := resolve(o.p.url, o.r.Header.Get("Location")); err == nil {
					if ok, _ := e.policy.Allows(loc); !ok {
						e.issue("redirect", loc, "not-followed-out-of-scope")
					} else if e.depthAllowed(o.p.depth) {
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
				if o.p.source == "seed" && !(o.r.Status == http.StatusMethodNotAllowed && e.explicitMethodSucceeded(o.p.url)) {
					// A wrong entrypoint looks exactly like a clean target: no pages,
					// no findings. Record it instead of implying the app was assessed.
					// A successful explicit POST/other method to this exact path is a
					// method-aware exception: GET 405 is expected, not a failed entrypoint.
					e.issue("coverage", o.p.url, fmt.Sprintf("seed URL returned HTTP %d; verify the entrypoint and path before trusting an empty result", o.r.Status))
				}
				continue
			}
			ct := strings.ToLower(o.r.Header.Get("Content-Type"))
			if databaseErrorPage(o.r.Body) {
				e.issue("availability", o.p.url, "HTTP 2xx body reports a database connection/setup failure; application availability and vulnerable endpoint coverage are not established")
				continue
			}
			e.cookies(o.p.url, o.r)
			if strings.Contains(ct, "json") {
				recognized := e.indexOpenAPI(o.p.url, o.r.Body, o.p.depth, push)
				if !recognized && e.depthAllowed(o.p.depth) {
					links, filtered, limited := discoverJSONLinks(o.p.url, o.r.Body)
					if limited {
						e.issue("coverage", o.p.url, "JSON API link depth or candidate limit reached")
					}
					if filtered > 0 {
						e.issue("coverage", o.p.url, fmt.Sprintf("%d JSON URL fields were filtered by origin, query or route policy", filtered))
					}
					for _, link := range links {
						push(link.URL, link.Kind, o.p.depth+1)
					}
				}
			}
			if e.options.Sitemap && (strings.Contains(ct, "xml") || strings.HasSuffix(strings.SplitN(o.p.url, "?", 2)[0], ".xml")) && e.depthAllowed(o.p.depth) {
				locations, index, err := sitemapLocations(o.r.Body)
				if err != nil {
					e.issue("coverage", o.p.url, "sitemap parse failure or URL limit reached")
				}
				if !index {
					for _, loc := range locations {
						if raw, err := resolve(o.p.url, loc); err == nil {
							push(raw, "linked-sitemap", o.p.depth+1)
						}
					}
				}
			}
			if strings.Contains(ct, "text/html") {
				e.passive(o.p.url, o.r)
				doc := discoverHTML(o.p.url, o.r.Body)
				if doc.LoginForm {
					e.issue("access", o.p.url, "HTTP 2xx page contains a login form; protected workflow coverage is not established. This may be an intentional public login page and does not by itself prove an expired/invalid session")
				}
				if doc.Limited {
					e.issue("coverage", o.p.url, "HTML discovery limit reached")
				}
				e.registerPostFormSchemas(doc.Forms)
				postActions := map[string]int{}
				for _, form := range doc.Forms {
					if form.Method == "POST" {
						postActions[form.URL]++
					}
				}
				for _, form := range doc.Forms {
					actionAuthorized := false
					for _, allowed := range e.options.PostForms {
						if form.Method == "POST" && form.URL == allowed {
							actionAuthorized = true
						}
					}
					reason := ""
					if form.Sensitive {
						reason = "credential/token-bearing form not scheduled"
					}
					if actionAuthorized && postActions[form.URL] > 1 {
						reason = "multiple POST forms share authorized action; use explicit request-file"
					} else if actionAuthorized && !form.Sensitive && !e.AllowToolPost(form.URL, "application/x-www-form-urlencoded", form.Body) {
						reason = "POST action or fields are ambiguous; use explicit request-file"
					}
					if actionAuthorized && postActions[form.URL] == 1 && !form.Sensitive && !hasExplicitPostRequest(e.options.Requests, form) && e.AllowToolPost(form.URL, "application/x-www-form-urlencoded", form.Body) {
						key := "POST-executed:" + form.URL
						if !e.seenSurfaces[key] {
							e.seenSurfaces[key] = true
							e.runRequestSpecs(ctx, []RequestSpec{{URL: form.URL, Method: "POST", Headers: http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}}, Body: form.Body}})
						}
					}
					if !e.depthAllowed(o.p.depth) {
						if reason == "" {
							reason = "crawl depth reached"
						} else {
							reason += "; crawl depth reached"
						}
					}
					postScheduled := actionAuthorized && postActions[form.URL] == 1 && !form.Sensitive &&
						(hasExplicitPostRequest(e.options.Requests, form) || e.AllowToolPost(form.URL, "application/x-www-form-urlencoded", form.Body))
					if e.surface(form.Method, form.URL, "html-form", form.Inputs, reason, postScheduled) {
						push(form.URL, "html-form", o.p.depth+1)
					}
				}
				if e.depthAllowed(o.p.depth) {
					for _, link := range doc.Links {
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
				if key := origin(o.p.url); key != "" && !e.exposed[key] {
					// Probes run once per origin, on the first HTML page reached.
					// Requiring depth 0 silently skipped them whenever the root
					// redirected to a login or landing page.
					e.exposed[key] = true
					e.exposures(ctx, o.p.url)
				}
			}
			if isJavaScriptContentType(ct) {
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
		batchesSinceCheckpoint++
		if firstBatch || batchesSinceCheckpoint >= 25 || time.Since(lastCheckpoint) >= time.Second {
			e.checkpoint(frontier.snapshot())
			lastCheckpoint = time.Now()
			batchesSinceCheckpoint = 0
			firstBatch = false
		}
	}
	if batchesSinceCheckpoint > 0 {
		e.checkpoint(frontier.snapshot())
	}
	for range automaticContent {
		content := <-contentResults
		e.result.Endpoints = append(e.result.Endpoints, content.Endpoints...)
		e.result.WordlistRuns = append(e.result.WordlistRuns, content.WordlistRuns...)
		e.result.Issues = append(e.result.Issues, content.Issues...)
	}
	queue := frontier.snapshot()
	e.captureFrontier(queue)
	if len(queue) > 0 {
		reason := "scan stopped before queued URLs were fetched"
		if e.options.MaxPages > 0 && tested >= e.options.MaxPages {
			reason = "explicit --max-pages limit reached"
		}
		e.issue("coverage", "", fmt.Sprintf("%d queued URLs not fetched: %s", len(queue), reason))
	}
	// Source maps need the collected script URLs, so they run after discovery.
	if ctx.Err() == nil {
		e.sourceMaps(ctx)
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
	e.result.RequestsByStage = e.StageStats()
	e.result.DiscoveryCacheHits = e.CacheHits()
	if len(e.options.Headers) > 0 || e.options.Cookies != nil {
		if e.options.Cookies != nil {
			e.result.RequestHeaders = append(e.result.RequestHeaders, "Cookie")
		}
		for name := range e.options.Headers {
			e.result.RequestHeaders = append(e.result.RequestHeaders, name)
		}
		for o := range e.http.headerOrigins {
			e.result.HeaderOrigins = append(e.result.HeaderOrigins, o)
		}
		sort.Strings(e.result.RequestHeaders)
		sort.Strings(e.result.HeaderOrigins)
	}
	if e.tlsInsecure {
		e.result.TLSVerificationDisabled = true
		e.issue("tls", "", "TLS certificate verification is disabled by operator request; results describe an unverified peer and must not be reported as normal production evidence")
	} else if e.tlsCustomCA {
		e.result.TLSCustomCA = true
		e.issue("tls", "", "a private TLS root CA was supplied; peer identity depends on the operator-provided CA file")
	}
	e.result.Duration = time.Since(e.result.Started)
	sort.Slice(e.result.Findings, func(i, j int) bool { return e.result.Findings[i].ID < e.result.Findings[j].ID })
	e.SanitizeResult(&e.result)
	return e.result
}

func hasExplicitPostRequest(specs []RequestSpec, form discoveredForm) bool {
	formValues, err := url.ParseQuery(form.Body)
	if err != nil || len(formValues) == 0 {
		return false
	}
	for _, spec := range specs {
		if spec.Method != "POST" || spec.URL != form.URL || !strings.HasPrefix(strings.ToLower(spec.Headers.Get("Content-Type")), "application/x-www-form-urlencoded") {
			continue
		}
		explicitValues, err := url.ParseQuery(spec.Body)
		if err != nil {
			continue
		}
		covered := true
		for key := range formValues {
			if _, ok := explicitValues[key]; !ok {
				covered = false
				break
			}
		}
		if covered {
			return true
		}
	}
	return false
}

func (e *Engine) explicitMethodSucceeded(raw string) bool {
	for _, endpoint := range e.result.Endpoints {
		if endpoint.Source == "request-file" && endpoint.Method != "" && endpoint.Method != http.MethodGet && endpoint.URL == raw && endpoint.StatusCode >= 200 && endpoint.StatusCode < 300 {
			return true
		}
	}
	return false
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
		for _, word := range []string{"logout", "delete", "remove", "reset", "checkout", "purchase", "unsubscribe", "register", "invite", "sendmail", "sendemail", "createdb", "initdb", "initialize", "install", "setup"} {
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

func (e *Engine) staticJS(raw, body string) {
	e.secretScan(raw, body)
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
		r, er := e.http.verify(ctx, v.String())
		if er != nil {
			e.fetchIssue("parameter", raw, er)
			continue
		}
		if r.Status == 200 && strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "text/html") && strings.Contains(string(r.Body), marker) && !strings.Contains(string(baseline.Body), marker) {
			e.add("potential", "medium", "Unescaped HTML input reflection", v.String(), key, "Unique input containing HTML markup was reflected unchanged in an HTML response. Browser execution and context safety are unverified; do not report this as confirmed XSS.")
		}
		// The SQL comparison runs on the original value, not the reflection
		// marker: an error page or a differential result is only meaningful
		// against the request that the application actually served.
		original := *u
		e.sqlInjection(ctx, sqlTarget{ContextID: "scan", Method: "GET", URL: raw, Values: original.Query(), Key: key, Baseline: baseline, BaselineKnown: true})
		l := strings.ToLower(key)
		if !(strings.Contains(l, "redirect") || l == "next" || l == "url" || l == "return" || l == "returnto" || l == "continue") {
			continue
		}
		v = *u
		test = v.Query()
		external := "https://" + e.result.ID + ".example.invalid/anubis"
		test.Set(key, external)
		v.RawQuery = test.Encode()
		r, er = e.http.verify(ctx, v.String())
		if er != nil {
			e.fetchIssue("redirect-check", raw, er)
			continue
		}
		location, er := resolve(v.String(), r.Header.Get("Location"))
		if er != nil || !redirectMatchesProbe(location, external) || r.Status < 300 || r.Status >= 400 {
			continue
		}
		control := *u
		cq := control.Query()
		cq.Set(key, "/anubis-control-"+e.result.ID)
		control.RawQuery = cq.Encode()
		c, er := e.http.verify(ctx, control.String())
		if er != nil {
			e.fetchIssue("verification", raw, er)
			continue
		}
		if redirectMatchesProbe(c.Header.Get("Location"), external) {
			continue
		}
		confirm, er := e.http.verify(ctx, v.String())
		if er != nil {
			e.fetchIssue("verification", raw, er)
			continue
		}
		if confirm.Status == r.Status && confirm.Header.Get("Location") == r.Header.Get("Location") {
			e.add("verified", "low", "Parameter-controlled external HTTP redirect", v.String(), key, fmt.Sprintf("Two requests returned HTTP %d with an external Location at %s; a relative-value control did not redirect there. External destination was never fetched.", r.Status, external))
		}
	}
}

// Some applications append their own query fields to a user-supplied redirect.
// The scheme, authority and path must still match the exact random probe; only
// an added query string is accepted. This keeps the verification independent of
// what a framework may append (including session or tracking parameters).
func redirectMatchesProbe(location, probe string) bool {
	return location == probe || strings.HasPrefix(location, probe+"?")
}
