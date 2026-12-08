package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"anubis/internal/adapters"
	"anubis/internal/browsercrawl"
	"anubis/internal/config"
	"anubis/internal/lab"
	"anubis/internal/model"
	"anubis/internal/oast"
	"anubis/internal/redact"
	"anubis/internal/report"
	"anubis/internal/scan"
	"anubis/internal/scope"
	"anubis/internal/stagecache"
	"anubis/internal/store"
	"anubis/internal/toolchain"
	"anubis/internal/webui"
	"anubis/internal/wordlists"
)

var nucleiTemplateIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
var sqlmapParameterPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,127}$`)

type wpScanCompletion struct {
	findings  []model.Finding
	issues    []model.Issue
	err       error
	before    int
	allowance int
	duration  time.Duration
}

func scanCommand(ctx context.Context, args []string, paths config.Paths, db *store.Store, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var includes, excludes values
	robots := fs.Bool("robots", false, "discover scoped robots.txt paths")
	sitemap := fs.Bool("sitemap", false, "discover scoped sitemap.xml entries")
	apiCatalog := fs.Bool("api-catalog", false, "probe four common same-origin OpenAPI/Swagger paths using GET")
	browserCrawl := fs.Bool("browser-crawl", false, "optional bounded Chromium DOM crawl through the scoped HTTP gateway; requires max-pages, max-requests and duration")
	browserBinary := fs.String("browser-binary", "", "Chromium binary for --browser-crawl (default: find chromium on PATH)")
	oastCallback := fs.String("oast-callback", "", "explicit OAST callback base URL used by request-file oast_probe entries; no target data is sent to it")
	oastHits := fs.String("oast-hits", "", "collector hit summary to correlate with injected OAST tokens after the scan")
	oastWait := fs.Duration("oast-wait", 0, "bounded wait for callbacks before correlating (0..120s)")
	tlsCA := fs.String("tls-ca", "", "private PEM root CA bundle for this scan (replaces system roots; enterprise PKI)")
	tlsInsecure := fs.Bool("tls-insecure", false, "explicitly disable TLS certificate verification for this scan; recorded in the result as degraded evidence")
	failOn := fs.String("fail-on", "none", "exit non-zero after persisting when findings reach this class: none|verified|any")
	requestFile := fs.String("request-file", "", "private JSON array of explicitly authorized GET/POST requests")
	var postForms values
	fs.Var(&postForms, "post-form", "authorize one exact POST form action URL; repeatable; credential forms remain manual")
	skipDalfox := fs.Bool("skip-dalfox", false, "skip Dalfox verification")
	skipNuclei := fs.Bool("skip-nuclei", false, "skip Nuclei template scanning")
	wpScanEnabled := fs.Bool("wpscan", false, "run managed WPScan against explicit in-scope WordPress candidate origins")
	wpscanAPIKey := fs.String("wpscan-apikey", "", "WPScan API token; runtime only (or use WPSCAN_API_TOKEN)")
	autoContentDiscovery := fs.Bool("content-discovery", false, "probe up to 25 paths from the pinned SecLists common list on explicit targets")
	var nucleiTemplateIDs values
	fs.Var(&nucleiTemplateIDs, "nuclei-template-id", "limit managed Nuclei to this reviewed template ID; repeat up to 10")
	skipKatana := fs.Bool("skip-katana", false, "skip Katana crawling")
	var dalfoxTargets values
	fs.Var(&dalfoxTargets, "dalfox-target", "explicit scoped GET URL with query parameters for Dalfox; repeat up to 10")
	var sqlmapTargets values
	fs.Var(&sqlmapTargets, "sqlmap-target", "explicit scoped GET URL for detection-only sqlmap; repeat up to 3")
	sqlmapAuto := fs.Bool("sqlmap-auto", false, "after crawl, select one safe parameter from discovered GET URLs and run bounded sqlmap")
	sqlmapParam := fs.String("sqlmap-parameter", "", "explicit query parameter for sqlmap")
	workflowFile := fs.String("workflow-file", "", "private JSON array of ordered workflows with response assertions")
	resumeID := fs.String("resume-from", "", "continue saved pending GET frontier as a new builtin-only run")
	resumeSemgrep := fs.Bool("resume-semgrep", false, "reuse a matching anonymous Semgrep stage when continuing a scan")
	var parent model.Result
	resumeIncomplete := false
	discoveryCache := fs.Bool("discovery-cache", false, "cache eligible static discovery assets within this run only")
	var initialSeeds values
	cookiesFile := fs.String("cookies-file", "", "import Netscape cookie file; runtime only")
	fs.StringVar(cookiesFile, "cookie-jar", "", "alias for --cookies-file (input only)")
	var headerLines values
	fs.Var(&headerLines, "H", "request header 'Name: value'; repeatable; explicit target origins only")
	fs.Var(&headerLines, "header", "alias for -H")
	headersFile := fs.String("headers-file", "", "private header file, one Name: value per line (runtime only)")
	fs.Var(&initialSeeds, "seed", "additional initial URL inside scope; repeatable (query parameters allowed)")
	fs.Var(&includes, "target", "target URL/domain/wildcard; repeatable")
	fs.Var(&excludes, "exclude", "out-of-scope rule; repeatable")
	input := fs.String("targets-file", "", "target file")
	oos := fs.String("oos-file", "", "exclusions file")
	threads := fs.Int("threads", 4, "maximum concurrent requests")
	rate := fs.Int("rate", 5, "global requests per second (separate from threads)")
	pages := fs.Int("max-pages", 0, "maximum pages to crawl (default: unlimited)")
	depth := fs.Int("depth", 0, "maximum crawler link depth (default: unlimited; not directory fuzzing depth)")
	requests := fs.Int("max-requests", 0, "optional total HTTP request cap across scan stages (default: unlimited)")
	duration := fs.Duration("duration", 0, "maximum scan duration (default: unlimited)")
	private := fs.Bool("allow-private", false, "allow explicitly scoped private/loopback targets for labs")
	noUpdate := fs.Bool("no-update", false, "skip toolchain update checks")
	builtinOnly := fs.Bool("builtin-only", false, "run built-in HTTP checks without managed scanner tools; --browser-crawl still launches Chromium")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *resumeSemgrep && *resumeID == "" {
		return fmt.Errorf("--resume-semgrep requires --resume-from")
	}
	if *builtinOnly && (len(sqlmapTargets) > 0 || *sqlmapAuto || len(dalfoxTargets) > 0 || len(nucleiTemplateIDs) > 0) {
		return fmt.Errorf("external verifiers require tools; remove --builtin-only")
	}
	if *builtinOnly && *wpScanEnabled {
		return fmt.Errorf("WPScan requires the external-tool gateway; remove --builtin-only")
	}
	if *wpscanAPIKey != "" && !*wpScanEnabled {
		return fmt.Errorf("--wpscan-apikey requires --wpscan")
	}
	if strings.ContainsAny(*wpscanAPIKey, "\r\n\x00") {
		return fmt.Errorf("invalid WPScan API token")
	}
	if *wpscanAPIKey == "" && *wpScanEnabled {
		*wpscanAPIKey = os.Getenv("WPSCAN_API_TOKEN")
	}
	if len(nucleiTemplateIDs) > 10 || len(nucleiTemplateIDs) > 0 && *skipNuclei {
		return fmt.Errorf("Nuclei template IDs require Nuclei and are limited to 10")
	}
	for _, id := range nucleiTemplateIDs {
		if !nucleiTemplateIDPattern.MatchString(id) {
			return fmt.Errorf("invalid Nuclei template ID %q", id)
		}
	}
	if len(sqlmapTargets) > 3 || (len(sqlmapTargets) > 0 && *sqlmapParam == "") {
		return fmt.Errorf("sqlmap requires a parameter and at most 3 targets")
	}
	if *sqlmapAuto && (len(sqlmapTargets) > 0 || *sqlmapParam != "") {
		return fmt.Errorf("--sqlmap-auto cannot be combined with --sqlmap-target or --sqlmap-parameter")
	}
	if len(dalfoxTargets) > 10 || len(dalfoxTargets) > 0 && *skipDalfox {
		return fmt.Errorf("Dalfox requires at most 10 explicit targets and cannot be combined with --skip-dalfox")
	}
	if *oastWait < 0 || *oastWait > 120*time.Second {
		return fmt.Errorf("--oast-wait must be 0..120s")
	}
	if *oastHits != "" && *oastCallback == "" {
		return fmt.Errorf("--oast-hits requires --oast-callback so callbacks can be bound to injected tokens")
	}
	if *oastCallback != "" && *resumeID != "" {
		return fmt.Errorf("OAST callback injection cannot be combined with --resume-from")
	}
	if *failOn != "none" && *failOn != "verified" && *failOn != "any" {
		return fmt.Errorf("--fail-on must be none, verified or any")
	}
	if *tlsCA != "" {
		if info, statErr := os.Stat(*tlsCA); statErr != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("--tls-ca must point to a readable regular file: %w", statErr)
		}
	}
	if *tlsInsecure {
		fmt.Fprintln(errOut, "[tls] certificate verification disabled by operator; findings describe an unverified peer")
	}
	includes = append(includes, fs.Args()...)
	if *resumeID != "" {
		if len(includes) > 0 || len(excludes) > 0 || *input != "" || *oos != "" || *requestFile != "" || *workflowFile != "" || len(postForms) > 0 || len(sqlmapTargets) > 0 || *sqlmapAuto || len(dalfoxTargets) > 0 || len(nucleiTemplateIDs) > 0 || *wpScanEnabled || *wpscanAPIKey != "" || *autoContentDiscovery {
			return fmt.Errorf("resume restores original scope and cannot replay explicit requests, workflows or external verifiers")
		}
		var err error
		parent, err = db.Result(ctx, *resumeID)
		if err != nil {
			return fmt.Errorf("saved resume result unavailable: %w", err)
		}
		if parent.FrontierVersion != 1 {
			return fmt.Errorf("result has no supported GET frontier checkpoint")
		}
		raw, err := db.ScanScope(ctx, *resumeID)
		if err != nil {
			return err
		}
		var saved struct {
			Include []string `json:"include"`
			Exclude []string `json:"exclude"`
		}
		if json.Unmarshal(raw, &saved) != nil {
			return fmt.Errorf("saved scope is invalid")
		}
		includes = append(includes, saved.Include...)
		excludes = append(excludes, saved.Exclude...)
		count := 0
		for _, task := range parent.Frontier {
			if task.ResumeAllowed {
				count++
			}
		}
		resumeIncomplete = parent.FrontierLimited || count < len(parent.Frontier)
		if count == 0 {
			return fmt.Errorf("no safe pending GET requests; redacted URLs require fresh operator input")
		}
		*builtinOnly = true
		*noUpdate = true
	}

	var workflows []scan.WorkflowSpec
	if *workflowFile != "" {
		data, err := os.ReadFile(*workflowFile)
		if err != nil {
			return err
		}
		if len(data) > 2<<20 {
			return fmt.Errorf("workflow file exceeds 2 MiB")
		}
		if json.Unmarshal(data, &workflows) != nil {
			return fmt.Errorf("invalid workflow JSON")
		}
	}
	var specs []scan.RequestSpec
	if *requestFile != "" {
		data, err := os.ReadFile(*requestFile)
		if err != nil {
			return err
		}
		if err = json.Unmarshal(data, &specs); err != nil {
			return fmt.Errorf("invalid request JSON")
		}
		if len(specs) > 50 {
			return fmt.Errorf("request file exceeds 50 requests")
		}
	}
	if *autoContentDiscovery {
		contentTargets := selectContentDiscoveryTargets(includes, 5)
		if len(contentTargets) == 0 {
			return fmt.Errorf("--content-discovery requires a concrete explicit HTTP(S) target; wildcard-only scope is not eligible")
		}
		remaining := 25
		for i, target := range contentTargets {
			limit := remaining / (len(contentTargets) - i)
			if limit == 0 {
				break
			}
			specs = append(specs, scan.RequestSpec{URL: target, Method: "GET", ContentDiscovery: &scan.ContentDiscoverySpec{Wordlist: "web-content-common", MaxCandidates: limit, Automatic: true}})
			remaining -= limit
		}
		if !*noUpdate {
			if err := (wordlists.Manager{Dir: paths.Wordlists}).Install(ctx, "web-content-common"); err != nil {
				return fmt.Errorf("install SecLists web-content-common: %w", err)
			}
		}
	}
	var cookies *scan.SessionCookies
	if *cookiesFile != "" {
		data, err := os.ReadFile(*cookiesFile)
		if err != nil {
			return err
		}
		cookies, err = scan.ParseCookies(data)
		if err != nil {
			return err
		}
	}
	if *headersFile != "" {
		data, err := os.ReadFile(*headersFile)
		if err != nil {
			return fmt.Errorf("read headers file: %w", err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSuffix(line, "\r")
			if strings.TrimSpace(line) != "" {
				headerLines = append(headerLines, line)
			}
		}
	}
	headers, err := scan.ParseHeaders(headerLines)
	if err != nil {
		return err
	}
	if *resumeID != "" {
		for _, name := range parent.RequestHeaders {
			if name == "Cookie" && cookies != nil {
				continue
			}
			if headers.Get(name) == "" {
				return fmt.Errorf("resume requires operator to supply previous header context again (%s)", name)
			}
		}
	}
	for _, spec := range []struct {
		path string
		dest *values
	}{{*input, &includes}, {*oos, &excludes}} {
		if spec.path != "" {
			lines, err := readLines(spec.path)
			if err != nil {
				return err
			}
			*spec.dest = append(*spec.dest, lines...)
		}
	}
	if *duration < 0 {
		return fmt.Errorf("duration must be zero (unlimited) or positive")
	}
	if *requests < 0 || *pages < 0 || *depth < 0 {
		return fmt.Errorf("--max-requests, --max-pages, and --depth must be zero (unlimited) or positive")
	}
	if *browserCrawl && (*requests < 40 || *pages < 1 || *duration <= 0) {
		return fmt.Errorf("--browser-crawl requires --max-requests >=40, --max-pages >=1 and a positive --duration")
	}
	for i, raw := range includes {
		u, parseErr := url.Parse(raw)
		if parseErr == nil && (u.Scheme == "http" || u.Scheme == "https") && u.RawQuery != "" {
			initialSeeds = append(initialSeeds, raw)
			u.RawQuery = ""
			u.Fragment = ""
			includes[i] = u.String()
		}
	}
	releaseLock, err := scanLock(paths.Root)
	if err != nil {
		return err
	}
	defer releaseLock()
	if err = db.RecoverInterrupted(ctx); err != nil {
		return err
	}
	var cancel context.CancelFunc
	if *duration > 0 {
		ctx, cancel = context.WithTimeout(ctx, *duration)
	} else {
		ctx, cancel = context.WithCancel(ctx)
	}
	defer cancel()
	visited := append([]string(nil), parent.Visited...)
	if *resumeSemgrep {
		if !semgrepResumeEligible(parent, cookies, headers, specs, workflows, postForms) {
			return fmt.Errorf("--resume-semgrep is limited to anonymous GET-only scans without headers, cookies, request files, forms, or workflows")
		}
		assets := semgrepResumeAssetURLs(parent.Endpoints)
		if len(assets) == 0 {
			return fmt.Errorf("parent result has no eligible queryless JavaScript assets to re-fetch")
		}
		for _, asset := range assets {
			initialSeeds = append(initialSeeds, asset)
		}
		visited = removeURLs(visited, assets)
	}
	runtimeSecrets := []string{}
	if *wpscanAPIKey != "" {
		runtimeSecrets = append(runtimeSecrets, *wpscanAPIKey)
	}
	var progress *scanProgress
	opts := scan.Options{RuntimeSecrets: runtimeSecrets, ResumeCursor: parent.CrawlCursor, ResumeIncomplete: resumeIncomplete, DiscoveryCache: *discoveryCache, ResumeFrom: *resumeID, ResumeTasks: parent.Frontier, Visited: visited, Checkpoint: func(r model.Result) error {
		if progress != nil {
			progress.SetCounts(r.Requests, r.Retries, 0, len(r.Endpoints), len(r.Findings), r.RequestsByTool)
		}
		saveCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return db.SaveCheckpoint(saveCtx, r)
	}, Workflows: workflows, PostForms: postForms, Requests: specs, WordlistsDir: paths.Wordlists, Include: includes, Exclude: excludes, Seeds: initialSeeds, Cookies: cookies, Robots: *robots, Sitemap: *sitemap, APICatalog: *apiCatalog, OASTCallback: *oastCallback, TLSCAFile: *tlsCA, TLSInsecure: *tlsInsecure, Headers: headers, Threads: *threads, Rate: *rate, MaxPages: *pages, MaxDepth: *depth, MaxRequests: *requests, AllowPrivate: *private, Progress: func(s string) {
		if progress != nil {
			progress.Page(s)
		} else {
			fmt.Fprintln(out, "[fetch]", s)
		}
	}}
	e, err := scan.New(opts)
	if err != nil {
		return err
	}
	for _, raw := range dalfoxTargets {
		u, parseErr := url.Parse(raw)
		if parseErr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Fragment != "" || !u.IsAbs() || u.RawQuery == "" {
			return fmt.Errorf("Dalfox target must be an absolute http(s) URL with query parameters and no userinfo/fragment")
		}
		if ok, reason := e.Policy().Allows(raw); !ok {
			return fmt.Errorf("Dalfox target outside scope: %s", reason)
		}
	}
	cleanIncludes, cleanExcludes := []string{}, []string{}
	for _, raw := range includes {
		cleanIncludes = append(cleanIncludes, e.Scrub(redact.URL(raw)))
	}
	for _, raw := range excludes {
		cleanExcludes = append(cleanExcludes, e.Scrub(redact.URL(raw)))
	}
	if err = db.CreateScan(ctx, e.ID(), map[string]any{"include": cleanIncludes, "exclude": cleanExcludes}); err != nil {
		return err
	}
	if err = db.SetStatus(ctx, e.ID(), "running"); err != nil {
		return err
	}
	progress = newScanProgress(db, e.ID(), out, time.Now(), *duration)
	progress.SetSampler(func() (int, int, map[string]int) { req, retries := e.HTTPStats(); return req, retries, e.ToolStats() })
	stopProgress := progress.StartHeartbeat(ctx)
	defer stopProgress()
	progress.SetStage("prepare", "Preparing managed tools and scan inputs")
	defer func() {
		cleanupCtx, cancelCleanup := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancelCleanup()
		_ = db.FailRunning(cleanupCtx, e.ID())
	}()
	if err = os.MkdirAll(filepath.Join(paths.Artifacts, e.ID()), 0700); err != nil {
		return fmt.Errorf("create scan artifact workspace: %w", err)
	}
	if *resumeID != "" {
		fmt.Fprintf(out, "Read-only continuation of %s with a new run budget; old findings remain in the parent result.\n", *resumeID)
	}
	requestCap := "unlimited"
	if *requests > 0 {
		requestCap = strconv.Itoa(*requests)
	}
	pageCap, depthCap, durationCap := "unlimited", "unlimited", "unlimited"
	if *pages > 0 {
		pageCap = strconv.Itoa(*pages)
	}
	if *depth > 0 {
		depthCap = strconv.Itoa(*depth)
	}
	if *duration > 0 {
		durationCap = duration.String()
	}
	fmt.Fprintf(out, "Scan %s | threads=%d rate=%d/s request-cap=%s duration=%s max-pages=%s depth=%s\n", e.ID(), *threads, *rate, requestCap, durationCap, pageCap, depthCap)
	issues := []model.Issue{}
	versions := map[string]string{}
	m := toolchain.Manager{Dir: paths.Tools}
	runSQLMap := len(sqlmapTargets) > 0 || *sqlmapAuto
	requiredTools := requiredScanTools(*builtinOnly, *resumeSemgrep, *skipKatana, *skipNuclei, *skipDalfox, runSQLMap, *wpScanEnabled, hasWildcardScope(e.Policy().Include))
	registry := map[string]toolchain.Tool{}
	for _, tool := range toolchain.Registry {
		registry[tool.Name] = tool
	}
	for _, name := range requiredTools {
		if ctx.Err() != nil {
			break
		}
		t := registry[name]
		progress.SetStage("toolchain", "Checking "+name)
		if !*noUpdate && !*builtinOnly {
			updateCtx, cancelUpdate := context.WithTimeout(ctx, 90*time.Second)
			_, updateErr := m.Install(updateCtx, t.Name)
			cancelUpdate()
			if updateErr != nil {
				message := e.Scrub(updateErr.Error())
				fmt.Fprintf(errOut, "[toolchain] %s: %s\n", t.Name, message)
				issues = append(issues, model.Issue{Stage: "toolchain", Reason: t.Name + ": " + message})
			}
		}
		if lock, _, snapshotErr := m.Snapshot(name); snapshotErr == nil {
			versions[name] = lock.Version + " sha256:" + lock.SHA256
			progress.SetStage("toolchain", "Ready "+name+" "+lock.Version)
		} else {
			message := fmt.Sprintf("required tool unavailable (%s); install it with `anubis tools install %s` or rerun without --no-update", name, name)
			issues = append(issues, model.Issue{Stage: "toolchain", Reason: e.Scrub(message + ": " + snapshotErr.Error())})
		}
	}
	if !*noUpdate && !*builtinOnly && !*skipNuclei {
		if _, _, snapshotErr := m.Snapshot("nuclei"); snapshotErr == nil {
			progress.SetStage("templates", "Updating Nuclei templates")
			updateCtx, cancelTemplates := context.WithTimeout(ctx, 3*time.Minute)
			_, templateErr := m.UpdateTemplates(updateCtx)
			cancelTemplates()
			if templateErr != nil {
				message := e.Scrub(templateErr.Error())
				fmt.Fprintln(errOut, message)
				issues = append(issues, model.Issue{Stage: "templates", Reason: message})
			}
		}
	}
	templateLock, templateDir := toolchain.TemplateLock{}, ""
	templateSnapshotErr := error(nil)
	if !*builtinOnly && !*skipNuclei {
		templateLock, templateDir, templateSnapshotErr = m.TemplateSnapshot()
		if templateSnapshotErr != nil {
			templateDir = ""
			message := e.Scrub("managed Nuclei HTTP template snapshot unavailable; run `anubis templates update` or rerun without --no-update: " + templateSnapshotErr.Error())
			fmt.Fprintln(errOut, "[templates] "+message)
			issues = append(issues, model.Issue{Stage: "templates", Reason: message})
		}
	}
	// Pin exact installed versions by immutable versioned paths. The managed
	// tool store is shared between data homes; scans record hashes rather than
	// creating another hard-linked executable path under every artifact.
	m, versions = m.PinSelected(requiredTools)
	if templateDir != "" {
		versions["nuclei-templates"] = "sha256:" + templateLock.SHA256
	}
	initialToolPlan := []string{}
	if !*builtinOnly {
		initialToolPlan = verifierToolPlan(*skipKatana, *skipNuclei, *skipDalfox, runSQLMap, *wpScanEnabled)
	}
	e.SetToolPlan(initialToolPlan)
	toolRuns := []model.ToolRun{}
	var gateway *scan.Gateway
	var network adapters.NetworkOptions
	seeds := []string{}
	for _, rule := range includes {
		if strings.HasPrefix(rule, "http://") || strings.HasPrefix(rule, "https://") {
			seeds = append(seeds, rule)
		} else {
			domain := strings.TrimPrefix(rule, "*.")
			seeds = append(seeds, "https://"+domain, "http://"+domain)
		}
	}
	for _, rule := range e.Policy().Include {
		if *builtinOnly {
			break
		}
		if !rule.Wildcard {
			continue
		}
		progress.SetStage("discovery", "Discovering wildcard scope with Subfinder")
		progress.StartTool("subfinder", "Discovering subdomains for "+rule.Host)
		discovery := adapters.NetworkOptions{Manager: m, Threads: *threads, Rate: *rate, Policy: e.Policy(), Scratch: filepath.Join(paths.Artifacts, e.ID()), Scrub: e.Scrub}
		found, discoveryErr := discovery.Subfinder(ctx, rule.Host)
		if discoveryErr == nil {
			e.DiscoveryCompleted(rule.Host)
		}
		e.AddSeeds(found)
		seeds = append(seeds, found...)
		if discoveryErr != nil {
			message := e.Scrub(discoveryErr.Error())
			fmt.Fprintln(errOut, message)
			issues = append(issues, model.Issue{Stage: "subfinder", Reason: message})
		}
		progress.FinishTool("subfinder", fmt.Sprintf("discovered %d in-scope seeds for %s", len(found), rule.Host))
	}
	if *browserCrawl && ctx.Err() == nil {
		binary := *browserBinary
		var findErr error
		if binary == "" {
			binary, findErr = browsercrawl.FindBinary()
		}
		if findErr != nil {
			issues = append(issues, model.Issue{Stage: "browser", Reason: e.Scrub(findErr.Error())})
		} else {
			browserGateway, gatewayErr := e.StartToolGateway(ctx, paths.Artifacts, "browser")
			if gatewayErr != nil {
				issues = append(issues, model.Issue{Stage: "browser", Reason: "browser gateway unavailable: " + e.Scrub(gatewayErr.Error())})
			} else {
				e.SetToolPhase("browser")
				progress.SetStage("discovery", "Running bounded browser DOM crawl")
				progress.StartTool("browser", "Discovering rendered links through the scoped gateway")
				started := time.Now()
				before := e.ToolStats()["browser"]
				browserCtx, finishBrowser := browserGateway.ToolContext(ctx)
				browserResult, browserErr := browsercrawl.Crawl(browserCtx, browsercrawl.Options{Binary: binary, Proxy: browserGateway.URL, Scratch: filepath.Join(paths.Artifacts, e.ID()), Seeds: seeds, Allow: e.AllowBrowserURL, MaxPages: min(*pages, 10), MaxDepth: min(max(*depth, 1), 5)})
				finishBrowser()
				gatewayIssues := browserGateway.Issues()
				browserGateway.Close()
				versions["browser"] = browserResult.Version
				toolRuns = append(toolRuns, makeToolRun("browser", runStatus(browserErr, ctx, gatewayIssues...), versions, "", e.ToolStats()["browser"]-before, e.ToolRequestLimits()["browser"], 0, time.Since(started)))
				e.AddSeeds(browserResult.URLs)
				if browserErr != nil {
					issues = append(issues, model.Issue{Stage: "browser", Reason: e.Scrub(browserErr.Error())})
				}
				issues = append(issues, gatewayIssues...)
				progress.FinishTool("browser", fmt.Sprintf("visited %d page(s), discovered %d scoped URL(s)", browserResult.Visited, len(browserResult.URLs)))
			}
		}
	}
	if !*builtinOnly && ctx.Err() == nil {
		// This shared gateway is the Katana crawl boundary. Name it so the
		// gateway can distinguish Katana's built-in proxy capability probe from
		// target-derived traffic while retaining the same scope/request policy.
		gateway, err = e.StartToolGateway(ctx, paths.Artifacts, "katana")
		if err != nil {
			message := "external HTTP gateway unavailable: " + e.Scrub(err.Error())
			fmt.Fprintln(errOut, message)
			issues = append(issues, model.Issue{Stage: "gateway", Reason: message})
		} else {
			defer gateway.Close()
			progress.SetStage("crawl", "Starting Katana and authenticated endpoint crawling")
			network = adapters.NetworkOptions{Manager: m, Proxy: gateway.URL, CAFile: gateway.CAFile, Scratch: filepath.Join(paths.Artifacts, e.ID()), Threads: *threads, Rate: *rate, Depth: *depth, Policy: e.Policy(), TemplateDir: templateDir, Scrub: e.Scrub}
			if _, _, err = m.Snapshot("katana"); err == nil && !*skipKatana {
				e.SetToolPhase("katana")
				progress.StartTool("katana", fmt.Sprintf("Crawling %d seed(s)", len(seeds)))
				started := time.Now()
				before := e.ToolStats()["katana"]
				toolCtx, finishTool := gateway.ToolContext(ctx)
				discovered, crawlErr := network.Katana(toolCtx, seeds)
				finishTool()
				toolRuns = append(toolRuns, makeToolRun("katana", runStatus(crawlErr, ctx, gateway.Issues()...), versions, "", e.ToolStats()["katana"]-before, e.ToolRequestLimits()["katana"], 0, time.Since(started)))
				e.AddSeeds(discovered)
				if crawlErr != nil {
					message := e.Scrub(crawlErr.Error())
					fmt.Fprintln(errOut, message)
					issues = append(issues, model.Issue{Stage: "katana", Reason: message})
				}
				progress.FinishTool("katana", fmt.Sprintf("finished; discovered %d URL(s)", len(discovered)))
			} else if !*skipKatana {
				issues = append(issues, model.Issue{Stage: "katana", Reason: "managed Katana unavailable"})
			}
		}
	}
	wpScanTargets := []string{}
	if *wpScanEnabled {
		wpScanTargets = selectWPScanTargets(includes, nil, e.Policy())
		if len(wpScanTargets) == 0 {
			issues = append(issues, model.Issue{Stage: "wpscan", Reason: "no exact in-scope host target available; WPScan skips wildcard-only scope"})
		}
	}
	parallelPlan := []string{}
	if !*builtinOnly {
		if !*skipNuclei {
			parallelPlan = append(parallelPlan, "nuclei")
		}
		if !*skipDalfox {
			parallelPlan = append(parallelPlan, "dalfox")
		}
		if len(wpScanTargets) > 0 {
			parallelPlan = append(parallelPlan, "wpscan")
		}
		if runSQLMap {
			parallelPlan = append(parallelPlan, "sqlmap")
		}
	}
	e.SetConcurrentToolPlan(parallelPlan)
	var wpScanDone chan wpScanCompletion
	if gateway != nil && len(wpScanTargets) > 0 && ctx.Err() == nil {
		progress.SetStage("discovery", "Running WordPress scan alongside crawl")
		wpGateway, startErr := e.StartToolGateway(ctx, paths.Artifacts, "wpscan")
		wpScanDone = make(chan wpScanCompletion, 1)
		if startErr != nil {
			wpScanDone <- wpScanCompletion{err: startErr, allowance: e.ToolRequestLimits()["wpscan"]}
		} else {
			progress.StartTool("wpscan", fmt.Sprintf("Scanning %d WordPress target(s)", len(wpScanTargets)))
			wpNetwork := network
			wpNetwork.Proxy, wpNetwork.CAFile = wpGateway.URL, wpGateway.CAFile
			before := e.ToolStats()["wpscan"]
			allowance := e.ToolRequestLimits()["wpscan"]
			go func() {
				started := time.Now()
				defer wpGateway.Close()
				toolCtx, finishTool := wpGateway.ToolContext(ctx)
				defer finishTool()
				findings := []model.Finding{}
				var runErr error
				for _, target := range wpScanTargets {
					current, _, _, scanErr := wpNetwork.WPScan(toolCtx, target, *wpscanAPIKey)
					findings = append(findings, current...)
					if scanErr != nil {
						runErr = scanErr
						break
					}
				}
				toolIssues := wpGateway.Issues()
				progress.FinishTool("wpscan", fmt.Sprintf("finished with %d finding(s)", len(findings)))
				wpScanDone <- wpScanCompletion{findings: findings, issues: toolIssues, err: runErr, before: before, allowance: allowance, duration: time.Since(started)}
			}()
		}
	}
	progress.SetStage("crawl", "Running crawl, endpoint checks, forms and built-in verification")
	result := e.Run(ctx)
	progress.SetStage("verification", "Crawl checkpoint complete; preparing deterministic verifiers")
	if *sqlmapAuto && ctx.Err() == nil {
		if target, parameter, ok := selectSQLMapTarget(result.Endpoints, e.Policy()); ok {
			sqlmapTargets = append(sqlmapTargets, target)
			*sqlmapParam = parameter
			fmt.Fprintf(out, "[sqlmap] selected one in-scope GET candidate: %s (parameter %s)\n", e.Scrub(redact.URL(target)), parameter)
		} else {
			fmt.Fprintln(out, "[sqlmap] skipped: crawl found no eligible in-scope GET query parameter")
			issues = append(issues, model.Issue{Stage: "sqlmap", Reason: "automatic selection found no eligible in-scope GET query parameter"})
		}
	}
	if wpScanDone != nil {
		wp := <-wpScanDone
		toolRuns = append(toolRuns, makeToolRun("wpscan", runStatus(wp.err, ctx, wp.issues...), versions, "", e.ToolStats()["wpscan"]-wp.before, wp.allowance, len(wp.findings), wp.duration))
		result.Findings = append(result.Findings, wp.findings...)
		issues = append(issues, wp.issues...)
		if wp.err != nil {
			message := e.Scrub(toolFailureMessage("wpscan", wp.err, wp.issues, e.ToolStats()["wpscan"], result.RequestLimit))
			fmt.Fprintln(errOut, message)
			issues = append(issues, model.Issue{Stage: "wpscan", Reason: message})
		}
	}
	if gateway != nil && ctx.Err() == nil {
		targets := []string{}
		seenTargets := map[string]bool{}
		for _, ep := range result.Endpoints {
			if ep.StatusCode >= 200 && ep.StatusCode < 400 && !seenTargets[ep.URL] {
				targets = append(targets, ep.URL)
				seenTargets[ep.URL] = true
			}
		}
		dalfoxCandidates := []adapters.DalfoxTarget{}
		seenDalfox := map[string]bool{}
		dalfoxKey := func(target adapters.DalfoxTarget) string {
			return target.URL + "|" + strings.Join(target.Parameters, ",")
		}
		if !*skipDalfox {
			for _, target := range dalfoxTargets {
				selected := adapters.DalfoxTarget{URL: target}
				dalfoxCandidates = append(dalfoxCandidates, selected)
				seenDalfox[dalfoxKey(selected)] = true
			}
			for _, target := range e.DalfoxCandidates() {
				selected := adapters.DalfoxTarget{URL: target.URL, Parameters: []string{target.Parameter}}
				if !seenDalfox[dalfoxKey(selected)] {
					dalfoxCandidates = append(dalfoxCandidates, selected)
					seenDalfox[dalfoxKey(selected)] = true
				}
			}
			for _, candidate := range result.Findings {
				selected := adapters.DalfoxTarget{URL: candidate.URL}
				if candidate.Status == "potential" && strings.Contains(candidate.Title, "reflection") && !seenDalfox[dalfoxKey(selected)] {
					dalfoxCandidates = append(dalfoxCandidates, selected)
					seenDalfox[dalfoxKey(selected)] = true
				}
			}
		}
		if len(dalfoxCandidates) > 10 {
			dalfoxCandidates = dalfoxCandidates[:10]
			issues = append(issues, model.Issue{Stage: "coverage", Reason: "Dalfox candidates limited to 10"})
		}
		toolPlan := postCrawlToolPlan(len(targets), len(dalfoxCandidates), len(sqlmapTargets) > 0, *skipNuclei)
		if len(toolPlan) > 0 {
			progress.SetStage("verification", fmt.Sprintf("Running deterministic verifiers against %d discovered URL(s)", len(targets)))
		}
		if templateDir == "" && !*skipNuclei {
			filtered := toolPlan[:0]
			for _, tool := range toolPlan {
				if tool != "nuclei" {
					filtered = append(filtered, tool)
				}
			}
			toolPlan = filtered
			toolRuns = append(toolRuns, makeToolRun("nuclei", "skipped", versions, "", 0, 0, 0, 0))
		}
		type concurrentToolResult struct {
			name, status, templateHash string
			findings                   []model.Finding
			issues                     []model.Issue
			err                        error
			before, allowance          int
			duration                   time.Duration
		}
		results := make(chan concurrentToolResult, len(toolPlan))
		dalfoxBindings := map[string]scan.DalfoxCandidate{}
		for _, candidate := range e.DalfoxCandidates() {
			dalfoxBindings[candidate.URL] = candidate
		}
		for _, tool := range toolPlan {
			tool := tool
			go func() {
				started := time.Now()
				before := e.ToolStats()[tool]
				progress.StartTool(tool, fmt.Sprintf("Running against %d eligible target(s)", len(targets)))
				childGateway, gatewayErr := e.StartToolGateway(ctx, paths.Artifacts, tool)
				if gatewayErr != nil {
					progress.FinishTool(tool, "could not start: "+e.Scrub(gatewayErr.Error()))
					results <- concurrentToolResult{name: tool, err: gatewayErr, before: before, allowance: e.ToolRequestLimits()[tool], duration: time.Since(started)}
					return
				}
				defer childGateway.Close()
				toolNetwork := network
				toolNetwork.Proxy, toolNetwork.CAFile = childGateway.URL, childGateway.CAFile
				var runErr error
				var findings []model.Finding
				for _, candidate := range dalfoxCandidates {
					binding, exists := dalfoxBindings[candidate.URL]
					if exists && binding.TokenSourceURL != "" {
						if bindErr := childGateway.RegisterTokenBinding(candidate.URL, binding.TokenSourceURL, binding.TokenField, binding.Parameter); bindErr != nil {
							runErr = bindErr
							break
						}
					}
				}
				if runErr == nil {
					toolCtx, finishTool := childGateway.ToolContext(ctx)
					switch tool {
					case "nuclei":
						findings, runErr = toolNetwork.Nuclei(toolCtx, targets, nucleiTemplateIDs)
					case "dalfox":
						findings, runErr = toolNetwork.DalfoxSelected(toolCtx, dalfoxCandidates)
					case "sqlmap":
						for _, target := range sqlmapTargets {
							var current []model.Finding
							current, runErr = toolNetwork.SQLMap(toolCtx, target, *sqlmapParam)
							findings = append(findings, current...)
							if runErr != nil {
								break
							}
						}
					}
					finishTool()
				}
				issuesForTool := childGateway.Issues()
				toolMessage := fmt.Sprintf("finished with %d finding(s)", len(findings))
				if runErr != nil {
					toolMessage = "finished with error: " + e.Scrub(runErr.Error())
				}
				progress.FinishTool(tool, toolMessage)
				templateHash := ""
				if tool == "nuclei" {
					templateHash = templateLock.SHA256
				}
				results <- concurrentToolResult{name: tool, findings: findings, err: runErr, issues: issuesForTool, before: before, allowance: e.ToolRequestLimits()[tool], templateHash: templateHash, status: runStatus(runErr, ctx, issuesForTool...), duration: time.Since(started)}
			}()
		}
		completed := map[string]concurrentToolResult{}
		for range toolPlan {
			r := <-results
			completed[r.name] = r
		}
		for _, tool := range toolPlan {
			r := completed[tool]
			toolRuns = append(toolRuns, makeToolRun(tool, r.status, versions, r.templateHash, e.ToolStats()[tool]-r.before, r.allowance, len(r.findings), r.duration))
			result.Findings = append(result.Findings, r.findings...)
			issues = append(issues, r.issues...)
			if r.err != nil {
				message := e.Scrub(toolFailureMessage(tool, r.err, r.issues, e.ToolStats()[tool], result.RequestLimit))
				fmt.Fprintln(errOut, message)
				issues = append(issues, model.Issue{Stage: tool, Reason: message})
			}
		}
		result.Issues = append(result.Issues, gateway.Issues()...)
	}
	result.ToolRuns = append(result.ToolRuns, toolRuns...)
	var staticFindings []model.Finding
	var staticErr error
	if !*builtinOnly || *resumeSemgrep {
		progress.SetStage("sast", fmt.Sprintf("Analyzing %d JavaScript asset(s) with Semgrep", len(e.JavaScript)))
		fingerprint, inputCount, fingerprintErr := semgrepStageFingerprint(m, e, e.JavaScript, *private)
		var reused bool
		if *resumeSemgrep && fingerprintErr == nil {
			resumeInputs, complete := semgrepInputsForParent(e.JavaScript, parent.Endpoints)
			resumeFingerprint := ""
			var resumeFingerprintErr error
			if complete {
				resumeFingerprint, _, resumeFingerprintErr = semgrepStageFingerprint(m, e, resumeInputs, *private)
			} else {
				resumeFingerprintErr = fmt.Errorf("one or more parent JavaScript assets were not refetched")
			}
			for _, artifact := range parent.ToolStages {
				if artifact.Name != "semgrep" {
					continue
				}
				parentFindings := semgrepFindings(parent.Findings)
				if resumeFingerprintErr != nil {
					fmt.Fprintf(out, "[resume] Semgrep cache miss: %s\n", resumeFingerprintErr)
					break
				}
				if err := stagecache.ValidateReuse(artifact, resumeFingerprint, parentFindings); err != nil {
					fmt.Fprintf(out, "[resume] Semgrep cache miss: %s\n", err)
					break
				}
				inScope := true
				for _, finding := range parentFindings {
					if ok, _ := e.Policy().Allows(finding.URL); !ok {
						inScope = false
						break
					}
				}
				if !inScope {
					fmt.Fprintln(out, "[resume] Semgrep cache miss: a cached finding is outside current scope")
					break
				}
				extraInputs := semgrepNewInputs(e.JavaScript, resumeInputs)
				var extraFindings []model.Finding
				if len(extraInputs) > 0 {
					extraFindings, staticErr = adapters.Semgrep(ctx, m, extraInputs, filepath.Join(paths.Artifacts, e.ID()), e.Scrub)
				}
				staticFindings = append(parentFindings, extraFindings...)
				childArtifact := model.ToolStageArtifact{SchemaVersion: stagecache.SchemaVersion, Name: "semgrep", Status: "completed", Fingerprint: fingerprint, InputCount: inputCount, ReusedFrom: parent.ID}
				if staticErr != nil || ctx.Err() != nil || fingerprintErr != nil {
					childArtifact.Status = "partial"
					childArtifact.Reason = "new JavaScript assets were not fully analyzed"
				} else {
					childArtifact.OutputSHA256, staticErr = stagecache.OutputDigest(staticFindings)
					childArtifact.Reusable = staticErr == nil && fingerprintErr == nil
				}
				result.ToolStages = append(result.ToolStages, childArtifact)
				fmt.Fprintf(out, "[resume] Reused %d Semgrep findings from %s; analyzed %d additional JS assets. Semgrep issued 0 HTTP requests; asset refetches count in crawl.\n", len(parentFindings), parent.ID, len(extraInputs))
				reused = true
				break
			}
		}
		if !reused {
			progress.StartTool("semgrep", fmt.Sprintf("Analyzing %d JavaScript asset(s)", len(e.JavaScript)))
			staticFindings, staticErr = adapters.Semgrep(ctx, m, e.JavaScript, filepath.Join(paths.Artifacts, e.ID()), e.Scrub)
			progress.FinishTool("semgrep", fmt.Sprintf("finished with %d finding(s)", len(staticFindings)))
			artifact := model.ToolStageArtifact{SchemaVersion: stagecache.SchemaVersion, Name: "semgrep", Status: semgrepStageStatus(staticErr, ctx.Err() != nil), InputCount: inputCount}
			if fingerprintErr == nil {
				artifact.Fingerprint = fingerprint
			}
			if staticErr == nil && ctx.Err() == nil && fingerprintErr == nil {
				artifact.OutputSHA256, staticErr = stagecache.OutputDigest(staticFindings)
				artifact.Reusable = staticErr == nil
			} else {
				artifact.Reason = "stage incomplete or inputs are not eligible for anonymous reuse"
				if fingerprintErr != nil {
					artifact.Reason = fingerprintErr.Error()
				}
			}
			result.ToolStages = append(result.ToolStages, artifact)
		}
	}
	result.Findings = append(result.Findings, staticFindings...)
	if staticErr != nil {
		message := e.Scrub(staticErr.Error())
		fmt.Fprintln(errOut, message)
		result.Issues = append(result.Issues, model.Issue{Stage: "semgrep", Reason: message})
	}
	if !*builtinOnly {
		if len(e.JavaScript) == 0 {
			reason := "no eligible JavaScript inputs were discovered; DOM sink analysis did not run"
			result.ToolStages = append(result.ToolStages, model.ToolStageArtifact{SchemaVersion: stagecache.SchemaVersion, Name: "dom-sast", Status: "skipped", Reason: reason})
			result.Issues = append(result.Issues, model.Issue{Stage: "dom-sast", Reason: reason})
		} else {
			domFingerprint, domInputCount, domFingerprintErr := domSASTStageFingerprint(m, e, e.JavaScript, *private)
			progress.StartTool("dom-sast", fmt.Sprintf("Analyzing %d JavaScript asset(s)", len(e.JavaScript)))
			domStarted := time.Now()
			domFindings, domErr := adapters.DOMSAST(ctx, m, e.JavaScript, filepath.Join(paths.Artifacts, e.ID()), e.Scrub)
			progress.FinishTool("dom-sast", fmt.Sprintf("finished with %d finding(s)", len(domFindings)))
			domStatus := semgrepStageStatus(domErr, ctx.Err() != nil)
			domStage := model.ToolStageArtifact{SchemaVersion: stagecache.SchemaVersion, Name: "dom-sast", Status: domStatus, InputCount: domInputCount}
			if domFingerprintErr == nil {
				domStage.Fingerprint = domFingerprint
			}
			if domErr == nil && domFingerprintErr == nil {
				domStage.OutputSHA256, domFingerprintErr = stagecache.OutputDigest(domFindings)
				domStage.Reusable = false // No resume path exists for this stage yet.
			}
			if domErr != nil {
				domStage.Reason = e.Scrub(domErr.Error())
			} else if domFingerprintErr != nil {
				domStage.Reason = e.Scrub(domFingerprintErr.Error())
			}
			result.ToolStages = append(result.ToolStages, domStage)
			domRun := makeToolRun("dom-sast", runStatus(domErr, ctx), versions, "", 0, 0, len(domFindings), time.Since(domStarted))
			result.ToolRuns = append(result.ToolRuns, domRun)
			result.Findings = append(result.Findings, domFindings...)
			if domErr != nil {
				message := e.Scrub(domErr.Error())
				fmt.Fprintln(errOut, message)
				result.Issues = append(result.Issues, model.Issue{Stage: "dom-sast", Reason: message})
			}
		}
	}
	// OAST: collection is a separate step from the verdict. Tokens were injected by
	// explicit request-file probes; correlating them happens here, after all
	// requests, and only produces potential leads.
	if tokens := e.OASTTokens(); len(tokens) > 0 {
		progress.SetStage("oast", "Correlating out-of-band callback evidence")
		registryPath := filepath.Join(paths.Artifacts, e.ID(), "oast-registry.json")
		if saveErr := oast.SaveRegistry(registryPath, e.OASTRegistry()); saveErr != nil {
			message := e.Scrub(saveErr.Error())
			fmt.Fprintln(errOut, "OAST registry could not be saved: "+message)
			issues = append(issues, model.Issue{Stage: "oast", Reason: "callback registry could not be persisted: " + message})
		}
		summary := &model.OASTSummary{Callback: e.OASTRegistry().Callback, Tokens: len(tokens), Note: oast.CorrelationNote}
		if *oastHits == "" {
			summary.Status = "not_collected"
			summary.Reason = "no collector hit summary was supplied; out-of-band reception is unknown"
			issues = append(issues, model.Issue{Stage: "oast", Reason: "callback tokens were injected but no --oast-hits collector summary was supplied; callback reception remains unknown"})
			fmt.Fprintf(out, "OAST: %d token(s) injected; private registry: %s. Supply --oast-hits to evaluate callbacks.\n", len(tokens), registryPath)
		} else {
			hits, hitsErr := oast.WaitForHits(ctx, *oastHits, e.OASTRegistry(), *oastWait)
			if hitsErr != nil {
				summary.Status = "unavailable"
				summary.Reason = "collector hit summary could not be read: " + hitsErr.Error()
				issues = append(issues, model.Issue{Stage: "oast", Reason: e.Scrub(summary.Reason)})
				fmt.Fprintf(errOut, "OAST callbacks were not evaluated: %s\n", e.Scrub(hitsErr.Error()))
			} else {
				findings, correlated := e.CorrelateOAST(hits, time.Now().UTC())
				result.Findings = append(result.Findings, findings...)
				summary = &correlated
				if len(findings) == 0 {
					fmt.Fprintf(out, "OAST: %d token(s), %d collected hit(s), no correlated callback. Silence is not proof the target performed no out-of-band request.\n", len(tokens), len(hits.Hits))
				} else {
					fmt.Fprintf(out, "OAST: %d correlated callback(s) recorded as potential leads; impact is not established.\n", len(findings))
				}
			}
		}
		result.OAST = summary
	} else if *oastCallback != "" || *oastHits != "" {
		result.OAST = &model.OASTSummary{Callback: *oastCallback, Status: "not_injected", Reason: "no oast_probe entry ran; callbacks were not evaluated", Note: oast.CorrelationNote}
		issues = append(issues, model.Issue{Stage: "oast", Reason: "OAST callback flags were supplied but no request-file entry carried oast_probe; nothing was injected or correlated"})
	}
	result.Issues = append(result.Issues, issues...)
	for name, version := range versions {
		result.Toolchain[name] = version
	}
	result.Issues = append(result.Issues, model.Issue{Stage: "coverage", Reason: "browser-based XSS verification has not run; XSS remains a candidate pending runtime verification"})
	result.Requests, result.Retries = e.HTTPStats()
	result.RequestsByStage = e.StageStats()
	result.RequestsByTool = e.ToolStats()
	result.DiscoveryCacheHits = e.CacheHits()
	result.Duration = time.Since(result.Started)
	if result.Status == "completed" {
		result.Status = "partial"
	}
	if ctx.Err() != nil {
		result.Status = "cancelled"
	}
	e.SanitizeResult(&result)
	for i := range result.ToolStages {
		stage := &result.ToolStages[i]
		if stage.Name == "semgrep" && stage.Status == "completed" && stage.Reusable && stage.ReusedFrom == "" {
			stageFindings := semgrepFindings(result.Findings)
			if digest, digestErr := stagecache.OutputDigest(stageFindings); digestErr == nil {
				stage.OutputSHA256 = digest
			} else {
				stage.Reusable = false
				stage.Reason = "could not digest sanitized Semgrep output"
			}
		}
	}
	if err := persistResult(db, paths, result, out); err != nil {
		return err
	}
	progress.SetCounts(result.Requests, result.Retries, 0, len(result.Endpoints), len(result.Findings), result.RequestsByTool)
	progress.SetStage("complete", fmt.Sprintf("Scan %s; %d finding(s), %d endpoint(s)", result.Status, len(result.Findings), len(result.Endpoints)))
	return failOnThreshold(*failOn, result)
}

// failOnThreshold turns a completed assessment into a pipeline gate. Results are
// always persisted and printed first so a non-zero exit never hides evidence.
// Observations (missing headers, informational echoes) never trip the gate.
func failOnThreshold(mode string, result model.Result) error {
	switch mode {
	case "any":
		for _, finding := range result.Findings {
			if finding.Status == "potential" || finding.Status == "verified" {
				return fmt.Errorf("scan %s recorded %d potential/verified finding(s) (--fail-on any)", result.ID, countAtLeastPotential(result.Findings))
			}
		}
	case "verified":
		verified := 0
		for _, finding := range result.Findings {
			if finding.Status == "verified" {
				verified++
			}
		}
		if verified > 0 {
			return fmt.Errorf("scan %s recorded %d verified finding(s) (--fail-on verified)", result.ID, verified)
		}
	}
	return nil
}

func countAtLeastPotential(findings []model.Finding) int {
	count := 0
	for _, finding := range findings {
		if finding.Status == "potential" || finding.Status == "verified" {
			count++
		}
	}
	return count
}

func semgrepStageStatus(stageErr error, cancelled bool) string {
	if cancelled {
		return "cancelled"
	}
	if stageErr == nil {
		return "completed"
	}
	if adapters.IsCoverageIncomplete(stageErr) {
		return "partial"
	}
	return "failed"
}

func verifierToolPlan(skipKatana, skipNuclei, skipDalfox, runSQLMap, runWPScan bool) []string {
	plan := []string{}
	if !skipKatana {
		plan = append(plan, "katana")
	}
	if !skipNuclei {
		plan = append(plan, "nuclei")
	}
	if runWPScan {
		plan = append(plan, "wpscan")
	}
	if !skipDalfox {
		plan = append(plan, "dalfox")
	}
	if runSQLMap {
		plan = append(plan, "sqlmap")
	}
	return plan
}

func requiredScanTools(builtinOnly, resumeSemgrep, skipKatana, skipNuclei, skipDalfox, runSQLMap, runWPScan, wildcard bool) []string {
	if builtinOnly {
		if resumeSemgrep {
			return []string{"semgrep"}
		}
		return []string{}
	}
	required := []string{"semgrep", "dom-sast"}
	if wildcard {
		required = append(required, "subfinder")
	}
	if !skipKatana {
		required = append(required, "katana")
	}
	if !skipNuclei {
		required = append(required, "nuclei")
	}
	if runWPScan {
		required = append(required, "wpscan")
	}
	if !skipDalfox {
		required = append(required, "dalfox")
	}
	if runSQLMap {
		required = append(required, "sqlmap")
	}
	return required
}

func domSASTStageFingerprint(manager toolchain.Manager, engine *scan.Engine, js map[string][]byte, allowPrivate bool) (string, int, error) {
	lock, _, err := manager.Snapshot("dom-sast")
	if err != nil {
		return "", 0, err
	}
	policy := engine.Policy()
	inputs := make([]stagecache.Input, 0, len(js))
	for raw, body := range js {
		inputURL := raw
		identity := ""
		if sourceIdentity, ok := adapters.SemgrepSourceMapInputIdentity(raw); ok {
			parsed, parseErr := url.Parse(raw)
			if parseErr != nil {
				return "", 0, fmt.Errorf("invalid source-map input identity")
			}
			parsed.Fragment = ""
			inputURL = parsed.String()
			identity = sourceIdentity
		}
		inputs = append(inputs, stagecache.Input{URL: inputURL, Identity: identity, Body: body})
	}
	rulesHash := sha256.Sum256([]byte(strings.Join(adapters.DOMSASTFingerprintOptions(), "\n")))
	return stagecache.Fingerprint(stagecache.FingerprintInput{
		Stage: "dom-sast", Adapter: adapters.DOMSASTAdapterVersion(), Tool: "dom-sast",
		ToolVersion: lock.Version, ToolSHA256: lock.SHA256, RulesSHA256: hex.EncodeToString(rulesHash[:]),
		Include: policy.Include, Exclude: policy.Exclude, AllowPrivate: allowPrivate,
		Methods: []string{"GET"}, Options: adapters.DOMSASTFingerprintOptions(), Inputs: inputs,
	})
}

func hasWildcardScope(rules []scope.Rule) bool {
	for _, rule := range rules {
		if rule.Wildcard {
			return true
		}
	}
	return false
}

func runStatus(err error, ctx context.Context, gatewayIssues ...model.Issue) string {
	if err == nil {
		return "completed"
	}
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "cancelled"
	}
	for _, issue := range gatewayIssues {
		if strings.Contains(strings.ToLower(issue.Reason), "request budget reserved") {
			return "cancelled"
		}
	}
	return "failed"
}

func makeToolRun(name, status string, versions map[string]string, templateSHA string, requests, allowance, findings int, duration time.Duration) model.ToolRun {
	version, binarySHA := "", ""
	if value := versions[name]; value != "" {
		version, binarySHA, _ = strings.Cut(value, " sha256:")
	}
	return model.ToolRun{Name: name, Status: status, Version: version, BinarySHA256: binarySHA,
		TemplateSHA256: templateSHA, Requests: requests, Allowance: allowance, Findings: findings, Duration: duration}
}

func postCrawlToolPlan(targets, dalfoxCandidates int, runSQLMap, skipNuclei bool) []string {
	plan := []string{}
	if targets > 0 && !skipNuclei {
		plan = append(plan, "nuclei")
	}
	if dalfoxCandidates > 0 {
		plan = append(plan, "dalfox")
	}
	if runSQLMap {
		plan = append(plan, "sqlmap")
	}
	return plan
}

func selectSQLMapTarget(endpoints []model.Endpoint, policy scope.Policy) (string, string, bool) {
	ordered := append([]model.Endpoint(nil), endpoints...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].URL != ordered[j].URL {
			return ordered[i].URL < ordered[j].URL
		}
		return ordered[i].Method < ordered[j].Method
	})
	sensitive := regexp.MustCompile(`(?i)(pass(word|wd)?|token|secret|session|cookie|csrf|auth|api.?key|credential)`)
	for _, endpoint := range ordered {
		if endpoint.Method != "" && endpoint.Method != http.MethodGet {
			continue
		}
		u, err := url.Parse(endpoint.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Fragment != "" || u.RawQuery == "" {
			continue
		}
		if allowed, _ := policy.Allows(endpoint.URL); !allowed {
			continue
		}
		values, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			continue
		}
		keys := make([]string, 0, len(values))
		for key := range values {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if !sqlmapParameterPattern.MatchString(key) || sensitive.MatchString(key) || len(values[key]) != 1 {
				continue
			}
			return endpoint.URL, key, true
		}
	}
	return "", "", false
}

func toolFailureMessage(name string, err error, gatewayIssues []model.Issue, requests, requestLimit int) string {
	if err == nil {
		return ""
	}
	raw := err.Error()
	if strings.Contains(strings.ToLower(raw), "cancel") {
		for _, issue := range gatewayIssues {
			if strings.Contains(issue.Reason, "request budget reserved") {
				if requestLimit > 0 {
					return fmt.Sprintf("%s stopped after %d proxied requests (--max-requests: %d, with verifier requests reserved): %s", name, requests, requestLimit, issue.Reason)
				}
				return fmt.Sprintf("%s stopped after %d proxied requests (shared scan request budget): %s", name, requests, issue.Reason)
			}
		}
	}
	return raw
}

func persistResult(db *store.Store, paths config.Paths, r model.Result, out io.Writer) error {
	// Persist useful partial results even when the scan context was cancelled.
	for i := range r.Endpoints {
		if r.Endpoints[i].Method == "" {
			r.Endpoints[i].Method = "GET"
		}
	}
	model.IndexEvidence(&r)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.SaveResult(ctx, r); err != nil {
		return err
	}
	dir := filepath.Join(paths.Artifacts, r.ID)
	if err := report.Export(dir, r); err != nil {
		return fmt.Errorf("result stored but report export failed: %w", err)
	}
	report.Summary(out, r)
	fmt.Fprintf(out, "Reports: %s\nRead locally: anubis serve (http://127.0.0.1:6969)\n", dir)
	return nil
}

func semgrepResumeEligible(parent model.Result, cookies *scan.SessionCookies, headers http.Header, requests []scan.RequestSpec, workflows []scan.WorkflowSpec, postForms []string) bool {
	if cookies != nil || len(headers) != 0 || len(requests) != 0 || len(workflows) != 0 || len(postForms) != 0 || len(parent.RequestHeaders) != 0 || len(parent.HeaderOrigins) != 0 || len(parent.Workflow) != 0 {
		return false
	}
	for _, endpoint := range parent.Endpoints {
		if endpoint.Method != "" && !strings.EqualFold(endpoint.Method, "GET") {
			return false
		}
		if endpoint.Source == "request-file" || endpoint.Source == "workflow" || strings.HasPrefix(endpoint.Source, "wordlist:") {
			return false
		}
	}
	return true
}

func semgrepResumeAssetURLs(endpoints []model.Endpoint) []string {
	seen := map[string]bool{}
	assets := []string{}
	for _, endpoint := range endpoints {
		contentType := strings.ToLower(endpoint.ContentType)
		method := strings.ToUpper(endpoint.Method)
		if method != "" && method != "GET" || endpoint.StatusCode < 200 || endpoint.StatusCode >= 300 || !(strings.Contains(contentType, "javascript") || strings.Contains(contentType, "ecmascript")) {
			continue
		}
		u, err := url.Parse(endpoint.URL)
		if err != nil || !u.IsAbs() || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || seen[u.String()] {
			continue
		}
		seen[u.String()] = true
		assets = append(assets, u.String())
	}
	return assets
}

func semgrepInputsForParent(current map[string][]byte, endpoints []model.Endpoint) (map[string][]byte, bool) {
	expected := map[string]bool{}
	for _, endpoint := range endpoints {
		contentType := strings.ToLower(endpoint.ContentType)
		if endpoint.StatusCode < 200 || endpoint.StatusCode >= 300 || !(strings.Contains(contentType, "javascript") || strings.Contains(contentType, "ecmascript")) {
			continue
		}
		u, err := url.Parse(endpoint.URL)
		if err != nil || !u.IsAbs() || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			continue
		}
		expected[u.String()] = true
	}
	if len(expected) == 0 {
		return nil, false
	}
	selected := map[string][]byte{}
	for raw, body := range current {
		u, err := url.Parse(raw)
		if err == nil && expected[u.String()] {
			selected[raw] = body
		}
	}
	return selected, len(selected) == len(expected)
}

func semgrepNewInputs(current, reused map[string][]byte) map[string][]byte {
	known := map[string]bool{}
	for raw := range reused {
		if u, err := url.Parse(raw); err == nil {
			known[u.String()] = true
		}
	}
	extra := map[string][]byte{}
	for raw, body := range current {
		u, err := url.Parse(raw)
		if err == nil && !known[u.String()] {
			extra[raw] = body
		}
	}
	return extra
}

func removeURLs(values, removed []string) []string {
	blocked := map[string]bool{}
	for _, value := range removed {
		blocked[value] = true
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if !blocked[value] {
			out = append(out, value)
		}
	}
	return out
}

func semgrepFindings(findings []model.Finding) []model.Finding {
	out := []model.Finding{}
	for _, finding := range findings {
		if strings.HasPrefix(finding.Tool, "semgrep/") {
			out = append(out, finding)
		}
	}
	return out
}

func semgrepStageFingerprint(manager toolchain.Manager, engine *scan.Engine, js map[string][]byte, allowPrivate bool) (string, int, error) {
	lock, _, err := manager.Snapshot("semgrep")
	if err != nil {
		return "", 0, err
	}
	policy := engine.Policy()
	inputs := make([]stagecache.Input, 0, len(js))
	for raw, body := range js {
		inputURL := raw
		identity := ""
		if sourceIdentity, ok := adapters.SemgrepSourceMapInputIdentity(raw); ok {
			parsed, parseErr := url.Parse(raw)
			if parseErr != nil {
				return "", 0, fmt.Errorf("invalid source-map input identity")
			}
			parsed.Fragment = ""
			inputURL = parsed.String()
			identity = sourceIdentity
		}
		inputs = append(inputs, stagecache.Input{URL: inputURL, Identity: identity, Body: body})
	}
	fingerprint, count, err := stagecache.Fingerprint(stagecache.FingerprintInput{
		Stage: "semgrep", Adapter: adapters.SemgrepAdapterVersion(), Tool: "semgrep",
		ToolVersion: lock.Version, ToolSHA256: lock.SHA256, RulesSHA256: adapters.SemgrepRulesSHA256(),
		Include: policy.Include, Exclude: policy.Exclude, AllowPrivate: allowPrivate,
		Methods: []string{"GET"}, Options: adapters.SemgrepFingerprintOptions(), Inputs: inputs,
	})
	return fingerprint, count, err
}

func labCommand(ctx context.Context, args []string, paths config.Paths, db *store.Store, out, errOut io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: anubis lab test|serve|benchmark|cases [--patched|--case ID]")
	}
	fs := flag.NewFlagSet("lab", flag.ContinueOnError)
	fs.SetOutput(errOut)
	patched := fs.Bool("patched", false, "serve/test the patched application")
	caseID := fs.String("case", "", "labelled regression case ID (lab cases lists IDs)")
	addr := fs.String("listen", "127.0.0.1:38108", "loopback lab address")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected lab arguments")
	}
	var selected *lab.Case
	if *caseID != "" {
		for _, c := range lab.Cases() {
			if c.ID == *caseID {
				copy := c
				selected = &copy
				break
			}
		}
		if selected == nil {
			return fmt.Errorf("unknown lab case %q", *caseID)
		}
		if *patched {
			return fmt.Errorf("choose --patched or --case, not both")
		}
	}
	switch args[0] {
	case "cases":
		return json.NewEncoder(out).Encode(lab.Cases())
	case "benchmark":
		benchmark, benchErr := lab.RunBenchmark(ctx)
		data, err := lab.EncodeBenchmark(benchmark)
		if err != nil {
			return err
		}
		path := filepath.Join(paths.Artifacts, "lab-benchmark-"+time.Now().UTC().Format("20060102T150405.000000000")+".json")
		if err = os.WriteFile(path, data, 0600); err != nil {
			return err
		}
		for _, c := range benchmark.Cases {
			if !c.Passed {
				fmt.Fprintf(errOut, "[fail] %s (%s): %s\n", c.Case.ID, c.Case.Category, strings.Join(c.Failures, "; "))
			}
		}
		fmt.Fprintf(out, "Cases: %d passed / %d failed (%s)\nVerified detectors: TP=%d FP=%d FN=%d TN=%d\nHTML-reflection signals: TP=%d FP=%d FN=%d TN=%d\nAPI JSON echo observations: TP=%d FP=%d FN=%d TN=%d\nCoverage/access gates: TP=%d FP=%d FN=%d TN=%d\nThese metrics apply only to this labelled corpus; reflection is not verified XSS, API echo is not a vulnerability, and coverage gaps are not vulnerabilities.\nResults: %s\n", benchmark.Passed, benchmark.Failed, benchmark.Duration, benchmark.Verified.TP, benchmark.Verified.FP, benchmark.Verified.FN, benchmark.Verified.TN, benchmark.Reflection.TP, benchmark.Reflection.FP, benchmark.Reflection.FN, benchmark.Reflection.TN, benchmark.APIReflection.TP, benchmark.APIReflection.FP, benchmark.APIReflection.FN, benchmark.APIReflection.TN, benchmark.Coverage.TP, benchmark.Coverage.FP, benchmark.Coverage.FN, benchmark.Coverage.TN, path)
		return benchErr
	case "test":
		var r model.Result
		var err error
		if selected != nil {
			r, err = lab.RunCase(ctx, *selected)
		} else {
			r, err = lab.Run(ctx, *patched)
		}
		if err != nil {
			return err
		}
		if err = db.CreateScan(ctx, r.ID, map[string]any{"profile": "lab", "patched": *patched}); err != nil {
			return err
		}
		return persistResult(db, paths, r, out)
	case "serve":
		// Reuse the UI listener checks and shutdown lifecycle through ServeHandler.
		fmt.Fprintf(out, "Lab: http://%s (patched=%v)\n", *addr, *patched)
		handler := lab.Handler(*patched)
		if selected != nil {
			handler = selected.Handler()
		}
		return webui.ServeHandler(ctx, *addr, handler)
	default:
		return fmt.Errorf("unknown lab command")
	}
}
