package adapters

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"anubis/internal/model"
	"anubis/internal/redact"
	"anubis/internal/runner"
	"anubis/internal/scope"
	"anubis/internal/toolchain"
)

type NetworkOptions struct {
	TemplateDir            string
	Manager                toolchain.Manager
	Proxy, CAFile, Scratch string
	Threads, Rate, Depth   int
	Policy                 scope.Policy
	Scrub                  func(string) string
}

func (o NetworkOptions) WPScan(ctx context.Context, target, apiToken string) ([]model.Finding, string, int, error) {
	return (WPScanOptions{Manager: o.Manager, Proxy: o.Proxy, CAFile: o.CAFile, Scratch: o.Scratch, Rate: o.Rate, Policy: o.Policy, Scrub: o.Scrub}).Run(ctx, target, apiToken)
}

func (o NetworkOptions) clean(s string) string {
	if o.Scrub != nil {
		return o.Scrub(s)
	}
	return redact.Text(s)
}

func (o NetworkOptions) execute(ctx context.Context, name string, args []string) (runner.Result, string, error) {
	lock, binary, err := o.Manager.Snapshot(name)
	if err != nil {
		return runner.Result{}, "", err
	}
	dir, err := os.MkdirTemp(o.Scratch, ".tool-"+name+"-")
	if err != nil {
		return runner.Result{}, "", err
	}
	defer os.RemoveAll(dir)
	for _, d := range []string{"config", "cache", "data"} {
		if err = os.Mkdir(filepath.Join(dir, d), 0700); err != nil {
			return runner.Result{}, "", err
		}
	}
	env := []string{"HOME=" + dir, "XDG_CONFIG_HOME=" + filepath.Join(dir, "config"), "XDG_CACHE_HOME=" + filepath.Join(dir, "cache"), "XDG_DATA_HOME=" + filepath.Join(dir, "data"), "HTTP_PROXY=" + o.Proxy, "HTTPS_PROXY=" + o.Proxy, "http_proxy=" + o.Proxy, "https_proxy=" + o.Proxy, "NO_PROXY=", "SSL_CERT_FILE=" + o.CAFile, "REQUESTS_CA_BUNDLE=" + o.CAFile}
	r, err := runner.Run(ctx, runner.Request{Binary: binary, Args: args, Dir: dir, Env: env, NoTimeout: true, OutputLimit: 8 << 20})
	if auditErr := audit(o.Scratch, name, lock.Version, binary, args, r, o.Scrub); auditErr != nil {
		return r, lock.Version, fmt.Errorf("cannot persist tool execution log: %w", auditErr)
	}
	if r.Truncated {
		return r, lock.Version, fmt.Errorf("%s OUTPUT_TRUNCATED", name)
	}
	if err != nil {
		return r, lock.Version, fmt.Errorf("%s %s %s exit=%d: %s\nstderr: %s", name, lock.Version, r.Category, r.ExitCode, o.clean(err.Error()), o.clean(r.Stderr))
	}
	return r, lock.Version, nil
}

func (o NetworkOptions) Katana(ctx context.Context, seeds []string) ([]string, error) {
	urls := []string{}
	seen := map[string]bool{}
	for _, seed := range seeds {
		if ok, _ := o.Policy.Allows(seed); !ok {
			continue
		}
		args := katanaArguments(seed, o.Proxy, o.Threads, o.Rate, o.Depth)
		args = append(args, katanaScopeArgs(o.Policy)...)
		r, _, err := o.execute(ctx, "katana", args)
		found, parseErr := parseKatanaOutput(r.Stdout, err, o.Policy)
		for _, raw := range found {
			if !seen[raw] {
				seen[raw] = true
				urls = append(urls, raw)
			}
		}
		if parseErr != nil {
			return urls, parseErr
		}
	}
	return urls, nil
}

// Failed subprocess output may end mid-record. Only complete lines are reusable.
func completeOutputLines(stdout string) string {
	return stdout[:strings.LastIndex(stdout, "\n")+1]
}

func parseKatanaOutput(stdout string, runErr error, policy scope.Policy) ([]string, error) {
	if runErr != nil {
		stdout = completeOutputLines(stdout)
	}
	urls := []string{}
	seen := map[string]bool{}
	s := bufio.NewScanner(strings.NewReader(stdout))
	s.Buffer(make([]byte, 4096), 2<<20)
	for s.Scan() {
		var row struct {
			Request struct {
				Endpoint string `json:"endpoint"`
			} `json:"request"`
		}
		if err := json.Unmarshal(s.Bytes(), &row); err != nil {
			return urls, errors.Join(runErr, fmt.Errorf("katana OUTPUT_SCHEMA_MISMATCH: %w", err))
		}
		raw := row.Request.Endpoint
		if ok, _ := policy.Allows(raw); raw != "" && ok && !seen[raw] {
			seen[raw] = true
			urls = append(urls, raw)
		}
	}
	return urls, errors.Join(runErr, s.Err())
}

func katanaArguments(seed, proxy string, threads, rate, depth int) []string {
	if depth == 0 {
		depth = int(^uint(0) >> 1) // Katana requires an integer; this represents no practical depth ceiling.
	}
	return []string{"-u", seed, "-d", strconv.Itoa(depth), "-c", strconv.Itoa(threads), "-rl", strconv.Itoa(rate), "-proxy", proxy, "-duc", "-jsonl", "-silent", "-nc", "-dr", "-omit-raw", "-omit-body"}
}

// katanaScopeArgs constrains Katana's own frontier to Anubis policy before a
// candidate reaches the shared proxy. The gateway and parser scope checks stay
// in place as independent enforcement layers.
func katanaScopeArgs(policy scope.Policy) []string {
	if len(policy.Include) == 0 {
		return nil
	}
	args := []string{"-ns"}
	for _, rule := range policy.Include {
		args = append(args, "-cs", katanaRulePattern(rule))
	}
	for _, rule := range policy.Exclude {
		args = append(args, "-cos", katanaRulePattern(rule))
	}
	return args
}

func katanaRulePattern(rule scope.Rule) string {
	host := regexp.QuoteMeta(rule.Host)
	if rule.Pattern {
		host = strings.ReplaceAll(host, `\*`, `[a-z0-9-]*`)
	}
	if rule.Wildcard {
		host = `(?:[a-z0-9-]+\.)*` + host
	}
	scheme := `https?`
	if rule.Scheme != "" {
		scheme = regexp.QuoteMeta(rule.Scheme)
	}
	port := `(?::[0-9]+)?`
	if rule.Port != "" {
		port = `:` + regexp.QuoteMeta(rule.Port)
		if rule.Scheme == "https" && rule.Port == "443" || rule.Scheme == "http" && rule.Port == "80" {
			port = `(?::` + regexp.QuoteMeta(rule.Port) + `)?`
		}
	}
	path := `(?:/|[?#]|$)`
	if rule.Path != "" {
		path = regexp.QuoteMeta(rule.Path) + `(?:/|[?#]|$)`
	}
	return `(?i)^` + scheme + `://` + host + port + path
}

func (o NetworkOptions) Nuclei(ctx context.Context, targets, templateIDs []string) ([]model.Finding, error) {
	if o.TemplateDir == "" {
		return nil, fmt.Errorf("managed Nuclei template snapshot unavailable; run `anubis templates update` before scanning")
	}
	dir, err := os.MkdirTemp(o.Scratch, ".nuclei-input-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	list := filepath.Join(dir, "targets.txt")
	if err = os.WriteFile(list, []byte(strings.Join(targets, "\n")), 0600); err != nil {
		return nil, err
	}
	r, version, err := o.execute(ctx, "nuclei", nucleiArguments(list, o.TemplateDir, o.Proxy, o.Threads, o.Rate, templateIDs))
	if err != nil {
		// A failed run can still have emitted complete matches. Retain those
		// leads without concealing the execution failure or parsing a cut row.
		r.Stdout = completeOutputLines(r.Stdout)
	}
	findings, parseErr := parseNuclei(r.Stdout, version, o.Policy)
	return findings, errors.Join(err, parseErr)
}

func nucleiArguments(list, templates, proxy string, threads, rate int, templateIDs []string) []string {
	args := []string{"-l", list, "-t", templates}
	if len(templateIDs) > 0 {
		args = append(args, "-id", strings.Join(templateIDs, ","))
	}
	return append(args, "-pt", "http", "-etags", "dos,fuzz,bruteforce,intrusive", "-ni", "-duc", "-jsonl", "-silent", "-nc", "-omit-raw", "-proxy", proxy, "-pi", "-c", strconv.Itoa(threads), "-rl", strconv.Itoa(rate), "-timeout", "10", "-retries", "0")
}

func parseNuclei(data, version string, p scope.Policy) ([]model.Finding, error) {
	result := []model.Finding{}
	s := bufio.NewScanner(strings.NewReader(data))
	s.Buffer(make([]byte, 4096), 2<<20)
	for s.Scan() {
		var row struct {
			Template string `json:"template-id"`
			URL      string `json:"matched-at"`
			Info     struct {
				Name     string `json:"name"`
				Severity string `json:"severity"`
			} `json:"info"`
		}
		if err := json.Unmarshal(s.Bytes(), &row); err != nil {
			return result, fmt.Errorf("nuclei OUTPUT_SCHEMA_MISMATCH: %w", err)
		}
		if row.Template == "" || row.URL == "" {
			return result, fmt.Errorf("nuclei finding missing template-id/matched-at")
		}
		if ok, _ := p.Allows(row.URL); !ok {
			continue
		}
		sum := sha256.Sum256([]byte(row.Template + row.URL))
		result = append(result, model.Finding{ID: hex.EncodeToString(sum[:16]), Status: "potential", Severity: row.Info.Severity, Title: row.Info.Name, URL: redact.URL(row.URL), Tool: "nuclei/" + version, Evidence: "Template " + row.Template + " matched. Tool output requires independent verification before promotion.", PoC: "curl --globoff --max-time 20 -i -- " + redact.Shell(redact.URL(row.URL))})
	}
	return result, s.Err()
}

type DalfoxTarget struct {
	URL        string
	Parameters []string
}

func (o NetworkOptions) Dalfox(ctx context.Context, targets []string) ([]model.Finding, error) {
	selected := make([]DalfoxTarget, 0, len(targets))
	for _, target := range targets {
		selected = append(selected, DalfoxTarget{URL: target})
	}
	return o.DalfoxSelected(ctx, selected)
}

func (o NetworkOptions) DalfoxSelected(ctx context.Context, targets []DalfoxTarget) ([]model.Finding, error) {
	result := []model.Finding{}
	for _, target := range targets {
		if !strings.Contains(target.URL, "?") {
			continue
		}
		if ok, _ := o.Policy.Allows(target.URL); !ok {
			continue
		}
		lock, _, err := o.Manager.Snapshot("dalfox")
		if err != nil {
			return result, err
		}
		if len(target.Parameters) > 0 && !dalfoxSupportsParameterSelector(lock.Version) {
			return result, fmt.Errorf("Dalfox selected-parameter mode requires v3; refusing to broaden the candidate")
		}
		args := dalfoxArguments(lock.Version, target.URL, o.Proxy, o.Threads, o.Rate, target.Parameters...)
		r, version, err := o.execute(ctx, "dalfox", args)
		// Dalfox v3 uses exit 1 for findings; v2 uses exit 0.
		if err != nil && r.ExitCode != 1 {
			return result, err
		}
		parsed, e := parseDalfox(r.Stdout, version, target.URL, o.Policy)
		if e != nil {
			return result, e
		}
		if err != nil && len(parsed) == 0 {
			return result, fmt.Errorf("Dalfox exited 1 without structured findings: %w", err)
		}
		result = append(result, parsed...)
	}
	return result, nil
}

func dalfoxSupportsParameterSelector(version string) bool {
	return strings.HasPrefix(strings.TrimPrefix(version, "v"), "3.")
}

func dalfoxArguments(version, target, proxy string, threads, rate int, selectedParameters ...string) []string {
	args := []string{"url", target, "--method", "GET", "--format", "jsonl", "--silence", "--no-color", "--proxy", proxy}
	if dalfoxSupportsParameterSelector(version) {
		args = append(args, "--workers", strconv.Itoa(threads), "--rate-limit", strconv.Itoa(rate), "--skip-mining", "--skip-discovery")
		seen := map[string]bool{}
		if len(selectedParameters) > 0 {
			for _, name := range selectedParameters {
				if name != "" && !seen[name] {
					args = append(args, "--param", name)
					seen[name] = true
				}
			}
		} else if parts := strings.SplitN(target, "?", 2); len(parts) == 2 {
			for _, field := range strings.Split(parts[1], "&") {
				name, _, _ := strings.Cut(field, "=")
				name, err := url.QueryUnescape(name)
				if err == nil && name != "" && !seen[name] {
					args = append(args, "--param", name)
					seen[name] = true
				}
			}
		}
		return append(args, "--timeout", "10", "--retries", "0", "--scan-timeout", "30")
	}
	return append(args, "--worker", strconv.Itoa(threads), "--delay", strconv.Itoa(max(1, 1000/rate)), "--skip-headless", "--skip-mining-all", "--skip-bav", "--timeout", "10")
}

func dalfoxPoCURL(target, data string, policy scope.Policy) string {
	proofURL := target
	if data != "" {
		candidate, err := url.Parse(data)
		base, baseErr := url.Parse(target)
		if err == nil && baseErr == nil && candidate.Scheme == base.Scheme && strings.EqualFold(candidate.Host, base.Host) {
			if ok, _ := policy.Allows(candidate.String()); ok {
				proofURL = candidate.String()
			}
		}
	}
	return "curl --globoff --max-time 20 -i -- " + redact.Shell(redact.URL(proofURL))
}

func parseDalfox(data, version, target string, policy scope.Policy) ([]model.Finding, error) {
	result := []model.Finding{}
	s := bufio.NewScanner(strings.NewReader(data))
	s.Buffer(make([]byte, 4096), 2<<20)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		var row struct {
			Meta      json.RawMessage `json:"meta"`
			Type      string          `json:"type"`
			POC       string          `json:"poc"`
			Payload   string          `json:"payload"`
			Data      string          `json:"data"`
			Param     string          `json:"param"`
			Message   string          `json:"message"`
			MessageV3 string          `json:"message_str"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return result, fmt.Errorf("dalfox OUTPUT_SCHEMA_MISMATCH: %w", err)
		}
		if len(row.Meta) > 0 {
			continue
		}
		if row.Type == "" || row.Param == "" {
			return result, fmt.Errorf("dalfox finding missing type")
		}
		if row.POC == "" {
			row.POC = row.Payload
		}
		if row.Message == "" {
			row.Message = row.MessageV3
		}
		findingURL := target
		if row.Data != "" {
			dataURL, err := url.Parse(row.Data)
			baseURL, baseErr := url.Parse(target)
			if err == nil && baseErr == nil && dataURL.Scheme == baseURL.Scheme && strings.EqualFold(dataURL.Host, baseURL.Host) {
				if ok, _ := policy.Allows(dataURL.String()); ok {
					findingURL = dataURL.String()
				}
			}
		}
		sum := sha256.Sum256([]byte(target + row.Param + row.Type))
		result = append(result, model.Finding{ID: hex.EncodeToString(sum[:16]), Status: "potential", Severity: "medium", Title: "Dalfox XSS candidate", URL: redact.URL(findingURL), Parameter: row.Param, Tool: "dalfox/" + version, Evidence: redact.Text("Dalfox type " + row.Type + ": " + row.Message + ". Tool classification is not independent verification. PoC hint: " + row.POC), PoC: dalfoxPoCURL(target, findingURL, policy)})
	}
	return result, s.Err()
}
