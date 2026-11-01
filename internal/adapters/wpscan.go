package adapters

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"anubis/internal/model"
	"anubis/internal/redact"
	"anubis/internal/runner"
	"anubis/internal/scope"
	"anubis/internal/toolchain"
)

type WPScanOptions struct {
	Manager toolchain.Manager
	Proxy   string
	CAFile  string
	Scratch string
	Rate    int
	Policy  scope.Policy
	Scrub   func(string) string
}

func (o WPScanOptions) clean(s string) string {
	if o.Scrub != nil {
		return o.Scrub(s)
	}
	return redact.Text(s)
}

func (o WPScanOptions) Run(ctx context.Context, target, apiToken string) ([]model.Finding, string, int, error) {
	if allowed, reason := o.Policy.Allows(target); !allowed {
		return nil, "", 0, fmt.Errorf("WPScan target denied by scope policy: %s", reason)
	}
	lock, binary, err := o.Manager.Snapshot("wpscan")
	if err != nil {
		return nil, "", 0, err
	}
	if o.Rate < 1 {
		return nil, lock.Version, 0, fmt.Errorf("WPScan requires a positive request rate")
	}
	dir, err := os.MkdirTemp(o.Scratch, ".wpscan-")
	if err != nil {
		return nil, lock.Version, 0, err
	}
	defer os.RemoveAll(dir)
	for _, name := range []string{"config", "cache", "data"} {
		if err = os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			return nil, lock.Version, 0, err
		}
	}
	wpScanCache := filepath.Join(o.Manager.Dir, "wpscan-data", "cache")
	if err = os.MkdirAll(wpScanCache, 0700); err != nil {
		return nil, lock.Version, 0, err
	}
	caBundle, err := combinedCABundle(o.CAFile, dir)
	if err != nil {
		return nil, lock.Version, 0, err
	}
	output := filepath.Join(dir, "report.json")
	args := wpScanArguments(target, o.Proxy, output, o.Rate, apiToken != "")
	env := []string{
		"HOME=" + dir, "XDG_CONFIG_HOME=" + filepath.Join(dir, "config"),
		"XDG_CACHE_HOME=" + wpScanCache, "XDG_DATA_HOME=" + filepath.Join(dir, "data"),
		"HTTP_PROXY=", "HTTPS_PROXY=", "http_proxy=", "https_proxy=",
		"NO_PROXY=", "SSL_CERT_FILE=" + caBundle, "CURL_CA_BUNDLE=" + caBundle,
	}
	if apiToken != "" {
		env = append(env, "WPSCAN_API_TOKEN="+apiToken)
	}
	r, runErr := runner.Run(ctx, runner.Request{Binary: binary, Args: args, Dir: dir, Env: env, Timeout: 3 * time.Minute, OutputLimit: 8 << 20})
	if auditErr := audit(o.Scratch, "wpscan", lock.Version, binary, args, r, o.Scrub); auditErr != nil {
		return nil, lock.Version, 0, fmt.Errorf("cannot persist WPScan execution log: %w", auditErr)
	}
	if r.Truncated {
		return nil, lock.Version, 0, fmt.Errorf("WPScan OUTPUT_TRUNCATED")
	}
	if runErr != nil {
		diagnostic := ""
		if reportData, readErr := os.ReadFile(output); readErr == nil && len(reportData) <= 8<<20 {
			var aborted struct {
				Reason string `json:"scan_aborted"`
			}
			if json.Unmarshal(reportData, &aborted) == nil {
				diagnostic = aborted.Reason
			}
		}
		return nil, lock.Version, 0, fmt.Errorf("WPScan %s exit=%d: %s; diagnostic: %s; stderr: %s", r.Category, r.ExitCode, o.clean(runErr.Error()), o.clean(diagnostic), o.clean(r.Stderr))
	}
	data, err := os.ReadFile(output)
	if err != nil {
		return nil, lock.Version, 0, fmt.Errorf("WPScan report unavailable: %w", err)
	}
	if len(data) > 8<<20 {
		return nil, lock.Version, 0, fmt.Errorf("WPScan report exceeds 8 MiB")
	}
	findings, err := parseWPScan(o.clean(string(data)), lock.Version, target, o.Policy)
	if err != nil {
		return nil, lock.Version, 0, err
	}
	return findings, lock.Version, r.ExitCode, nil
}

func wpScanArguments(target, proxy, output string, rate int, withAPIKey bool) []string {
	throttle := 1000 / rate
	if throttle < 1 {
		throttle = 1
	}
	args := []string{
		"--url", target,
		"--wp-content-dir", "wp-content",
		"--detection-mode", "passive",
		"--plugins-detection", "passive",
		"--plugins-version-detection", "passive",
		"--max-threads", "1", "--throttle", strconv.Itoa(throttle),
		"--request-timeout", "10", "--connect-timeout", "5", "--max-retries", "0",
		"--no-update", "--no-banner", "--format", "json", "--output", output,
		"--cache-dir", filepath.Join(filepath.Dir(output), "cache"), "--cookie-jar", filepath.Join(filepath.Dir(output), "cookies.txt"),
		"--proxy", proxy, "--proxy-target-only",
	}
	if withAPIKey {
		args = append(args, "--enumerate", "vp,vt")
	}
	return args
}

func combinedCABundle(gatewayCA, dir string) (string, error) {
	if gatewayCA == "" {
		return "", nil
	}
	ca, err := os.ReadFile(gatewayCA)
	if err != nil {
		return "", err
	}
	var bundle []byte
	for _, candidate := range []string{
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/pki/tls/certs/ca-bundle.crt",
		"/etc/ssl/ca-bundle.pem",
	} {
		if system, readErr := os.ReadFile(candidate); readErr == nil {
			bundle = append(bundle, system...)
			bundle = append(bundle, '\n')
			break
		}
	}
	bundle = append(bundle, ca...)
	path := filepath.Join(dir, "combined-ca.pem")
	if err = os.WriteFile(path, bundle, 0600); err != nil {
		return "", err
	}
	return path, nil
}

type wpVulnerability struct {
	Title      string         `json:"title"`
	FixedIn    string         `json:"fixed_in"`
	References map[string]any `json:"references"`
	CVSS       map[string]any `json:"cvss"`
}

type wpComponent struct {
	Name            string            `json:"name"`
	Version         *wpVersion        `json:"version"`
	Vulnerabilities []wpVulnerability `json:"vulnerabilities"`
}

type wpVersion struct {
	Number          string            `json:"number"`
	Vulnerabilities []wpVulnerability `json:"vulnerabilities"`
}

type wpInterestingFinding struct {
	URL                string   `json:"url"`
	Title              string   `json:"to_s"`
	Type               string   `json:"type"`
	FoundBy            string   `json:"found_by"`
	Confidence         int      `json:"confidence"`
	InterestingEntries []string `json:"interesting_entries"`
}

func parseWPScan(data, version, target string, policy scope.Policy) ([]model.Finding, error) {
	var report struct {
		Version             *wpVersion             `json:"version"`
		MainTheme           *wpComponent           `json:"main_theme"`
		Plugins             map[string]wpComponent `json:"plugins"`
		Themes              map[string]wpComponent `json:"themes"`
		InterestingFindings []wpInterestingFinding `json:"interesting_findings"`
	}
	if err := json.Unmarshal([]byte(data), &report); err != nil {
		return nil, fmt.Errorf("WPScan OUTPUT_SCHEMA_MISMATCH: %w", err)
	}
	if allowed, _ := policy.Allows(target); !allowed {
		return nil, fmt.Errorf("WPScan target is outside current scope")
	}
	type entry struct {
		component, installed string
		vuln                 wpVulnerability
	}
	entries := []entry{}
	if report.Version != nil {
		for _, vuln := range report.Version.Vulnerabilities {
			entries = append(entries, entry{"WordPress", report.Version.Number, vuln})
		}
	}
	if report.MainTheme != nil {
		name, installed := report.MainTheme.Name, ""
		if name == "" {
			name = "active theme"
		}
		if report.MainTheme.Version != nil {
			installed = report.MainTheme.Version.Number
			for _, vuln := range report.MainTheme.Version.Vulnerabilities {
				entries = append(entries, entry{"theme " + name, installed, vuln})
			}
		}
		for _, vuln := range report.MainTheme.Vulnerabilities {
			entries = append(entries, entry{"theme " + name, installed, vuln})
		}
	}
	appendComponents := func(kind string, components map[string]wpComponent) {
		keys := make([]string, 0, len(components))
		for key := range components {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			component := components[key]
			name := component.Name
			if name == "" {
				name = key
			}
			installed := ""
			if component.Version != nil {
				installed = component.Version.Number
				for _, vuln := range component.Version.Vulnerabilities {
					entries = append(entries, entry{kind + " " + name, installed, vuln})
				}
			}
			for _, vuln := range component.Vulnerabilities {
				entries = append(entries, entry{kind + " " + name, installed, vuln})
			}
		}
	}
	appendComponents("plugin", report.Plugins)
	appendComponents("theme", report.Themes)
	findings := make([]model.Finding, 0, len(entries)+len(report.InterestingFindings)+1)
	for i, item := range report.InterestingFindings {
		if i >= 100 {
			break
		}
		rawURL := item.URL
		if rawURL == "" {
			rawURL = target
		}
		if allowed, _ := policy.Allows(rawURL); !allowed {
			continue
		}
		title := strings.TrimSpace(item.Title)
		if title == "" {
			title = strings.TrimSpace(item.Type)
		}
		if title == "" {
			continue
		}
		details := []string{}
		if item.FoundBy != "" {
			details = append(details, "detection="+item.FoundBy)
		}
		if item.Confidence > 0 {
			details = append(details, "confidence="+strconv.Itoa(item.Confidence)+"%")
		}
		for _, entry := range item.InterestingEntries {
			if len(details) >= 6 || len(entry) > 180 {
				break
			}
			details = append(details, entry)
		}
		identity := "interesting\x00" + title + "\x00" + rawURL
		sum := sha256.Sum256([]byte(identity))
		evidence := "WPScan informational observation"
		if len(details) > 0 {
			evidence += ": " + strings.Join(details, "; ")
		}
		findings = append(findings, model.Finding{ID: hex.EncodeToString(sum[:16]), Status: "observation", Severity: "info", Title: "WPScan: " + title, URL: redact.URL(rawURL), Tool: "wpscan/" + version, Evidence: evidence + ". Review manually; this is not a vulnerability verdict.", PoC: "curl --globoff --max-time 20 -i -- " + redact.Shell(redact.URL(rawURL))})
	}
	if report.Version != nil && report.Version.Number != "" {
		sum := sha256.Sum256([]byte("wordpress-version\x00" + report.Version.Number + "\x00" + target))
		findings = append(findings, model.Finding{
			ID: hex.EncodeToString(sum[:16]), Status: "observation", Severity: "info",
			Title: "WPScan: WordPress detected", URL: redact.URL(target), Tool: "wpscan/" + version,
			Evidence: "Detected WordPress version " + report.Version.Number + "; this is identification, not a vulnerability verdict.",
			PoC:      "curl --globoff --max-time 20 -i -- " + redact.Shell(redact.URL(target)),
		})
	}
	seen := map[string]bool{}
	for _, item := range entries {
		title := strings.TrimSpace(item.vuln.Title)
		if title == "" {
			continue
		}
		if ok, _ := policy.Allows(target); !ok {
			continue
		}
		identity := item.component + "\x00" + title + "\x00" + target
		if seen[identity] {
			continue
		}
		seen[identity] = true
		sum := sha256.Sum256([]byte(identity))
		evidence := "WPScan advisory matched " + item.component
		if item.installed != "" {
			evidence += " version " + item.installed
		}
		if item.vuln.FixedIn != "" {
			evidence += "; fixed in " + item.vuln.FixedIn
		}
		if refs := wpReferences(item.vuln.References); refs != "" {
			evidence += "; references: " + refs
		}
		findings = append(findings, model.Finding{
			ID: hex.EncodeToString(sum[:16]), Status: "potential", Severity: wpSeverity(item.vuln.CVSS),
			Title: "WPScan: " + title, URL: redact.URL(target), Tool: "wpscan/" + version,
			Evidence: evidence + ". Confirm installed version and applicability manually.",
			PoC:      "curl --globoff --max-time 20 -i -- " + redact.Shell(redact.URL(target)),
		})
	}
	return findings, nil
}

func wpReferences(refs map[string]any) string {
	if len(refs) == 0 {
		return ""
	}
	keys := make([]string, 0, len(refs))
	for key := range refs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	values := []string{}
	for _, key := range keys {
		var add func(any)
		add = func(value any) {
			switch v := value.(type) {
			case string:
				if len(values) < 8 && len(v) <= 160 {
					values = append(values, v)
				}
			case []any:
				for _, item := range v {
					add(item)
				}
			}
		}
		add(refs[key])
	}
	return strings.Join(values, ", ")
}

func wpSeverity(cvss map[string]any) string {
	if cvss == nil {
		return "medium"
	}
	for _, key := range []string{"score", "base_score", "baseScore"} {
		value, ok := cvss[key]
		if !ok {
			continue
		}
		score := 0.0
		switch v := value.(type) {
		case float64:
			score = v
		case string:
			score, _ = strconv.ParseFloat(v, 64)
		}
		switch {
		case score >= 9:
			return "critical"
		case score >= 7:
			return "high"
		case score >= 4:
			return "medium"
		case score > 0:
			return "low"
		}
	}
	return "medium"
}
