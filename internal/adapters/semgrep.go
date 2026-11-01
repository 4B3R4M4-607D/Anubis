package adapters

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"anubis/internal/model"
	"anubis/internal/redact"
	"anubis/internal/runner"
	"anubis/internal/toolchain"
)

// Keep per-file analysis below the scan's 16 MiB aggregate JavaScript budget,
// while allowing ordinary minified application bundles such as Juice Shop's
// 1.24 MB main.js. Oversized files remain explicit coverage gaps.
const semgrepMaxTargetBytes = 4 << 20

const semgrepAdapterVersion = "semgrep-js-v3"

// SemgrepFingerprintOptions returns policy settings that affect stage reuse.
func SemgrepFingerprintOptions() []string {
	return []string{fmt.Sprintf("max-target-bytes=%d", semgrepMaxTargetBytes), "timeout=3m", "json-output", "verified-inline-js-sourcemaps=100-files,4MiB"}
}

// CoverageIncompleteError means Semgrep ran or inputs were assessed, but one or
// more JavaScript assets could not be analyzed. Partial findings remain usable;
// callers must not report the stage as wholly failed or cache it as complete.
type CoverageIncompleteError struct{ Reason string }

func (e *CoverageIncompleteError) Error() string { return e.Reason }

func IsCoverageIncomplete(err error) bool {
	var coverageErr *CoverageIncompleteError
	return errors.As(err, &coverageErr)
}

// SemgrepRulesSHA256 returns the digest of Anubis's exact bundled rule set.
func SemgrepRulesSHA256() string {
	h := sha256.Sum256([]byte(jsRules))
	return hex.EncodeToString(h[:])
}

// SemgrepAdapterVersion identifies input selection, invocation and output parsing.
func SemgrepAdapterVersion() string { return semgrepAdapterVersion }

func Semgrep(ctx context.Context, m toolchain.Manager, js map[string][]byte, scratch string, scrub ...func(string) string) ([]model.Finding, error) {
	if len(js) == 0 {
		return nil, nil
	}
	lock, binary, e := m.Snapshot("semgrep")
	if e != nil {
		return nil, fmt.Errorf("Semgrep unavailable: %w", e)
	}
	dir, e := os.MkdirTemp(scratch, ".semgrep-")
	if e != nil {
		return nil, e
	}
	defer os.RemoveAll(dir)
	sourceDir := filepath.Join(dir, "src")
	if e = os.Mkdir(sourceDir, 0700); e != nil {
		return nil, e
	}
	eligible, skipped := selectSemgrepInputs(js)
	urls := map[string]string{}
	contentHashes := map[string]string{}
	eligibleURLs := make([]string, 0, len(eligible))
	for raw := range eligible {
		eligibleURLs = append(eligibleURLs, raw)
	}
	sort.Strings(eligibleURLs)
	for _, raw := range eligibleURLs {
		body := eligible[raw]
		contentHash := sha256.Sum256(body)
		name := semgrepInputFilename(raw, contentHash)
		if e = os.WriteFile(filepath.Join(sourceDir, name), body, 0600); e != nil {
			return nil, e
		}
		urls[name] = raw
		contentHashes[name] = hex.EncodeToString(contentHash[:])
	}
	if len(eligible) == 0 {
		return nil, &CoverageIncompleteError{Reason: fmt.Sprintf("Semgrep coverage incomplete: all %d JavaScript assets exceed the %d-byte per-file limit", len(skipped), semgrepMaxTargetBytes)}
	}
	rules := filepath.Join(dir, "rules.yaml")
	if e = os.WriteFile(rules, []byte(jsRules), 0600); e != nil {
		return nil, e
	}
	r, e := runner.Run(ctx, runner.Request{Binary: binary, Args: semgrepArguments(rules, sourceDir), Dir: dir, Env: []string{"HOME=" + dir, "SEMGREP_SEND_METRICS=off", "SEMGREP_ENABLE_VERSION_CHECK=0"}, Timeout: 3 * time.Minute, OutputLimit: 8 << 20})
	auditResult := r
	auditResult.Stdout = semgrepAuditSummary(r.Stdout)
	if auditErr := audit(scratch, "semgrep", lock.Version, binary, []string{"scan", "--oss-only", "--config", "bundled-rules", "--json", "--metrics=off"}, auditResult, scrub...); auditErr != nil {
		return nil, auditErr
	}
	if e != nil {
		message := redact.Text(r.Stderr)
		if len(scrub) > 0 && scrub[0] != nil {
			message = scrub[0](r.Stderr)
		}
		return nil, fmt.Errorf("Semgrep %s: %v\nstderr: %s", lock.Version, e, message)
	}
	if r.Truncated {
		return nil, fmt.Errorf("Semgrep output truncated; scan incomplete")
	}
	var output struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
			Extra struct {
				Message string `json:"message"`
			} `json:"extra"`
		} `json:"results"`
		Errors []json.RawMessage `json:"errors"`
	}
	if e = json.Unmarshal([]byte(r.Stdout), &output); e != nil {
		return nil, fmt.Errorf("Semgrep OUTPUT_SCHEMA_MISMATCH: %w", e)
	}
	if output.Results == nil {
		return nil, fmt.Errorf("Semgrep output has no results array")
	}
	findings := []model.Finding{}
	for _, f := range output.Results {
		raw, ok := urls[filepath.Base(f.Path)]
		if !ok {
			continue
		}
		h := sha256.Sum256([]byte(f.CheckID + "|" + raw))
		context := semgrepInputContext(raw)
		findings = append(findings, model.Finding{ID: hex.EncodeToString(h[:16]), Status: "potential", Severity: "medium", Title: "Static JavaScript data-flow candidate: " + f.CheckID, URL: redact.URL(raw), Tool: "semgrep/" + lock.Version, Evidence: fmt.Sprintf("%s (line %d).%s Source artifact SHA-256: %s. Static analysis only; runtime reachability and execution are unverified.", redact.Text(f.Extra.Message), f.Start.Line, context, contentHashes[filepath.Base(f.Path)]), PoC: "curl --globoff --max-time 20 -- " + redact.Shell(redact.URL(raw))})
	}
	issues := []string{}
	if len(output.Errors) > 0 {
		issues = append(issues, summarizeSemgrepErrors(output.Errors, urls, scrub))
	}
	if len(skipped) > 0 {
		locations := make([]string, 0, len(skipped))
		for _, raw := range skipped {
			clean := redact.URL(raw)
			if len(scrub) > 0 && scrub[0] != nil {
				clean = scrub[0](clean)
			}
			locations = append(locations, clean)
		}
		if len(locations) > 3 {
			locations = append(locations[:3], fmt.Sprintf("and %d more", len(locations)-3))
		}
		issues = append(issues, fmt.Sprintf("%d JavaScript assets exceed the %d-byte per-file limit and were not analyzed by Semgrep (%s)", len(skipped), semgrepMaxTargetBytes, strings.Join(locations, ", ")))
	}
	if len(issues) > 0 {
		return findings, &CoverageIncompleteError{Reason: strings.Join(issues, "; ")}
	}
	return findings, nil
}

func semgrepAuditSummary(raw string) string {
	var output struct {
		Version string            `json:"version"`
		Results []json.RawMessage `json:"results"`
		Errors  []json.RawMessage `json:"errors"`
	}
	if json.Unmarshal([]byte(raw), &output) != nil || output.Results == nil {
		return "Semgrep JSON output omitted; summary unavailable"
	}
	return fmt.Sprintf("Semgrep JSON output omitted; version=%s results=%d errors=%d", redact.Text(output.Version), len(output.Results), len(output.Errors))
}

func semgrepInputFilename(raw string, contentHash [32]byte) string {
	inputHash := sha256.Sum256([]byte(raw + "\x00" + hex.EncodeToString(contentHash[:])))
	return hex.EncodeToString(inputHash[:]) + ".js"
}

func semgrepInputContext(raw string) string {
	identity, ok := SemgrepSourceMapInputIdentity(raw)
	if !ok {
		return ""
	}
	return " Embedded JavaScript source-map entry " + strings.TrimPrefix(identity, "anubis-source-") + "."
}

// SemgrepSourceMapInputIdentity returns the opaque marker for Anubis-created
// source-map inputs. Source paths are deliberately excluded from the marker.
func SemgrepSourceMapInputIdentity(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || !strings.HasPrefix(u.Fragment, "anubis-source-") {
		return "", false
	}
	identity := u.Fragment
	parts := strings.Split(strings.TrimPrefix(identity, "anubis-source-"), "-")
	if len(parts) != 2 || len(parts[1]) != 8 {
		return "", false
	}
	if _, err = strconv.Atoi(parts[0]); err != nil {
		return "", false
	}
	if _, err = hex.DecodeString(parts[1]); err != nil {
		return "", false
	}
	return identity, true
}

func selectSemgrepInputs(js map[string][]byte) (map[string][]byte, []string) {
	eligible := make(map[string][]byte, len(js))
	skipped := []string{}
	for raw, body := range js {
		if len(body) > semgrepMaxTargetBytes {
			skipped = append(skipped, raw)
			continue
		}
		eligible[raw] = body
	}
	sort.Strings(skipped)
	return eligible, skipped
}

func summarizeSemgrepErrors(rawErrors []json.RawMessage, urls map[string]string, scrub []func(string) string) string {
	type semgrepError struct {
		Type json.RawMessage `json:"type"`
		Path string          `json:"path"`
	}
	counts := map[string]int{}
	for _, raw := range rawErrors {
		var item semgrepError
		if json.Unmarshal(raw, &item) != nil {
			counts["unclassified analysis error"]++
			continue
		}
		kind, skippedRanges := semgrepErrorKind(item.Type)
		kind = strings.TrimSpace(kind)
		if kind == "PartialParsing" {
			kind = "partial parsing"
		} else {
			kind = strings.ToLower(kind)
		}
		if kind == "" {
			kind = "unclassified analysis error"
		}
		location := "unknown input"
		if rawURL, ok := urls[filepath.Base(item.Path)]; ok {
			location = redact.URL(rawURL)
			if len(scrub) > 0 && scrub[0] != nil {
				location = scrub[0](location)
			}
		}
		description := kind + " at " + location
		if len(skippedRanges) > 0 {
			shown := skippedRanges
			if len(shown) > 3 {
				shown = append(append([]string(nil), shown[:3]...), fmt.Sprintf("+%d more", len(shown)-3))
			}
			description += fmt.Sprintf(" (%d skipped token ranges: %s)", len(skippedRanges), strings.Join(shown, ", "))
		}
		counts[description]++
	}
	parts := make([]string, 0, len(counts))
	for item, count := range counts {
		if count > 1 {
			item = fmt.Sprintf("%s (%d files)", item, count)
		}
		parts = append(parts, item)
	}
	sort.Strings(parts)
	if len(parts) > 5 {
		parts = append(parts[:5], fmt.Sprintf("and %d more error groups", len(parts)-5))
	}
	return fmt.Sprintf("Semgrep reported %d parse/analysis errors: %s; static coverage is partial", len(rawErrors), strings.Join(parts, ", "))
}

func semgrepErrorKind(raw json.RawMessage) (string, []string) {
	var label string
	if json.Unmarshal(raw, &label) == nil {
		return label, nil
	}
	var tagged []json.RawMessage
	if json.Unmarshal(raw, &tagged) != nil || len(tagged) == 0 || json.Unmarshal(tagged[0], &label) != nil {
		return "unclassified analysis error", nil
	}
	if label != "PartialParsing" || len(tagged) < 2 {
		return label, nil
	}
	var skipped []struct {
		Start struct {
			Line int `json:"line"`
			Col  int `json:"col"`
		} `json:"start"`
		End struct {
			Line int `json:"line"`
			Col  int `json:"col"`
		} `json:"end"`
	}
	if json.Unmarshal(tagged[1], &skipped) != nil {
		return label, nil
	}
	ranges := make([]string, 0, len(skipped))
	for _, item := range skipped {
		if item.Start.Line <= 0 {
			continue
		}
		if item.End.Line <= 0 {
			ranges = append(ranges, fmt.Sprintf("%d:%d", item.Start.Line, item.Start.Col))
			continue
		}
		ranges = append(ranges, fmt.Sprintf("%d:%d-%d:%d", item.Start.Line, item.Start.Col, item.End.Line, item.End.Col))
	}
	return label, ranges
}

func semgrepArguments(rules, sourceDir string) []string {
	// Semgrep's default five-second per-rule timeout can expire on ordinary
	// minified application bundles. Keep the raised per-file rule limit bounded;
	// the subprocess still has a three-minute overall deadline above.
	return []string{"scan", "--oss-only", "--config", rules, "--json", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--timeout", "10", "--max-target-bytes", strconv.Itoa(semgrepMaxTargetBytes), sourceDir}
}

const jsRules = `rules:
  - id: anubis.browser-input-to-html
    languages: [javascript, typescript]
    message: Browser-controlled input may reach an HTML sink
    severity: WARNING
    mode: taint
    pattern-sources:
      - pattern-either:
          - pattern: location.hash
          - pattern: location.search
          - pattern: window.location.hash
          - pattern: window.location.search
          - pattern: document.URL
    pattern-sanitizers:
      - pattern: DOMPurify.sanitize(...)
    pattern-sinks:
      - patterns:
          - pattern: $X.innerHTML = $DATA
          - focus-metavariable: $DATA
      - pattern: document.write(...)
  - id: anubis.browser-input-to-eval
    languages: [javascript, typescript]
    message: Browser-controlled input may reach dynamic code execution
    severity: WARNING
    mode: taint
    pattern-sources:
      - pattern-either:
          - pattern: location.hash
          - pattern: location.search
          - pattern: window.location.hash
          - pattern: window.location.search
    pattern-sinks:
      - pattern: eval(...)
`
