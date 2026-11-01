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
	"strings"
	"time"

	"anubis/internal/model"
	"anubis/internal/redact"
	"anubis/internal/runner"
	"anubis/internal/toolchain"
)

const domSASTMaxTargetBytes = 4 << 20
const domSASTAdapterVersion = "eslint-no-unsanitized-v1"

// DOMSASTAdapterVersion identifies file selection, invocation and JSON parsing.
func DOMSASTAdapterVersion() string { return domSASTAdapterVersion }

// DOMSASTFingerprintOptions returns the bounded policies that affect analysis.
func DOMSASTFingerprintOptions() []string {
	return []string{fmt.Sprintf("max-target-bytes=%d", domSASTMaxTargetBytes), "rules=no-unsanitized/property,no-unsanitized/method", "ecmascript=latest", "inline-config=disabled", "findings=potential-only", "config-sha256=" + toolchain.DOMSASTConfigDigest()}
}

type domSASTMessage struct {
	RuleID   string `json:"ruleId"`
	Severity int    `json:"severity"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
	Message  string `json:"message"`
}

type domSASTFileResult struct {
	FilePath        string           `json:"filePath"`
	ErrorCount      int              `json:"errorCount"`
	WarningCount    int              `json:"warningCount"`
	FatalErrorCount int              `json:"fatalErrorCount"`
	Messages        []domSASTMessage `json:"messages"`
}

// DOMSAST runs pinned parser-based unsafe-DOM-sink rules. Results are leads only;
// this analyzer does not establish user-controlled data flow or runtime execution.
func DOMSAST(ctx context.Context, m toolchain.Manager, js map[string][]byte, scratch string, scrub ...func(string) string) ([]model.Finding, error) {
	if len(js) == 0 {
		return nil, nil
	}
	lock, binary, err := m.Snapshot("dom-sast")
	if err != nil {
		return nil, fmt.Errorf("DOM SAST unavailable: %w", err)
	}
	dir, err := os.MkdirTemp(scratch, ".dom-sast-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	sourceDir := filepath.Join(dir, "src")
	if err = os.Mkdir(sourceDir, 0700); err != nil {
		return nil, err
	}
	eligible, skipped := selectDOMSASTInputs(js)
	urls := map[string]string{}
	contentHashes := map[string]string{}
	inputURLs := make([]string, 0, len(eligible))
	for raw := range eligible {
		inputURLs = append(inputURLs, raw)
	}
	sort.Strings(inputURLs)
	for _, raw := range inputURLs {
		body := eligible[raw]
		digest := sha256.Sum256(body)
		name := semgrepInputFilename(raw, digest)
		if err = os.WriteFile(filepath.Join(sourceDir, name), body, 0600); err != nil {
			return nil, err
		}
		urls[name] = raw
		contentHashes[name] = hex.EncodeToString(digest[:])
	}
	if len(eligible) == 0 {
		return nil, &CoverageIncompleteError{Reason: fmt.Sprintf("DOM SAST coverage incomplete: all %d JavaScript assets exceed the %d-byte per-file limit", len(skipped), domSASTMaxTargetBytes)}
	}
	r, runErr := runner.Run(ctx, runner.Request{Binary: binary, Args: []string{sourceDir}, Dir: dir, Env: []string{"HOME=" + dir}, Timeout: 3 * time.Minute, OutputLimit: 8 << 20})
	auditResult := r
	auditResult.Stdout = domSASTAuditSummary(r.Stdout)
	if auditErr := audit(scratch, "dom-sast", lock.Version, binary, []string{"scan", "bundled-no-unsanitized-rules", "json"}, auditResult, scrub...); auditErr != nil {
		return nil, auditErr
	}
	if r.Truncated {
		return nil, &CoverageIncompleteError{Reason: "DOM SAST output truncated; static coverage is partial"}
	}
	var results []domSASTFileResult
	if decodeErr := json.Unmarshal([]byte(r.Stdout), &results); decodeErr != nil {
		if runErr != nil {
			return nil, fmt.Errorf("DOM SAST %s: %v; JSON output unavailable: %w", lock.Version, runErr, decodeErr)
		}
		return nil, fmt.Errorf("DOM SAST OUTPUT_SCHEMA_MISMATCH: %w", decodeErr)
	}
	if len(results) == 0 {
		return nil, fmt.Errorf("DOM SAST output has no file results")
	}
	legacyScripts := map[string]bool{}
	for _, file := range results {
		for _, message := range file.Messages {
			if strings.Contains(message.Message, "'with' in strict mode") {
				legacyScripts[filepath.Base(file.FilePath)] = true
			}
		}
	}
	if len(legacyScripts) > 0 {
		scriptDir := filepath.Join(dir, "script-src")
		if err = os.Mkdir(scriptDir, 0700); err != nil {
			return nil, err
		}
		for name := range legacyScripts {
			body, ok := eligible[urls[name]]
			if !ok {
				return nil, fmt.Errorf("DOM SAST script fallback lost input mapping")
			}
			if err = os.WriteFile(filepath.Join(scriptDir, name), body, 0600); err != nil {
				return nil, err
			}
		}
		scriptResult, scriptErr := runner.Run(ctx, runner.Request{Binary: binary, Args: []string{scriptDir}, Dir: dir, Env: []string{"HOME=" + dir, "ANUBIS_DOM_SAST_SOURCE_TYPE=script"}, Timeout: 3 * time.Minute, OutputLimit: 8 << 20})
		auditScriptResult := scriptResult
		auditScriptResult.Stdout = domSASTAuditSummary(scriptResult.Stdout)
		if auditErr := audit(scratch, "dom-sast-script-fallback", lock.Version, binary, []string{"scan", "legacy-script-fallback", "json"}, auditScriptResult, scrub...); auditErr != nil {
			return nil, auditErr
		}
		var fallback []domSASTFileResult
		if scriptResult.Truncated || json.Unmarshal([]byte(scriptResult.Stdout), &fallback) != nil || len(fallback) != len(legacyScripts) {
			return nil, &CoverageIncompleteError{Reason: "DOM SAST legacy-script fallback returned incomplete parser results"}
		}
		fallbackByName := make(map[string]domSASTFileResult, len(fallback))
		for _, file := range fallback {
			fallbackByName[filepath.Base(file.FilePath)] = file
		}
		for i := range results {
			name := filepath.Base(results[i].FilePath)
			if !legacyScripts[name] {
				continue
			}
			if fallbackFile, ok := fallbackByName[name]; ok {
				results[i] = fallbackFile
			} else {
				results[i].FatalErrorCount = 1
			}
		}
		runErr = scriptErr
	}
	findings := []model.Finding{}
	issues := []string{}
	seenFiles := map[string]bool{}
	for _, file := range results {
		name := filepath.Base(file.FilePath)
		rawURL, ok := urls[name]
		if !ok {
			issues = append(issues, "DOM SAST returned a result for an unknown input file")
			continue
		}
		seenFiles[name] = true
		if file.FatalErrorCount > 0 || file.ErrorCount > 0 {
			issues = append(issues, "DOM SAST could not fully parse or analyze "+safeDOMSASTURL(rawURL, scrub))
		}
		for _, message := range file.Messages {
			if message.Severity != 1 || (message.RuleID != "no-unsanitized/property" && message.RuleID != "no-unsanitized/method") {
				continue
			}
			h := sha256.Sum256([]byte(message.RuleID + "|" + rawURL + fmt.Sprintf("|%d|%d", message.Line, message.Column)))
			findings = append(findings, model.Finding{
				ID:       hex.EncodeToString(h[:16]),
				Status:   "potential",
				Severity: "medium",
				Title:    "Unsafe DOM sink pattern: " + message.RuleID,
				URL:      safeDOMSASTURL(rawURL, scrub),
				Tool:     "eslint-no-unsanitized/" + lock.Version,
				Evidence: fmt.Sprintf("%s at line %d, column %d; source reachability and browser execution are unverified. Source artifact SHA-256: %s.", message.RuleID, message.Line, message.Column, contentHashes[name]),
				PoC:      "curl --globoff --max-time 20 -- " + redact.Shell(safeDOMSASTURL(rawURL, scrub)),
			})
		}
	}
	for name := range urls {
		if !seenFiles[name] {
			issues = append(issues, "DOM SAST returned no result for an input JavaScript asset")
		}
	}
	if runErr != nil && len(issues) == 0 {
		return findings, fmt.Errorf("DOM SAST %s: %w", lock.Version, runErr)
	}
	if len(skipped) > 0 {
		issues = append(issues, fmt.Sprintf("%d JavaScript assets exceed the %d-byte per-file limit and were not analyzed by DOM SAST", len(skipped), domSASTMaxTargetBytes))
	}
	if len(issues) > 0 {
		return findings, &CoverageIncompleteError{Reason: strings.Join(deduplicateStrings(issues), "; ")}
	}
	return findings, nil
}

func selectDOMSASTInputs(js map[string][]byte) (map[string][]byte, []string) {
	eligible := make(map[string][]byte, len(js))
	skipped := []string{}
	for raw, body := range js {
		if len(body) > domSASTMaxTargetBytes {
			skipped = append(skipped, raw)
			continue
		}
		eligible[raw] = body
	}
	sort.Strings(skipped)
	return eligible, skipped
}

func safeDOMSASTURL(raw string, scrub []func(string) string) string {
	clean := redact.URL(raw)
	if len(scrub) > 0 && scrub[0] != nil {
		clean = scrub[0](clean)
	}
	return clean
}

func domSASTAuditSummary(raw string) string {
	var output []domSASTFileResult
	if json.Unmarshal([]byte(raw), &output) != nil {
		return "DOM SAST JSON output omitted; summary unavailable"
	}
	warnings, fatal := 0, 0
	for _, file := range output {
		warnings += file.WarningCount
		fatal += file.FatalErrorCount
	}
	return fmt.Sprintf("DOM SAST JSON output omitted; files=%d warnings=%d fatal=%d", len(output), warnings, fatal)
}

func deduplicateStrings(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}
