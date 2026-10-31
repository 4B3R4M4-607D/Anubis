package adapters

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"anubis/internal/model"
	"anubis/internal/redact"
	"anubis/internal/runner"
	"anubis/internal/toolchain"
)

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
	urls := map[string]string{}
	for raw, body := range js {
		h := sha256.Sum256(body)
		name := hex.EncodeToString(h[:]) + ".js"
		if e = os.WriteFile(filepath.Join(sourceDir, name), body, 0600); e != nil {
			return nil, e
		}
		urls[name] = raw
	}
	rules := filepath.Join(dir, "rules.yaml")
	if e = os.WriteFile(rules, []byte(jsRules), 0600); e != nil {
		return nil, e
	}
	r, e := runner.Run(ctx, runner.Request{Binary: binary, Args: semgrepArguments(rules, sourceDir), Dir: dir, Env: []string{"HOME=" + dir, "SEMGREP_SEND_METRICS=off", "SEMGREP_ENABLE_VERSION_CHECK=0"}, Timeout: 3 * time.Minute, OutputLimit: 8 << 20})
	if auditErr := audit(scratch, "semgrep", lock.Version, binary, []string{"scan", "--oss-only", "--config", "bundled-rules", "--json", "--metrics=off"}, r, scrub...); auditErr != nil {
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
		findings = append(findings, model.Finding{ID: hex.EncodeToString(h[:16]), Status: "potential", Severity: "medium", Title: "Static JavaScript data-flow candidate: " + f.CheckID, URL: redact.URL(raw), Tool: "semgrep/" + lock.Version, Evidence: fmt.Sprintf("%s (line %d). Source artifact SHA-256: %s. Static analysis only; runtime reachability and execution are unverified.", redact.Text(f.Extra.Message), f.Start.Line, strings.TrimSuffix(filepath.Base(f.Path), ".js")), PoC: "curl --globoff --max-time 20 -- " + redact.Shell(redact.URL(raw))})
	}
	if len(output.Errors) > 0 {
		return findings, fmt.Errorf("Semgrep reported %d parse/analysis errors; static coverage is partial", len(output.Errors))
	}
	return findings, nil
}

func semgrepArguments(rules, sourceDir string) []string {
	// Semgrep's default five-second per-rule timeout can expire on ordinary
	// minified application bundles. Keep the raised per-file rule limit bounded;
	// the subprocess still has a three-minute overall deadline above.
	return []string{"scan", "--oss-only", "--config", rules, "--json", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--timeout", "10", sourceDir}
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
