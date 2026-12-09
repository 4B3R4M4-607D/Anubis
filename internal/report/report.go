package report

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"anubis/internal/model"
)

func Summary(w io.Writer, r model.Result) {
	if len(r.AssetCoverage) > 0 {
		responded, attempted := 0, 0
		for _, asset := range r.AssetCoverage {
			if asset.Responses > 0 {
				responded++
			}
			if asset.Attempts["verify"] > 0 {
				attempted++
			}
		}
		fmt.Fprintf(w, "Asset coverage: %d hosts | %d with saved HTTP responses | %d with verification attempts\n", len(r.AssetCoverage), responded, attempted)
	}
	if len(r.Evidence) > 0 {
		fmt.Fprintf(w, "Evidence records: %d | Related groups: %d (grouping does not promote verdicts)\n", len(r.Evidence), len(r.Correlations))
	}
	if r.ResumeOf != "" {
		fmt.Fprintf(w, "Read-only continuation of: %s\n", r.ResumeOf)
	}
	if len(r.Frontier) > 0 {
		allowed := 0
		for _, task := range r.Frontier {
			if task.ResumeAllowed {
				allowed++
			}
		}
		fmt.Fprintf(w, "Pending GET frontier: %d | Resumable: %d\n", len(r.Frontier), allowed)
	}
	if len(r.Workflow) > 0 {
		passed, failed := 0, 0
		for _, step := range r.Workflow {
			if step.Outcome == "passed" {
				passed++
			} else {
				failed++
			}
		}
		fmt.Fprintf(w, "Workflow steps: %d passed / %d failed\n", passed, failed)
	}
	if r.DiscoveryCacheHits > 0 {
		fmt.Fprintf(w, "Static discovery cache hits: %d (verifier traffic is uncached)\n", r.DiscoveryCacheHits)
	}
	counts := map[string]int{}
	severity := map[string]int{}
	confidence := map[string]int{}
	manual := 0
	for _, f := range r.Findings {
		f = model.RateFinding(f)
		counts[f.Status]++
		severity[f.Severity]++
		confidence[f.Confidence]++
		if f.NeedsManualCheck {
			manual++
		}
	}
	fmt.Fprintf(w, "\nScan %s [%s]\nDuration: %s | Requests: %d | Retries: %d | Endpoints fetched: %d\n", r.ID, r.Status, r.Duration.Round(1000000), r.Requests, r.Retries, len(r.Endpoints))
	if r.RequestLimitSet {
		if r.RequestLimit > 0 {
			fmt.Fprintf(w, "Total request cap: %d (includes retries and all scan stages)\n", r.RequestLimit)
		} else {
			fmt.Fprintln(w, "Total request cap: unlimited (rate and scan duration still apply)")
		}
	}
	if len(r.RequestsByTool) > 0 {
		tools := make([]string, 0, len(r.RequestsByTool))
		for tool := range r.RequestsByTool {
			tools = append(tools, tool)
		}
		sort.Strings(tools)
		parts := make([]string, 0, len(tools))
		for _, tool := range tools {
			parts = append(parts, fmt.Sprintf("%s=%d", tool, r.RequestsByTool[tool]))
		}
		fmt.Fprintf(w, "External-tool requests by tool: %s\n", strings.Join(parts, " "))
	}
	for _, run := range r.ToolRuns {
		requestUse := fmt.Sprintf("requests=%d", run.Requests)
		if run.Allowance > 0 {
			requestUse = fmt.Sprintf("requests=%d/%d", run.Requests, run.Allowance)
		}
		fmt.Fprintf(w, "Tool run %s: %s version=%s %s findings=%d duration=%s binary_sha256=%s",
			run.Name, run.Status, run.Version, requestUse, run.Findings, run.Duration.Round(time.Millisecond), run.BinarySHA256)
		if run.TemplateSHA256 != "" {
			fmt.Fprintf(w, " templates_sha256=%s", run.TemplateSHA256)
		}
		fmt.Fprintln(w)
	}
	if len(r.RequestsByStage) > 0 {
		stages := make([]string, 0, len(r.RequestsByStage))
		for stage := range r.RequestsByStage {
			stages = append(stages, stage)
		}
		sort.Strings(stages)
		parts := make([]string, 0, len(stages))
		for _, stage := range stages {
			parts = append(parts, fmt.Sprintf("%s=%d", stage, r.RequestsByStage[stage]))
		}
		fmt.Fprintf(w, "Requests by stage: %s (verify=0 means the built-in checks never ran)\n", strings.Join(parts, " "))
	}
	if len(r.RequestsByTool) > 0 {
		keys := []string{}
		for key := range r.RequestsByTool {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		parts := []string{}
		for _, key := range keys {
			parts = append(parts, fmt.Sprintf("%s=%d", key, r.RequestsByTool[key]))
		}
		fmt.Fprintf(w, "Requests by tool: %s\n", strings.Join(parts, " "))
	}
	for _, run := range r.WordlistRuns {
		fmt.Fprintf(w, "Wordlist %s sha256=%s mode=%s: entries=%d deduplicated=%d filtered=%d selected=%d tried=%d untried=%d matches=%d limited=%d stop=%s\n",
			run.ID, run.SHA256, run.Mode, run.InputEntries, run.Deduplicated, run.Filtered, run.Selected, run.Tried, run.Untried, run.Matches, run.Limited, run.StopReason)
	}
	for _, stage := range r.ToolStages {
		lineage := ""
		if stage.ReusedFrom != "" {
			lineage = " reused_from=" + stage.ReusedFrom
		}
		fmt.Fprintf(w, "Tool stage %s: %s reusable=%t inputs=%d%s", stage.Name, stage.Status, stage.Reusable, stage.InputCount, lineage)
		if stage.Reason != "" {
			fmt.Fprintf(w, " reason=%s", stage.Reason)
		}
		fmt.Fprintln(w)
	}
	repeated := 0
	for _, issue := range r.Issues {
		if issue.Count > 1 {
			repeated += issue.Count - 1
		}
	}
	if repeated > 0 {
		fmt.Fprintf(w, "Repeated issues summarized: %d\n", repeated)
	}
	fmt.Fprintf(w, "Verified: %d | Potential: %d | Observations: %d | Issues/skips: %d\n", counts["verified"], counts["potential"], counts["observation"], len(r.Issues))
	fmt.Fprintf(w, "Critical: %d | High: %d | Medium: %d | Low: %d | Info: %d\n", severity["critical"], severity["high"], severity["medium"], severity["low"], severity["info"])
	fmt.Fprintf(w, "None: %d | Unrated: %d\n", severity["none"], severity["unrated"])
	fmt.Fprintf(w, "Certain: %d | Firm: %d | Tentative: %d | Needs manual check: %d\n", confidence["certain"], confidence["firm"], confidence["tentative"], manual)
	eligible := 0
	for _, surface := range r.Surfaces {
		if surface.Eligible {
			eligible++
		}
	}
	fmt.Fprintf(w, "Input surfaces: %d | Eligible: %d | Skipped: %d (eligible does not mean tested)\n", len(r.Surfaces), eligible, len(r.Surfaces)-eligible)
	if len(r.RequestHeaders) > 0 {
		fmt.Fprintf(w, "Request headers (values omitted): %s\nHeader origins: %s\nSession supplied by operator; login validity is not automatically asserted.\n", strings.Join(r.RequestHeaders, ", "), strings.Join(r.HeaderOrigins, ", "))
	}
}

func exportResult(dir string, r model.Result) error {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	r.Findings = model.RatedFindings(r.Findings)
	model.SortFindingsBySeverity(r.Findings)
	for _, spec := range []struct{ status, file, title string }{
		{"observation", "observations.md", "Observations"},
		{"potential", "potential-findings.md", "Potential findings"},
		{"verified", "verified-findings.md", "Verified findings"},
	} {
		path := filepath.Join(dir, spec.file)
		tmp, e := os.CreateTemp(dir, ".report-*")
		if e != nil {
			return e
		}
		b := bufio.NewWriter(tmp)
		fmt.Fprintf(b, "# Anubis · %s\n\n", spec.title)
		count := 0
		for _, f := range r.Findings {
			if f.Status == spec.status {
				count++
			}
		}
		WriteMarkdownOverview(b, r.ID, r.Status, r.CoverageStatus, count, len(r.Issues))
		fmt.Fprintf(b, "## %s\n\n", spec.title)
		if count == 0 {
			fmt.Fprint(b, "No entries in this category.\n\n")
		}
		for _, f := range r.Findings {
			if f.Status == spec.status {
				WriteMarkdownFinding(b, f)
			}
		}
		b.WriteString("## Coverage gaps and errors\n\n")
		if len(r.Issues) == 0 {
			b.WriteString("None recorded.\n\n")
		}
		for _, issue := range r.Issues {
			WriteMarkdownIssue(b, issue)
		}
		var details bytes.Buffer
		Summary(&details, r)
		fmt.Fprintf(b, "## Technical details\n\n%s", code(strings.TrimSpace(details.String())))
		name := tmp.Name()
		e = b.Flush()
		if e == nil {
			e = tmp.Sync()
		}
		closeErr := tmp.Close()
		if e == nil {
			e = closeErr
		}
		if e == nil {
			e = os.Rename(name, path)
		}
		if e != nil {
			os.Remove(name)
			return e
		}
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".result-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, filepath.Join(dir, "result.json"))
}

// WriteMarkdownOverview reports totals for the findings included in this export.
func WriteMarkdownOverview(w io.Writer, id, status, coverage string, findings, issues int) error {
	var b strings.Builder
	fmt.Fprintf(&b, "## Summary\n\n- Scan ID: %s\n", escape(id))
	if status != "" {
		fmt.Fprintf(&b, "- Scan status: %s\n", escape(status))
	}
	if coverage != "" {
		fmt.Fprintf(&b, "- Coverage: %s\n", escape(coverage))
	}
	fmt.Fprintf(&b, "- Findings in this file: %d\n- Coverage gaps and errors: %d\n\n", findings, issues)
	_, err := io.WriteString(w, b.String())
	return err
}

func WriteMarkdownFinding(w io.Writer, f model.Finding) error {
	var b strings.Builder
	title := escape(f.Title)
	if title == "" {
		title = "Untitled finding"
	}
	fmt.Fprintf(&b, "### %s\n\n- Severity: %s", title, escape(f.Severity))
	if f.SeverityBasis != "" {
		fmt.Fprintf(&b, " (%s)", escape(f.SeverityBasis))
	}
	fmt.Fprintf(&b, "\n- Detector status: %s\n", escape(f.Status))
	if f.Confidence != "" {
		fmt.Fprintf(&b, "- Confidence: %s\n", escape(f.Confidence))
	}
	if f.NeedsManualCheck {
		fmt.Fprintln(&b, "- **Needs manual check**")
	}
	if f.Tool != "" {
		fmt.Fprintf(&b, "- Tool: %s\n", escape(f.Tool))
	}
	if f.ID != "" {
		fmt.Fprintf(&b, "- Finding ID: %s\n", escape(f.ID))
	}
	if f.CVSS != nil {
		if f.CVSS.Vector != "" {
			fmt.Fprintf(&b, "- CVSS %s base score: %.1f\n\n%s", escape(f.CVSS.Version), f.CVSS.Score, code(f.CVSS.Vector))
		} else {
			fmt.Fprintf(&b, "- Reported score: %.1f (vector unavailable)\n", f.CVSS.Score)
		}
	}
	fmt.Fprintln(&b)
	for _, field := range []struct{ label, value string }{{"Target", f.URL}, {"Evidence", f.Evidence}, {"Reproduction", f.PoC}} {
		if field.value != "" {
			fmt.Fprintf(&b, "**%s**\n\n%s\n", field.label, code(field.value))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func WriteMarkdownIssue(w io.Writer, issue model.Issue) error {
	var b strings.Builder
	fmt.Fprintf(&b, "- **%s**", escape(issue.Stage))
	if issue.Reason != "" {
		fmt.Fprintf(&b, " · %s", escape(issue.Reason))
	}
	if issue.URL != "" {
		fmt.Fprintf(&b, "\n  %s", escape(issue.URL))
	}
	b.WriteString("\n\n")
	_, err := io.WriteString(w, b.String())
	return err
}

var inlineMarkdown = strings.NewReplacer(
	"\r", " ", "\n", " ", "\\", "\\\\",
	"&", "&amp;", "<", "&lt;", ">", "&gt;", "[", "\\[", "]", "\\]",
	"#", "\\#", "`", "\\`", "*", "\\*", "_", "\\_", "~", "\\~", "|", "\\|",
)

func escape(s string) string { return strings.TrimSpace(inlineMarkdown.Replace(s)) }

func code(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	return "    " + strings.ReplaceAll(s, "\n", "\n    ") + "\n"
}
