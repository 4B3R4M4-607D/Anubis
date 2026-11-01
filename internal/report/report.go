package report

import (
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
	for _, f := range r.Findings {
		counts[f.Status]++
		severity[f.Severity]++
	}
	fmt.Fprintf(w, "\nScan %s [%s]\nDuration: %s | Requests: %d | Retries: %d | Endpoints fetched: %d\n", r.ID, r.Status, r.Duration.Round(1000000), r.Requests, r.Retries, len(r.Endpoints))
	if r.ToolRequestLimit > 0 {
		fmt.Fprintf(w, "External-tool request cap: %d (within global request and verifier-reserve limits)\n", r.ToolRequestLimit)
	} else if len(r.RequestsByTool) > 0 {
		fmt.Fprintln(w, "External-tool request cap: none configured (tools share the scan-wide request budget and verifier reserve)")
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
		fmt.Fprintf(w, "External-tool requests by tool (one shared cap): %s\n", strings.Join(parts, " "))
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

func Export(dir string, r model.Result) error {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	for _, spec := range []struct{ status, file string }{{"observation", "observations.md"}, {"potential", "potential-findings.md"}, {"verified", "verified-findings.md"}} {
		var b strings.Builder
		fmt.Fprintf(&b, "# Anubis %s\n\nScan: %s\n\n", spec.status, r.ID)
		Summary(&b, r)
		for _, f := range r.Findings {
			if f.Status != spec.status {
				continue
			}
			fmt.Fprintf(&b, "\n## %s\n\nSeverity: %s | Tool: %s\n\nTarget:\n\n%s\nEvidence:\n\n%s\nReproduction:\n\n%s", escape(f.Title), escape(f.Severity), escape(f.Tool), code(f.URL), code(f.Evidence), code(f.PoC))
		}
		b.WriteString("\n## Coverage gaps and errors\n\n")
		for _, issue := range r.Issues {
			fmt.Fprintf(&b, "%s\n", code(issue.Stage+": "+issue.URL+" "+issue.Reason))
		}
		path := filepath.Join(dir, spec.file)
		tmp, e := os.CreateTemp(dir, ".report-*")
		if e != nil {
			return e
		}
		name := tmp.Name()
		_, e = io.WriteString(tmp, b.String())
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
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, filepath.Join(dir, "result.json"))
}

func escape(s string) string {
	r := strings.NewReplacer("<", "&lt;", ">", "&gt;", "[", "\\[", "]", "\\]", "#", "\\#", "`", "\\`")
	return r.Replace(strings.ReplaceAll(s, "\n", " "))
}
func code(s string) string { return "    " + strings.ReplaceAll(s, "\n", "\n    ") + "\n" }
