package scan

import (
	"encoding/json"
	"net/url"
	"sort"
	"time"

	"anubis/internal/model"
	"anubis/internal/redact"
)

func (e *Engine) captureFrontier(queue []page) {
	e.result.FrontierVersion = 1
	e.result.ResumeOf = e.options.ResumeFrom
	e.result.Frontier = nil
	e.result.FrontierLimited = false
	seen := map[string]bool{}
	for _, p := range append(append([]page(nil), queue...), e.pendingFailed...) {
		if seen[p.url] {
			continue
		}
		seen[p.url] = true
		if len(e.result.Frontier) >= 20000 {
			e.result.FrontierLimited = true
			continue
		}
		clean := e.Scrub(redact.URL(p.url))
		u, err := url.Parse(p.url)
		canonical := ""
		if err == nil {
			u.RawQuery = u.Query().Encode()
			canonical = u.String()
		}
		e.result.Frontier = append(e.result.Frontier, model.PendingRequest{URL: clean, Source: p.source, Depth: p.depth, ResumeAllowed: canonical != "" && canonical == clean})

	}
	if e.result.FrontierLimited && !e.frontierWarned {
		e.frontierWarned = true
		e.issue("coverage", "", "resume frontier capped at 20000 entries; remaining queued work is not all checkpointed")
	}
	visited := map[string]bool{}
	for _, raw := range e.options.Visited {
		visited[raw] = true
	}
	for _, ep := range e.result.Endpoints {
		if ep.Source != "request-file" && ep.Source != "workflow" && (ep.Method == "" || ep.Method == "GET") {
			visited[e.Scrub(ep.URL)] = true
		}
	}
	e.result.Visited = nil
	for raw := range visited {
		e.result.Visited = append(e.result.Visited, raw)
	}
	sort.Strings(e.result.Visited)
}

func (e *Engine) checkpoint(queue []page) {
	e.captureFrontier(queue)
	if e.options.Checkpoint == nil {
		return
	}
	data, err := json.Marshal(e.result)
	if err != nil {
		e.issue("checkpoint", "", "checkpoint serialization failed")
		return
	}
	var snapshot model.Result
	if json.Unmarshal(data, &snapshot) != nil {
		return
	}
	snapshot.Requests, snapshot.Retries = e.HTTPStats()
	snapshot.RequestsByStage = e.StageStats()
	snapshot.AssetAttempts = e.AssetAttemptStats()
	snapshot.AssetAttemptTelemetry = true
	snapshot.RequestsByTool = e.ToolStats()
	snapshot.DiscoveryCacheHits = e.CacheHits()
	snapshot.Duration = time.Since(snapshot.Started)
	if len(snapshot.RequestHeaders) == 0 {
		for name := range e.options.Headers {
			snapshot.RequestHeaders = append(snapshot.RequestHeaders, name)
		}
		if e.options.Cookies != nil {
			snapshot.RequestHeaders = append(snapshot.RequestHeaders, "Cookie")
		}
		for o := range e.http.headerOrigins {
			snapshot.HeaderOrigins = append(snapshot.HeaderOrigins, o)
		}
		sort.Strings(snapshot.RequestHeaders)
		sort.Strings(snapshot.HeaderOrigins)
	}
	e.SanitizeResult(&snapshot)
	model.IndexEvidence(&snapshot)
	if err = e.options.Checkpoint(snapshot); err != nil {
		e.issue("checkpoint", "", "checkpoint persistence failed")
	}
}
