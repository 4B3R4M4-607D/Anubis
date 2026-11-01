package scan

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"

	"anubis/internal/model"
	"anubis/internal/redact"
)

func sitemapLocations(body []byte) ([]string, bool, error) {
	d := xml.NewDecoder(strings.NewReader(string(body)))
	root := ""
	locations := []string{}
	for {
		token, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false, err
		}
		if _, ok := token.(xml.Directive); ok {
			return nil, false, fmt.Errorf("XML directives unsupported")
		}
		if start, ok := token.(xml.StartElement); ok {
			if root == "" {
				root = start.Name.Local
				if root != "urlset" && root != "sitemapindex" {
					return nil, false, fmt.Errorf("not a sitemap document")
				}
			}
			if start.Name.Local == "loc" {
				var value string
				if err := d.DecodeElement(&value, &start); err != nil {
					return nil, false, err
				}
				locations = append(locations, strings.TrimSpace(value))
				if len(locations) > 200 {
					return locations[:200], root == "sitemapindex", fmt.Errorf("sitemap URL limit exceeded")
				}
			}
		}
	}
	if root == "" {
		return nil, false, fmt.Errorf("empty sitemap")
	}
	return locations, root == "sitemapindex", nil
}

func (e *Engine) discoverMetadata(ctx context.Context, push func(string, string, int)) {
	origins := map[string]bool{}
	for _, raw := range e.options.Include {
		if o := origin(raw); o != "" {
			origins[o] = true
		}
	}
	maps := []string{}
	ordered := []string{}
	for base := range origins {
		ordered = append(ordered, base)
	}
	sort.Strings(ordered)
	for _, base := range ordered {
		if e.options.Sitemap {
			maps = append(maps, base+"/sitemap.xml")
		}
		if !e.options.Robots {
			continue
		}
		raw := base + "/robots.txt"
		r, err := e.http.get(ctx, raw)
		if err != nil {
			e.issue("discovery", raw, "robots unavailable or outside scope")
			continue
		}
		if r.Status != 200 {
			continue
		}
		if r.Truncated {
			e.issue("coverage", raw, "robots body truncated")
			continue
		}
		count := 0
		for _, line := range strings.Split(string(r.Body), "\n") {
			line = strings.SplitN(line, "#", 2)[0]
			key, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			value = strings.TrimSpace(value)
			key = strings.ToLower(strings.TrimSpace(key))
			if value == "" || strings.ContainsAny(value, "*$") {
				continue
			}
			target, err := resolve(raw, value)
			if err != nil {
				continue
			}
			if key == "sitemap" && e.options.Sitemap {
				maps = append(maps, target)
			}
			if key == "allow" || key == "disallow" {
				push(target, "robots", 1)
			}
			count++
			if count >= 200 {
				e.issue("coverage", raw, "robots directive limit reached")
				break
			}
		}
	}
	seen := map[string]bool{}
	for len(maps) > 0 && len(seen) < 10 && ctx.Err() == nil {
		raw := maps[0]
		maps = maps[1:]
		if seen[raw] {
			continue
		}
		seen[raw] = true
		u, err := url.Parse(raw)
		if err != nil || !safeRoute(u) {
			continue
		}
		r, err := e.http.get(ctx, raw)
		if err != nil {
			e.issue("discovery", raw, "sitemap unavailable or outside scope")
			continue
		}
		if r.Status != 200 {
			continue
		}
		if r.Truncated {
			e.issue("coverage", raw, "sitemap body truncated")
			continue
		}
		locations, index, err := sitemapLocations(r.Body)
		if err != nil {
			e.issue("coverage", raw, "sitemap parse failed or limit reached")
			continue
		}
		for _, loc := range locations {
			target, err := resolve(raw, loc)
			if err != nil {
				continue
			}
			if index {
				maps = append(maps, target)
			} else {
				push(target, "sitemap", 1)
			}
		}
	}
	if len(maps) > 0 {
		e.issue("coverage", "", "sitemap document limit reached")
	}
}

// discoverAPICatalogs probes a small, fixed set of conventional documentation
// paths. It is opt-in because even safe GET probes consume the target's budget.
func (e *Engine) discoverAPICatalogs(ctx context.Context, push func(string, string, int)) {
	origins := map[string]bool{}
	for _, raw := range e.options.Include {
		if o := origin(raw); o != "" {
			origins[o] = true
		}
	}
	ordered := make([]string, 0, len(origins))
	for o := range origins {
		ordered = append(ordered, o)
	}
	sort.Strings(ordered)
	paths := []string{"/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs"}
	for _, base := range ordered {
		for _, path := range paths {
			if ctx.Err() != nil {
				return
			}
			raw := base + path
			if allowed, _ := e.policy.Allows(raw); !allowed {
				continue
			}
			response, err := e.http.get(ctx, raw)
			if err != nil {
				if errors.Is(err, errBudgetExhausted) || errors.Is(err, errReservedBudget) {
					e.issue("budget", raw, "OpenAPI discovery stopped by request budget")
					return
				}
				e.fetchIssue("discovery", raw, err)
				continue
			}
			if response.Status == 401 || response.Status == 403 {
				e.issue("access", raw, fmt.Sprintf("API catalog returned HTTP %d; catalog access is not established", response.Status))
				continue
			}
			if response.Status >= 500 {
				e.issue("availability", raw, fmt.Sprintf("API catalog returned HTTP %d; catalog coverage is unknown", response.Status))
				continue
			}
			if response.Status < 200 || response.Status >= 300 {
				continue
			}
			if response.Truncated {
				e.issue("coverage", raw, "API catalog body truncated")
				continue
			}
			if !strings.Contains(strings.ToLower(response.Header.Get("Content-Type")), "json") {
				continue
			}
			if e.indexOpenAPI(raw, response.Body, 0, push) {
				e.result.Endpoints = append(e.result.Endpoints, model.Endpoint{URL: redact.URL(raw), StatusCode: response.Status, ContentType: response.Header.Get("Content-Type"), Source: "openapi-catalog"})
			}
		}
	}
}

func (e *Engine) indexOpenAPI(documentURL string, body []byte, depth int, push func(string, string, int)) bool {
	operations, recognized, limited := parseOpenAPICatalog(documentURL, body)
	if !recognized {
		return false
	}
	if limited {
		e.issue("coverage", documentURL, "OpenAPI catalog operation limit reached")
	}
	for _, operation := range operations {
		if operation.Method == "GET" && !operation.Parameterized && depth < e.options.MaxDepth {
			if allowed, _ := e.policy.Allows(operation.URL); allowed {
				push(operation.URL, "openapi-get", depth+1)
			} else {
				e.surface(operation.Method, operation.URL, "openapi", nil, "outside configured scope", false)
			}
			continue
		}
		reason := "method indexed only; request bodies are never inferred or sent from the catalog"
		if operation.Method == "GET" && operation.Parameterized {
			reason = "path parameters require an operator supplied value"
		} else if operation.Method == "GET" && depth >= e.options.MaxDepth {
			reason = "crawl depth reached"
		}
		e.surface(operation.Method, operation.URL, "openapi", nil, reason, false)
	}
	return true
}
