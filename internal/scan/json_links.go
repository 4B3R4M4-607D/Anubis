package scan

import (
	"encoding/json"
	"net/url"
	"sort"
	"strings"
)

const maxJSONAPILinks = 10000
const maxJSONAPILinkDepth = 50

var jsonURLKeys = map[string]bool{
	"href": true, "url": true, "uri": true, "endpoint": true, "link": true,
}

// discoverJSONLinks extracts a small allowlist of URL-valued fields from nested
// JSON. It accepts only queryless same-origin HTTP(S) routes; callers still pass
// each result through ordinary scope, route, request and page budgets.
func discoverJSONLinks(base string, body []byte) ([]discoveredLink, int, bool) {
	if len(body) == 0 || len(body) > 16<<20 {
		return nil, 0, false
	}
	var document any
	if json.Unmarshal(body, &document) != nil {
		return nil, 0, false
	}
	baseOrigin := origin(base)
	if baseOrigin == "" {
		return nil, 0, false
	}
	seen := map[string]bool{}
	links := make([]discoveredLink, 0)
	filtered := 0
	limited := false
	var walk func(any, int)
	walk = func(value any, depth int) {
		if depth > maxJSONAPILinkDepth {
			limited = true
			return
		}
		if limited {
			return
		}
		switch value := value.(type) {
		case map[string]any:
			keys := make([]string, 0, len(value))
			for key := range value {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				child := value[key]
				if jsonURLKeys[strings.ToLower(key)] {
					if raw, ok := child.(string); ok {
						candidate, valid := sameOriginJSONRoute(base, raw, baseOrigin)
						if !valid {
							filtered++
						} else if !seen[candidate] {
							if len(links) >= maxJSONAPILinks {
								limited = true
								return
							}
							seen[candidate] = true
							links = append(links, discoveredLink{URL: candidate, Kind: "json-api-link"})
						}
					}
				}
				walk(child, depth+1)
			}
		case []any:
			for _, child := range value {
				walk(child, depth+1)
				if limited {
					return
				}
			}
		}
	}
	walk(document, 0)
	return links, filtered, limited
}

func sameOriginJSONRoute(base, raw, baseOrigin string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 16384 || strings.ContainsAny(raw, "\r\n\x00") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	if u.IsAbs() && u.Scheme != "http" && u.Scheme != "https" {
		return "", false
	}
	if !u.IsAbs() && strings.HasPrefix(raw, "//") {
		return "", false
	}
	if !u.IsAbs() && !strings.HasPrefix(raw, "/") {
		return "", false
	}
	resolved, err := resolve(base, raw)
	if err != nil || origin(resolved) != baseOrigin {
		return "", false
	}
	resolvedURL, err := url.Parse(resolved)
	if err != nil || resolvedURL.RawQuery != "" || resolvedURL.User != nil || !safeRoute(resolvedURL) {
		return "", false
	}
	return resolved, true
}
