package scan

import (
	"encoding/json"
	"net/url"
	"sort"
	"strings"
)

const maxOpenAPIPaths = 10000
const maxOpenAPIOperations = 100000

type openAPIOperation struct {
	Method        string
	URL           string
	Parameterized bool
}

// parseOpenAPICatalog indexes bounded OpenAPI/Swagger paths without constructing
// request bodies. The crawler may fetch only safe, same-origin GET paths that do
// not require path parameters; all other methods remain operator-visible surfaces.
func parseOpenAPICatalog(documentURL string, body []byte) ([]openAPIOperation, bool, bool) {
	if len(body) == 0 || len(body) > 16<<20 {
		return nil, false, false
	}
	var root map[string]json.RawMessage
	if json.Unmarshal(body, &root) != nil {
		return nil, false, false
	}
	var openapiVersion, swaggerVersion string
	_ = json.Unmarshal(root["openapi"], &openapiVersion)
	_ = json.Unmarshal(root["swagger"], &swaggerVersion)
	if !strings.HasPrefix(openapiVersion, "3.") && swaggerVersion != "2.0" {
		return nil, false, false
	}
	var paths map[string]map[string]json.RawMessage
	if json.Unmarshal(root["paths"], &paths) != nil {
		return nil, true, false
	}
	base := catalogBase(documentURL, "/")
	baseParameterized := false
	if swaggerVersion == "2.0" {
		var basePath string
		_ = json.Unmarshal(root["basePath"], &basePath)
		if strings.HasPrefix(basePath, "/") && !strings.ContainsAny(basePath, "?#\\\\") {
			base = catalogBase(documentURL, basePath)
			baseParameterized = strings.ContainsAny(basePath, "{}")
		}
	} else if rawServers, ok := root["servers"]; ok {
		var servers []struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(rawServers, &servers) != nil || len(servers) == 0 {
			return nil, true, false
		}
		// An empty server URL denotes the API root. Resolving it as a URL
		// reference would incorrectly retain the catalog document path.
		if servers[0].URL == "" {
			servers[0].URL = "/"
		}
		baseParameterized = strings.ContainsAny(servers[0].URL, "{}")
		resolved, err := resolve(documentURL, servers[0].URL)
		if err != nil || origin(resolved) == "" || origin(resolved) != origin(documentURL) {
			return nil, true, false
		}
		server, err := url.Parse(resolved)
		if err != nil || server.User != nil || server.RawQuery != "" || server.Fragment != "" {
			return nil, true, false
		}
		base = resolved
	}

	pathsSeen := 0
	operations := make([]openAPIOperation, 0)
	truncated := false
	methods := []string{"get", "head", "options", "post", "put", "patch", "delete", "trace"}
	pathNames := make([]string, 0, len(paths))
	for path := range paths {
		pathNames = append(pathNames, path)
	}
	sort.Strings(pathNames)
	for _, path := range pathNames {
		item := paths[path]
		pathsSeen++
		if pathsSeen > maxOpenAPIPaths {
			truncated = true
			break
		}
		if !strings.HasPrefix(path, "/") || len(path) > 8192 || strings.ContainsAny(path, "?#\\\\") {
			continue
		}
		resolved := catalogPath(base, path)
		u, err := url.Parse(resolved)
		if err != nil || origin(resolved) != origin(documentURL) || u.User != nil || !safeRoute(u) {
			continue
		}
		for _, method := range methods {
			if _, exists := item[method]; !exists {
				continue
			}
			if len(operations) >= maxOpenAPIOperations {
				truncated = true
				break
			}
			operations = append(operations, openAPIOperation{Method: strings.ToUpper(method), URL: resolved, Parameterized: baseParameterized || strings.Contains(path, "{")})
		}
		if truncated {
			break
		}
	}
	return operations, true, truncated
}

func catalogBase(documentURL, path string) string {
	u, err := url.Parse(documentURL)
	if err != nil {
		return documentURL
	}
	u.Path, u.RawPath, u.RawQuery, u.Fragment = path, "", "", ""
	return u.String()
}

func catalogPath(base, path string) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = path
	} else {
		u.Path = strings.TrimSuffix(u.Path, "/") + path
	}
	u.RawPath, u.RawQuery, u.Fragment = "", "", ""
	return u.String()
}
