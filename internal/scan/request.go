package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"anubis/internal/model"
	"anubis/internal/redact"
)

func replaceJSONField(body, key, value string) (string, bool) {
	var doc map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &doc) != nil || doc == nil {
		return "", false
	}
	raw, ok := doc[key]
	if !ok || len(raw) == 0 || raw[0] == '{' || raw[0] == '[' || string(raw) == "null" {
		return "", false
	}
	b, err := json.Marshal(value)
	if err != nil {
		return "", false
	}
	doc[key] = b
	out, err := json.Marshal(doc)
	return string(out), err == nil
}

func jsonContainsString(body []byte, want string) bool {
	var value any
	if json.Unmarshal(body, &value) != nil {
		return false
	}
	var visit func(any) bool
	visit = func(v any) bool {
		switch x := v.(type) {
		case string:
			return x == want
		case []any:
			for _, item := range x {
				if visit(item) {
					return true
				}
			}
		case map[string]any:
			for _, item := range x {
				if visit(item) {
					return true
				}
			}
		}
		return false
	}
	return visit(value)
}

// RequestSpec is a runtime request. Private request files are operator-owned.
type RequestSpec struct {
	TokenSourceURL string      `json:"token_source_url,omitempty"`
	TokenField     string      `json:"token_field,omitempty"`
	URL            string      `json:"url"`
	Method         string      `json:"method"`
	Headers        http.Header `json:"headers,omitempty"`
	Body           string      `json:"body,omitempty"`
}

func validateRequest(s RequestSpec) error {
	if s.TokenSourceURL != "" {
		source, err := url.Parse(s.TokenSourceURL)
		if err != nil || origin(s.TokenSourceURL) != origin(s.URL) || !safeRoute(source) || s.TokenField == "" {
			return fmt.Errorf("token source must be same-origin scoped safe URL with an explicit field")
		}
	}
	if s.Method != "GET" && s.Method != "POST" {
		return fmt.Errorf("request method must be GET or POST")
	}
	if len(s.Body) > 65536 {
		return fmt.Errorf("request body exceeds 64 KiB")
	}
	u, err := url.Parse(s.URL)
	if err != nil || !safeRoute(u) {
		return fmt.Errorf("request route is blocked")
	}
	lines := []string{}
	for k, vs := range s.Headers {
		for _, v := range vs {
			lines = append(lines, k+":"+v)
		}
	}
	if _, err := ParseHeaders(lines); err != nil {
		return err
	}
	if s.Method == "GET" && s.Body != "" {
		return fmt.Errorf("GET body unsupported")
	}
	return nil
}

func (e *Engine) runRequests(ctx context.Context) { e.runRequestSpecs(ctx, e.options.Requests) }
func (e *Engine) runRequestSpecs(ctx context.Context, specs []RequestSpec) {
	for _, spec := range specs {
		e.requestSequence++
		contextID := fmt.Sprintf("request:%d", e.requestSequence)
		if err := validateRequest(spec); err != nil {
			e.issue("request", spec.URL, err.Error())
			continue
		}
		r, err := e.http.request(ctx, spec, stageVerify)
		if err != nil {
			e.fetchIssue("request", spec.URL, err)
			continue
		}
		e.result.Endpoints = append(e.result.Endpoints, model.Endpoint{Method: spec.Method, ContextID: contextID, URL: redact.URL(spec.URL), StatusCode: r.Status, ContentType: r.Header.Get("Content-Type"), Source: "request-file"})
		if r.Status == 401 || r.Status == 403 {
			e.issue("access", spec.URL, "explicit request denied")
			continue
		}
		jsonBody := spec.Method == "POST" && strings.HasPrefix(strings.ToLower(spec.Headers.Get("Content-Type")), "application/json")
		if spec.Method == "POST" && !strings.HasPrefix(strings.ToLower(spec.Headers.Get("Content-Type")), "application/x-www-form-urlencoded") && !jsonBody {
			continue
		}
		values, err := url.ParseQuery(spec.Body)
		if jsonBody {
			var object map[string]json.RawMessage
			if json.Unmarshal([]byte(spec.Body), &object) != nil || object == nil {
				e.issue("request", spec.URL, "invalid JSON object body")
				continue
			}
			for key := range object {
				values[key] = []string{"json-scalar"}
			}
		}
		if spec.Method == "GET" {
			u, _ := url.Parse(spec.URL)
			values = u.Query()
		}
		if err != nil {
			e.issue("request", spec.URL, "invalid form encoding")
			continue
		}
		keys := []string{}
		for key := range values {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if sensitiveInput(key) || key == spec.TokenField {
				continue
			}
			probe := url.Values{}
			for k, vs := range values {
				probe[k] = append([]string(nil), vs...)
			}
			marker := "anubis" + e.ID() + "<b>probe</b>"
			test := spec
			if jsonBody {
				var ok bool
				test.Body, ok = replaceJSONField(spec.Body, key, marker)
				if !ok {
					continue
				}
			} else {
				probe.Set(key, marker)
				test.Body = probe.Encode()
			}
			if spec.Method == "GET" {
				u, _ := url.Parse(spec.URL)
				u.RawQuery = probe.Encode()
				test.URL = u.String()
				test.Body = ""
			}
			response, err := e.http.request(ctx, test, stageVerify)
			if err != nil {
				e.fetchIssue("parameter", spec.URL, err)
				break
			}
			// SQL comparison uses the unmodified form values so the request under
			// test stays the one the application actually served.
			headers := http.Header{}
			for k, vs := range spec.Headers {
				headers[k] = append([]string(nil), vs...)
			}
			if !jsonBody {
				e.sqlInjection(ctx, sqlTarget{ContextID: contextID, Method: spec.Method, URL: spec.URL, Headers: headers, TokenSource: spec.TokenSourceURL, TokenField: spec.TokenField, Values: values, Key: key, Baseline: r, BaselineKnown: true})
			}
			reflected := strings.Contains(string(response.Body), marker) || jsonBody && jsonContainsString(response.Body, marker)
			baselineHas := strings.Contains(string(r.Body), marker) || jsonBody && jsonContainsString(r.Body, marker)
			if response.Status != 200 || !reflected || baselineHas {
				continue
			}
			before := len(e.result.Findings)
			title := "Unescaped POST HTML input reflection"
			if jsonBody {
				title = "JSON request input reflection"
			}
			if spec.Method == "GET" {
				title = "Unescaped HTML input reflection"
			}
			e.addContext(contextID, "potential", "medium", title, test.URL, key, "Unique form-body marker reflected in HTML; execution and exploitability require operator verification.")
			if len(e.result.Findings) == before {
				continue
			}
			f := &e.result.Findings[len(e.result.Findings)-1]
			f.Method = spec.Method
			if spec.Method == "GET" {
				f.PoC = e.CurlPoC(test.URL)
				continue
			}
			base, _, _ := strings.Cut(e.CurlPoC(spec.URL), " -- ")
			for name, vs := range spec.Headers {
				if strings.EqualFold(name, "Content-Type") {
					continue
				}
				for range vs {
					base += " -H " + redact.Shell(name+": [REDACTED]")
				}
			}
			contentType := spec.Headers.Get("Content-Type")
			if contentType == "" {
				contentType = "application/x-www-form-urlencoded"
			}
			f.PoC = base + " --request POST -H " + redact.Shell("Content-Type: "+contentType) + " --data-raw " + redact.Shell(e.Scrub(test.Body)) + " -- " + redact.Shell(e.Scrub(redact.URL(spec.URL)))
		}
	}
}
