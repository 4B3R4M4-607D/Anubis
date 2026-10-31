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
	TokenSourceURL string             `json:"token_source_url,omitempty"`
	TokenField     string             `json:"token_field,omitempty"`
	URL            string             `json:"url"`
	Method         string             `json:"method"`
	Headers        http.Header        `json:"headers,omitempty"`
	Body           string             `json:"body,omitempty"`
	PathTraversal  *PathTraversalSpec `json:"path_traversal,omitempty"`
}

// PathTraversalSpec is an explicit operator-provided canary check. It never
// invents file paths; the expected marker must be unique to a lab/authorized file.
type PathTraversalSpec struct {
	Parameter string `json:"parameter"`
	Payload   string `json:"payload"`
	Marker    string `json:"marker"`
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
	if p := s.PathTraversal; p != nil {
		if p.Parameter == "" || p.Payload == "" || len(p.Payload) > 2048 || len(p.Marker) < 8 || len(p.Marker) > 256 || sensitiveInput(p.Parameter) || strings.ContainsAny(p.Marker, "\r\n") {
			return fmt.Errorf("path traversal check requires a parameter, bounded payload and unique 8-256 byte marker")
		}
	}
	return nil
}

func setRequestValue(spec RequestSpec, key, value string) (RequestSpec, bool) {
	if spec.Method == "GET" {
		u, err := url.Parse(spec.URL)
		if err != nil {
			return spec, false
		}
		q := u.Query()
		if !q.Has(key) {
			return spec, false
		}
		q.Set(key, value)
		u.RawQuery = q.Encode()
		spec.URL = u.String()
		return spec, true
	}
	ct := strings.ToLower(spec.Headers.Get("Content-Type"))
	if strings.HasPrefix(ct, "application/json") {
		body, ok := replaceJSONField(spec.Body, key, value)
		spec.Body = body
		return spec, ok
	}
	if strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		q, err := url.ParseQuery(spec.Body)
		if err != nil || !q.Has(key) {
			return spec, false
		}
		q.Set(key, value)
		spec.Body = q.Encode()
		return spec, true
	}
	return spec, false
}

func (e *Engine) verifyPathTraversal(ctx context.Context, contextID string, spec RequestSpec, baseline response) {
	p := spec.PathTraversal
	if p == nil {
		return
	}
	probe, ok := setRequestValue(spec, p.Parameter, p.Payload)
	if !ok {
		e.issue("request", spec.URL, "path traversal parameter is not a supported scalar field")
		return
	}
	probe.PathTraversal = nil
	first, err := e.http.request(ctx, probe, stageVerify)
	if err != nil {
		e.fetchIssue("path-traversal", spec.URL, err)
		return
	}
	if !strings.Contains(string(first.Body), p.Marker) || strings.Contains(string(baseline.Body), p.Marker) {
		return
	}
	second, err := e.http.request(ctx, probe, stageVerify)
	if err != nil {
		e.fetchIssue("path-traversal", spec.URL, err)
		return
	}
	if second.Status != first.Status || !strings.Contains(string(second.Body), p.Marker) {
		return
	}
	// Do not copy the canary contents into evidence; only state that the
	// operator-provided marker repeated outside the baseline response.
	e.addContext(contextID, "potential", "medium", "Path traversal canary retrieved", redact.URL(probe.URL), p.Parameter, "Operator-provided unique file marker was absent from baseline and appeared in two identical scoped requests. Confirm file sensitivity and impact manually.")
	for i := range e.result.Findings {
		f := &e.result.Findings[i]
		if f.ContextID == contextID && f.Title == "Path traversal canary retrieved" {
			f.Method = probe.Method
			f.PoC = "curl --globoff --max-time 20 -i -- " + redact.Shell(redact.URL(probe.URL))
			if probe.Method == "POST" {
				f.PoC = "curl --globoff --max-time 20 -i -X POST -H " + redact.Shell("Content-Type: "+probe.Headers.Get("Content-Type")) + " --data-raw " + redact.Shell(e.Scrub(probe.Body)) + " -- " + redact.Shell(redact.URL(probe.URL))
			}
		}
	}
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
		e.verifyPathTraversal(ctx, contextID, spec, r)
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
			if !jsonBody && (spec.PathTraversal == nil || key != spec.PathTraversal.Parameter) {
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
