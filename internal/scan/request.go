package scan

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"anubis/internal/model"
	"anubis/internal/redact"
)

// RequestSpec is a runtime request. Private request files are operator-owned.
type RequestSpec struct {
	URL     string      `json:"url"`
	Method  string      `json:"method"`
	Headers http.Header `json:"headers,omitempty"`
	Body    string      `json:"body,omitempty"`
}

func validateRequest(s RequestSpec) error {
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
		if err := validateRequest(spec); err != nil {
			e.issue("request", spec.URL, err.Error())
			continue
		}
		r, err := e.http.request(ctx, spec, stageVerify)
		if err != nil {
			e.fetchIssue("request", spec.URL, err)
			continue
		}
		e.result.Endpoints = append(e.result.Endpoints, model.Endpoint{URL: redact.URL(spec.URL), StatusCode: r.Status, ContentType: r.Header.Get("Content-Type"), Source: "request-file"})
		if r.Status == 401 || r.Status == 403 {
			e.issue("access", spec.URL, "explicit request denied")
			continue
		}
		if spec.Method != "POST" || !strings.HasPrefix(spec.Headers.Get("Content-Type"), "application/x-www-form-urlencoded") {
			continue
		}
		values, err := url.ParseQuery(spec.Body)
		if err != nil {
			e.issue("request", spec.URL, "invalid form encoding")
			continue
		}
		for key := range values {
			if sensitiveInput(key) {
				continue
			}
			probe := url.Values{}
			for k, vs := range values {
				probe[k] = append([]string(nil), vs...)
			}
			marker := "anubis" + e.ID() + "<b>probe</b>"
			probe.Set(key, marker)
			test := spec
			test.Body = probe.Encode()
			response, err := e.http.request(ctx, test, stageVerify)
			if err != nil {
				e.fetchIssue("parameter", spec.URL, err)
				break
			}
			if response.Status != 200 || !strings.Contains(response.Header.Get("Content-Type"), "text/html") || !strings.Contains(string(response.Body), marker) || strings.Contains(string(r.Body), marker) {
				continue
			}
			before := len(e.result.Findings)
			e.add("potential", "medium", "Unescaped POST HTML input reflection", spec.URL, key, "Unique form-body marker reflected in HTML; execution and exploitability require operator verification.")
			if len(e.result.Findings) == before {
				continue
			}
			f := &e.result.Findings[len(e.result.Findings)-1]
			base, _, _ := strings.Cut(e.CurlPoC(spec.URL), " -- ")
			for name, vs := range spec.Headers {
				if strings.EqualFold(name, "Content-Type") {
					continue
				}
				for range vs {
					base += " -H " + redact.Shell(name+": [REDACTED]")
				}
			}
			f.PoC = base + " --request POST -H 'Content-Type: application/x-www-form-urlencoded' --data-raw " + redact.Shell(e.Scrub(test.Body)) + " -- " + redact.Shell(e.Scrub(redact.URL(spec.URL)))
		}
	}
}
