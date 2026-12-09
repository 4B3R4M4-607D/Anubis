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
	"golang.org/x/net/html"
)

type WorkflowSpec struct {
	Name      string            `json:"name"`
	Variables map[string]string `json:"variables,omitempty"`
	Steps     []WorkflowStep    `json:"steps"`
}
type WorkflowStep struct {
	Request        RequestSpec       `json:"request"`
	ExpectedStatus int               `json:"expected_status"`
	Contains       string            `json:"contains,omitempty"`
	Extract        map[string]string `json:"extract,omitempty"` // input:name or json:dotted.path
}

func substitute(s string, vars map[string]string) (string, error) {
	for strings.Contains(s, "{{") {
		start := strings.Index(s, "{{")
		end := strings.Index(s[start+2:], "}}")
		if end < 0 {
			return "", fmt.Errorf("unclosed workflow variable")
		}
		end += start + 2
		key := s[start+2 : end]
		value, ok := vars[key]
		if !ok || strings.Contains(value, "{{") {
			return "", fmt.Errorf("missing or invalid workflow variable")
		}
		s = s[:start] + value + s[end+2:]
	}
	return s, nil
}
func renderWorkflowRequest(spec RequestSpec, vars map[string]string) (RequestSpec, error) {
	u, err := url.Parse(spec.URL)
	if err != nil || strings.Contains(u.Host+u.Path, "{{") {
		return spec, fmt.Errorf("workflow origin/path must be literal")
	}
	q := u.Query()
	for key, vs := range q {
		for i, v := range vs {
			q[key][i], err = substitute(v, vars)
			if err != nil {
				return spec, err
			}
		}
	}
	u.RawQuery = q.Encode()
	spec.URL = u.String()
	lines := []string{}
	for key, vs := range spec.Headers {
		for _, v := range vs {
			lines = append(lines, key+":"+v)
		}
	}
	spec.Headers, err = ParseHeaders(lines)
	if err != nil {
		return spec, err
	}
	for key, vs := range spec.Headers {
		for i, v := range vs {
			spec.Headers[key][i], err = substitute(v, vars)
			if err != nil {
				return spec, err
			}
		}
	}
	// Re-validate after interpolation. A variable that carries CR/LF, a hop-by-hop
	// name or an overridden routing header would otherwise be handed to the
	// transport even though the pre-substitution parse accepted the template.
	lines = lines[:0]
	for key, vs := range spec.Headers {
		for _, v := range vs {
			lines = append(lines, key+":"+v)
		}
	}
	if spec.Headers, err = ParseHeaders(lines); err != nil {
		return spec, fmt.Errorf("workflow header interpolation rejected: %w", err)
	}
	if strings.Contains(spec.Body, "{{") {
		ct := strings.ToLower(spec.Headers.Get("Content-Type"))
		if strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
			q, err := url.ParseQuery(spec.Body)
			if err != nil {
				return spec, fmt.Errorf("invalid workflow body")
			}
			for key, vs := range q {
				for i, v := range vs {
					q[key][i], err = substitute(v, vars)
					if err != nil {
						return spec, err
					}
				}
			}
			spec.Body = q.Encode()
		} else if strings.HasPrefix(ct, "application/json") {
			var doc any
			if json.Unmarshal([]byte(spec.Body), &doc) != nil {
				return spec, fmt.Errorf("invalid workflow JSON body")
			}
			var render func(any) (any, error)
			render = func(v any) (any, error) {
				switch x := v.(type) {
				case string:
					return substitute(x, vars)
				case []any:
					for i := range x {
						y, err := render(x[i])
						if err != nil {
							return nil, err
						}
						x[i] = y
					}
					return x, nil
				case map[string]any:
					for k := range x {
						y, err := render(x[k])
						if err != nil {
							return nil, err
						}
						x[k] = y
					}
					return x, nil
				default:
					return v, nil
				}
			}
			doc, err = render(doc)
			if err != nil {
				return spec, err
			}
			b, err := json.Marshal(doc)
			if err != nil {
				return spec, fmt.Errorf("invalid workflow JSON body")
			}
			spec.Body = string(b)
		} else {
			return spec, fmt.Errorf("workflow body interpolation requires urlencoded or JSON content")
		}
	}
	return spec, validateRequest(spec)
}
func extractWorkflowValue(body []byte, selector string) (string, error) {
	kind, path, ok := strings.Cut(selector, ":")
	if !ok {
		return "", fmt.Errorf("unknown workflow extractor")
	}
	if kind == "input" {
		doc, err := html.Parse(strings.NewReader(string(body)))
		if err != nil {
			return "", err
		}
		value := ""
		count := 0
		walk(doc, func(n *html.Node) {
			if n.Type == html.ElementNode && n.Data == "input" && attr(n, "name") == path && !hasAttr(n, "disabled") {
				value = attr(n, "value")
				count++
			}
		})
		if count != 1 {
			return "", fmt.Errorf("input extraction absent or ambiguous")
		}
		// An empty extracted value is not a usable token. Treating it as one would
		// send a step with a silently blank nonce and then report a confusing
		// assertion failure instead of an extraction failure.
		if value == "" {
			return "", fmt.Errorf("input extraction returned an empty value")
		}
		return value, nil
	}
	if kind == "json" {
		var value any
		d := json.NewDecoder(strings.NewReader(string(body)))
		d.UseNumber()
		if err := d.Decode(&value); err != nil {
			return "", fmt.Errorf("invalid JSON extraction source")
		}
		for _, part := range strings.Split(path, ".") {
			object, ok := value.(map[string]any)
			if !ok {
				return "", fmt.Errorf("JSON path is not an object")
			}
			value, ok = object[part]
			if !ok {
				return "", fmt.Errorf("JSON path missing")
			}
		}
		switch v := value.(type) {
		case string:
			return v, nil
		case json.Number:
			return v.String(), nil
		}
		return "", fmt.Errorf("JSON extractor requires string or number")
	}
	return "", fmt.Errorf("unknown workflow extractor")
}
func (e *Engine) runWorkflows(ctx context.Context) {
	for wi, workflow := range e.options.Workflows {
		vars := map[string]string{}
		for k, v := range workflow.Variables {
			vars[k] = v
		}
		for si, step := range workflow.Steps {
			record := model.WorkflowRecord{ContextID: fmt.Sprintf("workflow:%d:%d", wi, si), Workflow: wi, Step: si, Outcome: "failed"}
			spec, err := renderWorkflowRequest(step.Request, vars)
			if err == nil {
				e.http.mu.Lock()
				for _, v := range vars {
					e.http.dynamicSecrets = append(e.http.dynamicSecrets, headerSecrets(http.Header{"X-Variable": []string{v}})...)
				}
				e.http.dynamicSecrets = append(e.http.dynamicSecrets, headerSecrets(spec.Headers)...)
				values, _ := url.ParseQuery(spec.Body)
				for _, vs := range values {
					e.http.dynamicSecrets = append(e.http.dynamicSecrets, headerSecrets(http.Header{"X-Body": vs})...)
				}
				e.http.mu.Unlock()
				var response response
				response, err = e.http.request(ctx, spec, stageVerify)
				record.Method = spec.Method
				record.Status = response.Status
				if response.Status != 0 {
					e.result.Endpoints = append(e.result.Endpoints, model.Endpoint{ContextID: record.ContextID, Method: spec.Method, URL: e.Scrub(spec.URL), StatusCode: response.Status, ContentType: e.Scrub(response.Header.Get("Content-Type")), Source: "workflow"})
				}
				if err == nil && (response.Truncated || response.Status != step.ExpectedStatus || step.Contains != "" && !strings.Contains(string(response.Body), step.Contains)) {
					err = fmt.Errorf("workflow response assertion failed")
				}
				if err == nil {
					keys := []string{}
					for key := range step.Extract {
						keys = append(keys, key)
					}
					sort.Strings(keys)
					for _, key := range keys {
						if len(vars) >= 500 {
							err = fmt.Errorf("workflow variable limit reached")
							break
						}
						value, extractErr := extractWorkflowValue(response.Body, step.Extract[key])
						if extractErr != nil || len(value) > 65536 {
							err = fmt.Errorf("workflow extraction failed or value oversized")
							break
						}
						vars[key] = value
						// Register the extracted value as a runtime secret immediately.
						// A nonce that is extracted but not used by a later step would
						// otherwise reach evidence and endpoint records verbatim.
						if secrets := headerSecrets(http.Header{"X-Workflow-Value": []string{value}}); len(secrets) > 0 {
							e.http.mu.Lock()
							e.http.dynamicSecrets = append(e.http.dynamicSecrets, secrets...)
							e.http.mu.Unlock()
						}
					}
				}
			}
			if err != nil {
				e.issue("workflow", "", err.Error())
				e.result.Workflow = append(e.result.Workflow, record)
				break
			}
			record.Outcome = "passed"
			e.result.Workflow = append(e.result.Workflow, record)
		}
	}
}
