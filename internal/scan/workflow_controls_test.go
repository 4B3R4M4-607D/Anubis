package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The workflow extractor is an injection surface of its own: whatever it returns
// is later substituted into URLs, headers and bodies. These controls pin the
// accepted shapes and the rejected ones so a future change cannot quietly start
// accepting an ambiguous or empty token.

func TestExtractorJSONDottedPath(t *testing.T) {
	body := []byte(`{"data":{"token":"abc123","count":7,"ratio":1.5,"flag":true,"nested":{"list":[1,2]}},"empty":null}`)
	cases := []struct {
		selector, want, why string
	}{
		{"json:data.token", "abc123", "string value"},
		{"json:data.count", "7", "integer value"},
		{"json:data.ratio", "1.5", "decimal value"},
		{"json:data.missing", "", "missing path"},
		{"json:data.flag", "", "boolean is not a token"},
		{"json:data.nested", "", "object is not a token"},
		{"json:data.nested.list", "", "array path is rejected"},
		{"json:empty", "", "null is not a token"},
		{"json:", "", "empty path"},
		{"json:data..token", "", "empty path segment"},
		{"input:anything", "", "wrong extractor kind for a JSON body"},
	}
	for _, c := range cases {
		got, err := extractWorkflowValue(body, c.selector)
		if c.want != "" {
			if err != nil || got != c.want {
				t.Fatalf("%s (%s): got %q err %v", c.selector, c.why, got, err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("%s (%s): accepted %q", c.selector, c.why, got)
		}
	}
	for _, invalid := range []string{`{`, ``, `[1,2,3]`, `not json`} {
		if _, err := extractWorkflowValue([]byte(invalid), "json:a"); err == nil {
			t.Fatalf("invalid JSON body %q accepted", invalid)
		}
	}
}

func TestExtractorInputAmbiguity(t *testing.T) {
	cases := []struct {
		body, want, why string
	}{
		{`<form><input name="csrf" value="one"></form>`, "one", "single input"},
		{`<form><input name="csrf" value="one"><input name="csrf" value="two"></form>`, "", "ambiguous duplicate"},
		{`<form><input name="csrf" value="one" disabled></form>`, "", "disabled control"},
		{`<form><input name="other" value="one"></form>`, "", "missing control"},
		{`<form><input name="csrf"></form>`, "", "control without a value"},
		{`<form><input name="csrf" value=""></form>`, "", "empty value is not a usable token"},
	}
	for _, c := range cases {
		got, err := extractWorkflowValue([]byte(c.body), "input:csrf")
		if c.want != "" {
			if err != nil || got != c.want {
				t.Fatalf("%s: got %q err %v", c.why, got, err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("%s: accepted %q", c.why, got)
		}
	}
}

// A variable value must never be able to add a header line or replace a routing
// header, and a legitimate value must keep its exact bytes.
func TestWorkflowHeaderInterpolationIsRevalidated(t *testing.T) {
	base := RequestSpec{URL: "http://lab.example/step", Method: "GET", Headers: http.Header{"X-Trace": []string{"trace={{v}}"}}}
	if _, err := renderWorkflowRequest(base, map[string]string{"v": "one\r\nX-Evil: 1"}); err == nil {
		t.Fatal("CRLF in an interpolated header was accepted")
	}
	if _, err := renderWorkflowRequest(base, map[string]string{"v": "one\x00two"}); err == nil {
		t.Fatal("NUL in an interpolated header was accepted")
	}
	rendered, err := renderWorkflowRequest(base, map[string]string{"v": "plain-value"})
	if err != nil {
		t.Fatal(err)
	}
	if rendered.Headers.Get("X-Trace") != "trace=plain-value" {
		t.Fatalf("benign value changed: %q", rendered.Headers.Get("X-Trace"))
	}
}

func TestWorkflowQueryInterpolationEncodes(t *testing.T) {
	var seen string
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 20, Workflows: []WorkflowSpec{{Name: "encoding", Steps: []WorkflowStep{
		{Request: RequestSpec{URL: "http://lab.example/lookup?q={{v}}", Method: "GET"}, ExpectedStatus: 200},
	}}}, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		seen = r.URL.Query().Get("q")
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	// Delimiters inside the value must not create new parameters, and a value that
	// itself contains a template marker is rejected rather than re-expanded.
	const value = "a&b=c d+e"
	e.options.Workflows[0].Variables = map[string]string{"v": value}
	e.runWorkflows(context.Background())
	if seen != value {
		t.Fatalf("query value mangled: %q", seen)
	}
	if _, err := renderWorkflowRequest(RequestSpec{URL: "http://lab.example/x?q={{v}}", Method: "GET"}, map[string]string{"v": "nested-{{other}}"}); err == nil {
		t.Fatal("recursive template value accepted")
	}
}

func TestWorkflowBodyInterpolationSupportsFormAndJSON(t *testing.T) {
	spec := RequestSpec{URL: "http://lab.example/submit", Method: "POST", Headers: http.Header{"Content-Type": []string{"application/json"}}, Body: `{"token":"{{v}}"}`}
	renderedJSON, err := renderWorkflowRequest(spec, map[string]string{"v": `a"&b`})
	var doc map[string]string
	if err != nil || json.Unmarshal([]byte(renderedJSON.Body), &doc) != nil || doc["token"] != `a"&b` {
		t.Fatalf("JSON body interpolation was not safely encoded: %q %v", renderedJSON.Body, err)
	}
	spec.Headers = http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}}
	spec.Body = "token={{v}}"
	rendered, err := renderWorkflowRequest(spec, map[string]string{"v": "a&b"})
	if err != nil {
		t.Fatal(err)
	}
	values, err := url.ParseQuery(rendered.Body)
	if err != nil || values.Get("token") != "a&b" {
		t.Fatalf("form body mangled: %q %v", rendered.Body, err)
	}
}

// Scope is enforced at the HTTP boundary, after interpolation, so a workflow can
// never reach a host outside the operator's include list.
func TestWorkflowScopeCheckedAtRequestBoundary(t *testing.T) {
	calls := 0
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 20, Workflows: []WorkflowSpec{{Steps: []WorkflowStep{
		{Request: RequestSpec{URL: "http://outside.example/steal", Method: "GET"}, ExpectedStatus: 200},
	}}}, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.runWorkflows(context.Background())
	if calls != 0 {
		t.Fatal("out-of-scope workflow request reached the transport")
	}
	found := false
	for _, issue := range e.result.Issues {
		if issue.Stage == "workflow" && strings.Contains(issue.Reason, "scope") {
			found = true
		}
	}
	if !found {
		t.Fatalf("scope rejection not recorded as a workflow issue: %+v", e.result.Issues)
	}
	if len(e.result.Workflow) != 1 || e.result.Workflow[0].Outcome != "failed" {
		t.Fatalf("workflow failure not recorded: %+v", e.result.Workflow)
	}
}

// A failed assertion in the middle of a sequence must stop the sequence: a later
// step may depend on state that the failed step was supposed to create.
func TestWorkflowSequentialPostStopsOnAssertionFailure(t *testing.T) {
	order := []string{}
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 20, Workflows: []WorkflowSpec{{Steps: []WorkflowStep{
		{Request: RequestSpec{URL: "http://lab.example/first", Method: "GET"}, ExpectedStatus: 200},
		{Request: RequestSpec{URL: "http://lab.example/second", Method: "POST", Headers: http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}}, Body: "a=1"}, ExpectedStatus: 200, Contains: "never-present"},
		{Request: RequestSpec{URL: "http://lab.example/third", Method: "GET"}, ExpectedStatus: 200},
	}}}, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		order = append(order, r.URL.Path)
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("denied"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.runWorkflows(context.Background())
	if strings.Join(order, ",") != "/first,/second" {
		t.Fatalf("workflow did not stop after the failed assertion: %v", order)
	}
	if len(e.result.Workflow) != 2 || e.result.Workflow[1].Outcome != "failed" {
		t.Fatalf("records: %+v", e.result.Workflow)
	}
}

// An ambiguous HTML form must not be silently scheduled with a guessed value.
func TestWorkflowExtractFailureStopsBeforeSubstitution(t *testing.T) {
	calls := 0
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 20, Workflows: []WorkflowSpec{{Steps: []WorkflowStep{
		{Request: RequestSpec{URL: "http://lab.example/form", Method: "GET"}, ExpectedStatus: 200, Extract: map[string]string{"nonce": "input:csrf"}},
		{Request: RequestSpec{URL: "http://lab.example/submit?n={{nonce}}", Method: "GET"}, ExpectedStatus: 200},
	}}}, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		body := `<input name="csrf" value="one"><input name="csrf" value="two">`
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.runWorkflows(context.Background())
	if calls != 1 {
		t.Fatalf("step with an unresolved variable was still sent: %d calls", calls)
	}
	if len(e.result.Workflow) != 1 {
		t.Fatalf("expected one record, got %+v", e.result.Workflow)
	}
}

// An extracted nonce becomes a runtime secret even when no later step uses it, so
// it cannot reach URLs, evidence, PoC text or the persisted JSON.
func TestExtractedNonceIsScrubbedFromResult(t *testing.T) {
	const nonce = "nonce-canary-9f3b1d7c"
	body := fmt.Sprintf(`<html><body><input name="csrf" value="%s"><p>page</p></body></html>`, nonce)
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 20, Workflows: []WorkflowSpec{{Steps: []WorkflowStep{
		{Request: RequestSpec{URL: "http://lab.example/form", Method: "GET"}, ExpectedStatus: 200, Extract: map[string]string{"csrf": "input:csrf"}},
		{Request: RequestSpec{URL: "http://lab.example/use?a={{csrf}}", Method: "GET"}, ExpectedStatus: 200},
	}}}, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.runWorkflows(context.Background())
	e.SanitizeResult(&e.result)
	if e.Scrub(nonce) != "[REDACTED]" && !strings.Contains(e.Scrub(nonce), "REDACTED") {
		t.Fatal("extracted value is not registered as a runtime secret")
	}
	encoded := fmt.Sprintf("%+v", e.result)
	if strings.Contains(encoded, nonce) {
		t.Fatal("extracted nonce survived into the result")
	}
}
