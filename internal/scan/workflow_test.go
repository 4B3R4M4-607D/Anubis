package scan

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestWorkflowExtractionEncodingAndStop(t *testing.T) {
	calls := 0
	workflow := WorkflowSpec{Steps: []WorkflowStep{
		{Request: RequestSpec{URL: "http://lab.example/form", Method: "GET"}, ExpectedStatus: 200, Extract: map[string]string{"nonce": "input:csrf"}},
		{Request: RequestSpec{URL: "http://lab.example/submit", Method: "POST", Headers: http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}}, Body: "csrf={{nonce}}"}, ExpectedStatus: 200, Contains: "accepted"},
		{Request: RequestSpec{URL: "http://lab.example/fail", Method: "GET"}, ExpectedStatus: 200},
		{Request: RequestSpec{URL: "http://lab.example/never", Method: "GET"}, ExpectedStatus: 200},
	}}
	e, err := New(Options{Include: []string{"http://lab.example"}, Workflows: []WorkflowSpec{workflow}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 20, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		status := 200
		body := "ok"
		switch r.URL.Path {
		case "/form":
			body = `<input name="csrf" value="private+nonce&amp;value">`
		case "/submit":
			b, _ := io.ReadAll(r.Body)
			if string(b) != "csrf=private%2Bnonce%26value" {
				t.Fatal("body substitution changed encoding", string(b))
			}
			body = "accepted"
		case "/fail":
			status = 403
		case "/never":
			t.Fatal("workflow continued after failure")
		}
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.runWorkflows(context.Background())
	if calls != 3 || len(e.result.Workflow) != 3 || e.result.Workflow[2].Outcome != "failed" {
		t.Fatal(calls, e.result.Workflow)
	}
	if strings.Contains(e.Scrub("private+nonce&value"), "private+") {
		t.Fatal("extracted variable leaked")
	}
}

func TestWorkflowCannotInterpolateAuthority(t *testing.T) {
	_, err := renderWorkflowRequest(RequestSpec{URL: "http://{{host}}/", Method: "GET"}, map[string]string{"host": "outside.example"})
	if err == nil {
		t.Fatal("authority template accepted")
	}
}
