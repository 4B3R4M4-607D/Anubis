package cli

import (
	"net/http"
	"testing"

	"anubis/internal/model"
	"anubis/internal/scan"
)

func TestSemgrepResumeAssetURLs(t *testing.T) {
	got := semgrepResumeAssetURLs([]model.Endpoint{
		{URL: "https://example.test/app.js", Method: "GET", StatusCode: 200, ContentType: "application/javascript"},
		{URL: "https://example.test/private.js?token=x", StatusCode: 200, ContentType: "text/javascript"},
		{URL: "https://example.test/fail.js", StatusCode: 404, ContentType: "application/javascript"},
		{URL: "https://example.test/app.js", StatusCode: 200, ContentType: "application/javascript"},
		{URL: "https://example.test/other", StatusCode: 200, ContentType: "text/html"},
	})
	if len(got) != 1 || got[0] != "https://example.test/app.js" {
		t.Fatalf("semgrepResumeAssetURLs() = %#v", got)
	}
}

func TestSemgrepInputsForParentIgnoresNewAssetsButRequiresOldOnes(t *testing.T) {
	parent := []model.Endpoint{{URL: "https://example.test/old.js", StatusCode: 200, ContentType: "application/javascript"}}
	current := map[string][]byte{
		"https://example.test/old.js": []byte("old source"),
		"https://example.test/new.js": []byte("new source"),
	}
	selected, complete := semgrepInputsForParent(current, parent)
	if !complete || len(selected) != 1 || string(selected["https://example.test/old.js"]) != "old source" {
		t.Fatalf("selected=%v complete=%t", selected, complete)
	}
	if _, complete = semgrepInputsForParent(map[string][]byte{}, parent); complete {
		t.Fatal("missing parent asset accepted")
	}
	extra := semgrepNewInputs(current, selected)
	if len(extra) != 1 || string(extra["https://example.test/new.js"]) != "new source" {
		t.Fatalf("new assets not selected for fresh analysis: %#v", extra)
	}
}

func TestSemgrepResumeEligibilityRejectsStatefulContext(t *testing.T) {
	base := model.Result{Endpoints: []model.Endpoint{{Method: "GET", Source: "crawl"}}}
	if !semgrepResumeEligible(base, nil, http.Header{}, nil, nil, nil) {
		t.Fatal("anonymous crawl should be eligible")
	}
	tests := []model.Result{
		{RequestHeaders: []string{"Cookie"}},
		{Workflow: []model.WorkflowRecord{{Outcome: "passed"}}},
		{Endpoints: []model.Endpoint{{Method: "POST", Source: "workflow"}}},
		{Endpoints: []model.Endpoint{{Method: "GET", Source: "request-file"}}},
	}
	for i, parent := range tests {
		if semgrepResumeEligible(parent, nil, http.Header{}, nil, nil, nil) {
			t.Errorf("stateful parent case %d accepted", i)
		}
	}
	if semgrepResumeEligible(base, nil, http.Header{"Authorization": {"Bearer secret"}}, nil, nil, nil) {
		t.Fatal("custom authentication header accepted")
	}
	if semgrepResumeEligible(base, &scan.SessionCookies{}, http.Header{}, nil, nil, nil) {
		t.Fatal("cookie session accepted")
	}
}
