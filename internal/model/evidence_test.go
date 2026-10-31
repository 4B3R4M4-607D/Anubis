package model

import (
	"reflect"
	"testing"
)

func TestEvidenceCorrelationKeepsVerdictsAndContexts(t *testing.T) {
	r := Result{ID: "scan-a", Findings: []Finding{
		{ID: "a", Tool: "builtin", Title: "Unescaped HTML input reflection", URL: "https://app.example/search?q=one", Parameter: "q", Status: "potential"},
		{ID: "b", Tool: "dalfox", Title: "Dalfox XSS candidate", URL: "https://app.example/search?q=two", Parameter: "q", Status: "potential"},
		{ID: "c", Tool: "builtin", Title: "Unescaped POST HTML input reflection", URL: "https://app.example/search?q=one", Parameter: "q", Method: "POST", Status: "potential"},
		{ID: "d", Tool: "builtin", ContextID: "request:1", Title: "Unescaped HTML input reflection", URL: "https://app.example/search?q=one", Parameter: "q", Status: "potential"},
		{ID: "e", Tool: "builtin", Title: "Unescaped HTML input reflection", URL: "https://app.example:8443/search?q=one", Parameter: "q", Status: "potential"},
	}}
	IndexEvidence(&r)
	if len(r.Evidence) != 5 || len(r.Correlations) != 4 {
		t.Fatal("bad correlation counts", r.Correlations)
	}
	if r.Findings[0].CorrelationID != r.Findings[1].CorrelationID {
		t.Fatal("related GET candidates not linked")
	}
	for _, f := range r.Findings {
		if f.Status != "potential" || f.EvidenceID == "" {
			t.Fatal("verdict changed or provenance missing")
		}
	}
	before := append([]EvidenceRecord(nil), r.Evidence...)
	IndexEvidence(&r)
	if !reflect.DeepEqual(before, r.Evidence) {
		t.Fatal("index not idempotent")
	}
}

func TestUnknownTemplateMethodDoesNotCorrelateAsGET(t *testing.T) {
	r := Result{ID: "scan-method", Findings: []Finding{
		{ID: "get", Tool: "builtin", Title: "SQL injection candidate", URL: "https://app.example/item?id=1", Parameter: "id"},
		{ID: "template", Tool: "nuclei/test", Title: "SQL injection candidate", URL: "https://app.example/item?id=1", Parameter: "id"},
	}}
	IndexEvidence(&r)
	if r.EvidenceVersion != 1 || r.Findings[1].Method != "UNKNOWN" || len(r.Correlations) != 2 {
		t.Fatal("unknown template method was treated as GET", r)
	}
}
