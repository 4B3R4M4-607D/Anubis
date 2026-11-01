package cli

import (
	"strings"
	"testing"

	"anubis/internal/model"
)

// The pipeline gate must be explicit, must not treat observations as failures and
// must report counts.
func TestFailOnThreshold(t *testing.T) {
	result := model.Result{ID: "scanid", Findings: []model.Finding{
		{Status: "observation", Title: "Missing Content-Security-Policy"},
		{Status: "potential", Title: "Unescaped HTML input reflection"},
		{Status: "verified", Title: "Error-based SQL injection"},
	}}
	if err := failOnThreshold("none", result); err != nil {
		t.Fatalf("none mode failed the scan: %v", err)
	}
	if err := failOnThreshold("verified", result); err == nil || !strings.Contains(err.Error(), "1 verified") {
		t.Fatalf("verified mode did not fail with a count: %v", err)
	}
	if err := failOnThreshold("any", result); err == nil || !strings.Contains(err.Error(), "2 potential/verified") {
		t.Fatalf("any mode did not count potential+verified: %v", err)
	}
	observationsOnly := model.Result{ID: "scanid", Findings: []model.Finding{{Status: "observation"}}}
	if err := failOnThreshold("any", observationsOnly); err != nil {
		t.Fatalf("observation-only result tripped the gate: %v", err)
	}
	potentialOnly := model.Result{ID: "scanid", Findings: []model.Finding{{Status: "potential"}}}
	if err := failOnThreshold("verified", potentialOnly); err != nil {
		t.Fatalf("verified mode tripped on a potential lead: %v", err)
	}
	empty := model.Result{ID: "scanid"}
	for _, mode := range []string{"none", "verified", "any"} {
		if err := failOnThreshold(mode, empty); err != nil {
			t.Fatalf("%s mode failed an empty result: %v", mode, err)
		}
	}
}
