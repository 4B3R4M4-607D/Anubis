package model

import "testing"

const testCVSS31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

func TestSeverityBoundariesAndManualReview(t *testing.T) {
	for _, tc := range []struct{ score, severity string }{
		{"0.0", "none"}, {"0.1", "low"}, {"3.9", "low"}, {"4", "medium"},
		{"6.9", "medium"}, {"7.0", "high"}, {"8.9", "high"}, {"9", "critical"}, {"10.0", "critical"},
	} {
		f := RateFinding(Finding{Status: "potential", Severity: "info", CVSS: AdvisoryCVSS("", tc.score)})
		if f.Severity != tc.severity || f.SeverityBasis != "reported score" || f.Status != "potential" ||
			f.Confidence != "tentative" || !f.NeedsManualCheck || f.CVSS == nil || f.CVSS.Vector != "" {
			t.Errorf("score %s: %+v", tc.score, f)
		}
	}
	for _, score := range []string{"-1", "10.1", "NaN", "+Inf", "high", "8.95", ""} {
		if rating := AdvisoryCVSS("", score); rating != nil {
			t.Errorf("invalid score %q produced %+v", score, rating)
		}
	}
	for _, invalid := range []string{"CVSS:3.1/AV:N", "CVSS:4.0/AV:N", "CVSS:2.0/AV:N"} {
		if rating := AdvisoryCVSS(invalid, "9"); rating != nil {
			t.Errorf("unsupported vector %q produced %+v", invalid, rating)
		}
	}
}

func TestCVSSBaseVectorAndVerdicts(t *testing.T) {
	for _, tc := range []struct {
		version, vector string
		score           float64
	}{
		{"3.0", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},
		{"3.1", testCVSS31, 9.8},
		{"4.0", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10},
	} {
		rating := AdvisoryCVSS(tc.vector+"/E:P", "4.2")
		if rating == nil || rating.Score != tc.score || rating.Version != tc.version || rating.Vector != tc.vector {
			t.Fatalf("unexpected base score for %s: %+v", tc.version, rating)
		}
		f := RateFinding(Finding{Status: "potential", Confidence: "firm", CVSS: rating})
		if f.Status != "potential" || f.Severity != "critical" || f.Confidence != "firm" || !f.NeedsManualCheck {
			t.Errorf("rating changed evidence status: %+v", f)
		}
	}
	f := RateFinding(Finding{Status: "verified", Severity: " Low "})
	if f.Confidence != "certain" || f.NeedsManualCheck || f.CVSS != nil || f.SeverityBasis != "assessment" {
		t.Errorf("legacy verified finding: %+v", f)
	}
	f = RateFinding(Finding{Status: "observation", Severity: "invalid"})
	if f.Confidence != "" || f.NeedsManualCheck || f.Severity != "unrated" {
		t.Errorf("legacy observation: %+v", f)
	}
}
