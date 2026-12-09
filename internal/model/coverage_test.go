package model

import "testing"

func TestBuildAssetCoverage(t *testing.T) {
	r := Result{
		AssetAttempts: map[string]map[string]int{"dead.example": {"crawl": 2}, "live.example": {"verify": 3}},
		Endpoints: []Endpoint{
			{URL: "https://LIVE.example.:444/", StatusCode: 401, Cached: true},
			{URL: "https://live.example/next", StatusCode: 500},
			{URL: "https://responded.example/", StatusCode: 301},
		},
		Frontier: []PendingRequest{{URL: "https://live.example/next", ResumeAllowed: true}, {URL: "https://live.example/?needs=input"}},
		Issues: []Issue{
			{URL: "https://dead.example/", Stage: "crawl", Reason: "timeout", Count: 2},
			{URL: "https://live.example/", Stage: "coverage", Reason: "request budget"},
			{URL: "https://excluded.example/", Stage: "scope", Reason: "excluded"},
		},
	}
	rows := BuildAssetCoverage(r, []string{"*.example", "dead.example", "live.example", "untouched.example"})
	if len(rows) != 4 {
		t.Fatalf("unexpected asset rows: %+v", rows)
	}
	dead, live, responded, untouched := rows[0], rows[1], rows[2], rows[3]
	if dead.State() != "Attempted · no saved HTTP response" || dead.IssueCounts["crawl"] != 2 {
		t.Errorf("dead: %+v", dead)
	}
	if live.State() != "Verification attempted" || live.Responses != 2 || live.AccessErrors != 1 || live.ServerErrors != 1 || live.Cached != 1 || live.SavedGETs != 2 || live.ResumableGETs != 1 || live.InputGETs != 1 {
		t.Errorf("live: %+v", live)
	}
	if responded.State() != "HTTP response recorded" || responded.ExplicitScope || untouched.State() != "No HTTP activity recorded" || !untouched.ExplicitScope {
		t.Errorf("responded: %+v, untouched: %+v", responded, untouched)
	}
}
