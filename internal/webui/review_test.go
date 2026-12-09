package webui

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"anubis/internal/model"
)

func TestReportReviewHistoryAndRecovery(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	first, second, other := strings.Repeat("a", 24), strings.Repeat("b", 24), strings.Repeat("c", 24)
	for _, id := range []string{first, second, other} {
		project := "project-a"
		if id == other {
			project = "project-b"
		}
		if err := a.db.CreateScan(ctx, id, map[string]any{"project_id": project, "include": []string{"https://asset.example", "https://unseen.example"}}); err != nil {
			t.Fatal(err)
		}
		result := model.Result{
			ID: id, Status: "partial", AssetAttemptTelemetry: true,
			AssetAttempts:   map[string]map[string]int{"asset.example": {"crawl": 2, "verify": 1}},
			Endpoints:       []model.Endpoint{{URL: "https://asset.example/", StatusCode: 403}},
			FrontierVersion: 1, FrontierLimited: true,
			ToolRuns: []model.ToolRun{{Name: "nuclei", Status: "partial", TemplateSHA256: "fixture-snapshot"}},
			Frontier: []model.PendingRequest{{URL: "https://asset.example/next", ResumeAllowed: true}, {URL: "https://asset.example/other"}},
			Findings: []model.Finding{{ID: id + "-finding", Title: "Example finding", Status: "potential", Tool: "example", URL: "https://asset.example/?q=" + id, Parameter: "q"}},
		}
		if err := a.db.SaveResult(ctx, result); err != nil {
			t.Fatal(err)
		}
	}

	form := url.Values{"finding_id": {first + "-finding"}, "decision": {"accepted_risk"}, "note": {"Reviewed <sample>"}}
	if w := appRequest(a, http.MethodPost, "/reports/"+first+"/triage", form); w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF status %d", w.Code)
	}
	form.Set("csrf", a.csrf)
	form.Set("finding_id", second+"-finding")
	if w := appRequest(a, http.MethodPost, "/reports/"+first+"/triage", form); w.Code != http.StatusNotFound {
		t.Fatalf("finding from another report accepted, status %d", w.Code)
	}
	form.Set("finding_id", first+"-finding")
	if w := appRequest(a, http.MethodPost, "/reports/"+first+"/triage", form); w.Code != http.StatusSeeOther {
		t.Fatalf("review status %d: %s", w.Code, w.Body.String())
	}
	read := func(path string) string {
		t.Helper()
		w := appRequest(a, http.MethodGet, path, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("read %s: %d %s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	if html := read("/reports/" + first + "?triage=pending"); !strings.Contains(html, "No findings awaiting manual review.") {
		t.Fatal("reviewed finding remains in the pending queue")
	}
	if html := read("/reports/" + second + "?triage=pending"); !strings.Contains(html, "Reviewed &lt;sample&gt;") || !strings.Contains(html, "Example finding") || strings.Contains(html, "Reviewed <sample>") {
		t.Fatal("the new finding must remain pending and display escaped prior review history")
	}
	if html := read("/reports/" + other); strings.Contains(html, "Reviewed &lt;sample&gt;") {
		t.Fatal("history crossed projects")
	}
	html := read("/reports/" + first)
	for _, want := range []string{"Asset coverage · 2", "unseen.example", "Verification attempted", "401/403 1", "1 resumable", "queue was truncated", "fixture-snapshot"} {
		if !strings.Contains(html, want) {
			t.Errorf("missing report text %q", want)
		}
	}
	finding, err := a.db.Result(ctx, first)
	if err != nil || finding.Findings[0].Status != "potential" {
		t.Fatal("triage changed the original scan result", err)
	}
	if err := a.db.DeleteScans(ctx, []string{first}); err != nil {
		t.Fatal(err)
	}
	if html := read("/reports/" + second); strings.Contains(html, "Reviewed &lt;sample&gt;") {
		t.Fatal("deleting a report must delete its history entries")
	}
}
