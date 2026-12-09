package webui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"anubis/internal/model"
	"anubis/internal/report"
	"anubis/internal/store"
)

func TestStartupRecoveryRespectsLockAndDeletionCommit(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	kept, deleted := strings.Repeat("a", 24), strings.Repeat("b", 24)
	if err := a.db.CreateScan(ctx, kept, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.db.SetStatus(ctx, kept, "running"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{kept, deleted} {
		dir := filepath.Join(a.home, "artifacts", ".deleting-"+id+"-0123456789abcdef")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "evidence"), []byte("saved"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	lock, err := workspaceLock(a.home)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if _, err := NewApp(ctx, a.db, a.home, a.exe); err != nil {
		t.Fatal(err)
	}
	record, err := a.db.Scan(ctx, kept)
	if err != nil || record.Status != "running" {
		t.Fatalf("active job changed: %+v %v", record, err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := NewApp(ctx, a.db, a.home, a.exe); err != nil {
		t.Fatal(err)
	}
	record, err = a.db.Scan(ctx, kept)
	if err != nil || record.Status != "interrupted" {
		t.Fatalf("stale job not recovered: %+v %v", record, err)
	}
	if data, err := os.ReadFile(filepath.Join(a.home, "artifacts", kept, "evidence")); err != nil || string(data) != "saved" {
		t.Fatalf("lost restored evidence: %q %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(a.home, "artifacts", ".deleting-"+deleted+"-0123456789abcdef")); !os.IsNotExist(err) {
		t.Fatal("committed deletion not finished", err)
	}
	if _, err := NewApp(ctx, a.db, a.home, a.exe); err != nil {
		t.Fatal("recovery not idempotent", err)
	}
}

func TestReportPaginationReviewExportAndRetry(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	id := strings.Repeat("c", 24)
	if err := a.db.CreateScan(ctx, id, nil); err != nil {
		t.Fatal(err)
	}
	result := model.Result{ID: id, Status: "partial"}
	for i := 0; i < 101; i++ {
		result.Findings = append(result.Findings, model.Finding{ID: fmt.Sprintf("f%03d", i), Title: fmt.Sprintf("Finding %03d", i), Status: "potential", Severity: "low"})
	}
	if err := a.db.SaveResult(ctx, result); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf": {a.csrf}, "finding_id": {"f100"}, "decision": {"accepted_risk"}, "note": {"reviewed locally"}}
	if w := appRequest(a, http.MethodPost, "/reports/"+id+"/triage", form); w.Code != 303 {
		t.Fatalf("review: %d %s", w.Code, w.Body.String())
	}
	first := appRequest(a, http.MethodGet, "/reports/"+id, nil)
	second := appRequest(a, http.MethodGet, "/reports/"+id+"?detail_page=2", nil)
	if first.Code != 200 || second.Code != 200 || strings.Contains(first.Body.String(), "Finding 100") || !strings.Contains(second.Body.String(), "Finding 100") {
		t.Fatal("detail pagination lost or duplicated records")
	}
	html := first.Body.String()
	previous := -1
	for _, heading := range []string{"<h2>Report summary", "<h2>Findings", "<h2>Coverage gaps and errors", "<h2>Exported files"} {
		index := strings.Index(html, heading)
		if index <= previous {
			t.Fatalf("report section missing or out of order: %s", heading)
		}
		previous = index
	}
	w := appRequest(a, http.MethodGet, "/reports/"+id+"/download/reviewed-report.json", nil)
	var exported struct {
		Result  model.Result          `json:"result"`
		Reviews []store.FindingReview `json:"reviews_newest_first"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &exported); err != nil {
		t.Fatal(err)
	}
	if w.Code != 200 || len(exported.Result.Findings) != 101 || len(exported.Reviews) != 1 || exported.Reviews[0].Decision != "accepted_risk" || exported.Result.Findings[100].Status != "potential" {
		t.Fatalf("incomplete reviewed export: %d", w.Code)
	}
	w = appRequest(a, http.MethodGet, "/reports/"+id+"/download/reviewed-report.md", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "reviewed locally") {
		t.Fatal("markdown lost review")
	}
	if w := appRequest(a, http.MethodPost, "/reports/"+id+"/export", nil); w.Code != 403 {
		t.Fatal("export missing CSRF protection")
	}
	w = appRequest(a, http.MethodPost, "/reports/"+id+"/export", url.Values{"csrf": {a.csrf}})
	if w.Code != 303 || report.ExportState(filepath.Join(a.home, "artifacts", id)) != "ready" {
		t.Fatalf("retry export: %d %s", w.Code, w.Body.String())
	}
}

func TestHistoryPaginationAndTargetedStatus(t *testing.T) {
	a := testApp(t)
	for i := 0; i < 55; i++ {
		id := fmt.Sprintf("%024x", i)
		if err := a.db.CreateScan(context.Background(), id, nil); err != nil {
			t.Fatal(err)
		}
	}
	first := appRequest(a, http.MethodGet, "/scans", nil)
	second := appRequest(a, http.MethodGet, "/scans?page=2", nil)
	if first.Code != 200 || second.Code != 200 || strings.Count(first.Body.String(), "<tr><td><a href=\"/scan/") != 50 || strings.Count(second.Body.String(), "<tr><td><a href=\"/scan/") != 5 {
		t.Fatal("history is not paginated")
	}
	for _, endpoint := range []string{"/api/status", "/api/status?id=" + fmt.Sprintf("%024x", 0)} {
		w := appRequest(a, http.MethodGet, endpoint, nil)
		var data struct {
			Total int
			Scans []struct{ ID string }
		}
		if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		want := 50
		if strings.Contains(endpoint, "?") {
			want = 1
		}
		if data.Total != 55 || len(data.Scans) != want {
			t.Fatalf("status totals/page: %+v", data)
		}
	}
}

func TestReportAndSiteMapPaginationStaysInsidePanel(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	paths := []string{"/reports", "/sitemap"}
	for _, path := range paths {
		w := appRequest(a, http.MethodGet, path, nil)
		if w.Code != 200 || strings.Contains(w.Body.String(), `aria-label="Pagination"`) || strings.Contains(w.Body.String(), ">Page 1</span>") {
			t.Fatalf("single-page %s shows pagination", path)
		}
	}
	for i := 0; i <= historyPageSize; i++ {
		id := fmt.Sprintf("%024x", i)
		if err := a.db.CreateScan(ctx, id, nil); err != nil {
			t.Fatal(err)
		}
		if err := a.db.SaveResult(ctx, model.Result{ID: id, Status: "completed"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range paths {
		for i, query := range []string{"", "?page=2"} {
			w := appRequest(a, http.MethodGet, path+query, nil)
			html := w.Body.String()
			pagination := strings.Index(html, `aria-label="Pagination"`)
			if w.Code != 200 || pagination == -1 || !strings.HasSuffix(strings.TrimSpace(html[:pagination]), `</tbody></table></div><nav class="actions pagination"`) {
				t.Fatalf("pagination must follow the table inside %s", path+query)
			}
			rel := []string{`rel="next"`, `rel="prev"`}[i]
			if !strings.Contains(html[pagination:], rel) {
				t.Fatalf("missing pagination link for %s", path+query)
			}
		}
	}
}

func TestExecutionCompletionDoesNotClaimCoverage(t *testing.T) {
	for _, stage := range []string{"complete", "crawl"} {
		view := viewScanProgress(store.Scan{Status: "partial", Progress: store.Progress{Stage: stage}})
		if stage == "complete" && (view.Percent == nil || *view.Percent != 100 || view.Execution != "Finished with coverage gaps") {
			t.Fatal(view)
		}
		if stage != "complete" && (view.Percent != nil || view.Execution != "Stopped with coverage gaps") {
			t.Fatal(view)
		}
	}
}
