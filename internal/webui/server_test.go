package webui

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"anubis/internal/model"
	"anubis/internal/store"
)

func TestReaderEscapesTargetContent(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.CreateScan(context.Background(), "test", nil)
	err = db.SaveResult(context.Background(), model.Result{ID: "test", Status: "partial", Findings: []model.Finding{{ID: "1", Status: "potential", Title: "<script>alert(1)</script>", Evidence: "<img src=x onerror=alert(1)>"}}})
	if err != nil {
		t.Fatal(err)
	}
	h := Handler(db)
	for _, tc := range []struct {
		method, url, origin string
		status              int
	}{{"GET", "http://127.0.0.1:6969/scan/test", "", 200}, {"POST", "http://127.0.0.1:6969/", "", 405}, {"GET", "http://evil.example/", "", 403}, {"GET", "http://127.0.0.1:6969/", "https://evil.example", 403}} {
		r := httptest.NewRequest(tc.method, tc.url, nil)
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatal(w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "<script>") || strings.Contains(w.Body.String(), "<img src=x") {
			t.Fatal("stored HTML injection")
		}
	}
}

func TestRunningScanShowsProgressBeforeFirstResult(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err = db.CreateScan(ctx, "live", nil); err != nil {
		t.Fatal(err)
	}
	if err = db.SetStatus(ctx, "live", "running"); err != nil {
		t.Fatal(err)
	}
	if err = db.UpdateProgress(ctx, "live", store.Progress{Stage: "katana", Message: "crawling seed", ActiveTools: []string{"katana"}, Requests: 41}); err != nil {
		t.Fatal(err)
	}
	h := Handler(db)
	for _, path := range []string{"/", "/scan/live"} {
		r := httptest.NewRequest("GET", "http://127.0.0.1:6969"+path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "katana") || (path == "/scan/live" && !strings.Contains(w.Body.String(), "crawling seed")) {
			t.Fatalf("live progress missing on %s: status=%d body=%s", path, w.Code, w.Body.String())
		}
		if path == "/scan/live" {
			for _, section := range []string{"<details", "Live progress"} {
				if !strings.Contains(w.Body.String(), section) {
					t.Errorf("collapsible section %q missing from scan page", section)
				}
			}
			if strings.Contains(w.Body.String(), `http-equiv="refresh"`) {
				t.Error("scan page still forces a full-page refresh")
			}
			for _, want := range []string{`data-section="progress"`, `data-scan-status`, `data-no-result`, `setTimeout(poll,3000)`, `replaceChildren(summary`, `added.addEventListener("toggle",save)`} {
				if !strings.Contains(w.Body.String(), want) {
					t.Errorf("incremental live refresh behavior %q missing", want)
				}
			}
		}
	}
}

func TestScanResultSectionsAreCollapsible(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err = db.CreateScan(ctx, "sections", nil); err != nil {
		t.Fatal(err)
	}
	if err = db.SaveResult(ctx, model.Result{ID: "sections", Status: "partial"}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "http://127.0.0.1:6969/scan/sections", nil)
	w := httptest.NewRecorder()
	Handler(db).ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	csp := w.Header().Get("Content-Security-Policy")
	parts := strings.Split(csp, "script-src 'nonce-")
	if len(parts) != 2 {
		t.Fatalf("script nonce missing from CSP: %s", csp)
	}
	nonce := strings.SplitN(parts[1], "'", 2)[0]
	if nonce == "" || !strings.Contains(w.Body.String(), `nonce="`+nonce+`"`) || !strings.Contains(w.Body.String(), "sessionStorage") {
		t.Fatal("section state persistence script is missing its CSP nonce or storage logic")
	}
	if !strings.Contains(csp, "connect-src 'self'") {
		t.Fatal("CSP must allow same-origin polling for live scan updates")
	}
	for _, section := range []string{"Findings (0)", "Coverage gaps and errors (0)", "Endpoints (0)"} {
		if !strings.Contains(w.Body.String(), section) {
			t.Errorf("collapsible section %q missing", section)
		}
	}
}
