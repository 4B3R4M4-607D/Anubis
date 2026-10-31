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
