package store

import (
	"anubis/internal/model"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestResultRatesLegacyFindingOnRead(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	const id = "legacy-rating"
	if err := s.CreateScan(ctx, id, nil); err != nil {
		t.Fatal(err)
	}
	legacy := `{"id":"legacy-rating","findings":[{"status":"potential","severity":"High"}]}`
	if _, err := s.db.ExecContext(ctx, "INSERT INTO scan_results(scan_id,result_json) VALUES(?,?)", id, legacy); err != nil {
		t.Fatal(err)
	}
	result, err := s.Result(ctx, id)
	if err != nil || len(result.Findings) != 1 {
		t.Fatalf("legacy result = %+v, error = %v", result, err)
	}
	f := result.Findings[0]
	if f.Severity != "high" || f.Confidence != "tentative" || !f.NeedsManualCheck || f.CVSS != nil {
		t.Fatalf("legacy finding = %+v", f)
	}
}

func TestDeleteScanRemovesRelatedRowsAndRejectsActiveScan(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	const id = "0123456789abcdef01234567"
	if err := s.CreateScan(ctx, id, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteScan(ctx, id); !errors.Is(err, ErrActiveScan) {
		t.Fatalf("active scan deletion: %v", err)
	}
	r := model.Result{ID: id, Status: "completed", Endpoints: []model.Endpoint{{URL: "http://lab.example/", Method: "GET"}}, Findings: []model.Finding{{ID: "f1", Status: "verified", Severity: "low", Title: "test"}}}
	if err := s.SaveResult(ctx, r); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "INSERT INTO executions(scan_id,tool,tool_version,status) VALUES(?,?,?,?)", id, "builtin", "1", "completed"); err != nil {
		t.Fatal(err)
	}
	const active = "000000000000000000000002"
	if err := s.CreateScan(ctx, active, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteScans(ctx, []string{id, active}); !errors.Is(err, ErrActiveScan) {
		t.Fatalf("bulk deletion should reject active scan: %v", err)
	}
	if _, err := s.Scan(ctx, id); err != nil {
		t.Fatalf("bulk deletion was not atomic: %v", err)
	}
	if err := s.DeleteScan(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Scan(ctx, id); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("scan row remains: %v", err)
	}
	for _, table := range []string{"scan_results", "executions", "endpoints", "findings"} {
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE scan_id=?", id).Scan(&count); err != nil || count != 0 {
			t.Fatalf("orphan rows in %s: %d %v", table, count, err)
		}
	}
}

func TestSnapshotKeepsPostAndRunningTimestamp(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if err = s.CreateScan(ctx, "snapshot", nil); err != nil {
		t.Fatal(err)
	}
	r := model.Result{ID: "snapshot", Status: "running", Endpoints: []model.Endpoint{{URL: "http://lab.example/", Method: "GET"}, {URL: "http://lab.example/", Method: "POST"}}}
	if err = s.SaveResult(ctx, r); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = s.db.QueryRow("SELECT COUNT(*) FROM endpoints WHERE scan_id='snapshot'").Scan(&count); err != nil || count != 2 {
		t.Fatal(count, err)
	}
	var unfinished bool
	if err = s.db.QueryRow("SELECT finished_at IS NULL FROM scans WHERE id='snapshot'").Scan(&unfinished); err != nil || !unfinished {
		t.Fatal("running snapshot marked finished", err)
	}
}

func TestCheckpointDefersNormalizedRowsAndRecoveryRestoresThem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checkpoint.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err = s.CreateScan(ctx, "interrupted", nil); err != nil {
		t.Fatal(err)
	}
	r := model.Result{ID: "interrupted", Status: "running", Endpoints: []model.Endpoint{{URL: "https://example.test/page", Method: "GET", Source: "crawl"}}, Findings: []model.Finding{{ID: "finding-1", Status: "potential", Severity: "low", Title: "test"}}}
	if err = s.SaveCheckpoint(ctx, r); err != nil {
		t.Fatal(err)
	}
	got, err := s.Result(ctx, r.ID)
	if err != nil || len(got.Endpoints) != 1 || len(got.Findings) != 1 {
		t.Fatalf("checkpoint snapshot unavailable: %+v %v", got, err)
	}
	for _, table := range []string{"endpoints", "findings"} {
		var count int
		if err = s.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil || count != 0 {
			t.Fatalf("%s written before final result: %d %v", table, count, err)
		}
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.RecoverInterrupted(ctx); err != nil {
		t.Fatal(err)
	}
	got, err = s.Result(ctx, r.ID)
	if err != nil || got.Status != "interrupted" {
		t.Fatalf("interrupted snapshot status: %+v %v", got, err)
	}
	for _, table := range []string{"endpoints", "findings"} {
		var count int
		if err = s.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil || count != 1 {
			t.Fatalf("%s not restored on recovery: %d %v", table, count, err)
		}
	}
}

func TestSchemaTwoMigrationPreservesRowsAndSeparatesContexts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err = s.CreateScan(ctx, "legacy", nil); err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Exec(`ALTER TABLE scans DROP COLUMN progress_json;DROP TABLE finding_reviews;DROP TABLE endpoints;CREATE TABLE endpoints(id INTEGER PRIMARY KEY,scan_id TEXT NOT NULL REFERENCES scans(id),method TEXT NOT NULL,url TEXT NOT NULL,source TEXT NOT NULL,UNIQUE(scan_id,method,url));INSERT INTO endpoints VALUES(19,'legacy','POST','http://lab.example/','legacy-source');PRAGMA user_version=2;`)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var source, method string
	if err = s.db.QueryRow("SELECT source,method FROM endpoints WHERE id=19").Scan(&source, &method); err != nil || source != "legacy-source" || method != "POST" {
		t.Fatal("legacy row changed", err)
	}
	r := model.Result{ID: "legacy", Status: "partial", Endpoints: []model.Endpoint{{URL: "http://lab.example/", Method: "POST", ContextID: "request:1"}, {URL: "http://lab.example/", Method: "POST", ContextID: "request:2"}}}
	if err = s.SaveResult(ctx, r); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = s.db.QueryRow("SELECT COUNT(*) FROM endpoints WHERE scan_id='legacy'").Scan(&count); err != nil || count != 3 {
		t.Fatal("request contexts collapsed", count, err)
	}
}

func TestProgressPersistsWithoutResult(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "progress.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if err = s.CreateScan(ctx, "live", nil); err != nil {
		t.Fatal(err)
	}
	if err = s.SetStatus(ctx, "live", "running"); err != nil {
		t.Fatal(err)
	}
	want := Progress{Stage: "crawl", Message: "fetching routes", ActiveTools: []string{"katana"}, Requests: 12, Endpoints: 7}
	if err = s.UpdateProgress(ctx, "live", want); err != nil {
		t.Fatal(err)
	}
	got, err := s.Scan(ctx, "live")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "running" || got.Progress.Stage != want.Stage || got.Progress.Message != want.Message || got.Progress.Requests != 12 || got.Progress.Endpoints != 7 || len(got.Progress.ActiveTools) != 1 {
		t.Fatalf("progress not persisted: %+v", got)
	}
	if _, err = s.Result(ctx, "live"); err == nil {
		t.Fatal("unexpected result snapshot")
	}
}

func TestMigrationAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "anubis.db")
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	if e = s.CreateScan(ctx, "test-scan", map[string]any{"include": []string{"example.com"}}); e != nil {
		t.Fatal(e)
	}
	if e = s.CreateScan(ctx, "test-scan", nil); e == nil {
		t.Fatal("duplicate ID accepted")
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	scans, e := s.ListScans(ctx)
	if e != nil || len(scans) != 1 || scans[0].Status != "created" {
		t.Fatal(scans, e)
	}
	info, e := os.Stat(path)
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("insecure database permissions", e)
	}
	if _, e = s.db.Exec("INSERT INTO endpoints(scan_id,method,url,source) VALUES('missing','GET','https://example.com','test')"); e == nil {
		t.Fatal("foreign key not enforced")
	}
}

func TestRejectFutureSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "future.db")
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.db.Exec("PRAGMA user_version=999"); e != nil {
		t.Fatal(e)
	}
	s.Close()
	if s, e = Open(path); e == nil {
		s.Close()
		t.Fatal("future schema accepted")
	}
}
