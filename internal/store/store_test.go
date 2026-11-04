package store

import (
	"anubis/internal/model"
	"context"
	"os"
	"path/filepath"
	"testing"
)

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
	_, err = s.db.Exec(`ALTER TABLE scans DROP COLUMN progress_json;DROP TABLE endpoints;CREATE TABLE endpoints(id INTEGER PRIMARY KEY,scan_id TEXT NOT NULL REFERENCES scans(id),method TEXT NOT NULL,url TEXT NOT NULL,source TEXT NOT NULL,UNIQUE(scan_id,method,url));INSERT INTO endpoints VALUES(19,'legacy','POST','http://lab.example/','legacy-source');PRAGMA user_version=2;`)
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
