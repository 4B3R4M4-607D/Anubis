package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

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
