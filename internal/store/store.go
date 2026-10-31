package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"anubis/internal/model"

	_ "github.com/mattn/go-sqlite3"
)

type Store struct{ db *sql.DB }
type Scan struct {
	ID        string          `json:"id"`
	Status    string          `json:"status"`
	Scope     json.RawMessage `json:"scope"`
	CreatedAt string          `json:"created_at"`
}

func Open(path string) (*Store, error) {
	// Create with private permissions before SQLite creates journal sidecars.
	f, e := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = f.Close(); e != nil {
		return nil, e
	}
	db, e := sql.Open("sqlite3", path)
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, q := range []string{"PRAGMA busy_timeout=5000", "PRAGMA foreign_keys=ON", "PRAGMA journal_mode=WAL"} {
		if _, e = db.ExecContext(ctx, q); e != nil {
			db.Close()
			return nil, e
		}
	}
	if e = s.migrate(ctx); e != nil {
		db.Close()
		return nil, e
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate(ctx context.Context) error {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var version int
	if e = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); e != nil {
		return e
	}
	if version > 3 {
		return fmt.Errorf("database schema %d is newer than supported schema 3", version)
	}
	if version == 0 {
		_, e = tx.ExecContext(ctx, `
CREATE TABLE scans (
 id TEXT PRIMARY KEY,
 status TEXT NOT NULL CHECK(status IN ('created','running','completed','partial','failed','cancelled','interrupted')),
 scope_json TEXT NOT NULL,
 created_at TEXT NOT NULL,
 finished_at TEXT
);
CREATE TABLE executions (
 id INTEGER PRIMARY KEY,
 scan_id TEXT NOT NULL REFERENCES scans(id),
 tool TEXT NOT NULL,
 tool_version TEXT NOT NULL,
 status TEXT NOT NULL,
 error_category TEXT,
 exit_code INTEGER,
 stderr_ref TEXT
);
CREATE TABLE endpoints (
 id INTEGER PRIMARY KEY,
 scan_id TEXT NOT NULL REFERENCES scans(id),
 method TEXT NOT NULL,
 url TEXT NOT NULL,
 source TEXT NOT NULL,
 UNIQUE(scan_id,method,url)
);
CREATE TABLE findings (
 id INTEGER PRIMARY KEY,
 scan_id TEXT NOT NULL REFERENCES scans(id),
 fingerprint TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('observation','potential','verified','invalidated')),
 severity TEXT NOT NULL,
 title TEXT NOT NULL,
 evidence_json TEXT NOT NULL,
 UNIQUE(scan_id,fingerprint)
);
CREATE INDEX findings_scan_status ON findings(scan_id,status);
PRAGMA user_version=1;
`)
		if e != nil {
			return e
		}
	}
	if version < 2 {
		if _, e = tx.ExecContext(ctx, `CREATE TABLE scan_results(scan_id TEXT PRIMARY KEY REFERENCES scans(id), result_json TEXT NOT NULL); PRAGMA user_version=2;`); e != nil {
			return e
		}
	}
	if version < 3 {
		if _, e = tx.ExecContext(ctx, `CREATE TABLE endpoints_v3 (
 id INTEGER PRIMARY KEY, scan_id TEXT NOT NULL REFERENCES scans(id), context_id TEXT NOT NULL DEFAULT 'scan',
 method TEXT NOT NULL, url TEXT NOT NULL, source TEXT NOT NULL, UNIQUE(scan_id,context_id,method,url));
 INSERT INTO endpoints_v3(id,scan_id,context_id,method,url,source) SELECT id,scan_id,'scan',method,url,source FROM endpoints;
 DROP TABLE endpoints; ALTER TABLE endpoints_v3 RENAME TO endpoints; PRAGMA user_version=3;`); e != nil {
			return e
		}
	}
	return tx.Commit()
}

func (s *Store) SaveResult(ctx context.Context, r model.Result) error {
	b, e := json.Marshal(r)
	if e != nil {
		return e
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "UPDATE scans SET status=?, finished_at=CASE WHEN ?='running' THEN NULL ELSE ? END WHERE id=?", r.Status, r.Status, time.Now().UTC().Format(time.RFC3339Nano), r.ID); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO scan_results(scan_id,result_json) VALUES(?,?) ON CONFLICT(scan_id) DO UPDATE SET result_json=excluded.result_json", r.ID, string(b)); e != nil {
		return e
	}
	for _, ep := range r.Endpoints {
		if _, e = tx.ExecContext(ctx, "INSERT OR IGNORE INTO endpoints(scan_id,context_id,method,url,source) VALUES(?,?,?,?,?)", r.ID, endpointContext(ep.ContextID), endpointMethod(ep.Method), ep.URL, ep.Source); e != nil {
			return e
		}
	}
	for _, f := range r.Findings {
		evidence, e := json.Marshal(f)
		if e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, `INSERT INTO findings(scan_id,fingerprint,status,severity,title,evidence_json) VALUES(?,?,?,?,?,?) ON CONFLICT(scan_id,fingerprint) DO UPDATE SET status=excluded.status,evidence_json=excluded.evidence_json`, r.ID, f.ID, f.Status, f.Severity, f.Title, string(evidence)); e != nil {
			return e
		}
	}
	return tx.Commit()
}

func (s *Store) Result(ctx context.Context, id string) (model.Result, error) {
	var raw string
	var r model.Result
	if e := s.db.QueryRowContext(ctx, "SELECT result_json FROM scan_results WHERE scan_id=?", id).Scan(&raw); e != nil {
		return r, e
	}
	e := json.Unmarshal([]byte(raw), &r)
	return r, e
}

func (s *Store) SetStatus(ctx context.Context, id, status string) error {
	_, e := s.db.ExecContext(ctx, "UPDATE scans SET status=? WHERE id=?", status, id)
	return e
}

// Call only while holding the per-home exclusive scan lock.
func (s *Store) RecoverInterrupted(ctx context.Context) error {
	_, e := s.db.ExecContext(ctx, "UPDATE scans SET status='interrupted' WHERE status IN ('created','running')")
	return e
}

func (s *Store) FailRunning(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE scans SET status='failed',finished_at=? WHERE id=? AND status='running'", time.Now().UTC().Format(time.RFC3339Nano), id)
	return err
}

func (s *Store) CreateScan(ctx context.Context, id string, scope any) error {
	b, e := json.Marshal(scope)
	if e != nil {
		return e
	}
	_, e = s.db.ExecContext(ctx, "INSERT INTO scans(id,status,scope_json,created_at) VALUES(?, 'created', ?, ?)", id, string(b), time.Now().UTC().Format(time.RFC3339Nano))
	return e
}

func (s *Store) ListScans(ctx context.Context) ([]Scan, error) {
	rows, e := s.db.QueryContext(ctx, "SELECT id,status,scope_json,created_at FROM scans ORDER BY created_at DESC")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	result := []Scan{}
	for rows.Next() {
		var scan Scan
		var scope string
		if e = rows.Scan(&scan.ID, &scan.Status, &scope, &scan.CreatedAt); e != nil {
			return nil, e
		}
		scan.Scope = json.RawMessage(scope)
		result = append(result, scan)
	}
	return result, rows.Err()
}

func endpointMethod(method string) string {
	if method == "" {
		return "GET"
	}
	return method
}

func (s *Store) ScanScope(ctx context.Context, id string) (json.RawMessage, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, "SELECT scope_json FROM scans WHERE id=?", id).Scan(&raw)
	return json.RawMessage(raw), err
}

func endpointContext(context string) string {
	if context == "" {
		return "scan"
	}
	return context
}
