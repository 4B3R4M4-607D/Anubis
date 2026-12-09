package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"anubis/internal/model"

	"github.com/mattn/go-sqlite3"
)

type Store struct{ db, exportDB *sql.DB }

const driverName = "anubis-sqlite"

func init() {
	sql.Register(driverName, &sqlite3.SQLiteDriver{ConnectHook: func(conn *sqlite3.SQLiteConn) error {
		return conn.RegisterFunc("anubis_severity_rank", func(fields string) int {
			var f model.Finding
			_ = json.Unmarshal([]byte(fields), &f)
			return model.SeverityRank(model.RateFinding(f).Severity)
		}, true)
	}})
}

var ErrActiveScan = errors.New("scan is still active")

type Progress struct {
	Stage          string         `json:"stage,omitempty"`
	Message        string         `json:"message,omitempty"`
	ActiveTools    []string       `json:"active_tools,omitempty"`
	UpdatedAt      time.Time      `json:"updated_at,omitempty"`
	Elapsed        time.Duration  `json:"elapsed_ns,omitempty"`
	TimeRemaining  time.Duration  `json:"time_remaining_ns,omitempty"`
	Requests       int            `json:"requests,omitempty"`
	Retries        int            `json:"retries,omitempty"`
	Pages          int            `json:"pages,omitempty"`
	Endpoints      int            `json:"endpoints,omitempty"`
	Findings       int            `json:"findings,omitempty"`
	RequestsByTool map[string]int `json:"requests_by_tool,omitempty"`
}

type Scan struct {
	ID        string          `json:"id"`
	Status    string          `json:"status"`
	Scope     json.RawMessage `json:"scope"`
	CreatedAt string          `json:"created_at"`
	Progress  Progress        `json:"progress"`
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
	db, e := sql.Open(driverName, path)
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
	absolute, e := filepath.Abs(path)
	if e != nil {
		db.Close()
		return nil, e
	}
	uri := url.URL{Scheme: "file", Path: absolute, RawQuery: "mode=ro&_busy_timeout=5000&_query_only=1"}
	s.exportDB, e = sql.Open(driverName, uri.String())
	if e != nil {
		db.Close()
		return nil, e
	}
	s.exportDB.SetMaxOpenConns(1)
	return s, nil
}

func (s *Store) Close() error { return errors.Join(s.exportDB.Close(), s.db.Close()) }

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
	if version > 5 {
		return fmt.Errorf("database schema %d is newer than supported schema 5", version)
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
	if version < 4 {
		if _, e = tx.ExecContext(ctx, `ALTER TABLE scans ADD COLUMN progress_json TEXT NOT NULL DEFAULT '{}'; PRAGMA user_version=4;`); e != nil {
			return e
		}
	}
	if version < 5 {
		if _, e = tx.ExecContext(ctx, `CREATE TABLE finding_reviews (
 id INTEGER PRIMARY KEY, scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
 finding_id TEXT NOT NULL, review_key TEXT NOT NULL,
 decision TEXT NOT NULL CHECK(decision IN ('confirmed','false_positive','accepted_risk','needs_review')),
 note TEXT NOT NULL, reviewed_at TEXT NOT NULL);
 CREATE INDEX finding_reviews_history ON finding_reviews(review_key,id);
 CREATE INDEX finding_reviews_scan ON finding_reviews(scan_id);
 PRAGMA user_version=5;`); e != nil {
			return e
		}
	}
	if _, e = tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS scans_created_order ON scans(created_at DESC,id DESC); CREATE INDEX IF NOT EXISTS finding_reviews_latest ON finding_reviews(scan_id,finding_id,id DESC)`); e != nil {
		return e
	}
	return tx.Commit()
}

func (s *Store) SaveResult(ctx context.Context, r model.Result) error {
	return s.saveResult(ctx, r, true)
}

// SaveCheckpoint persists the complete resumable snapshot without rewriting the
// normalized endpoint and finding tables on every crawl batch. SaveResult fills
// those tables when the scan finishes, including partial or cancelled results.
func (s *Store) SaveCheckpoint(ctx context.Context, r model.Result) error {
	return s.saveResult(ctx, r, false)
}

func (s *Store) saveResult(ctx context.Context, r model.Result, normalize bool) error {
	r.Findings = model.RatedFindings(r.Findings)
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
	if !normalize {
		return tx.Commit()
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
		if _, e = tx.ExecContext(ctx, `INSERT INTO findings(scan_id,fingerprint,status,severity,title,evidence_json) VALUES(?,?,?,?,?,?) ON CONFLICT(scan_id,fingerprint) DO UPDATE SET status=excluded.status,severity=excluded.severity,evidence_json=excluded.evidence_json`, r.ID, f.ID, f.Status, f.Severity, f.Title, string(evidence)); e != nil {
			return e
		}
	}
	return tx.Commit()
}

func (s *Store) Result(ctx context.Context, id string) (model.Result, error) {
	return s.result(ctx, id, 0)
}

var ErrResultTooLarge = errors.New("result exceeds the rebuild budget")

// ResultForRebuild bounds the old exporter, which still decodes a full result.
func (s *Store) ResultForRebuild(ctx context.Context, id string) (model.Result, error) {
	return s.result(ctx, id, 128<<20)
}

func (s *Store) result(ctx context.Context, id string, limit int) (model.Result, error) {
	var raw sql.NullString
	var r model.Result
	db := s.db
	if limit > 0 {
		db = s.exportDB
	}
	if e := db.QueryRowContext(ctx, `SELECT CASE WHEN ?=0 OR length(CAST(result_json AS BLOB))<=? THEN result_json END FROM scan_results WHERE scan_id=?`, limit, limit, id).Scan(&raw); e != nil {
		return r, e
	}
	if !raw.Valid {
		return r, ErrResultTooLarge
	}
	e := json.Unmarshal([]byte(raw.String), &r)
	if e == nil {
		r.Findings = model.RatedFindings(r.Findings)
	}
	return r, e
}

func (s *Store) SetStatus(ctx context.Context, id, status string) error {
	_, e := s.db.ExecContext(ctx, "UPDATE scans SET status=? WHERE id=?", status, id)
	return e
}

func (s *Store) UpdateProgress(ctx context.Context, id string, progress Progress) error {
	progress.UpdatedAt = time.Now().UTC()
	b, err := json.Marshal(progress)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "UPDATE scans SET progress_json=? WHERE id=?", string(b), id)
	return err
}

// Call only while holding the per-home exclusive scan lock.
func (s *Store) RecoverInterrupted(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT scan_results.result_json FROM scan_results
		JOIN scans ON scans.id=scan_results.scan_id WHERE scans.status IN ('created','running')`)
	if err != nil {
		return err
	}
	var snapshots []model.Result
	for rows.Next() {
		var raw string
		if err = rows.Scan(&raw); err != nil {
			rows.Close()
			return err
		}
		var r model.Result
		if err = json.Unmarshal([]byte(raw), &r); err != nil {
			rows.Close()
			return err
		}
		snapshots = append(snapshots, r)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, r := range snapshots {
		r.Status = "interrupted"
		r.ExecutionStatus = "interrupted"
		r.CoverageStatus = "limited"
		r.Findings = model.RatedFindings(r.Findings)
		encoded, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE scan_results SET result_json=? WHERE scan_id=?", string(encoded), r.ID); err != nil {
			return err
		}
		for _, ep := range r.Endpoints {
			if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO endpoints(scan_id,context_id,method,url,source) VALUES(?,?,?,?,?)", r.ID, endpointContext(ep.ContextID), endpointMethod(ep.Method), ep.URL, ep.Source); err != nil {
				return err
			}
		}
		for _, f := range r.Findings {
			evidence, err := json.Marshal(f)
			if err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO findings(scan_id,fingerprint,status,severity,title,evidence_json) VALUES(?,?,?,?,?,?) ON CONFLICT(scan_id,fingerprint) DO UPDATE SET status=excluded.status,severity=excluded.severity,evidence_json=excluded.evidence_json`, r.ID, f.ID, f.Status, f.Severity, f.Title, string(evidence)); err != nil {
				return err
			}
		}
	}
	if _, err = tx.ExecContext(ctx, "UPDATE scans SET status='interrupted' WHERE status IN ('created','running')"); err != nil {
		return err
	}
	return tx.Commit()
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
	_, e = s.db.ExecContext(ctx, "INSERT INTO scans(id,status,scope_json,created_at,progress_json) VALUES(?, 'created', ?, ?, '{}')", id, string(b), time.Now().UTC().Format(time.RFC3339Nano))
	return e
}

func (s *Store) ListScans(ctx context.Context) ([]Scan, error) {
	rows, e := s.db.QueryContext(ctx, "SELECT id,status,scope_json,created_at,progress_json FROM scans ORDER BY created_at DESC")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	result := []Scan{}
	for rows.Next() {
		var scan Scan
		var scope, progress string
		if e = rows.Scan(&scan.ID, &scan.Status, &scope, &scan.CreatedAt, &progress); e != nil {
			return nil, e
		}
		scan.Scope = json.RawMessage(scope)
		_ = json.Unmarshal([]byte(progress), &scan.Progress)
		result = append(result, scan)
	}
	return result, rows.Err()
}

func (s *Store) Scan(ctx context.Context, id string) (Scan, error) {
	var scan Scan
	var scope, progress string
	err := s.db.QueryRowContext(ctx, "SELECT id,status,scope_json,created_at,progress_json FROM scans WHERE id=?", id).Scan(&scan.ID, &scan.Status, &scope, &scan.CreatedAt, &progress)
	if err != nil {
		return scan, err
	}
	scan.Scope = json.RawMessage(scope)
	if err = json.Unmarshal([]byte(progress), &scan.Progress); err != nil {
		return scan, err
	}
	return scan, nil
}

// DeleteScan removes a finished scan and all of its normalized and snapshot rows.
// The caller is responsible for deleting the scan's exported artifact directory.
func (s *Store) DeleteScan(ctx context.Context, id string) error {
	return s.DeleteScans(ctx, []string{id})
}

// DeleteScans removes a set of finished scans in one transaction. Any missing
// or active scan aborts the entire deletion.
func (s *Store) DeleteScans(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return errors.New("no scans selected")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range ids {
		var status string
		if err = tx.QueryRowContext(ctx, "SELECT status FROM scans WHERE id=?", id).Scan(&status); err != nil {
			return err
		}
		if status == "created" || status == "running" {
			return ErrActiveScan
		}
	}
	for _, id := range ids {
		for _, table := range []string{"executions", "endpoints", "findings", "scan_results"} {
			if _, err = tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE scan_id=?", id); err != nil {
				return err
			}
		}
		result, execErr := tx.ExecContext(ctx, "DELETE FROM scans WHERE id=? AND status NOT IN ('created','running')", id)
		if execErr != nil {
			return execErr
		}
		if affected, rowsErr := result.RowsAffected(); rowsErr != nil {
			return rowsErr
		} else if affected == 0 {
			return ErrActiveScan
		}
	}
	return tx.Commit()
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
