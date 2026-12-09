package store

import (
	"context"
	"encoding/json"
)

type ScanTotals struct {
	Total     int
	Running   int
	Completed int
	Partial   int
}

func (s *Store) ScanTotals(ctx context.Context) (ScanTotals, error) {
	var totals ScanTotals
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(status IN ('created','running')),0),
COALESCE(SUM(status='completed'),0), COALESCE(SUM(status='partial'),0) FROM scans`).Scan(
		&totals.Total, &totals.Running, &totals.Completed, &totals.Partial)
	return totals, err
}

func (s *Store) ScanPage(ctx context.Context, limit, offset int, reportsOnly bool) ([]Scan, error) {
	where := "1=1"
	if reportsOnly {
		where = "status NOT IN ('created','running')"
	}
	return s.scanRows(ctx, "SELECT id,status,scope_json,created_at,progress_json FROM scans WHERE "+where+" ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?", min(max(limit, 1), 101), max(offset, 0))
}

func (s *Store) ScanSelection(ctx context.Context, ids []string) ([]Scan, error) {
	if len(ids) > 5000 {
		ids = ids[:100]
	}
	encoded, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	return s.scanRows(ctx, `SELECT id,status,scope_json,created_at,progress_json FROM scans WHERE id IN (SELECT value FROM json_each(?)) ORDER BY created_at DESC,id DESC`, string(encoded))
}

func (s *Store) scanRows(ctx context.Context, query string, args ...any) ([]Scan, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Scan{}
	for rows.Next() {
		var item Scan
		var scope, progress string
		if err := rows.Scan(&item.ID, &item.Status, &scope, &item.CreatedAt, &progress); err != nil {
			return nil, err
		}
		item.Scope = json.RawMessage(scope)
		if err := json.Unmarshal([]byte(progress), &item.Progress); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}
