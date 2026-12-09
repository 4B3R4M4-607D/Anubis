package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

type FindingReview struct {
	ScanID     string `json:"scan_id"`
	FindingID  string `json:"finding_id"`
	Decision   string `json:"decision"`
	Note       string `json:"note"`
	ReviewedAt string `json:"reviewed_at"`
}

func (s *Store) ScanReviews(ctx context.Context, scanID string) ([]FindingReview, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT scan_id,finding_id,decision,note,reviewed_at FROM finding_reviews WHERE scan_id=? ORDER BY id DESC`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	reviews := []FindingReview{}
	for rows.Next() {
		var review FindingReview
		if err := rows.Scan(&review.ScanID, &review.FindingID, &review.Decision, &review.Note, &review.ReviewedAt); err != nil {
			return nil, err
		}
		reviews = append(reviews, review)
	}
	return reviews, rows.Err()
}

func (s *Store) AddFindingReview(ctx context.Context, key string, review FindingReview) error {
	result, err := s.db.ExecContext(ctx, `INSERT INTO finding_reviews(scan_id,finding_id,review_key,decision,note,reviewed_at)
SELECT id,?,?,?,?,? FROM scans WHERE id=? AND status NOT IN ('created','running')`,
		review.FindingID, key, review.Decision, review.Note, time.Now().UTC().Format(time.RFC3339Nano), review.ScanID)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) FindingReviews(ctx context.Context, keys []string) (map[string][]FindingReview, error) {
	history := make(map[string][]FindingReview)
	if len(keys) == 0 {
		return history, nil
	}
	encoded, err := json.Marshal(keys)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT review_key,scan_id,finding_id,decision,note,reviewed_at FROM
(SELECT *,row_number() OVER (PARTITION BY review_key ORDER BY id DESC) AS position
FROM finding_reviews WHERE review_key IN (SELECT value FROM json_each(?))) WHERE position<=20 ORDER BY id DESC`, string(encoded))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var review FindingReview
		if err := rows.Scan(&key, &review.ScanID, &review.FindingID, &review.Decision, &review.Note, &review.ReviewedAt); err != nil {
			return nil, err
		}
		history[key] = append(history[key], review)
	}
	return history, rows.Err()
}

func (s *Store) LatestReviews(ctx context.Context, scanID string, findingIDs []string) (map[string]string, error) {
	encoded, err := json.Marshal(findingIDs)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT finding_id,decision FROM
(SELECT finding_id,decision,row_number() OVER (PARTITION BY finding_id ORDER BY id DESC) AS position FROM finding_reviews WHERE scan_id=? AND finding_id IN (SELECT value FROM json_each(?))) WHERE position=1`, scanID, string(encoded))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	latest := make(map[string]string)
	for rows.Next() {
		var id, decision string
		if err := rows.Scan(&id, &decision); err != nil {
			return nil, err
		}
		latest[id] = decision
	}
	return latest, rows.Err()
}
