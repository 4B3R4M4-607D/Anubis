package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"anubis/internal/model"
	"anubis/internal/report"
)

// WriteReviewedJSON streams a consistent snapshot without building a result or
// review-history slice in Go. The caller can spool it to a private file before
// sending HTTP headers. The saved JSON is copied without re-encoding its values.
func (s *Store) WriteReviewedJSON(ctx context.Context, id string, w io.Writer) error {
	tx, err := s.exportDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var size int64
	if err = tx.QueryRowContext(ctx, `SELECT length(CAST(result_json AS BLOB)) FROM scan_results WHERE scan_id=? AND json_valid(result_json)`, id).Scan(&size); err != nil {
		return err
	}
	if _, err = io.WriteString(w, `{"result":`); err != nil {
		return err
	}
	if err = copyResultJSON(ctx, tx, id, size, w); err != nil {
		return err
	}
	if _, err = io.WriteString(w, `,"reviews_newest_first":[`); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT scan_id,finding_id,decision,note,reviewed_at FROM finding_reviews WHERE scan_id=? ORDER BY id DESC`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	first := true
	for rows.Next() {
		var r FindingReview
		if err = rows.Scan(&r.ScanID, &r.FindingID, &r.Decision, &r.Note, &r.ReviewedAt); err != nil {
			return err
		}
		if !first {
			if _, err = io.WriteString(w, ","); err != nil {
				return err
			}
		}
		first = false
		if err = json.NewEncoder(w).Encode(r); err != nil {
			return err
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	_, err = io.WriteString(w, "]}")
	return err
}

func copyResultJSON(ctx context.Context, tx *sql.Tx, id string, size int64, w io.Writer) error {
	const chunkSize int64 = 256 * 1024
	stmt, err := tx.PrepareContext(ctx, `SELECT substr(CAST(result_json AS BLOB), ?, ?) FROM scan_results WHERE scan_id=?`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for offset := int64(0); offset < size; offset += chunkSize {
		length := min(chunkSize, size-offset)
		var chunk []byte
		if err := stmt.QueryRowContext(ctx, offset+1, length, id).Scan(&chunk); err != nil {
			return err
		}
		if int64(len(chunk)) != length {
			return errors.New("incomplete stored report")
		}
		n, err := w.Write(chunk)
		if err != nil {
			return err
		}
		if n != len(chunk) {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (s *Store) Finding(ctx context.Context, id, findingID string) (model.Finding, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM scan_results,json_each(result_json,'$.findings') WHERE scan_id=? AND json_extract(value,'$.id')=? LIMIT 1`, id, findingID).Scan(&raw)
	var f model.Finding
	if err == nil {
		err = json.Unmarshal([]byte(raw), &f)
		f = model.RateFinding(f)
	}
	return f, err
}

func (s *Store) WriteReviewedMarkdown(ctx context.Context, id string, w io.Writer) error {
	tx, err := s.exportDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var status, coverage string
	var findings, issues int
	err = tx.QueryRowContext(ctx, `SELECT coalesce(json_extract(result_json,'$.status'),''),
		coalesce(json_extract(result_json,'$.coverage_status'),''),
		coalesce(json_array_length(result_json,'$.findings'),0),
		coalesce(json_array_length(result_json,'$.issues'),0) FROM scan_results WHERE scan_id=?`, id).Scan(&status, &coverage, &findings, &issues)
	if err != nil {
		return err
	}
	write := func(s string) error { _, err := io.WriteString(w, s); return err }
	if err = write("# Anubis · Report with manual reviews\n\n"); err != nil {
		return err
	}
	if err = report.WriteMarkdownOverview(w, id, status, coverage, findings, issues); err != nil {
		return err
	}
	for _, section := range []struct {
		title, query string
		count        int
		writeRow     func(string) error
	}{
		{"Findings", `SELECT value FROM scan_results,json_each(result_json,'$.findings') WHERE scan_id=? AND type='object'
			ORDER BY anubis_severity_rank(json_object('severity',json_extract(value,'$.severity'),'cvss',json_extract(value,'$.cvss'))), CAST(key AS INTEGER)`,
			findings, func(raw string) error {
				var f model.Finding
				if err := json.Unmarshal([]byte(raw), &f); err != nil {
					return err
				}
				return report.WriteMarkdownFinding(w, model.RateFinding(f))
			}},
		{"Coverage gaps and errors", `SELECT value FROM scan_results,json_each(result_json,'$.issues') WHERE scan_id=? AND type='object'
			ORDER BY CASE WHEN json_extract(value,'$.stage')='budget' THEN 0 ELSE 1 END, CAST(key AS INTEGER)`,
			issues, func(raw string) error {
				var issue model.Issue
				if err := json.Unmarshal([]byte(raw), &issue); err != nil {
					return err
				}
				return report.WriteMarkdownIssue(w, issue)
			}},
	} {
		if err = write("## " + section.title + "\n\n"); err != nil {
			return err
		}
		if section.count == 0 {
			if err = write("None recorded.\n\n"); err != nil {
				return err
			}
			continue
		}
		rows, e := tx.QueryContext(ctx, section.query, id)
		if e != nil {
			return e
		}
		for rows.Next() {
			var raw string
			if e = rows.Scan(&raw); e != nil {
				break
			}
			if e = section.writeRow(raw); e != nil {
				break
			}
		}
		if e == nil {
			e = rows.Err()
		}
		rows.Close()
		if e != nil {
			return e
		}
	}
	if err = write("## Review history (newest first)\n\nThe first decision for each finding ID is its latest saved review. A finding without a review entry has no saved manual decision.\n\n"); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT finding_id,decision,note,reviewed_at FROM finding_reviews WHERE scan_id=? ORDER BY id DESC`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var finding, decision, note, at string
		if err = rows.Scan(&finding, &decision, &note, &at); err != nil {
			return err
		}
		entry := "Finding ID: " + finding + "\nDecision: " + decision + "\nReviewed at: " + at
		if note != "" {
			entry += "\nNote: " + note
		}
		if err = write("    " + strings.ReplaceAll(strings.ReplaceAll(entry, "\r", ""), "\n", "\n    ") + "\n\n"); err != nil {
			return err
		}
	}
	return rows.Err()
}
