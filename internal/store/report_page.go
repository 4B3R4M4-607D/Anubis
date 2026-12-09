package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"anubis/internal/model"
)

// ReportPage bounds the records copied into Go for large report views. SQLite
// still parses the stored JSON document; this is not a hard process memory cap.
type ReportPage struct {
	Result                                                                                            model.Result
	Findings, Endpoints, Assets, Issues, Frontier, Resumable, Pending, Selected, ToolRuns, ToolStages int
	Large                                                                                             bool
}

const SmallReportBytes = 256 * 1024

func (s *Store) ResultPage(ctx context.Context, id string, page int, pendingOnly bool) (ReportPage, error) {
	var out ReportPage
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	var size int
	err = tx.QueryRowContext(ctx, `SELECT length(CAST(result_json AS BLOB)) FROM scan_results WHERE scan_id=?`, id).Scan(&size)
	if err != nil {
		return out, err
	}
	if size <= SmallReportBytes {
		var raw string
		if err = tx.QueryRowContext(ctx, `SELECT result_json FROM scan_results WHERE scan_id=?`, id).Scan(&raw); err == nil {
			err = json.Unmarshal([]byte(raw), &out.Result)
			out.Result.Findings = model.RatedFindings(out.Result.Findings)
		}
		return out, err
	}
	out.Large = true
	var header string
	err = tx.QueryRowContext(ctx, `SELECT json_object(
'id',scan_id,'status',json_extract(result_json,'$.status'),
'execution_status',json_extract(result_json,'$.execution_status'),
'coverage_status',json_extract(result_json,'$.coverage_status'),
'request_limit',json_extract(result_json,'$.request_limit'),
'request_limit_set',json_extract(result_json,'$.request_limit_set')=1,
'requests',json_extract(result_json,'$.requests'),'duration_ns',json_extract(result_json,'$.duration_ns'),
'asset_attempt_telemetry',json_extract(result_json,'$.asset_attempt_telemetry')=1,
'frontier_version',coalesce(json_extract(result_json,'$.frontier_version'),0),
'frontier_limited',json_extract(result_json,'$.frontier_limited')=1,
'resume_of',coalesce(json_extract(result_json,'$.resume_of'),''))
FROM scan_results WHERE scan_id=?`, id).Scan(&header)
	if err != nil {
		return out, err
	}
	// SQLite serializes boolean expressions as numbers. Decode those separately.
	var h struct {
		ID, Status      string
		Execution       string `json:"execution_status"`
		Coverage        string `json:"coverage_status"`
		Requests        int
		RequestLimit    int    `json:"request_limit"`
		RequestLimitSet int    `json:"request_limit_set"`
		Duration        int64  `json:"duration_ns"`
		Telemetry       int    `json:"asset_attempt_telemetry"`
		Version         int    `json:"frontier_version"`
		Limited         int    `json:"frontier_limited"`
		Resume          string `json:"resume_of"`
	}
	if err = json.Unmarshal([]byte(header), &h); err != nil {
		return out, err
	}
	out.Result.ID, out.Result.Status, out.Result.Requests = h.ID, h.Status, h.Requests
	out.Result.ExecutionStatus, out.Result.CoverageStatus = h.Execution, h.Coverage
	out.Result.RequestLimit, out.Result.RequestLimitSet = h.RequestLimit, h.RequestLimitSet == 1
	out.Result.Duration = time.Duration(h.Duration)
	out.Result.AssetAttemptTelemetry, out.Result.FrontierVersion, out.Result.FrontierLimited, out.Result.ResumeOf = h.Telemetry == 1, h.Version, h.Limited == 1, h.Resume
	err = tx.QueryRowContext(ctx, `SELECT coalesce(json_array_length(result_json,'$.findings'),0),coalesce(json_array_length(result_json,'$.endpoints'),0),coalesce(json_array_length(result_json,'$.asset_coverage'),0),coalesce(json_array_length(result_json,'$.issues'),0),coalesce(json_array_length(result_json,'$.frontier'),0) FROM scan_results WHERE scan_id=?`, id).Scan(&out.Findings, &out.Endpoints, &out.Assets, &out.Issues, &out.Frontier)
	if err != nil {
		return out, err
	}
	err = tx.QueryRowContext(ctx, `SELECT coalesce(json_array_length(result_json,'$.tool_runs'),0),coalesce(json_array_length(result_json,'$.tool_stages'),0) FROM scan_results WHERE scan_id=?`, id).Scan(&out.ToolRuns, &out.ToolStages)
	if err != nil {
		return out, err
	}
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM scan_results,json_each(result_json,'$.frontier') WHERE scan_id=? AND json_extract(value,'$.resume_allowed')=1`, id).Scan(&out.Resumable)
	if err != nil {
		return out, err
	}
	const pending = `(coalesce((SELECT decision FROM finding_reviews r WHERE r.scan_id=s.scan_id AND r.finding_id=json_extract(j.value,'$.id') ORDER BY r.id DESC LIMIT 1),CASE WHEN json_extract(j.value,'$.needs_manual_check')=1 OR json_extract(j.value,'$.status')='potential' THEN 'needs_review' ELSE '' END)='needs_review')`
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM scan_results s,json_each(result_json,'$.findings') j WHERE scan_id=? AND `+pending, id).Scan(&out.Pending)
	if err != nil {
		return out, err
	}
	out.Selected = out.Findings
	where := ""
	if pendingOnly {
		where = " AND " + pending
		out.Selected = out.Pending
	}
	offset := (max(1, min(page, 1000000)) - 1) * 100
	err = readPage(ctx, tx, `SELECT j.value FROM scan_results s,json_each(result_json,'$.findings') j WHERE scan_id=? AND j.type='object'`+where+` ORDER BY anubis_severity_rank(json_object('severity',json_extract(j.value,'$.severity'),'cvss',json_extract(j.value,'$.cvss'))), CAST(j.key AS INTEGER) LIMIT 100 OFFSET ?`, id, offset, &out.Result.Findings)
	if err != nil {
		return out, err
	}
	out.Result.Findings = model.RatedFindings(out.Result.Findings)
	if err := readSection(ctx, tx, id, offset, "endpoints", out.Endpoints, &out.Result.Endpoints); err != nil {
		return out, err
	}
	if err := readSection(ctx, tx, id, offset, "asset_coverage", out.Assets, &out.Result.AssetCoverage); err != nil {
		return out, err
	}
	if offset < out.Issues {
		if err := readPage(ctx, tx, `SELECT value FROM scan_results,json_each(result_json,'$.issues') WHERE scan_id=? AND type='object' ORDER BY CASE WHEN json_extract(value,'$.stage')='budget' THEN 0 ELSE 1 END, CAST(key AS INTEGER) LIMIT 100 OFFSET ?`, id, offset, &out.Result.Issues); err != nil {
			return out, err
		}
	}
	if err := readSection(ctx, tx, id, offset, "tool_runs", out.ToolRuns, &out.Result.ToolRuns); err != nil {
		return out, err
	}
	if err := readSection(ctx, tx, id, offset, "tool_stages", out.ToolStages, &out.Result.ToolStages); err != nil {
		return out, err
	}
	return out, nil
}

func readSection[T any](ctx context.Context, tx *sql.Tx, id string, offset int, path string, total int, dst *[]T) error {
	if offset >= total {
		return nil
	}
	return readPage(ctx, tx, `SELECT value FROM scan_results,json_each(result_json,'$.`+path+`') WHERE scan_id=? AND type='object' ORDER BY CAST(key AS INTEGER) LIMIT 100 OFFSET ?`, id, offset, dst)
}

func readPage[T any](ctx context.Context, tx *sql.Tx, query, id string, offset int, dst *[]T) error {
	rows, err := tx.QueryContext(ctx, query, id, offset)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return err
		}
		var value T
		if err := json.Unmarshal(raw, &value); err != nil {
			return err
		}
		*dst = append(*dst, value)
	}
	return rows.Err()
}
