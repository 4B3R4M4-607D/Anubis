package store

import "context"

func (s *Store) ProjectScanCounts(ctx context.Context) (map[string]int, error) {
	return s.dashboardCounts(ctx, `SELECT project_id, COUNT(*) FROM (
		SELECT CASE WHEN json_valid(scope_json) THEN json_extract(scope_json,'$.project_id') END AS project_id FROM scans
	) WHERE typeof(project_id)='text' AND project_id<>'' GROUP BY project_id`)
}

func (s *Store) FindingSeverityCounts(ctx context.Context) (map[string]int, error) {
	return s.dashboardCounts(ctx, `SELECT lower(trim(f.severity)), COUNT(*)
		FROM findings f JOIN scans s ON s.id=f.scan_id
		WHERE s.status NOT IN ('created','running') GROUP BY 1`)
}

func (s *Store) dashboardCounts(ctx context.Context, query string) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := make(map[string]int)
	for rows.Next() {
		var key string
		var count int
		if err := rows.Scan(&key, &count); err != nil {
			return nil, err
		}
		counts[key] = count
	}
	return counts, rows.Err()
}
