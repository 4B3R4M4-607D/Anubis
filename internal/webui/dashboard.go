package webui

import (
	"context"
	"sort"
)

type dashboardBar struct {
	Label, Link, Severity string
	Count, Width          int
}

func scaleDashboardBars(bars []dashboardBar) {
	maxCount := 0
	for _, bar := range bars {
		maxCount = max(maxCount, bar.Count)
	}
	for i := range bars {
		if bars[i].Count > 0 {
			bars[i].Width = max(2, 100*bars[i].Count/maxCount)
		}
	}
}

func (a *App) dashboardCharts(ctx context.Context, data *viewData) error {
	projects, err := a.db.ProjectScanCounts(ctx)
	if err != nil {
		return err
	}
	for _, p := range data.Profiles {
		data.ProjectChart = append(data.ProjectChart, dashboardBar{Label: p.Name, Link: "/project/" + p.ID, Count: projects[p.ID]})
	}
	sort.SliceStable(data.ProjectChart, func(i, j int) bool {
		return data.ProjectChart[i].Count > data.ProjectChart[j].Count
	})
	data.ProjectChart = data.ProjectChart[:min(8, len(data.ProjectChart))]
	scaleDashboardBars(data.ProjectChart)

	severity, err := a.db.FindingSeverityCounts(ctx)
	if err != nil {
		return err
	}
	for _, key := range []string{"critical", "high", "medium", "low", "info", "none"} {
		data.FindingChart = append(data.FindingChart, dashboardBar{Label: key, Severity: key, Count: severity[key]})
		data.FindingChartTotal += severity[key]
		delete(severity, key)
	}
	other := 0
	for _, count := range severity {
		other += count
	}
	data.FindingChart = append(data.FindingChart, dashboardBar{Label: "Other / unrated", Severity: "unrated", Count: other})
	data.FindingChartTotal += other
	scaleDashboardBars(data.FindingChart)
	return nil
}
