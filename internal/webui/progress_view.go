package webui

import (
	"time"

	"anubis/internal/store"
)

type scanProgressView struct {
	Stage          string `json:"stage"`
	Percent        *int   `json:"percent"`
	Elapsed        string `json:"elapsed"`
	TimeBudgetLeft string `json:"time_budget_left"`
	Pages          int    `json:"pages"`
	Requests       int    `json:"requests"`
	Endpoints      int    `json:"endpoints"`
	Findings       int    `json:"findings"`
	Execution      string `json:"execution"`
	ETA            string `json:"eta"`
}

func viewScanProgress(scan store.Scan) scanProgressView {
	p := scan.Progress
	view := scanProgressView{
		Stage: p.Stage, Pages: p.Pages, Requests: p.Requests,
		Endpoints: p.Endpoints, Findings: p.Findings,
		ETA: "Not yet estimable",
	}
	switch scan.Status {
	case "created":
		view.Execution = "Waiting"
	case "running":
		view.Execution = "Running"
	case "completed":
		view.Execution = "Finished"
	case "partial":
		view.Execution = "Stopped with coverage gaps"
		if p.Stage == "complete" {
			view.Execution = "Finished with coverage gaps"
		}
	default:
		view.Execution = "Stopped · " + scan.Status
	}
	if p.Elapsed > 0 {
		view.Elapsed = displayProgressTime(p.Elapsed)
	}
	if scan.Status == "running" && p.TimeRemaining > 0 {
		view.TimeBudgetLeft = displayProgressTime(p.TimeRemaining)
	}
	if scan.Status == "completed" || scan.Status == "partial" && p.Stage == "complete" {
		done := 100
		view.Percent = &done
		view.ETA = "Execution finished"
	}
	if scan.Status == "failed" || scan.Status == "cancelled" || scan.Status == "interrupted" {
		view.ETA = "Not applicable: job stopped"
	}
	return view
}

func displayProgressTime(d time.Duration) string {
	return max(d, 0).Round(time.Second).String()
}

type projectJobView struct {
	ProfileID      string `json:"profile_id"`
	Status         string `json:"status"`
	Elapsed        string `json:"elapsed"`
	PauseSupported bool   `json:"pause_supported"`
	ActiveElapsed  string `json:"active_elapsed"`
	PausedElapsed  string `json:"paused_elapsed"`
}

func viewProjectJob(job jobState) projectJobView {
	view := projectJobView{ProfileID: job.ProfileID, Status: job.Status, PauseSupported: job.PauseSupported}
	if job.Started.IsZero() {
		return view
	}
	end := job.Finished
	if end.IsZero() {
		end = time.Now()
	}
	view.Elapsed = displayProgressTime(end.Sub(job.Started))
	paused := job.PausedDuration
	if !job.PausedAt.IsZero() {
		paused += end.Sub(job.PausedAt)
	}
	view.PausedElapsed = displayProgressTime(paused)
	view.ActiveElapsed = displayProgressTime(end.Sub(job.Started) - paused)
	return view
}
