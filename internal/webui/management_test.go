package webui

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"

	"anubis/internal/model"
)

func TestStopPausedJobRecoversRecordsAndProtectsProject(t *testing.T) {
	a := testApp(t)
	p := defaultProfile()
	p.Name, p.Target = "Management fixture", "https://example.invalid"
	p.ExternalTools = false
	p.BrowserCrawl = false
	p, err := a.profiles.upsert(p)
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("d", 24)
	if err = a.db.CreateScan(context.Background(), id, nil); err != nil {
		t.Fatal(err)
	}
	if err = a.db.SetStatus(context.Background(), id, "running"); err != nil {
		t.Fatal(err)
	}
	a.run = func(ctx context.Context, _ Profile, _ string) error {
		return a.runOwnedProcess(exec.CommandContext(ctx, "/bin/sleep", "60"))
	}
	t.Cleanup(func() {
		a.mu.Lock()
		if a.cancelJob != nil {
			a.cancelJob()
		}
		a.mu.Unlock()
	})
	if err = a.start(p, "scan"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		a.mu.Lock()
		ready := a.process != nil
		a.mu.Unlock()
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child not started")
		}
		time.Sleep(time.Millisecond)
	}
	base := "/project/" + p.ID
	if w := appRequest(a, http.MethodPost, base+"/stop", nil); w.Code != 403 {
		t.Fatal("stop requires CSRF")
	}
	form := url.Values{"csrf": {a.csrf}}
	if w := appRequest(a, http.MethodPost, base+"/pause", form); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := appRequest(a, http.MethodPost, base+"/delete", url.Values{"csrf": {a.csrf}, "confirm_delete": {"1"}}); w.Code != 409 {
		t.Fatal("active project deleted", w.Code)
	}
	if w := appRequest(a, http.MethodPost, base+"/stop", form); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	for {
		a.mu.Lock()
		status := a.job.Status
		a.mu.Unlock()
		if status == "cancelled" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("stop did not complete", status)
		}
		time.Sleep(time.Millisecond)
	}
	record, err := a.db.Scan(context.Background(), id)
	if err != nil || record.Status != "interrupted" {
		t.Fatal("stale scan after stop", record.Status, err)
	}
	if w := appRequest(a, http.MethodPost, base+"/resume", form); w.Code != 409 {
		t.Fatal("cancelled job resumed", w.Code)
	}
}

func TestLargeReportUIUsesGlobalCountsAndPendingPages(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	id := strings.Repeat("e", 24)
	if err := a.db.CreateScan(ctx, id, nil); err != nil {
		t.Fatal(err)
	}
	r := model.Result{ID: id, Status: "partial"}
	for i := 0; i < 205; i++ {
		r.Findings = append(r.Findings, model.Finding{ID: fmt.Sprintf("f%03d", i), Title: fmt.Sprintf("Visible %03d", i), Status: "potential", Severity: "low", Evidence: strings.Repeat("x", 2048)})
	}
	if err := a.db.SaveResult(ctx, r); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ query, want, absent string }{{"", "Visible 000", "Visible 100"}, {"?detail_page=3", "Visible 204", "Visible 000"}, {"?triage=pending&detail_page=3", "Visible 204", "Visible 000"}} {
		w := appRequest(a, http.MethodGet, "/reports/"+id+test.query, nil)
		if w.Code != 200 || !strings.Contains(w.Body.String(), test.want) || strings.Contains(w.Body.String(), test.absent) || !strings.Contains(w.Body.String(), "Findings · 205") {
			t.Fatalf("large report %s: %d", test.query, w.Code)
		}
	}
}

func TestSpillBufferRetainsContentAndUnlinks(t *testing.T) {
	var b spillBuffer
	defer b.Close()
	text := strings.Repeat("fixture", 2500000)
	if _, err := b.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if b.file == nil || b.memory.Len() != 0 {
		t.Fatal("large buffer stayed in memory")
	}
	var out strings.Builder
	if _, err := b.WriteTo(&out); err != nil {
		t.Fatal(err)
	}
	if out.String() != text {
		t.Fatal("spilled output changed")
	}
}

func TestPausedTimingAndUnknownETA(t *testing.T) {
	now := time.Now()
	j := viewProjectJob(jobState{Started: now.Add(-10 * time.Second), Finished: now, PausedAt: now.Add(-4 * time.Second), PausedDuration: time.Second})
	if j.Elapsed != "10s" || j.ActiveElapsed != "5s" || j.PausedElapsed != "5s" {
		t.Fatal(j)
	}
}

func TestStopExternalJobWithoutEnablingPause(t *testing.T) {
	a := testApp(t)
	p := defaultProfile()
	p.Name, p.Target, p.ExternalTools = "External fixture", "https://example.invalid", true
	p, err := a.profiles.upsert(p)
	if err != nil {
		t.Fatal(err)
	}
	cancelled := make(chan struct{})
	a.run = func(ctx context.Context, _ Profile, _ string) error { <-ctx.Done(); close(cancelled); return ctx.Err() }
	if err = a.start(p, "scan"); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf": {a.csrf}}
	base := "/project/" + p.ID
	if w := appRequest(a, http.MethodPost, base+"/pause", form); w.Code != 409 {
		t.Fatal(w.Code)
	}
	if w := appRequest(a, http.MethodPost, base+"/stop", form); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("stop did not cancel external job")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		a.mu.Lock()
		finished := a.job.Status == "cancelled"
		a.mu.Unlock()
		if finished {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("job did not finish")
}
