package webui

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDelegatedJobCgroupStopsDescendants(t *testing.T) {
	if os.Getenv("ANUBIS_TEST_DELEGATED_CGROUP") != "1" {
		t.Skip("requires a delegated cgroup v2 service")
	}
	t.Setenv("ANUBIS_JOB_CGROUP", "1")
	pidFile := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a := testApp(t)
	profile := defaultProfile()
	profile.Name, profile.Target, profile.ExternalTools = "Process fixture", "https://example.invalid", true
	profile, err := a.profiles.upsert(profile)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	a.run = func(jobCtx context.Context, _ Profile, _ string) error {
		cmd := exec.CommandContext(jobCtx, "/bin/sh", "-c", `setsid sleep 60 & echo $! > "$1"; wait`, "fixture", pidFile)
		err := a.runOwnedProcess(cmd)
		done <- err
		return err
	}
	csrf := url.Values{"csrf": {a.csrf}}
	route := "/project/" + profile.ID
	if w := appRequest(a, http.MethodPost, route+"/scan", csrf); w.Code != http.StatusSeeOther {
		t.Fatalf("start: %d %s", w.Code, w.Body.String())
	}
	t.Cleanup(func() {
		a.mu.Lock()
		if a.cancelJob != nil {
			a.cancelJob()
		}
		a.mu.Unlock()
	})
	var raw []byte
	for len(raw) == 0 {
		select {
		case err := <-done:
			t.Fatalf("fixture exited before starting: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(20 * time.Millisecond):
			raw, _ = os.ReadFile(pidFile)
		}
	}
	procDir := filepath.Join("/proc", strings.TrimSpace(string(raw)))
	membership, err := os.ReadFile(filepath.Join(procDir, "cgroup"))
	if err != nil || !strings.Contains(string(membership), "/anubis-job-") {
		t.Fatalf("descendant outside job cgroup: %s (%v)", membership, err)
	}
	if w := appRequest(a, http.MethodPost, route+"/stop", csrf); w.Code != http.StatusSeeOther {
		t.Fatalf("stop: %d %s", w.Code, w.Body.String())
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("job cleanup timed out")
	}
	group := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(strings.TrimSpace(string(membership)), "0::"))
	if _, err := os.Stat(group); !os.IsNotExist(err) {
		t.Fatalf("job cgroup was not removed: %v", err)
	}
	if status, err := os.ReadFile(filepath.Join(procDir, "status")); err == nil && !strings.Contains(string(status), "State:\tZ") {
		t.Fatal("descendant survived job cleanup")
	}
	for {
		a.mu.Lock()
		finished := a.job.Status == "cancelled"
		a.mu.Unlock()
		if finished {
			break
		}
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if w := appRequest(a, http.MethodGet, "/settings", nil); w.Code != http.StatusOK {
		t.Fatalf("UI after Stop: %d", w.Code)
	}
	if err := os.Remove(pidFile); err != nil {
		t.Fatal(err)
	}
	if w := appRequest(a, http.MethodPost, route+"/scan", csrf); w.Code != http.StatusSeeOther {
		t.Fatalf("second job: %d", w.Code)
	}
	if w := appRequest(a, http.MethodPost, route+"/stop", csrf); w.Code != http.StatusSeeOther {
		t.Fatalf("second stop: %d", w.Code)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

}
