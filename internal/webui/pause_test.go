package webui

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPauseOwnedProcessResumeAndShutdown(t *testing.T) {
	a := testApp(t)
	p := defaultProfile()
	p.Name, p.Target = "Local process fixture", "https://example.invalid"
	var err error
	p, err = a.profiles.upsert(p)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.job = jobState{ProfileID: p.ID, Status: "running", PauseSupported: true, Started: time.Now()}
	done := make(chan error, 1)
	go func() { done <- a.runOwnedProcess(exec.CommandContext(ctx, "/bin/sleep", "60")) }()
	pid := 0
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		a.mu.Lock()
		if a.process != nil {
			pid = a.process.Pid
		}
		a.mu.Unlock()
		if pid != 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if pid == 0 {
		t.Fatal("child did not start")
	}
	form := url.Values{"csrf": {a.csrf}}
	endpoint := "/project/" + p.ID
	if w := appRequest(a, http.MethodPost, endpoint+"/pause", nil); w.Code != 403 {
		t.Fatal("pause missing CSRF protection")
	}
	if err := a.controlJob(strings.Repeat("f", 24), "pause"); err == nil {
		t.Fatal("other project paused child")
	}
	waitState := func(stopped bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "State:\tT") == stopped {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("child stopped=%v was not observed", stopped)
	}
	for _, action := range []string{"pause", "resume", "pause"} {
		w := appRequest(a, http.MethodPost, endpoint+"/"+action, form)
		if w.Code != 303 {
			t.Fatalf("%s: %d %s", action, w.Code, w.Body.String())
		}
		waitState(action == "pause")
		if action == "pause" {
			if err := a.start(p, "scan"); err == nil {
				t.Fatal("second job admitted while paused")
			}
			if w := appRequest(a, http.MethodGet, endpoint, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "Project job paused") {
				t.Fatal("pause missing from UI")
			}
		}
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled paused child reported success")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown left a paused child")
	}
	if err := a.controlJob(p.ID, "resume"); err == nil {
		t.Fatal("finished process accepted resume")
	}
}

func TestPauseRejectsUnsupportedJobs(t *testing.T) {
	a := testApp(t)
	a.job = jobState{ProfileID: "fixture", Status: "running"}
	if err := a.controlJob("fixture", "pause"); err == nil {
		t.Fatal("unsupported job paused")
	}
}

func TestPausedChildDiesWithUIParent(t *testing.T) {
	if os.Getenv("ANUBIS_TEST_PAUSE_PARENT") == "1" {
		a := &App{}
		done := make(chan error, 1)
		go func() { done <- a.runOwnedProcess(exec.CommandContext(context.Background(), "/bin/sleep", "60")) }()
		for {
			a.mu.Lock()
			child := a.process
			a.mu.Unlock()
			if child != nil {
				if err := child.Signal(syscall.SIGSTOP); err != nil {
					t.Fatal(err)
				}
				fmt.Println(child.Pid)
				break
			}
			time.Sleep(time.Millisecond)
		}
		<-done
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	parent := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPausedChildDiesWithUIParent$")
	parent.Env = append(os.Environ(), "ANUBIS_TEST_PAUSE_PARENT=1")
	stdout, err := parent.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = parent.Process.Kill(); _ = parent.Wait() }()
	scanner := bufio.NewScanner(stdout)
	if !scanner.Scan() {
		t.Fatal("helper did not report child PID", scanner.Err())
	}
	pid, err := strconv.Atoi(scanner.Text())
	if err != nil {
		t.Fatal(err)
	}
	if err := parent.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if os.IsNotExist(err) || strings.Contains(string(data), "State:\tZ") {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("paused child survived parent termination")
}
