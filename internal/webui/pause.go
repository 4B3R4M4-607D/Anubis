package webui

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"time"
)

// Pausing is supported only for UI-owned, single-process built-in jobs.
// External scanners and Chromium have separate process lifecycles.
func (a *App) controlJob(profileID, action string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if action == "stop" && a.job.ProfileID == profileID && a.cancelJob != nil && (a.job.Status == "running" || a.job.Status == "paused") {
		if a.job.Status == "paused" && a.process != nil {
			if err := a.process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				return err
			}
		}
		a.job.Status = "stopping"
		a.cancelJob()
		return nil
	}
	if a.job.ProfileID != profileID || !a.job.PauseSupported || a.process == nil {
		return errors.New("pause is available for an active UI job with external tools and browser crawl disabled")
	}
	var signal syscall.Signal
	var status string
	switch {
	case action == "pause" && a.job.Status == "running":
		signal, status = syscall.SIGSTOP, "paused"
	case action == "resume" && a.job.Status == "paused":
		signal, status = syscall.SIGCONT, "running"
	default:
		return errors.New("job state changed; refresh the project before retrying")
	}
	if err := a.process.Signal(signal); err != nil {
		return errors.New("local process unavailable; refresh the project")
	}
	if status == "paused" {
		a.job.PausedAt = time.Now()
	} else if !a.job.PausedAt.IsZero() {
		a.job.PausedDuration += time.Since(a.job.PausedAt)
		a.job.PausedAt = time.Time{}
	}
	a.job.Status = status
	return nil
}

func (a *App) runOwnedProcess(cmd *exec.Cmd) (result error) {
	// Linux binds Pdeathsig to the creating thread. Keep that thread alive until
	// Wait completes so a paused child cannot outlive an abruptly closed UI.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
	cleanup, err := attachJobCgroup(cmd)
	if err != nil {
		return err
	}
	defer func() {
		if err := cleanup(); err != nil {
			result = errors.Join(result, errJobCgroupCleanup, err)
		}
	}()
	a.mu.Lock()
	err = cmd.Start()
	if err == nil {
		a.process = cmd.Process
	}
	a.mu.Unlock()
	if err != nil {
		return err
	}
	// CommandContext kills the child even if SIGSTOP has suspended it.
	err = cmd.Wait()
	a.mu.Lock()
	a.process = nil
	a.mu.Unlock()
	return err
}
