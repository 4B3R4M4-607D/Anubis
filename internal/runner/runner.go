// Package runner executes binaries directly, with bounded output and no shell.
package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"
)

type Request struct {
	Binary      string
	Args        []string
	Dir         string
	Env         []string // Explicit additions to a minimal environment; do not pass credentials.
	Timeout     time.Duration
	NoTimeout   bool // Run until the parent context is cancelled or reaches its deadline.
	OutputLimit int
}

type Result struct {
	ExitCode  int           `json:"exit_code"`
	Stdout    string        `json:"stdout"`
	Stderr    string        `json:"stderr"`
	Truncated bool          `json:"truncated"`
	Duration  time.Duration `json:"duration_ns"`
	Category  string        `json:"category,omitempty"`
}

type buffer struct {
	mu        sync.Mutex
	b         bytes.Buffer
	limit     int
	truncated bool
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	remaining := b.limit - b.b.Len()
	if len(p) > remaining {
		p = p[:remaining]
		b.truncated = true
	}
	_, _ = b.b.Write(p)
	return n, nil
}

func Run(ctx context.Context, r Request) (Result, error) {
	result := Result{ExitCode: -1}
	if !filepath.IsAbs(r.Binary) {
		result.Category = "INVALID_ARGUMENT"
		return result, fmt.Errorf("binary path must be absolute")
	}
	if r.Timeout <= 0 && !r.NoTimeout {
		r.Timeout = 300 * time.Second
	}
	if r.OutputLimit <= 0 {
		r.OutputLimit = 1024 * 1024
	}
	if !r.NoTimeout {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.Timeout)
		defer cancel()
	}
	stdout, stderr := &buffer{limit: r.OutputLimit}, &buffer{limit: r.OutputLimit}
	cmd := exec.CommandContext(ctx, r.Binary, r.Args...)
	cmd.Dir = r.Dir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	// Retain only runtime directories, never the full parent environment.
	for _, key := range []string{"HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"} {
		if v := os.Getenv(key); v != "" {
			cmd.Env = append(cmd.Env, key+"="+v)
		}
	}
	cmd.Env = append(cmd.Env, r.Env...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	// Keep the creating thread alive until the subprocess has been reaped.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		e := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if e == syscall.ESRCH {
			return os.ErrProcessDone
		}
		return e
	}
	cmd.WaitDelay = time.Second
	start := time.Now()
	err := cmd.Run()
	result.Duration = time.Since(start)
	result.Stdout = stdout.b.String()
	result.Stderr = stderr.b.String()
	result.Truncated = stdout.truncated || stderr.truncated
	if cmd.ProcessState != nil {
		result.ExitCode = cmd.ProcessState.ExitCode()
	}
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		result.Category = "TIMEOUT"
	case ctx.Err() == context.Canceled:
		result.Category = "CANCELLED"
	case errors.Is(err, os.ErrNotExist):
		result.Category = "MISSING_TOOL"
	case errors.Is(err, os.ErrPermission):
		result.Category = "PERMISSION_DENIED"
	case err != nil:
		result.Category = "TOOL_ERROR"
	}
	if err != nil {
		return result, fmt.Errorf("%s: %w", result.Category, err)
	}
	return result, nil
}
