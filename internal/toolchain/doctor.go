package toolchain

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"anubis/internal/runner"
)

type Tool struct {
	Name        string
	VersionArgs []string
}

var Registry = []Tool{
	{"subfinder", []string{"-version"}}, {"dnsx", []string{"-version"}},
	{"httpx", []string{"-version"}}, {"katana", []string{"-version"}},
	{"nuclei", []string{"-version"}}, {"dalfox", []string{"--version"}},
	{"semgrep", []string{"--version"}}, {"dom-sast", []string{"--version"}},
	{"sqlmap", []string{"--version"}}, {"wpscan", []string{"--version"}},
	{"interactsh-client", []string{"-version"}},
}

type Status struct {
	Name          string `json:"name"`
	State         string `json:"state"`
	Path          string `json:"path"`
	VersionOutput string `json:"version_output,omitempty"`
	Error         string `json:"error,omitempty"`
}

// Inspect only uses the private toolchain; PATH may contain an unrelated httpx.
// Adapter-specific compatibility checks follow in the toolchain milestone.
func Inspect(ctx context.Context, dir string) []Status {
	statuses := make([]Status, 0, len(Registry))
	for _, t := range Registry {
		path := filepath.Join(dir, t.Name, "current", t.Name)
		s := Status{Name: t.Name, Path: path, State: "missing"}
		info, e := os.Stat(path)
		if e == nil {
			if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
				s.State = "not-executable"
			} else {
				r, err := probeTool(ctx, t, path, 5*time.Second)
				s.VersionOutput = strings.TrimSpace(r.Stdout + "\n" + r.Stderr)
				if err != nil {
					s.State = "probe-failed"
					s.Error = err.Error()
				} else if s.VersionOutput == "" || r.Truncated {
					s.State = "unrecognized"
				} else {
					s.State = "detected"
				}
			}
		} else if !os.IsNotExist(e) {
			s.State = "inaccessible"
			s.Error = e.Error()
		}
		statuses = append(statuses, s)
	}
	return statuses
}

// probeTool keeps compatibility probes local. Older Dalfox releases reject the
// version flags; passing "version" to those CLIs is interpreted as a scan target
// and can trigger DNS/network traffic. Fall back only to help, never a target.
func probeTool(ctx context.Context, t Tool, path string, timeout time.Duration) (runner.Result, error) {
	r, err := runner.Run(ctx, runner.Request{Binary: path, Args: t.VersionArgs, Timeout: timeout, OutputLimit: 8192})
	if t.Name != "dalfox" || err == nil {
		return r, err
	}
	if !strings.Contains(strings.ToLower(r.Stdout+r.Stderr), "unknown flag") {
		return r, err
	}
	help, helpErr := runner.Run(ctx, runner.Request{Binary: path, Args: []string{"-h"}, Timeout: timeout, OutputLimit: 8192})
	output := help.Stdout + "\n" + help.Stderr
	if helpErr != nil {
		return help, helpErr
	}
	if !strings.Contains(strings.ToLower(output), "dalfox") || !strings.Contains(output, "Usage:") {
		return help, fmt.Errorf("unrecognized legacy Dalfox help output")
	}
	help.Stdout = "Dalfox legacy CLI detected using safe help probe; exact version unavailable"
	help.Stderr = ""
	help.Truncated = false
	return help, nil
}
