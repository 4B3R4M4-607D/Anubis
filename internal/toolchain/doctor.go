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
	{"nuclei", []string{"-version"}}, {"dalfox", []string{"--version"}},
	{"semgrep", []string{"--version"}}, {"dom-sast", []string{"--version"}},
	{"sqlmap", []string{"--version"}}, {"wpscan", []string{"--version"}},
	{"interactsh-client", []string{"-version"}},
}

type Status struct {
	Name           string `json:"name"`
	Version        string `json:"version,omitempty"`
	BinarySHA256   string `json:"binary_sha256,omitempty"`
	PackageSHA256  string `json:"package_sha256,omitempty"`
	TemplateState  string `json:"template_state,omitempty"`
	TemplateSHA256 string `json:"template_sha256,omitempty"`
	TemplateError  string `json:"template_error,omitempty"`
	State          string `json:"state"`
	Path           string `json:"path"`
	VersionOutput  string `json:"version_output,omitempty"`
	Error          string `json:"error,omitempty"`
}

// Inspect only uses the private toolchain; PATH may contain unrelated executables.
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
				r, err := probeTool(ctx, t, path, 30*time.Second)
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

// InspectProvenance validates installed manifests and digests without invoking
// a plugin or contacting an update server.
func InspectProvenance(dir string) []Status {
	m := Manager{Dir: dir}
	statuses := make([]Status, 0, len(Registry))
	for _, tool := range Registry {
		current := filepath.Join(dir, tool.Name, "current")
		status := Status{Name: tool.Name, State: "missing"}
		switch _, err := os.Lstat(current); {
		case os.IsNotExist(err):
		case err != nil:
			status.State, status.Error = "inaccessible", err.Error()
		default:
			lock, binary, err := m.Snapshot(tool.Name)
			if err != nil {
				status.State, status.Error = "invalid-snapshot", err.Error()
			} else {
				status.Path, status.Version = binary, lock.Version
				status.BinarySHA256, status.PackageSHA256 = lock.SHA256, lock.PackageSHA256
				info, err := os.Stat(binary)
				switch {
				case err != nil:
					status.State, status.Error = "inaccessible", err.Error()
				case !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0:
					status.State = "not-executable"
				default:
					status.State = "verified"
				}
			}
		}
		if tool.Name == "nuclei" {
			current := filepath.Join(dir, "nuclei-templates", "current")
			switch _, err := os.Lstat(current); {
			case os.IsNotExist(err):
				status.TemplateState = "missing"
			case err != nil:
				status.TemplateState, status.TemplateError = "inaccessible", err.Error()
			default:
				templates, _, err := m.TemplateSnapshot()
				if err != nil {
					status.TemplateState, status.TemplateError = "invalid-snapshot", err.Error()
				} else {
					status.TemplateState, status.TemplateSHA256 = "verified", templates.SHA256
				}
			}
		}
		statuses = append(statuses, status)
	}
	return statuses
}
