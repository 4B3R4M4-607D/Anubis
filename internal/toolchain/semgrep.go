package toolchain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"anubis/internal/redact"
	"anubis/internal/runner"
)

// Semgrep runs from its own venv. Installing never changes system Python.
func (m Manager) installSemgrep(ctx context.Context) (Lock, error) {
	return m.installPythonTool(ctx, "semgrep")
}
func (m Manager) installPythonTool(ctx context.Context, name string) (Lock, error) {
	guard, e := acquire(m.Dir)
	if e != nil {
		return Lock{}, e
	}
	defer unlock(guard)
	b, e := m.get(ctx, "https://pypi.org/pypi/"+name+"/json", 8<<20)
	if e != nil {
		return Lock{}, e
	}
	var metadata struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
	}
	if e = json.Unmarshal(b, &metadata); e != nil {
		return Lock{}, e
	}
	version := metadata.Info.Version
	if !versionPattern.MatchString(version) || len(version) > 50 {
		return Lock{}, fmt.Errorf("invalid %s version", name)
	}
	if lock, _, e := m.Snapshot(name); e == nil && lock.Version == version {
		return lock, nil
	}
	python, e := exec.LookPath("python3")
	if e != nil {
		return Lock{}, fmt.Errorf("Python 3 missing; %s unavailable", name)
	}
	base := filepath.Join(m.Dir, name)
	if e = os.MkdirAll(base, 0700); e != nil {
		return Lock{}, e
	}
	// Keep the venv path stable: Python console-script shebangs embed it.
	dir := filepath.Join(base, version)
	if e = os.Mkdir(dir, 0700); e != nil {
		return Lock{}, fmt.Errorf("%s version directory already exists or cannot be created: %w", name, e)
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(dir)
		}
	}()
	r, e := runner.Run(ctx, runner.Request{Binary: python, Args: []string{"-m", "venv", filepath.Join(dir, "venv")}, Timeout: 2 * time.Minute})
	if e != nil {
		return Lock{}, fmt.Errorf("venv setup: %v: %s", e, r.Stderr)
	}
	venvPython := filepath.Join(dir, "venv", "bin", "python")
	r, e = runner.Run(ctx, runner.Request{Binary: venvPython, Args: []string{"-m", "pip", "--isolated", "--disable-pip-version-check", "install", "--only-binary=:all:", "--index-url", "https://pypi.org/simple", name + "==" + version}, Timeout: 15 * time.Minute, OutputLimit: 1 << 20})
	if e != nil {
		return Lock{}, fmt.Errorf("%s install: %v: %s", name, e, r.Stderr)
	}
	launcher := []byte("#!/bin/sh\nexec " + redact.Shell(venvPython) + " " + redact.Shell(filepath.Join(dir, "venv", "bin", name)) + " \"$@\"\n")
	file := filepath.Join(dir, name)
	if e = os.WriteFile(file, launcher, 0700); e != nil {
		return Lock{}, e
	}
	if e = probe(ctx, Tool{Name: name, VersionArgs: []string{"--version"}}, file); e != nil {
		return Lock{}, e
	}
	h := sha256.Sum256(launcher)
	lock := Lock{Name: name, Version: version, SHA256: hex.EncodeToString(h[:]), Source: "https://pypi.org/project/" + name + "/" + version + "/"}
	if e = m.activate(name, dir, lock); e != nil {
		return Lock{}, e
	}
	ok = true
	return lock, nil
}
