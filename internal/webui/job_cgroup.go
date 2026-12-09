package webui

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var errJobCgroupCleanup = errors.New("job cgroup cleanup failed")

func attachJobCgroup(cmd *exec.Cmd) (func() error, error) {
	if os.Getenv("ANUBIS_JOB_CGROUP") != "1" {
		return func() error { return nil }, nil
	}
	membership, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return nil, err
	}
	var parent string
	for _, line := range strings.Split(string(membership), "\n") {
		if name, ok := strings.CutPrefix(line, "0::"); ok && filepath.IsAbs(name) && filepath.Clean(name) == name && name != "/" {
			parent = filepath.Join("/sys/fs/cgroup", name)
			break
		}
	}
	if parent == "" {
		return nil, errors.New("job cleanup requires a delegated cgroup v2 service")
	}
	group, err := os.MkdirTemp(parent, "anubis-job-")
	if err != nil {
		return nil, fmt.Errorf("create delegated job cgroup: %w", err)
	}
	killFile, err := os.OpenFile(filepath.Join(group, "cgroup.kill"), os.O_WRONLY, 0)
	if err != nil {
		return nil, errors.Join(err, os.Remove(group))
	}
	dir, err := os.Open(group)
	if err != nil {
		return nil, errors.Join(err, killFile.Close(), os.Remove(group))
	}
	cmd.SysProcAttr.UseCgroupFD = true
	cmd.SysProcAttr.CgroupFD = int(dir.Fd())
	return func() error {
		_, killErr := killFile.WriteString("1")
		closeErr := errors.Join(killFile.Close(), dir.Close())
		deadline := time.Now().Add(3 * time.Second)
		for {
			removeErr := os.Remove(group)
			if !errors.Is(removeErr, syscall.EBUSY) || time.Now().After(deadline) {
				return errors.Join(killErr, closeErr, removeErr)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}, nil
}
