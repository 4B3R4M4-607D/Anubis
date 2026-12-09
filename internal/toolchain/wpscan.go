package toolchain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"anubis/internal/runner"
)

var wpScanVersionPattern = regexp.MustCompile(`(?mi)^\s*(?:Current\s+)?Version:?\s*([0-9][A-Za-z0-9.+_-]*)`)
var wpScanRemoteVersionPattern = regexp.MustCompile(`(?m)^wpscan\s+\(([^)]+)\)$`)

const wpScanLauncher = `#!/bin/sh
set -eu
tool_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
GEM_HOME="$tool_dir/gems"
GEM_PATH="$tool_dir/gems"
export GEM_HOME GEM_PATH
exec "$GEM_HOME/bin/wpscan" "$@"
`

// installWPScan installs the official Ruby gem under the user-selected Anubis
// tool directory. It never writes to the system gem path or requires sudo.
func (m Manager) installWPScan(ctx context.Context) (Lock, error) {
	gem, err := exec.LookPath("gem")
	if err != nil {
		return Lock{}, fmt.Errorf("RubyGems is required for WPScan; install Ruby >= 3.3 and RubyGems, then retry")
	}
	gem, err = filepath.Abs(gem)
	if err != nil {
		return Lock{}, err
	}
	guard, err := acquire(m.Dir)
	if err != nil {
		return Lock{}, err
	}
	defer unlock(guard)
	if current, _, snapshotErr := m.Snapshot("wpscan"); snapshotErr == nil {
		latest, checkErr := runner.Run(ctx, runner.Request{Binary: gem, Args: []string{"list", "wpscan", "--remote", "--exact", "--all"}, Timeout: 30 * time.Second, OutputLimit: 64 << 10})
		if checkErr == nil {
			if match := wpScanRemoteVersionPattern.FindStringSubmatch(strings.TrimSpace(latest.Stdout)); len(match) == 2 {
				versions := strings.Split(match[1], ",")
				if len(versions) > 0 && strings.TrimSpace(versions[0]) == current.Version {
					_, binary, _ := m.Snapshot("wpscan")
					if updateErr := m.updateWPScanDatabase(ctx, binary); updateErr != nil {
						return current, updateErr
					}
					return current, nil
				}
			}
		} else {
			return current, fmt.Errorf("cannot check the latest WPScan Ruby gem: %s", strings.TrimSpace(latest.Stderr))
		}
	}
	if err = os.MkdirAll(m.Dir, 0700); err != nil {
		return Lock{}, err
	}
	staging, err := os.MkdirTemp(m.Dir, ".wpscan-install-")
	if err != nil {
		return Lock{}, err
	}
	defer os.RemoveAll(staging)
	gems := filepath.Join(staging, "gems")
	if err = os.MkdirAll(gems, 0700); err != nil {
		return Lock{}, err
	}
	env := []string{"GEM_HOME=" + gems, "GEM_PATH=" + gems}
	installed, err := runner.Run(ctx, runner.Request{
		Binary: gem, Args: []string{"install", "wpscan", "--no-document", "--install-dir", gems, "--bindir", filepath.Join(gems, "bin")},
		Dir: staging, Env: env, Timeout: 5 * time.Minute, OutputLimit: 1 << 20,
	})
	if err != nil {
		return Lock{}, fmt.Errorf("WPScan Ruby gem installation failed (%s): %s", installed.Category, strings.TrimSpace(installed.Stderr+" "+installed.Stdout))
	}
	launcher := filepath.Join(staging, "wpscan")
	if err = os.WriteFile(launcher, []byte(wpScanLauncher), 0700); err != nil {
		return Lock{}, err
	}
	probeResult, err := runner.Run(ctx, runner.Request{Binary: launcher, Args: []string{"--version"}, Dir: staging, Timeout: 20 * time.Second, OutputLimit: 64 << 10})
	if err != nil {
		return Lock{}, fmt.Errorf("WPScan install probe failed (%s): %s", probeResult.Category, strings.TrimSpace(probeResult.Stderr+" "+probeResult.Stdout))
	}
	match := wpScanVersionPattern.FindStringSubmatch(probeResult.Stdout + "\n" + probeResult.Stderr)
	if len(match) != 2 {
		return Lock{}, fmt.Errorf("WPScan version output was not recognized")
	}
	packageDigest, err := treeSHA256(gems)
	if err != nil {
		return Lock{}, err
	}
	launcherBytes, err := os.ReadFile(launcher)
	if err != nil {
		return Lock{}, err
	}
	launcherDigest := sha256.Sum256(launcherBytes)
	lock := Lock{Name: "wpscan", Version: match[1], SHA256: hex.EncodeToString(launcherDigest[:]), Source: "rubygems:wpscan", PackageSHA256: packageDigest}
	if err = probe(ctx, RegistryTool("wpscan"), launcher); err != nil {
		return Lock{}, err
	}
	if err = m.activate("wpscan", staging, lock); err != nil {
		return Lock{}, err
	}
	_, binary, err := m.Snapshot("wpscan")
	if err != nil {
		return lock, err
	}
	if err = m.updateWPScanDatabase(ctx, binary); err != nil {
		return lock, err
	}
	return lock, nil
}

func (m Manager) updateWPScanDatabase(ctx context.Context, binary string) error {
	dataDir := filepath.Join(m.Dir, "wpscan-data")
	paths := []string{
		filepath.Join(dataDir, "home"),
		filepath.Join(dataDir, "config"),
		filepath.Join(dataDir, "cache"),
		filepath.Join(dataDir, "data"),
	}
	for _, dir := range paths {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
	}
	r, err := runner.Run(ctx, runner.Request{
		Binary: binary, Args: []string{"--update", "--no-banner"}, Dir: dataDir,
		Env:     []string{"HOME=" + paths[0], "XDG_CONFIG_HOME=" + paths[1], "XDG_CACHE_HOME=" + paths[2], "XDG_DATA_HOME=" + paths[3]},
		Timeout: 3 * time.Minute, OutputLimit: 1 << 20,
	})
	if err != nil {
		return fmt.Errorf("WPScan vulnerability database update failed (%s): %s", r.Category, strings.TrimSpace(r.Stderr+" "+r.Stdout))
	}
	return nil
}

func treeSHA256(root string) (string, error) {
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	var total int64
	files := 0
	err = filepath.WalkDir(resolved, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("WPScan package symlink rejected")
		}
		if entry.IsDir() {
			return nil
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return infoErr
		}
		if !info.Mode().IsRegular() || info.Size() > 256<<20 {
			return fmt.Errorf("invalid WPScan package file")
		}
		total += info.Size()
		files++
		if total > 2<<30 || files > 200000 {
			return fmt.Errorf("WPScan package exceeds file/size limits")
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		rel, relErr := filepath.Rel(resolved, path)
		if relErr != nil {
			return relErr
		}
		fmt.Fprintf(h, "%s\x00%d\x00", filepath.ToSlash(rel), len(data))
		_, _ = h.Write(data)
		return nil
	})
	if err != nil {
		return "", err
	}
	if files == 0 {
		return "", fmt.Errorf("WPScan package is empty")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// RegistryTool returns a registered tool by name for installer probes.
func RegistryTool(name string) Tool {
	for _, tool := range Registry {
		if tool.Name == name {
			return tool
		}
	}
	return Tool{Name: name, VersionArgs: []string{"--version"}}
}
