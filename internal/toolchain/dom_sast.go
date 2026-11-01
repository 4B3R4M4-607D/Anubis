package toolchain

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"anubis/internal/redact"
	"anubis/internal/runner"
)

const (
	domSASTName                 = "dom-sast"
	domSASTPackageLockSHA256    = "782749b9cdce4fb60032b2cb6432699a54b9a5e546be0f26775c08ea276e9369"
	domSASTConfigSHA256         = "4789103c17f27a36eda52f0873f5c88622c624093a047162e1eaf2502794db37"
	domSASTScriptConfigSHA256   = "0682980f864d5670e19842e64dc19bd41e4dd70596bcc87c653e1693191e0389"
	domSASTCombinedConfigSHA256 = "37e1f51268efc797d18ccd78549231fced4b2cf726b4d49ab8b741d2c72311f9"
	domSASTESLintVersion        = "10.14.0"
	domSASTPluginVersion        = "4.1.5"
	domSASTInstallTimeout       = 10 * time.Minute
	domSASTMaxInstallLogOutput  = 1 << 20
)

//go:embed assets/dom-sast/package.json assets/dom-sast/package-lock.json assets/dom-sast/eslint.config.mjs assets/dom-sast/eslint.script.config.mjs
var domSASTAssets embed.FS

var nodeVersionPattern = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)$`)

func domSASTVersion() string {
	return "eslint-" + domSASTESLintVersion + "-no-unsanitized-" + domSASTPluginVersion + "-" + domSASTPackageLockSHA256[:12] + "-" + domSASTConfigSHA256[:8] + domSASTScriptConfigSHA256[:8] + "-layout3"
}

// DOMSASTConfigDigest exposes the immutable config digest for scan fingerprints.
func DOMSASTConfigDigest() string { return domSASTCombinedConfigSHA256 }

func (m Manager) installDOMSAST(ctx context.Context) (Lock, error) {
	guard, err := acquire(m.Dir)
	if err != nil {
		return Lock{}, err
	}
	defer unlock(guard)

	version := domSASTVersion()
	if lock, _, snapshotErr := m.Snapshot(domSASTName); snapshotErr == nil && lock.Version == version {
		return lock, nil
	}
	node, err := exec.LookPath("node")
	if err != nil {
		return Lock{}, fmt.Errorf("Node.js 20.19+, 22.13+, or 24+ is required for dom-sast; install Node in your user environment without sudo")
	}
	npm, err := exec.LookPath("npm")
	if err != nil {
		return Lock{}, fmt.Errorf("npm is required for dom-sast; install Node.js with npm in your user environment without sudo")
	}
	versionResult, err := runner.Run(ctx, runner.Request{Binary: node, Args: []string{"--version"}, Timeout: 10 * time.Second, OutputLimit: 1024})
	if err != nil || !supportsDOMSASTNode(strings.TrimSpace(versionResult.Stdout)) {
		return Lock{}, fmt.Errorf("dom-sast requires Node.js 20.19+, 22.13+, or 24+; detected %q", strings.TrimSpace(versionResult.Stdout))
	}
	packageLock, err := domSASTAssets.ReadFile("assets/dom-sast/package-lock.json")
	if err != nil {
		return Lock{}, err
	}
	lockDigest := sha256.Sum256(packageLock)
	if hex.EncodeToString(lockDigest[:]) != domSASTPackageLockSHA256 {
		return Lock{}, fmt.Errorf("dom-sast embedded npm lockfile checksum mismatch")
	}
	config, err := domSASTAssets.ReadFile("assets/dom-sast/eslint.config.mjs")
	if err != nil {
		return Lock{}, err
	}
	configDigest := sha256.Sum256(config)
	if hex.EncodeToString(configDigest[:]) != domSASTConfigSHA256 {
		return Lock{}, fmt.Errorf("dom-sast embedded config checksum mismatch")
	}
	scriptConfig, err := domSASTAssets.ReadFile("assets/dom-sast/eslint.script.config.mjs")
	if err != nil {
		return Lock{}, err
	}
	scriptConfigDigest := sha256.Sum256(scriptConfig)
	if hex.EncodeToString(scriptConfigDigest[:]) != domSASTScriptConfigSHA256 {
		return Lock{}, fmt.Errorf("dom-sast embedded script config checksum mismatch")
	}
	combinedDigest := sha256.Sum256(append(append(append([]byte(nil), config...), 0), scriptConfig...))
	if hex.EncodeToString(combinedDigest[:]) != domSASTCombinedConfigSHA256 {
		return Lock{}, fmt.Errorf("dom-sast combined config checksum mismatch")
	}

	base := filepath.Join(m.Dir, domSASTName)
	if err = os.MkdirAll(base, 0700); err != nil {
		return Lock{}, err
	}
	dir := filepath.Join(base, version)
	if err = os.Mkdir(dir, 0700); err != nil {
		return Lock{}, fmt.Errorf("dom-sast version directory already exists or cannot be created: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(dir)
		}
	}()
	for _, name := range []string{"package.json", "package-lock.json", "eslint.config.mjs", "eslint.script.config.mjs"} {
		data, readErr := domSASTAssets.ReadFile("assets/dom-sast/" + name)
		if readErr != nil {
			return Lock{}, readErr
		}
		if writeErr := os.WriteFile(filepath.Join(dir, name), data, 0600); writeErr != nil {
			return Lock{}, writeErr
		}
	}
	installArgs := []string{"ci", "--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier", "--registry=https://registry.npmjs.org/"}
	installResult, err := runner.Run(ctx, runner.Request{Binary: npm, Args: installArgs, Dir: dir, Env: domSASTInstallEnvironment(node, dir), Timeout: domSASTInstallTimeout, OutputLimit: domSASTMaxInstallLogOutput})
	if err != nil {
		return Lock{}, fmt.Errorf("dom-sast npm install failed: %v: %s", err, redact.Text(installResult.Stderr))
	}
	if err = os.RemoveAll(filepath.Join(dir, ".npm-cache")); err != nil {
		return Lock{}, fmt.Errorf("remove temporary dom-sast npm cache: %w", err)
	}
	nodeModules := filepath.Join(dir, "node_modules")
	hiddenModules := filepath.Join(dir, ".node_modules")
	if err = os.Rename(nodeModules, hiddenModules); err != nil {
		return Lock{}, fmt.Errorf("hide DOM SAST dependency tree: %w", err)
	}
	if err = os.Symlink(filepath.Base(hiddenModules), nodeModules); err != nil {
		return Lock{}, fmt.Errorf("link DOM SAST dependency tree: %w", err)
	}
	launcher := []byte("#!/bin/sh\nconfig=" + redact.Shell(filepath.Join(dir, "eslint.config.mjs")) + "\nif [ \"${ANUBIS_DOM_SAST_SOURCE_TYPE:-module}\" = script ]; then config=" + redact.Shell(filepath.Join(dir, "eslint.script.config.mjs")) + "; fi\nexec " + redact.Shell(node) + " " + redact.Shell(filepath.Join(dir, "node_modules", "eslint", "bin", "eslint.js")) + " --config \"$config\" --no-ignore --no-inline-config --format json \"$@\"\n")
	file := filepath.Join(dir, domSASTName)
	if err = os.WriteFile(file, launcher, 0700); err != nil {
		return Lock{}, err
	}
	tool := Tool{Name: domSASTName, VersionArgs: []string{"--version"}}
	if err = probe(ctx, tool, file); err != nil {
		return Lock{}, err
	}
	launcherHash := sha256.Sum256(launcher)
	lock := Lock{Name: domSASTName, Version: version, SHA256: hex.EncodeToString(launcherHash[:]), Source: "npm registry; package-lock sha256:" + domSASTPackageLockSHA256}
	if err = m.activate(domSASTName, dir, lock); err != nil {
		return Lock{}, err
	}
	ok = true
	return lock, nil
}

func supportsDOMSASTNode(raw string) bool {
	match := nodeVersionPattern.FindStringSubmatch(raw)
	if len(match) != 4 {
		return false
	}
	major, errMajor := strconv.Atoi(match[1])
	minor, errMinor := strconv.Atoi(match[2])
	patch, errPatch := strconv.Atoi(match[3])
	if errMajor != nil || errMinor != nil || errPatch != nil || patch < 0 {
		return false
	}
	return major >= 24 || (major == 22 && minor >= 13) || (major == 20 && minor >= 19)
}

func domSASTInstallEnvironment(node, home string) []string {
	path := filepath.Dir(node) + string(os.PathListSeparator) + "/usr/bin:/bin"
	return []string{"HOME=" + home, "PATH=" + path, "NPM_CONFIG_CACHE=" + filepath.Join(home, ".npm-cache")}
}
