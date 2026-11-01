package toolchain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoesNotTrustPathAndReportsBrokenProbe(t *testing.T) {
	dir := t.TempDir()
	// A same-named executable on PATH must not be treated as the approved tool.
	t.Setenv("PATH", "/usr/bin:/bin")
	statuses := Inspect(context.Background(), dir)
	for _, s := range statuses {
		if s.State != "missing" {
			t.Fatal(s)
		}
	}
	current := filepath.Join(dir, "nuclei", "current")
	if e := os.MkdirAll(current, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("/bin/false", filepath.Join(current, "nuclei")); e != nil {
		t.Fatal(e)
	}
	for _, s := range Inspect(context.Background(), dir) {
		if s.Name == "nuclei" && (s.State != "probe-failed" || s.Error == "") {
			t.Fatal(s)
		}
	}
}

func TestDalfoxDoctorUsesSafeLegacyHelpProbe(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "dalfox", "current")
	if err := os.MkdirAll(current, 0700); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(current, "dalfox")
	marker := filepath.Join(dir, "unsafe-version-target-called")
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = version ]; then touch '" + marker + "'; exit 99; fi\n" +
		"if [ \"$1\" = --version ]; then echo 'unknown flag: --version' >&2; exit 1; fi\n" +
		"if [ \"$1\" = -h ]; then echo 'Dalfox legacy CLI'; echo 'Usage: dalfox [flags]'; printf '%09000d' 0; exit 0; fi\n" +
		"exit 2\n"
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	for _, status := range Inspect(context.Background(), dir) {
		if status.Name != "dalfox" {
			continue
		}
		if status.State != "detected" || !strings.Contains(status.VersionOutput, "legacy CLI") || strings.Contains(status.VersionOutput, "Usage:") {
			t.Fatalf("Dalfox status = %#v", status)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("unsafe 'version' target probe ran: stat err=%v", err)
		}
		return
	}
	t.Fatal("Dalfox is absent from the tool registry")
}

func TestDalfoxDoctorUsesVersionFlagForCurrentCLI(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "dalfox", "current")
	if err := os.MkdirAll(current, 0700); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(current, "dalfox")
	script := "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'dalfox 3.5.2'; exit 0; fi\nif [ \"$1\" = version ]; then exit 99; fi\nexit 2\n"
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	for _, status := range Inspect(context.Background(), dir) {
		if status.Name == "dalfox" {
			if status.State != "detected" || !strings.Contains(status.VersionOutput, "dalfox 3.5.2") {
				t.Fatalf("Dalfox status = %#v", status)
			}
			return
		}
	}
	t.Fatal("Dalfox is absent from the tool registry")
}

func TestDOMSASTRequiresSupportedNode(t *testing.T) {
	cases := map[string]bool{
		"v20.18.9": false,
		"v20.19.0": true,
		"v21.99.0": false,
		"v22.12.9": false,
		"v22.13.0": true,
		"v23.0.0":  false,
		"v24.0.0":  true,
		"v25.1.2":  true,
		"not-node": false,
	}
	for version, want := range cases {
		if got := supportsDOMSASTNode(version); got != want {
			t.Errorf("supportsDOMSASTNode(%q) = %t, want %t", version, got, want)
		}
	}
}

func TestDOMSASTInstallEnvironmentFindsSelectedNodeForNPM(t *testing.T) {
	got := strings.Join(domSASTInstallEnvironment("/home/test/.nvm/versions/node/v24.0.0/bin/node", "/tmp/dom-sast"), "\n")
	if !strings.Contains(got, "PATH=/home/test/.nvm/versions/node/v24.0.0/bin:/usr/bin:/bin") {
		t.Fatalf("npm install PATH omits selected Node runtime: %s", got)
	}
	if !strings.Contains(got, "HOME=/tmp/dom-sast") || !strings.Contains(got, "NPM_CONFIG_CACHE=/tmp/dom-sast/.npm-cache") {
		t.Fatalf("npm environment is not isolated in the managed directory: %s", got)
	}
}

func TestDOMSASTEmbeddedNpmLockIsPinned(t *testing.T) {
	lock, err := domSASTAssets.ReadFile("assets/dom-sast/package-lock.json")
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(lock)
	if got := hex.EncodeToString(h[:]); got != domSASTPackageLockSHA256 {
		t.Fatalf("embedded npm lock digest = %s", got)
	}
	for name, want := range map[string]string{"eslint": domSASTESLintVersion, "eslint-plugin-no-unsanitized": domSASTPluginVersion} {
		if !strings.Contains(string(lock), `"node_modules/`+name+`"`) || !strings.Contains(string(lock), `"version": "`+want+`"`) {
			t.Errorf("lockfile does not pin %s@%s", name, want)
		}
	}
	config, err := domSASTAssets.ReadFile("assets/dom-sast/eslint.config.mjs")
	if err != nil {
		t.Fatal(err)
	}
	configDigest := sha256.Sum256(config)
	if got := hex.EncodeToString(configDigest[:]); got != domSASTConfigSHA256 {
		t.Fatalf("embedded config digest = %s", got)
	}
	scriptConfig, err := domSASTAssets.ReadFile("assets/dom-sast/eslint.script.config.mjs")
	if err != nil {
		t.Fatal(err)
	}
	scriptDigest := sha256.Sum256(scriptConfig)
	if got := hex.EncodeToString(scriptDigest[:]); got != domSASTScriptConfigSHA256 {
		t.Fatalf("embedded script config digest = %s", got)
	}
	combined := sha256.Sum256(append(append(append([]byte(nil), config...), 0), scriptConfig...))
	if got := hex.EncodeToString(combined[:]); got != domSASTCombinedConfigSHA256 {
		t.Fatalf("embedded combined config digest = %s", got)
	}
}
