package toolchain

import (
	"context"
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

func TestDalfoxDoctorUsesVersionSubcommand(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "dalfox", "current")
	if err := os.MkdirAll(current, 0700); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(current, "dalfox")
	script := "#!/bin/sh\nif [ \"$1\" = version ]; then echo 'Dalfox v3.5.2'; exit 0; fi\necho 'unknown flag' >&2; exit 1\n"
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	for _, status := range Inspect(context.Background(), dir) {
		if status.Name != "dalfox" {
			continue
		}
		if status.State != "detected" || !strings.Contains(status.VersionOutput, "Dalfox v3.5.2") {
			t.Fatalf("Dalfox status = %#v", status)
		}
		return
	}
	t.Fatal("Dalfox is absent from the tool registry")
}
