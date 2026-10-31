package toolchain

import (
	"context"
	"os"
	"path/filepath"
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
