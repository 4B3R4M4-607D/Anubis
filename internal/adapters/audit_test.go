package adapters

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"anubis/internal/runner"
)

func TestAuditScrubsHeaderValuesEchoedByTarget(t *testing.T) {
	const secret = "custom-header-credential-abc123"
	dir := t.TempDir()
	scrub := func(s string) string { return strings.ReplaceAll(s, secret, "[REDACTED]") }
	err := audit(dir, "fixture", "test", "/fixture", []string{"https://lab.example/?echo=" + secret}, runner.Result{Stdout: `{"echo":"` + secret + `"}`, Stderr: "echo " + secret}, scrub)
	if err != nil {
		t.Fatal(err)
	}
	paths, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(paths) != 1 {
		t.Fatal(paths)
	}
	b, err := os.ReadFile(paths[0])
	if err != nil || strings.Contains(string(b), secret) || !strings.Contains(string(b), "REDACTED") {
		t.Fatal("unsafe audit output", err)
	}
}
