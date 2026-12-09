package report

import (
	"os"
	"path/filepath"
	"testing"

	"anubis/internal/model"
)

func TestExportFailureStateAndRetry(t *testing.T) {
	dir := t.TempDir()
	blocked := filepath.Join(dir, "result.json")
	if err := os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	if err := Export(dir, model.Result{ID: "fixture"}); err == nil {
		t.Fatal("expected write failure")
	}
	if got := ExportState(dir); got != "failed" {
		t.Fatal(got)
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	if err := Export(dir, model.Result{ID: "fixture"}); err != nil {
		t.Fatal(err)
	}
	if got := ExportState(dir); got != "ready" {
		t.Fatal(got)
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	if got := ExportState(dir); got != "incomplete" {
		t.Fatal(got)
	}
}
