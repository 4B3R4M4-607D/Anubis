package toolchain

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTemplateSnapshotsRemainImmutable(t *testing.T) {
	m := Manager{Dir: filepath.Join(t.TempDir(), "tools")}
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "a.yaml"), []byte("id: fixture-one\n"), 0600); err != nil {
		t.Fatal(err)
	}
	first, err := m.ImportTemplates(src)
	if err != nil {
		t.Fatal(err)
	}
	_, old, err := m.TemplateSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(src, "a.yaml"), []byte("id: fixture-two\n"), 0600); err != nil {
		t.Fatal(err)
	}
	second, err := m.ImportTemplates(src)
	if err != nil {
		t.Fatal(err)
	}
	if second.SHA256 == first.SHA256 {
		t.Fatal("content change did not change version")
	}
	b, _ := os.ReadFile(filepath.Join(old, "a.yaml"))
	if string(b) != "id: fixture-one\n" {
		t.Fatal("old snapshot changed")
	}
	_, current, err := m.TemplateSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(current, "a.yaml"), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = m.TemplateSnapshot(); err == nil {
		t.Fatal("tampered template accepted")
	}
}

func TestTemplateSymlinksRejected(t *testing.T) {
	src := t.TempDir()
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "a.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := (Manager{Dir: t.TempDir()}).ImportTemplates(src); err == nil {
		t.Fatal("symlink template accepted")
	}
}
