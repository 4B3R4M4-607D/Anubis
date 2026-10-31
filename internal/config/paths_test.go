package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHomePrecedenceAndPermissions(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ANUBIS_HOME", filepath.Join(root, "env"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(root, "xdg"))
	p, e := Resolve(filepath.Join(root, "explicit"))
	if e != nil {
		t.Fatal(e)
	}
	if p.Root != filepath.Join(root, "explicit") {
		t.Fatal(p)
	}
	p, e = Resolve("")
	if e != nil || p.Root != filepath.Join(root, "env") {
		t.Fatal(p, e)
	}
	t.Setenv("ANUBIS_HOME", "")
	p, e = Resolve("")
	if e != nil || p.Root != filepath.Join(root, "xdg", "anubis") {
		t.Fatal(p, e)
	}
	if e = p.Ensure(); e != nil {
		t.Fatal(e)
	}
	for _, dir := range []string{p.Root, p.Tools, p.Wordlists, p.Artifacts, p.Logs} {
		info, e := os.Stat(dir)
		if e != nil || info.Mode().Perm() != 0700 {
			t.Fatal(dir, e)
		}
	}
}
