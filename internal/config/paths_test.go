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
	if p.Tools != filepath.Join(root, "xdg", "anubis", "plugins") {
		t.Fatalf("explicit data home isolated shared tools: %+v", p)
	}
	p, e = Resolve("")
	if e != nil || p.Root != filepath.Join(root, "env") {
		t.Fatal(p, e)
	}
	if p.Tools != filepath.Join(root, "xdg", "anubis", "plugins") {
		t.Fatalf("ANUBIS_HOME isolated shared tools: %+v", p)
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

func TestToolHomeOverrideMustBeAbsolute(t *testing.T) {
	t.Setenv("ANUBIS_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("ANUBIS_TOOL_HOME", "relative/tools")
	if _, err := Resolve(""); err == nil {
		t.Fatal("relative ANUBIS_TOOL_HOME accepted")
	}
}

func TestToolHomeOverrideSharedAcrossEngagementHomes(t *testing.T) {
	shared := filepath.Join(t.TempDir(), "tool-home")
	t.Setenv("ANUBIS_TOOL_HOME", shared)
	one, err := Resolve(filepath.Join(t.TempDir(), "engagement-a"))
	if err != nil {
		t.Fatal(err)
	}
	two, err := Resolve(filepath.Join(t.TempDir(), "engagement-b"))
	if err != nil {
		t.Fatal(err)
	}
	if one.Root == two.Root || one.Tools != shared || two.Tools != shared {
		t.Fatalf("toolchain was not shared independently of data roots: one=%+v two=%+v", one, two)
	}
}

func TestPluginHomePrefersNewOverrideAndReusesLegacyDirectory(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_DATA_HOME", root)
	t.Setenv("ANUBIS_PLUGIN_HOME", "")
	t.Setenv("ANUBIS_TOOL_HOME", "")
	legacy := filepath.Join(root, "anubis", "tools")
	if err := os.MkdirAll(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	p, err := Resolve("")
	if err != nil || p.Tools != legacy {
		t.Fatalf("legacy location: %+v %v", p, err)
	}
	newer := filepath.Join(root, "chosen-plugins")
	t.Setenv("ANUBIS_PLUGIN_HOME", newer)
	p, err = Resolve("")
	if err != nil || p.Tools != newer {
		t.Fatalf("new override: %+v %v", p, err)
	}
}
