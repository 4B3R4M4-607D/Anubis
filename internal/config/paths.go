package config

import (
	"fmt"
	"os"
	"path/filepath"
)

// Paths keeps engagement data local while sharing the managed toolchain across
// data homes for the same user.
type Paths struct {
	Root, Tools, Wordlists, Artifacts, Logs, Database string
}

func Resolve(root string) (Paths, error) {
	if root == "" {
		root = os.Getenv("ANUBIS_HOME")
	}
	if root == "" {
		base := os.Getenv("XDG_DATA_HOME")
		if base != "" && !filepath.IsAbs(base) {
			return Paths{}, fmt.Errorf("XDG_DATA_HOME must be absolute")
		}
		if base == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return Paths{}, err
			}
			base = filepath.Join(home, ".local", "share")
		}
		root = filepath.Join(base, "anubis")
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return Paths{}, err
	}
	toolRoot := os.Getenv("ANUBIS_PLUGIN_HOME")
	if toolRoot == "" {
		toolRoot = os.Getenv("ANUBIS_TOOL_HOME")
	} // legacy installations
	if toolRoot != "" {
		if !filepath.IsAbs(toolRoot) {
			return Paths{}, fmt.Errorf("plugin home must be absolute")
		}
	} else {
		base := os.Getenv("XDG_DATA_HOME")
		if base == "" {
			home, homeErr := os.UserHomeDir()
			if homeErr != nil {
				return Paths{}, homeErr
			}
			base = filepath.Join(home, ".local", "share")
		}
		if !filepath.IsAbs(base) {
			return Paths{}, fmt.Errorf("XDG_DATA_HOME must be absolute")
		}
		toolRoot = filepath.Join(base, "anubis", "plugins")
		legacy := filepath.Join(base, "anubis", "tools")
		if _, err := os.Stat(legacy); err == nil {
			toolRoot = legacy
		}
	}
	toolRoot, err = filepath.Abs(toolRoot)
	if err != nil {
		return Paths{}, err
	}
	return Paths{Root: root, Tools: toolRoot, Wordlists: filepath.Join(root, "wordlists"), Artifacts: filepath.Join(root, "artifacts"), Logs: filepath.Join(root, "logs"), Database: filepath.Join(root, "anubis.db")}, nil
}

func (p Paths) Ensure() error {
	for _, dir := range []string{p.Root, p.Tools, p.Wordlists, p.Artifacts, p.Logs} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
	}
	return nil
}
