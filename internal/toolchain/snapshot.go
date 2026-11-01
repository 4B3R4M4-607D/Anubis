package toolchain

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Freeze hard-links immutable executable versions into a per-scan toolchain view.
// Updates to the main current pointer cannot change an in-flight scan.
func (m Manager) Freeze(dir string) (Manager, map[string]string, error) {
	return m.FreezeSelected(dir, nil)
}

// FreezeSelected hard-links only the named tools into an immutable per-scan view.
// A nil selection preserves Freeze's historical all-installed behavior; an empty
// non-nil selection creates an empty scan toolchain view.
func (m Manager) FreezeSelected(dir string, names []string) (Manager, map[string]string, error) {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return Manager{}, nil, e
	}
	selected := map[string]bool{}
	for _, name := range names {
		selected[name] = true
	}
	all := names == nil
	versions := map[string]string{}
	for _, tool := range Registry {
		if !all && !selected[tool.Name] {
			continue
		}
		lock, file, e := m.Snapshot(tool.Name)
		if e != nil {
			continue
		}
		dest := filepath.Join(dir, tool.Name, lock.Version)
		if e = os.MkdirAll(dest, 0700); e != nil {
			return Manager{}, nil, e
		}
		if e = os.Link(file, filepath.Join(dest, tool.Name)); e != nil {
			return Manager{}, nil, fmt.Errorf("snapshot tool %s: %w", tool.Name, e)
		}
		if lock.PackageSHA256 != "" {
			packageSource := filepath.Join(m.Dir, tool.Name, lock.Version, "gems")
			if e = os.Symlink(packageSource, filepath.Join(dest, "gems")); e != nil {
				return Manager{}, nil, fmt.Errorf("snapshot package %s: %w", tool.Name, e)
			}
		}
		b, e := json.Marshal(lock)
		if e != nil {
			return Manager{}, nil, e
		}
		if e = os.WriteFile(filepath.Join(dest, "manifest.json"), b, 0600); e != nil {
			return Manager{}, nil, e
		}
		if e = os.Symlink(lock.Version, filepath.Join(dir, tool.Name, "current")); e != nil {
			return Manager{}, nil, e
		}
		versions[tool.Name] = lock.Version + " sha256:" + lock.SHA256
	}
	if selected["wpscan"] {
		dataSource := filepath.Join(m.Dir, "wpscan-data")
		if _, err := os.Stat(dataSource); err == nil {
			if err = os.Symlink(dataSource, filepath.Join(dir, "wpscan-data")); err != nil {
				return Manager{}, nil, fmt.Errorf("snapshot WPScan database: %w", err)
			}
		}
	}
	return Manager{Dir: dir, Client: m.Client}, versions, nil
}
