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
	if e := os.MkdirAll(dir, 0700); e != nil {
		return Manager{}, nil, e
	}
	versions := map[string]string{}
	for _, tool := range Registry {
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
	return Manager{Dir: dir, Client: m.Client}, versions, nil
}
