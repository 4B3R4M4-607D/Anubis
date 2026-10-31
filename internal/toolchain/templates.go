package toolchain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"anubis/internal/runner"
)

type TemplateLock struct {
	SHA256 string `json:"sha256"`
	Files  int    `json:"files"`
}

const maxNucleiTemplateSize = 16 << 20

func (m Manager) UpdateTemplates(ctx context.Context) (TemplateLock, error) {
	_, binary, e := m.Snapshot("nuclei")
	if e != nil {
		return TemplateLock{}, e
	}
	staging, e := os.MkdirTemp(m.Dir, ".templates-fetch-")
	if e != nil {
		return TemplateLock{}, e
	}
	defer os.RemoveAll(staging)
	src := filepath.Join(staging, "templates")
	r, e := runner.Run(ctx, runner.Request{Binary: binary, Args: []string{"-update-templates", "-update-template-dir", src}, Dir: staging, Env: []string{"HOME=" + staging, "XDG_CONFIG_HOME=" + filepath.Join(staging, "config"), "XDG_CACHE_HOME=" + filepath.Join(staging, "cache")}, Timeout: 3 * time.Minute, OutputLimit: 1 << 20})
	if e != nil {
		return TemplateLock{}, fmt.Errorf("Nuclei template update: %v\nstderr: %s", e, r.Stderr)
	}
	return m.ImportTemplates(src)
}

func templateDigest(dir string) (TemplateLock, error) {
	h := sha256.New()
	count := 0
	var total int64
	e := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, e := filepath.Rel(dir, path)
		if e != nil {
			return e
		}
		if rel == "manifest.json" {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("template symlink rejected")
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && rel != "." {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml") {
			return nil
		}
		info, e := d.Info()
		if e != nil {
			return e
		}
		if !info.Mode().IsRegular() || info.Size() > maxNucleiTemplateSize {
			return fmt.Errorf("template file %q invalid or exceeds 16 MiB limit (%d bytes)", filepath.ToSlash(rel), info.Size())
		}
		total += info.Size()
		count++
		if total > 512<<20 || count > 50000 {
			return fmt.Errorf("template budget exceeded")
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		fmt.Fprintf(h, "%s\x00%d\x00", filepath.ToSlash(rel), len(b))
		h.Write(b)
		return nil
	})
	if e != nil {
		return TemplateLock{}, e
	}
	if count == 0 {
		return TemplateLock{}, fmt.Errorf("no YAML templates found")
	}
	return TemplateLock{SHA256: hex.EncodeToString(h.Sum(nil)), Files: count}, nil
}

func (m Manager) ImportTemplates(source string) (TemplateLock, error) {
	guard, e := acquire(m.Dir)
	if e != nil {
		return TemplateLock{}, e
	}
	defer unlock(guard)
	source, e = filepath.Abs(source)
	if e != nil {
		return TemplateLock{}, e
	}
	lock, e := templateDigest(source)
	if e != nil {
		return TemplateLock{}, e
	}
	base := filepath.Join(m.Dir, "nuclei-templates")
	if e = os.MkdirAll(base, 0700); e != nil {
		return TemplateLock{}, e
	}
	tmp, e := os.MkdirTemp(base, ".snapshot-")
	if e != nil {
		return TemplateLock{}, e
	}
	defer os.RemoveAll(tmp)
	e = filepath.WalkDir(source, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, e := filepath.Rel(source, path)
		if e != nil {
			return e
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("template symlink rejected")
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && rel != "." {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(tmp, rel), 0700)
		}
		if !strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml") {
			return nil
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		return os.WriteFile(filepath.Join(tmp, rel), b, 0600)
	})
	if e != nil {
		return TemplateLock{}, e
	}
	actual, e := templateDigest(tmp)
	if e != nil {
		return TemplateLock{}, e
	}
	if actual != lock {
		return TemplateLock{}, fmt.Errorf("template source changed during copy")
	}
	b, e := json.Marshal(lock)
	if e != nil {
		return TemplateLock{}, e
	}
	if e = os.WriteFile(filepath.Join(tmp, "manifest.json"), b, 0600); e != nil {
		return TemplateLock{}, e
	}
	dest := filepath.Join(base, lock.SHA256)
	if _, e = os.Stat(dest); os.IsNotExist(e) {
		if e = os.Rename(tmp, dest); e != nil {
			return TemplateLock{}, e
		}
	} else {
		old, e := templateDigest(dest)
		if e != nil || old != lock {
			return TemplateLock{}, fmt.Errorf("existing template snapshot invalid")
		}
	}
	link := filepath.Join(base, ".current-next")
	_ = os.Remove(link)
	defer os.Remove(link)
	if e = os.Symlink(lock.SHA256, link); e != nil {
		return TemplateLock{}, e
	}
	if e = os.Rename(link, filepath.Join(base, "current")); e != nil {
		return TemplateLock{}, e
	}
	return lock, nil
}

func (m Manager) TemplateSnapshot() (TemplateLock, string, error) {
	base, e := filepath.Abs(filepath.Join(m.Dir, "nuclei-templates"))
	if e != nil {
		return TemplateLock{}, "", e
	}
	dir, e := filepath.EvalSymlinks(filepath.Join(base, "current"))
	if e != nil {
		return TemplateLock{}, "", e
	}
	rel, e := filepath.Rel(base, dir)
	if e != nil || len(rel) != 64 || strings.Contains(rel, string(os.PathSeparator)) {
		return TemplateLock{}, "", fmt.Errorf("invalid template snapshot path")
	}
	b, e := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if e != nil {
		return TemplateLock{}, "", e
	}
	var lock TemplateLock
	if e = json.Unmarshal(b, &lock); e != nil {
		return lock, "", e
	}
	actual, e := templateDigest(dir)
	if e != nil || actual != lock || lock.SHA256 != rel {
		return lock, "", fmt.Errorf("template integrity failure")
	}
	return lock, dir, nil
}
