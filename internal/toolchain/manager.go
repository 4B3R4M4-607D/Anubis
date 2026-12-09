package toolchain

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
)

type Manager struct {
	Dir    string
	Client *http.Client
	Pinned map[string]Lock
}
type Asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
}
type release struct {
	Tag    string  `json:"tag_name"`
	Assets []Asset `json:"assets"`
}
type Lock struct {
	Name, Version, SHA256, Source string
	PackageSHA256                 string `json:"package_sha256,omitempty"`
}

var repos = map[string]string{"nuclei": "projectdiscovery/nuclei", "dalfox": "hahwul/dalfox", "interactsh-client": "projectdiscovery/interactsh"}
var versionPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}$`)

func (m Manager) client() *http.Client {
	if m.Client != nil {
		return m.Client
	}
	return &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 5 {
			return fmt.Errorf("too many redirects")
		}
		return trustedURL(r.URL.String())
	}}
}
func trustedURL(raw string) error {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" {
		return fmt.Errorf("untrusted release URL")
	}
	switch u.Hostname() {
	case "api.github.com", "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com", "pypi.org":
		return nil
	}
	return fmt.Errorf("untrusted release host")
}

func (m Manager) get(ctx context.Context, raw string, limit int64) ([]byte, error) {
	if e := trustedURL(raw); e != nil {
		return nil, e
	}
	r, e := http.NewRequestWithContext(ctx, "GET", raw, nil)
	if e != nil {
		return nil, e
	}
	r.Header.Set("User-Agent", "anubis-toolchain/0.2")
	resp, e := m.client().Do(r)
	if e != nil {
		return nil, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("release server HTTP %d", resp.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("download exceeds size limit")
	}
	return b, nil
}

func acquire(dir string) (*os.File, error) {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, fmt.Errorf("toolchain busy: %w", e)
	}
	return f, nil
}
func unlock(f *os.File) { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }

func findTool(name string) (Tool, error) {
	switch name {
	case "subfinder":
		return Tool{}, fmt.Errorf("subfinder has been retired; use anubis inventory subdomains")
	case "dnsx":
		return Tool{}, fmt.Errorf("dnsx has been retired; use anubis inventory dns")
	case "httpx":
		return Tool{}, fmt.Errorf("httpx has been retired; use anubis inventory http")
	case "katana":
		return Tool{}, fmt.Errorf("katana has been retired; use anubis inventory links")
	}
	for _, t := range Registry {
		if t.Name == name {
			return t, nil
		}
	}
	return Tool{}, fmt.Errorf("unknown tool %q", name)
}

func (m Manager) Install(ctx context.Context, name string) (Lock, error) {
	if name == "wpscan" {
		return m.installWPScan(ctx)
	}
	if name == "dom-sast" {
		return m.installDOMSAST(ctx)
	}
	if name == "sqlmap" {
		return m.installPythonTool(ctx, name)
	}
	if name == "semgrep" {
		return m.installSemgrep(ctx)
	}
	t, e := findTool(name)
	if e != nil {
		return Lock{}, e
	}
	repo, ok := repos[name]
	if !ok {
		return Lock{}, fmt.Errorf("%s requires a managed Python environment; use plugins import for an existing working launcher", name)
	}
	guard, e := acquire(m.Dir)
	if e != nil {
		return Lock{}, e
	}
	defer unlock(guard)
	b, e := m.get(ctx, "https://api.github.com/repos/"+repo+"/releases/latest", 4<<20)
	if e != nil {
		return Lock{}, e
	}
	var rel release
	if e = json.Unmarshal(b, &rel); e != nil {
		return Lock{}, e
	}
	if !versionPattern.MatchString(rel.Tag) || strings.Contains(rel.Tag, "..") {
		return Lock{}, fmt.Errorf("invalid release tag")
	}
	if lock, _, e := m.Snapshot(name); e == nil && lock.Version == rel.Tag {
		return lock, nil
	}
	var archive, checks Asset
	for _, a := range rel.Assets {
		l := strings.ToLower(a.Name)
		isPlatform := (strings.Contains(l, runtime.GOOS+"_"+runtime.GOARCH) || strings.Contains(l, runtime.GOOS+"-"+runtime.GOARCH))
		if runtime.GOARCH == "amd64" {
			isPlatform = isPlatform || strings.Contains(l, runtime.GOOS+"-x86_64")
		}
		if name == "interactsh-client" && !strings.HasPrefix(l, "interactsh-client_") {
			isPlatform = false
		}
		if isPlatform && (strings.HasSuffix(l, ".zip") || strings.HasSuffix(l, ".tar.gz")) {
			archive = a
		}
		if l == "checksum.txt" || strings.HasSuffix(l, "checksums.txt") || l == "sha256sums" {
			checks = a
		}
	}
	// Prefer a checksum tied to this exact archive. Some releases publish an
	// aggregate checksum asset that omits platform binaries while providing
	// per-asset .sha256 sidecars.
	if archive.URL != "" {
		for _, a := range rel.Assets {
			if strings.EqualFold(a.Name, archive.Name+".sha256") {
				checks = a
				break
			}
		}
	}
	if archive.URL == "" || checks.URL == "" {
		return Lock{}, fmt.Errorf("official archive/checksum pair unavailable for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	checkdata, e := m.get(ctx, checks.URL, 2<<20)
	if e != nil {
		return Lock{}, e
	}
	expected := ""
	for _, line := range strings.Split(string(checkdata), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == archive.Name {
			expected = strings.ToLower(fields[0])
		}
	}
	if decoded, e := hex.DecodeString(expected); e != nil || len(decoded) != 32 {
		return Lock{}, fmt.Errorf("archive checksum missing or malformed")
	}
	data, e := m.get(ctx, archive.URL, 256<<20)
	if e != nil {
		return Lock{}, e
	}
	h := sha256.Sum256(data)
	if hex.EncodeToString(h[:]) != expected {
		return Lock{}, fmt.Errorf("CHECKSUM_MISMATCH: %s", name)
	}
	tmp, e := os.MkdirTemp(m.Dir, ".install-")
	if e != nil {
		return Lock{}, e
	}
	defer os.RemoveAll(tmp)
	file := filepath.Join(tmp, name)
	if e = extractBinary(data, archive.Name, name, file); e != nil {
		return Lock{}, e
	}
	if e = probe(ctx, t, file); e != nil {
		return Lock{}, e
	}
	binaryData, e := os.ReadFile(file)
	if e != nil {
		return Lock{}, e
	}
	binaryHash := sha256.Sum256(binaryData)
	lock := Lock{Name: name, Version: rel.Tag, SHA256: hex.EncodeToString(binaryHash[:]), Source: archive.URL}
	return lock, m.activate(name, tmp, lock)
}

func probe(ctx context.Context, t Tool, file string) error {
	r, e := probeTool(ctx, t, file, 60*time.Second)
	if e != nil || strings.TrimSpace(r.Stdout+r.Stderr) == "" || r.Truncated {
		return fmt.Errorf("version probe failed: %v: %s", e, r.Stderr)
	}
	return nil
}

func (m Manager) Import(ctx context.Context, name, source string) (Lock, error) {
	t, e := findTool(name)
	if e != nil {
		return Lock{}, e
	}
	abs, e := filepath.Abs(source)
	if e != nil {
		return Lock{}, e
	}
	info, e := os.Stat(abs)
	if e != nil {
		return Lock{}, e
	}
	if !info.Mode().IsRegular() || info.Size() > 1024<<20 {
		return Lock{}, fmt.Errorf("expected regular executable <=256 MiB")
	}
	guard, e := acquire(m.Dir)
	if e != nil {
		return Lock{}, e
	}
	defer unlock(guard)
	tmp, e := os.MkdirTemp(m.Dir, ".import-")
	if e != nil {
		return Lock{}, e
	}
	defer os.RemoveAll(tmp)
	data, e := os.ReadFile(abs)
	if e != nil {
		return Lock{}, e
	}
	h := sha256.Sum256(data)
	digest := hex.EncodeToString(h[:])
	file := filepath.Join(tmp, name)
	if e = os.WriteFile(file, data, 0700); e != nil {
		return Lock{}, e
	}
	if e = probe(ctx, t, file); e != nil {
		return Lock{}, e
	}
	lock := Lock{Name: name, Version: "local-" + digest[:16], SHA256: digest, Source: "local import"}
	return lock, m.activate(name, tmp, lock)
}

func (m Manager) activate(name, tmp string, lock Lock) error {
	dir := filepath.Join(m.Dir, name)
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	b, e := json.MarshalIndent(lock, "", "  ")
	if e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(tmp, "manifest.json"), b, 0600); e != nil {
		return e
	}
	dest := filepath.Join(dir, lock.Version)
	if _, e = os.Stat(dest); os.IsNotExist(e) {
		if e = os.Rename(tmp, dest); e != nil {
			return e
		}
	} else if e != nil {
		return e
	} else {
		// Never silently reuse a corrupted existing version directory.
		manifestData, e := os.ReadFile(filepath.Join(dest, "manifest.json"))
		if e != nil {
			return e
		}
		var existing Lock
		if e = json.Unmarshal(manifestData, &existing); e != nil || existing != lock {
			return fmt.Errorf("existing version manifest mismatch")
		}
		data, e := os.ReadFile(filepath.Join(dest, name))
		if e != nil {
			return e
		}
		h := sha256.Sum256(data)
		if hex.EncodeToString(h[:]) != lock.SHA256 {
			return fmt.Errorf("existing version checksum mismatch")
		}
	}
	current := filepath.Join(dir, "current")
	if old, e := os.Readlink(current); e == nil {
		_ = os.Remove(filepath.Join(dir, "previous"))
		if e = os.Symlink(old, filepath.Join(dir, "previous")); e != nil {
			return e
		}
	}
	link, e := os.CreateTemp(dir, ".current-")
	if e != nil {
		return e
	}
	linkName := link.Name()
	link.Close()
	os.Remove(linkName)
	defer os.Remove(linkName)
	if e = os.Symlink(lock.Version, linkName); e != nil {
		return e
	}
	return os.Rename(linkName, current)
}

func (m Manager) Rollback(name string) error {
	if _, e := findTool(name); e != nil {
		return e
	}
	guard, e := acquire(m.Dir)
	if e != nil {
		return e
	}
	defer unlock(guard)
	dir := filepath.Join(m.Dir, name)
	old, e := os.Readlink(filepath.Join(dir, "previous"))
	if e != nil {
		return e
	}
	if !versionPattern.MatchString(old) || strings.Contains(old, "..") {
		return fmt.Errorf("invalid previous version")
	}
	data, e := os.ReadFile(filepath.Join(dir, old, "manifest.json"))
	if e != nil {
		return e
	}
	var lock Lock
	if e = json.Unmarshal(data, &lock); e != nil {
		return e
	}
	if lock.Version != old || lock.Name != name {
		return fmt.Errorf("manifest identity mismatch")
	}
	return m.activate(name, filepath.Join(dir, old), lock)
}

func (m Manager) Snapshot(name string) (Lock, string, error) {
	if _, e := findTool(name); e != nil {
		return Lock{}, "", e
	}
	dir := ""
	var e error
	pinned, isPinned := m.Pinned[name]
	if isPinned {
		if !versionPattern.MatchString(pinned.Version) {
			return Lock{}, "", fmt.Errorf("invalid pinned tool version")
		}
		dir, e = filepath.EvalSymlinks(filepath.Join(m.Dir, name, pinned.Version))
		if e != nil {
			return Lock{}, "", e
		}
	} else {
		dir, e = filepath.EvalSymlinks(filepath.Join(m.Dir, name, "current"))
		if e != nil {
			return Lock{}, "", e
		}
	}
	root, e := filepath.Abs(m.Dir)
	if e != nil {
		return Lock{}, "", e
	}
	rel, e := filepath.Rel(filepath.Join(root, name), dir)
	if e != nil || strings.Contains(rel, string(os.PathSeparator)) || rel == ".." || rel == "." {
		return Lock{}, "", fmt.Errorf("managed tool path escapes toolchain")
	}
	data, e := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if e != nil {
		return Lock{}, "", e
	}
	var lock Lock
	if e = json.Unmarshal(data, &lock); e != nil {
		return Lock{}, "", e
	}
	if lock.Name != name || lock.Version != rel {
		return Lock{}, "", fmt.Errorf("tool identity mismatch")
	}
	if isPinned && lock != pinned {
		return Lock{}, "", fmt.Errorf("pinned tool manifest mismatch")
	}
	file := filepath.Join(dir, name)
	data, e = os.ReadFile(file)
	if e != nil {
		return Lock{}, "", e
	}
	h := sha256.Sum256(data)
	if hex.EncodeToString(h[:]) != lock.SHA256 {
		return Lock{}, "", fmt.Errorf("managed binary checksum mismatch")
	}
	if lock.PackageSHA256 != "" {
		packageDigest, digestErr := treeSHA256(filepath.Join(filepath.Dir(file), "gems"))
		if digestErr != nil || packageDigest != lock.PackageSHA256 {
			return Lock{}, "", fmt.Errorf("managed package checksum mismatch")
		}
	}
	return lock, file, nil
}

// PinSelected captures each installed version as a direct immutable version
// path. It creates no per-scan binary copies or hard links, so callers can share
// one tool store while still remaining stable if its current symlink changes.
func (m Manager) PinSelected(names []string) (Manager, map[string]string) {
	pinned := make(map[string]Lock, len(names))
	versions := make(map[string]string, len(names))
	for _, name := range names {
		lock, _, err := m.Snapshot(name)
		if err != nil {
			continue
		}
		pinned[name] = lock
		versions[name] = lock.Version + " sha256:" + lock.SHA256
	}
	m.Pinned = pinned
	return m, versions
}

func extractBinary(data []byte, archive, name, dest string) error {
	found := false
	write := func(filename string, mode os.FileMode, size int64, r io.Reader) error {
		if path.IsAbs(filename) || strings.Contains(filename, "\\") || path.Clean(filename) == ".." || strings.HasPrefix(path.Clean(filename), "../") || mode&os.ModeSymlink != 0 {
			return fmt.Errorf("unsafe archive entry")
		}
		if path.Base(filename) != name {
			return nil
		}
		if found {
			return fmt.Errorf("duplicate executable")
		}
		if size < 0 || size > 1024<<20 {
			return fmt.Errorf("executable too large")
		}
		f, e := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
		if e != nil {
			return e
		}
		_, e = io.Copy(f, io.LimitReader(r, (256<<20)+1))
		closeErr := f.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
		found = true
		return nil
	}
	if strings.HasSuffix(archive, ".zip") {
		z, e := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if e != nil {
			return e
		}
		if len(z.File) > 200000 {
			return fmt.Errorf("too many archive entries")
		}
		for _, f := range z.File {
			if f.UncompressedSize64 > 1024<<20 {
				return fmt.Errorf("archive entry too large")
			}
			r, e := f.Open()
			if e != nil {
				return e
			}
			e = write(f.Name, f.Mode(), int64(f.UncompressedSize64), r)
			r.Close()
			if e != nil {
				return e
			}
		}
	} else {
		g, e := gzip.NewReader(bytes.NewReader(data))
		if e != nil {
			return e
		}
		defer g.Close()
		t := tar.NewReader(io.LimitReader(g, 512<<20))
		for count := 0; ; count++ {
			h, e := t.Next()
			if e == io.EOF {
				break
			}
			if e != nil {
				return e
			}
			if count > 200000 {
				return fmt.Errorf("too many archive entries")
			}
			if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir {
				return fmt.Errorf("unsupported archive entry")
			}
			if e = write(h.Name, h.FileInfo().Mode(), h.Size, t); e != nil {
				return e
			}
		}
	}
	if !found {
		return fmt.Errorf("executable absent from archive")
	}
	return nil
}
