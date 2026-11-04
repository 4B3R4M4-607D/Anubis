package toolchain

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOfficialInstallChecksumSnapshotAndRollback(t *testing.T) {
	if os.Getenv("ANUBIS_MANAGER_FIXTURE") == "1" {
		return
	}
	var archive bytes.Buffer
	z := zip.NewWriter(&archive)
	w, _ := z.Create("nuclei")
	data, e := os.ReadFile("/bin/echo")
	if e != nil {
		t.Fatal(e)
	}
	w.Write(data)
	z.Close()
	sum := sha256.Sum256(archive.Bytes())
	meta, _ := json.Marshal(release{Tag: "v1.0.0", Assets: []Asset{{"nuclei_linux_amd64.zip", "https://github.com/fixture/nuclei_linux_amd64.zip"}, {"checksums.txt", "https://github.com/fixture/checksums.txt"}}})
	client := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		var b []byte
		switch {
		case strings.Contains(r.URL.Path, "releases/latest"):
			b = meta
		case strings.HasSuffix(r.URL.Path, "checksums.txt"):
			b = []byte(hex.EncodeToString(sum[:]) + "  nuclei_linux_amd64.zip\n")
		default:
			b = archive.Bytes()
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(b)), Header: http.Header{}}, nil
	})}
	m := Manager{Dir: t.TempDir(), Client: client}
	lock, e := m.Install(context.Background(), "nuclei")
	if e != nil {
		t.Fatal(e)
	}
	if lock.Version != "v1.0.0" {
		t.Fatal(lock)
	}
	_, file, e := m.Snapshot("nuclei")
	if e != nil {
		t.Fatal(e)
	}
	imported, e := m.Import(context.Background(), "nuclei", "/bin/echo")
	if e != nil {
		t.Fatal(e)
	}
	if imported.Version == lock.Version {
		t.Fatal("no import version")
	}
	if e = m.Rollback("nuclei"); e != nil {
		t.Fatal(e)
	}
	current, _, e := m.Snapshot("nuclei")
	if e != nil || current.Version != lock.Version {
		t.Fatal(current, e)
	}
	if e = os.WriteFile(file, []byte("corrupt"), 0700); e != nil {
		t.Fatal(e)
	}
	if _, _, e = m.Snapshot("nuclei"); e == nil {
		t.Fatal("corruption accepted")
	}
}

func TestPinSelectedUsesSharedVersionPathAndSurvivesCurrentUpdate(t *testing.T) {
	dir := t.TempDir()
	m := Manager{Dir: dir}
	firstBinary := filepath.Join(t.TempDir(), "nuclei-first")
	secondBinary := filepath.Join(t.TempDir(), "nuclei-second")
	if err := os.WriteFile(firstBinary, []byte("#!/bin/sh\necho nuclei-first\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secondBinary, []byte("#!/bin/sh\necho nuclei-second\n"), 0700); err != nil {
		t.Fatal(err)
	}
	first, err := m.Import(context.Background(), "nuclei", firstBinary)
	if err != nil {
		t.Fatal(err)
	}
	pinned, versions := m.PinSelected([]string{"nuclei"})
	if pinned.Dir != dir || pinned.Pinned["nuclei"] != first || versions["nuclei"] == "" {
		t.Fatalf("unexpected pin: dir=%q pins=%+v versions=%v", pinned.Dir, pinned.Pinned, versions)
	}
	if _, err = m.Import(context.Background(), "nuclei", secondBinary); err != nil {
		t.Fatal(err)
	}
	lock, path, err := pinned.Snapshot("nuclei")
	if err != nil || lock != first || filepath.Base(filepath.Dir(path)) != first.Version {
		t.Fatalf("pinned path moved with current symlink: lock=%+v path=%s err=%v", lock, path, err)
	}
}

func TestOfficialInstallPerArchiveChecksumSidecar(t *testing.T) {
	if os.Getenv("ANUBIS_MANAGER_FIXTURE") == "1" {
		return
	}
	var archive bytes.Buffer
	z := zip.NewWriter(&archive)
	w, err := z.Create("dalfox")
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile("/bin/echo")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write(binary); err != nil {
		t.Fatal(err)
	}
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	archiveName := "dalfox_linux_amd64.zip"
	sum := sha256.Sum256(archive.Bytes())
	meta, err := json.Marshal(release{Tag: "v3.2.4", Assets: []Asset{
		{Name: archiveName, URL: "https://github.com/fixture/" + archiveName},
		{Name: archiveName + ".sha256", URL: "https://github.com/fixture/" + archiveName + ".sha256"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		var data []byte
		switch {
		case strings.Contains(r.URL.Path, "releases/latest"):
			data = meta
		case strings.HasSuffix(r.URL.Path, ".sha256"):
			data = []byte(hex.EncodeToString(sum[:]) + "  " + archiveName + "\n")
		default:
			data = archive.Bytes()
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(data)), Header: http.Header{}}, nil
	})}
	m := Manager{Dir: t.TempDir(), Client: client}
	lock, err := m.Install(context.Background(), "dalfox")
	if err != nil {
		t.Fatal(err)
	}
	if lock.Version != "v3.2.4" || lock.SHA256 == "" {
		t.Fatalf("unexpected installed lock: %+v", lock)
	}
	if _, _, err = m.Snapshot("dalfox"); err != nil {
		t.Fatal(err)
	}
}

func TestRejectUnsafeArchive(t *testing.T) {
	for _, name := range []string{"../nuclei", "/nuclei", "..\\nuclei"} {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		w, _ := z.Create(name)
		w.Write([]byte("x"))
		z.Close()
		if e := extractBinary(b.Bytes(), "a.zip", "nuclei", filepath.Join(t.TempDir(), "nuclei")); e == nil {
			t.Fatal("unsafe archive accepted", name)
		}
	}
}

func TestRejectReleaseHost(t *testing.T) {
	for _, u := range []string{"http://github.com/x", "https://github.com.evil/x", "https://u:p@github.com/x", "file:///etc/passwd"} {
		if trustedURL(u) == nil {
			t.Fatal("trusted", u)
		}
	}
}
