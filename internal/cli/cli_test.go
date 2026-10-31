package cli

import (
	"bytes"
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalLifecycle(t *testing.T) {
	home := filepath.Join(t.TempDir(), "anubis")
	for _, args := range [][]string{{"init"}, {"scans", "list"}, {"doctor", "--json"}} {
		var out, stderr bytes.Buffer
		if e := Run(context.Background(), append([]string{"--home", home}, args...), &out, &stderr); e != nil {
			t.Fatal(args, e, stderr.String())
		}
		if out.Len() == 0 {
			t.Fatal("empty output", args)
		}
	}
}

func TestAuthenticatedScanHeadersAndArtifacts(t *testing.T) {
	const session = "session-cli-test-5d84e1"
	const token = "token-cli-test-a90c32"
	const custom = "custom-cli-test-1f73a0"
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Cookie") != "sid="+session || r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("X-Custom") != custom {
			t.Error("configured headers were not delivered")
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/.git/HEAD" {
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`<a href="/protected?echo=` + token + `">protected</a>`))
	}))
	defer srv.Close()
	for _, useFile := range []bool{false, true} {
		home := t.TempDir()
		args := []string{"--home", home, "scan", "--builtin-only", "--no-update", "--allow-private", "--rate", "1000", "--max-pages", "5", "--max-requests", "20"}
		lines := []string{"Cookie: sid=" + session, "Authorization: Bearer " + token, "X-Custom: " + custom}
		if useFile {
			path := filepath.Join(t.TempDir(), "headers.txt")
			if err := os.WriteFile(path, []byte(strings.Join(lines, "\r\n")+"\r\n"), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--headers-file", path)
		} else {
			for _, line := range lines {
				args = append(args, "-H", line)
			}
		}
		args = append(args, srv.URL)
		var out, stderr bytes.Buffer
		if err := Run(context.Background(), args, &out, &stderr); err != nil {
			t.Fatal(err, stderr.String())
		}
		for _, secret := range []string{session, token, custom} {
			if strings.Contains(out.String()+stderr.String(), secret) {
				t.Fatal("credential leaked to CLI")
			}
		}
		jsonFound, pocFound := false, false
		err := filepath.WalkDir(home, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, secret := range []string{session, token, custom} {
				if bytes.Contains(b, []byte(secret)) {
					t.Errorf("credential persisted to %s", path)
				}
			}
			if filepath.Base(path) == "result.json" {
				jsonFound = true
			}
			if filepath.Base(path) == "verified-findings.md" && bytes.Contains(b, []byte("Authorization: [REDACTED]")) && bytes.Contains(b, []byte("Cookie: [REDACTED]")) {
				pocFound = true
			}
			return nil
		})
		if err != nil || !jsonFound || !pocFound {
			t.Fatal("missing redacted result/PoC", err, jsonFound, pocFound)
		}
	}
	if calls == 0 {
		t.Fatal("no authenticated requests tested")
	}
}

func TestInvalidHeaderDoesNotLeakValue(t *testing.T) {
	var out, stderr bytes.Buffer
	err := Run(context.Background(), []string{"--home", t.TempDir(), "scan", "-H", "Cookie: sensitive-cookie\r\nX: 1", "https://example.com"}, &out, &stderr)
	if err == nil || strings.Contains(err.Error()+out.String()+stderr.String(), "sensitive-cookie") {
		t.Fatal("invalid header accepted or exposed")
	}
}

func TestScopeCheck(t *testing.T) {
	var out, stderr bytes.Buffer
	e := Run(context.Background(), []string{"scope", "check", "--include", "*.example.com", "--exclude", "admin.example.com", "https://admin.example.com"}, &out, &stderr)
	if e != nil || !strings.Contains(out.String(), `"allowed":false`) {
		t.Fatal(out.String(), e)
	}
}

func TestScanRejectsInvalidTarget(t *testing.T) {
	var out, stderr bytes.Buffer
	if e := Run(context.Background(), []string{"--home", t.TempDir(), "scan", "https:///xxx"}, &out, &stderr); e == nil {
		t.Fatal("invalid target accepted")
	}
}
