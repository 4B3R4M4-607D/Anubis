package wordlists

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestPinnedInstallVerifyAndRejectModifiedContent(t *testing.T) {
	content := []byte("../fixture/canary\n")
	digest := sha256.Sum256(content)
	entry := Entry{ID: "fixture-lfi", Commit: "deadbeef", Path: "Fuzzing/LFI/test.txt", SHA256: hex.EncodeToString(digest[:]), Bytes: int64(len(content))}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/deadbeef/Fuzzing/LFI/test.txt" {
			t.Errorf("unexpected pinned path: %s", r.URL.Path)
		}
		_, _ = w.Write(content)
	}))
	defer server.Close()
	m := Manager{Dir: filepath.Join(t.TempDir(), "wordlists"), Client: server.Client(), entries: []Entry{entry}, baseURL: server.URL}
	if err := os.MkdirAll(m.Dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := m.Install(context.Background(), entry.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(entry.ID); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(m.path(entry))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != string(content) {
		t.Fatalf("installed content mismatch: %q", b)
	}
	if err := os.WriteFile(m.path(entry), []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(entry.ID); err == nil {
		t.Fatal("tampered list passed verification")
	}
}
