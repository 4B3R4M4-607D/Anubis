package wordlists

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

func TestXSSPayloadSelectorRequiresReviewedSingleEntry(t *testing.T) {
	content := []byte("jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */oNcliCk=alert() )//%0D%0A%0d%0a//</stYle/</titLe/</teXtarEa/</scRipt/--!>\\x3csVg/<sVg/oNloAd=alert()//>\\x3e\n")
	digest := sha256.Sum256(content)
	entry := Entry{ID: "xss-polyglot-ultimate", Commit: "deadbeef", Path: "Fuzzing/XSS/polyglot.txt", SHA256: hex.EncodeToString(digest[:]), Bytes: int64(len(content)), Lines: 1}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(content) }))
	defer server.Close()
	m := Manager{Dir: filepath.Join(t.TempDir(), "wordlists"), Client: server.Client(), entries: []Entry{entry}, baseURL: server.URL}
	if err := m.Install(context.Background(), entry.ID); err != nil {
		t.Fatal(err)
	}
	selected, input, deduplicated, filtered, limited, gotHash, err := m.XSSPayloads(entry.ID, 1)
	if err != nil || len(selected) != 1 || input != 1 || deduplicated != 0 || filtered != 0 || limited != 0 || gotHash != entry.SHA256 {
		t.Fatalf("reviewed XSS selector failed: selected=%q counts=%d/%d/%d/%d hash=%s err=%v", selected, input, deduplicated, filtered, limited, gotHash, err)
	}
	if _, _, _, _, _, _, err := m.XSSPayloads(entry.ID, 2); err == nil {
		t.Fatal("XSS selector accepted a candidate limit greater than one")
	}
	if _, _, _, _, _, _, err := m.XSSPayloads("unreviewed-xss", 1); err == nil {
		t.Fatal("XSS selector accepted an unreviewed list")
	}
}

func TestCandidateSelectionIsFilteredDeduplicatedAndBounded(t *testing.T) {
	content := []byte("../etc/passwd\n../../etc/passwd\n../etc/passwd\n/etc/shadow\n../etc/passwd%00\n")
	digest := sha256.Sum256(content)
	entry := Entry{ID: "fixture-lfi", Commit: "deadbeef", Path: "Fuzzing/LFI/test.txt", SHA256: hex.EncodeToString(digest[:]), Bytes: int64(len(content))}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(content) }))
	defer server.Close()
	m := Manager{Dir: filepath.Join(t.TempDir(), "wordlists"), Client: server.Client(), entries: []Entry{entry}, baseURL: server.URL}
	if err := m.Install(context.Background(), entry.ID); err != nil {
		t.Fatal(err)
	}
	selected, input, deduplicated, filtered, limited, gotHash, err := m.Candidates(entry.ID, "passwd", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(selected) != 1 || selected[0] != "../etc/passwd" || input != 5 || deduplicated != 1 || filtered != 2 || limited != 1 || gotHash != entry.SHA256 {
		t.Fatalf("unexpected candidate accounting: selected=%q input=%d deduplicated=%d filtered=%d limited=%d hash=%s", selected, input, deduplicated, filtered, limited, gotHash)
	}
}

func TestContentPathsExactSelectsExactEntry(t *testing.T) {
	content := []byte("_files\nfiles\n")
	digest := sha256.Sum256(content)
	entry := Entry{ID: "fixture-content", Commit: "deadbeef", Path: "Discovery/Web-Content/test.txt", SHA256: hex.EncodeToString(digest[:]), Bytes: int64(len(content)), Lines: 2}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(content) }))
	defer server.Close()
	m := Manager{Dir: filepath.Join(t.TempDir(), "wordlists"), Client: server.Client(), entries: []Entry{entry}, baseURL: server.URL}
	if err := m.Install(context.Background(), entry.ID); err != nil {
		t.Fatal(err)
	}
	selected, input, deduplicated, filtered, limited, gotHash, err := m.ContentPathsExact(entry.ID, "files", 1)
	if err != nil || len(selected) != 1 || selected[0] != "files" || input != 2 || deduplicated != 0 || filtered != 1 || limited != 0 || gotHash != entry.SHA256 {
		t.Fatalf("unexpected exact path selection: selected=%q counts=%d/%d/%d/%d hash=%s err=%v", selected, input, deduplicated, filtered, limited, gotHash, err)
	}
}

func TestContentPathsNormalizeAndRejectTraversalOrURLSyntax(t *testing.T) {
	content := []byte("/admin.php\nadmin.php\n../admin.php\n%2e%2e/admin.php\nadmin/\n/admin/\n?x=1\nhttps://host/path\napi/v1/\nlogout.php\n")
	expectedDigest := sha256.Sum256(content)
	entry := Entry{ID: "fixture-web", Commit: "deadbeef", Path: "Discovery/Web-Content/test.txt", SHA256: hex.EncodeToString(expectedDigest[:]), Bytes: int64(len(content))}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(content) }))
	defer server.Close()
	m := Manager{Dir: filepath.Join(t.TempDir(), "wordlists"), Client: server.Client(), entries: []Entry{entry}, baseURL: server.URL}
	if err := m.Install(context.Background(), entry.ID); err != nil {
		t.Fatal(err)
	}
	selected, input, deduplicated, filtered, limited, gotDigest, err := m.ContentPaths(entry.ID, "admin", 2)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(selected, ",") != "admin.php,admin/" || input != 10 || deduplicated != 2 || filtered != 6 || limited != 0 || gotDigest != entry.SHA256 {
		t.Fatalf("unsafe content-path selection/accounting: selected=%q input=%d dedup=%d filtered=%d limited=%d hash=%s", selected, input, deduplicated, filtered, limited, gotDigest)
	}
}

func TestContentPathsAllowEmptyFilterOnlyForBoundedCommonList(t *testing.T) {
	content := []byte("admin\napi/\n../escape\nlogout\n")
	digest := sha256.Sum256(content)
	entry := Entry{ID: "web-content-common", Commit: "deadbeef", Path: "Discovery/Web-Content/test.txt", SHA256: hex.EncodeToString(digest[:]), Bytes: int64(len(content)), Lines: 4}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(content) }))
	defer server.Close()
	m := Manager{Dir: filepath.Join(t.TempDir(), "wordlists"), Client: server.Client(), entries: []Entry{entry}, baseURL: server.URL}
	if err := m.Install(context.Background(), entry.ID); err != nil {
		t.Fatal(err)
	}
	selected, _, _, filtered, limited, _, err := m.ContentPaths(entry.ID, "", 2)
	if err != nil || strings.Join(selected, ",") != "admin,api/" || filtered != 2 || limited != 0 {
		t.Fatalf("bounded unfiltered content list selection: selected=%v filtered=%d limited=%d err=%v", selected, filtered, limited, err)
	}
	if _, _, _, _, _, _, err := m.Candidates("fixture-lfi", "", 2); err == nil {
		t.Fatal("empty filter accepted for non-content discovery list")
	}
}

func TestParameterNamesSupportExactSelectionAndRejectSensitiveNames(t *testing.T) {
	content := []byte("q\nquery\npassword\nq\n")
	digest := sha256.Sum256(content)
	entry := Entry{ID: "fixture-params", Commit: "deadbeef", Path: "Discovery/Web-Content/params.txt", SHA256: hex.EncodeToString(digest[:]), Bytes: int64(len(content))}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(content) }))
	defer server.Close()
	m := Manager{Dir: filepath.Join(t.TempDir(), "wordlists"), Client: server.Client(), entries: []Entry{entry}, baseURL: server.URL}
	if err := m.Install(context.Background(), entry.ID); err != nil {
		t.Fatal(err)
	}
	selected, input, deduplicated, filtered, limited, _, err := m.ParameterNamesExact(entry.ID, "q", 5)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(selected, ",") != "q" || input != 4 || deduplicated != 1 || filtered != 2 || limited != 0 {
		t.Fatalf("unexpected exact safe-name selection: selected=%q input=%d dedup=%d filtered=%d limited=%d", selected, input, deduplicated, filtered, limited)
	}
}

func TestNormalizeContentPathRejectsPotentiallyMutatingRoutes(t *testing.T) {
	for _, candidate := range []string{"logout", "logout.php", "admin/delete-user", "reset/password", "api/restart", "create-account", "update-profile", "register.php", "checkout"} {
		if normalized, ok := NormalizeContentPath(candidate); ok {
			t.Fatalf("potentially mutating route %q was allowed as %q", candidate, normalized)
		}
	}
}

func TestNormalizeParameterNameRejectsUnsafeSensitiveAndActionNames(t *testing.T) {
	for _, candidate := range []string{"search", "safe_filter", "locale-2", "profile", "ProfileField", "author", "authorName", "monkey"} {
		if got, ok := NormalizeParameterName(candidate); !ok || got != candidate {
			t.Fatalf("safe parameter rejected: %q -> %q, %t", candidate, got, ok)
		}
	}
	for _, candidate := range []string{"", "1x", "two words", "a&b", "delete", "deleteUser", "isAdmin", "password", "csrfToken", "redirectUrl", "fileName", "profileFile", "amount", "apiKey", "apikey", "userName", "user_id", "destinationUrl", "command", "transactionId", "myFile", "authorityType", "authorize"} {
		if got, ok := NormalizeParameterName(candidate); ok {
			t.Fatalf("unsafe parameter accepted: %q -> %q", candidate, got)
		}
	}
}

func TestFailedRefreshPreservesPreviousVerifiedList(t *testing.T) {
	good := []byte("../etc/passwd\n")
	digest := sha256.Sum256(good)
	entry := Entry{ID: "fixture-lfi", Commit: "deadbeef", Path: "Fuzzing/LFI/test.txt", SHA256: hex.EncodeToString(digest[:]), Bytes: int64(len(good))}
	status, payload := http.StatusOK, good
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write(payload)
		}
	}))
	defer server.Close()
	m := Manager{Dir: filepath.Join(t.TempDir(), "wordlists"), Client: server.Client(), entries: []Entry{entry}, baseURL: server.URL}
	if err := m.Install(context.Background(), entry.ID); err != nil {
		t.Fatal(err)
	}
	status = http.StatusServiceUnavailable
	if err := m.Install(context.Background(), entry.ID); err == nil {
		t.Fatal("HTTP error refresh unexpectedly succeeded")
	}
	got, err := os.ReadFile(m.path(entry))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(good) {
		t.Fatalf("failed update replaced last good list: %q", got)
	}
	status, payload = http.StatusOK, []byte("../etc/shadow\n")
	if len(payload) != len(good) {
		t.Fatal("test fixture must have equal payload lengths")
	}
	if err := m.Install(context.Background(), entry.ID); err == nil {
		t.Fatal("wrong-hash refresh unexpectedly succeeded")
	}
	got, err = os.ReadFile(m.path(entry))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(good) {
		t.Fatalf("hash failure replaced last good list: %q", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := m.Install(ctx, entry.ID); err == nil {
		t.Fatal("cancelled refresh unexpectedly succeeded")
	}
	got, err = os.ReadFile(m.path(entry))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(good) {
		t.Fatalf("cancelled refresh replaced last good list: %q", got)
	}
}
