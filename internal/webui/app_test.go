package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"anubis/internal/model"
	"anubis/internal/store"
)

func testApp(t *testing.T) *App {
	t.Helper()
	home := t.TempDir()
	db, err := store.Open(filepath.Join(home, "anubis.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	a, err := NewApp(context.Background(), db, home, "/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestReportsDashboardAndDelete(t *testing.T) {
	a := testApp(t)
	const id = "0123456789abcdef01234567"
	if err := a.db.CreateScan(context.Background(), id, map[string][]string{"include": {"http://lab.example"}}); err != nil {
		t.Fatal(err)
	}
	if err := a.db.UpdateProgress(context.Background(), id, store.Progress{Stage: "verification", Message: "Checked site", Requests: 42, Findings: 1}); err != nil {
		t.Fatal(err)
	}
	if err := a.db.SaveResult(context.Background(), model.Result{ID: id, Status: "completed", Requests: 42, Findings: []model.Finding{{ID: "finding", Status: "verified", Severity: "low", Title: "Lab finding"}}}); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(a.home, "artifacts", id)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "result.json"), []byte(`{"id":"`+id+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", "/reports", "/reports/" + id} {
		w := appRequest(a, http.MethodGet, path, nil)
		if w.Code != 200 || strings.Contains(w.Body.String(), "ZgotmplZ") {
			t.Fatalf("GET %s: %d %s", path, w.Code, w.Body.String())
		}
		if path == "/" && (!strings.Contains(w.Body.String(), "Activity log") || !strings.Contains(w.Body.String(), "Requests by recent scan") || !strings.Contains(w.Body.String(), "Checked site")) {
			t.Fatal("dashboard lacks diagrams or activity")
		}
	}
	w := appRequest(a, http.MethodGet, "/reports/"+id+"/download/result.json", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), id) {
		t.Fatalf("download: %d %s", w.Code, w.Body.String())
	}
	w = appRequest(a, http.MethodPost, "/reports/"+id+"/delete", url.Values{"csrf": {a.csrf}, "confirm_delete": {"wrong"}})
	if w.Code != 400 {
		t.Fatalf("delete without exact confirmation: %d", w.Code)
	}
	lock, err := os.OpenFile(filepath.Join(a.home, "scan.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	w = appRequest(a, http.MethodPost, "/reports/"+id+"/delete", url.Values{"csrf": {a.csrf}, "confirm_delete": {id}})
	if w.Code != 409 {
		t.Fatalf("delete during engine lock: %d", w.Code)
	}
	_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	_ = lock.Close()
	w = appRequest(a, http.MethodPost, "/reports/"+id+"/delete", url.Values{"csrf": {a.csrf}, "confirm_delete": {id}})
	if w.Code != 303 {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("artifact directory remains: %v", err)
	}
	w = appRequest(a, http.MethodGet, "/reports/"+id, nil)
	if w.Code != 404 {
		t.Fatalf("deleted report still readable: %d", w.Code)
	}
	if err := a.db.CreateScan(context.Background(), id, nil); err != nil {
		t.Fatal(err)
	}
	w = appRequest(a, http.MethodPost, "/reports/"+id+"/delete", url.Values{"csrf": {a.csrf}, "confirm_delete": {id}})
	if w.Code != 409 {
		t.Fatalf("active scan deletion: %d", w.Code)
	}
}

func TestBulkReportDeleteWithLoopbackOrigin(t *testing.T) {
	a := testApp(t)
	ids := []string{"000000000000000000000001", "000000000000000000000002"}
	active := "000000000000000000000003"
	for _, id := range append(append([]string{}, ids...), active) {
		if err := a.db.CreateScan(context.Background(), id, nil); err != nil {
			t.Fatal(err)
		}
		if id != active {
			if err := a.db.SaveResult(context.Background(), model.Result{ID: id, Status: "completed"}); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(a.home, "artifacts", id)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "result.json"), []byte(id), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	request := func(origin string, selected []string) *httptest.ResponseRecorder {
		form := url.Values{"csrf": {a.csrf}, "confirm_delete": {"1"}, "ids": selected}
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:6969/reports/delete", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	if w := request("https://outside.example", ids); w.Code != 403 {
		t.Fatalf("outside origin accepted: %d", w.Code)
	}
	if w := request("http://localhost:6969", append(append([]string{}, ids...), active)); w.Code != 409 {
		t.Fatalf("active selection: %d %s", w.Code, w.Body.String())
	}
	for _, id := range ids {
		if _, err := a.db.Scan(context.Background(), id); err != nil {
			t.Fatalf("atomic rollback lost %s: %v", id, err)
		}
	}
	if w := request("http://localhost:6969", ids); w.Code != 303 {
		t.Fatalf("loopback bulk delete: %d %s", w.Code, w.Body.String())
	}
	for _, id := range ids {
		if _, err := a.db.Scan(context.Background(), id); err == nil {
			t.Fatalf("scan %s remains", id)
		}
		if _, err := os.Stat(filepath.Join(a.home, "artifacts", id)); !os.IsNotExist(err) {
			t.Fatalf("artifact %s remains: %v", id, err)
		}
	}
	if _, err := a.db.Scan(context.Background(), active); err != nil {
		t.Fatalf("active scan was removed: %v", err)
	}
	w := appRequest(a, http.MethodGet, "/reports", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Select all") || !strings.Contains(w.Body.String(), "Delete selected") {
		t.Fatalf("bulk controls missing: %d", w.Code)
	}
}

func TestAllowedOrigin(t *testing.T) {
	for _, tc := range []struct {
		origin, host string
		allowed      bool
	}{
		{"http://127.0.0.1:6969", "127.0.0.1:6969", true},
		{"http://localhost:6969", "127.0.0.1:6969", true},
		{"http://[::1]:6969", "localhost:6969", true},
		{"null", "127.0.0.1:6969", true},
		{"http://localhost:7000", "127.0.0.1:6969", false},
		{"https://localhost:6969", "127.0.0.1:6969", false},
		{"http://outside.example:6969", "127.0.0.1:6969", false},
	} {
		if got := allowedOrigin(tc.origin, tc.host); got != tc.allowed {
			t.Errorf("origin %q host %q: %t, want %t", tc.origin, tc.host, got, tc.allowed)
		}
	}
}

func appRequest(a *App, method, path string, form url.Values) *httptest.ResponseRecorder {
	var body *strings.Reader
	if form == nil {
		body = strings.NewReader("")
	} else {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, "http://127.0.0.1:6969"+path, body)
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}

func profileForm(csrf string) url.Values {
	return url.Values{
		"csrf": {csrf}, "name": {"Local lab"}, "target": {"http://127.0.0.1:8080"},
		"threads": {"1"}, "rate": {"2"}, "max_pages": {"20"}, "depth": {"2"},
		"max_requests": {"80"}, "duration_seconds": {"60"}, "allow_private": {"on"},
		"robots": {"on"}, "sitemap": {"on"}, "headers": {"Authorization: Bearer secret-test-token"},
	}
}

func TestAppProfileCRUDAndSecurity(t *testing.T) {
	a := testApp(t)
	for _, path := range []string{"/", "/projects", "/projects/new", "/scans", "/pathfinder", "/sitemap"} {
		w := appRequest(a, http.MethodGet, path, nil)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "ANUBIS") {
			t.Fatalf("GET %s: %d %s", path, w.Code, w.Body.String())
		}
	}
	form := profileForm(a.csrf)
	form.Set("csrf", "wrong")
	if w := appRequest(a, http.MethodPost, "/projects", form); w.Code != 403 {
		t.Fatalf("invalid CSRF: %d", w.Code)
	}
	form.Set("csrf", a.csrf)
	w := appRequest(a, http.MethodPost, "/projects", form)
	if w.Code != 303 {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	profiles, err := a.profiles.list()
	if err != nil || len(profiles) != 1 {
		t.Fatalf("profiles: %+v %v", profiles, err)
	}
	id := profiles[0].ID
	w = appRequest(a, http.MethodGet, "/projects", nil)
	for _, action := range []string{"View", "Edit", "Delete", "/project/" + id + "/edit", "/project/" + id + "/delete"} {
		if !strings.Contains(w.Body.String(), action) {
			t.Errorf("target list lacks %q", action)
		}
	}
	info, err := os.Stat(filepath.Join(a.home, "ui", "profiles.json"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("profile permissions: %v %v", info, err)
	}
	w = appRequest(a, http.MethodGet, "/project/"+id, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Authorization") || !strings.Contains(w.Body.String(), "Max requests") || !strings.Contains(w.Body.String(), "Private/loopback targets") || strings.Contains(w.Body.String(), "secret-test-token") {
		t.Fatalf("profile display exposed header value: %d", w.Code)
	}
	form = profileForm(a.csrf)
	form.Set("name", "Updated lab")
	form.Del("headers")
	w = appRequest(a, http.MethodPost, "/project/"+id, form)
	if w.Code != 303 {
		t.Fatalf("update: %d %s", w.Code, w.Body.String())
	}
	p, err := a.profiles.get(id)
	if err != nil || p.Name != "Updated lab" || len(p.Headers) != 1 {
		t.Fatalf("update lost header: %+v %v", p, err)
	}
	w = appRequest(a, http.MethodPost, "/project/"+id+"/delete", url.Values{"csrf": {a.csrf}})
	if w.Code != 400 {
		t.Fatalf("delete without confirmation: %d", w.Code)
	}
	w = appRequest(a, http.MethodPost, "/project/"+id+"/delete", url.Values{"csrf": {a.csrf}, "confirm_delete": {"1"}})
	if w.Code != 303 {
		t.Fatalf("delete: %d", w.Code)
	}
	if all, _ := a.profiles.list(); len(all) != 0 {
		t.Fatalf("delete left %d profiles", len(all))
	}
}

func TestAppScanLaunchUsesEngineAndBudgets(t *testing.T) {
	a := testApp(t)
	form := profileForm(a.csrf)
	if w := appRequest(a, http.MethodPost, "/projects", form); w.Code != 303 {
		t.Fatalf("create: %d", w.Code)
	}
	p, _ := a.profiles.list()
	argsFile := filepath.Join(t.TempDir(), "args")
	script := filepath.Join(t.TempDir(), "engine")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > '"+argsFile+"'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	a.exe = script
	if err := a.runScan(context.Background(), p[0], "pathfinder"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--target", "--builtin-only", "--max-requests", "--duration", "--rate", "--allow-private", "--robots", "--sitemap", "--content-discovery", "--headers-file"} {
		if !strings.Contains(string(got), flag+"\n") {
			t.Errorf("missing engine flag %s in %q", flag, got)
		}
	}
	if strings.Contains(string(got), "secret-test-token") {
		t.Fatal("secret leaked into argv")
	}
	for _, name := range strings.Split(string(got), "\n") {
		if strings.Contains(name, ".ui-headers-") {
			if _, err := os.Stat(name); !os.IsNotExist(err) {
				t.Fatalf("temporary header file remained: %s %v", name, err)
			}
		}
	}
	p[0].ExternalTools = true
	p[0].BrowserCrawl = true
	if err := a.runScan(context.Background(), p[0], "scan"); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "--builtin-only") || strings.Contains(string(got), "--content-discovery") {
		t.Fatalf("external scan flags wrong: %q", got)
	}
	if !strings.Contains(string(got), "--browser-crawl") {
		t.Fatalf("browser option was not forwarded: %q", got)
	}
}
