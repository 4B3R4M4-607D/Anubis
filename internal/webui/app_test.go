package webui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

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

func TestDashboardChartsIncludeHistoryAndIgnoreActiveFindings(t *testing.T) {
	a := testApp(t)
	profile := defaultProfile()
	profile.Name, profile.Target = "Chart fixture", "https://chart.example"
	profile, err := a.profiles.upsert(profile)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const saved = "111111111111111111111111"
	const active = "222222222222222222222222"
	for _, id := range []string{saved, active} {
		if err := a.db.CreateScan(ctx, id, map[string]string{"project_id": profile.ID}); err != nil {
			t.Fatal(err)
		}
		if err := a.db.SaveResult(ctx, model.Result{ID: id, Status: "partial", Findings: []model.Finding{{ID: "example", Status: "potential", Severity: "high"}}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.db.SetStatus(ctx, active, "running"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < historyPageSize; i++ {
		if err := a.db.CreateScan(ctx, fmt.Sprintf("%024x", i+3), nil); err != nil {
			t.Fatal(err)
		}
	}
	w := appRequest(a, http.MethodGet, "/", nil)
	body := w.Body.String()
	for _, expected := range []string{"Scans by project", "Findings by severity", "1 saved across runs", "Chart fixture</a>", `class="bar-count">2</span>`} {
		if w.Code != http.StatusOK || !strings.Contains(body, expected) {
			t.Fatalf("dashboard charts returned %d, missing %q", w.Code, expected)
		}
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
	var targets []string
	for i := 1; i <= 9; i++ {
		targets = append(targets, "https://asset-"+string(rune('0'+i))+".example.com/api")
	}
	form.Set("in_scope", strings.Join(append([]string{"*.example.com"}, targets...), "\n"))
	form.Del("seeds")
	if w := appRequest(a, http.MethodPost, "/projects", form); w.Code != 303 {
		t.Fatalf("create: %d", w.Code)
	}
	p, _ := a.profiles.list()
	argsFile := filepath.Join(t.TempDir(), "args")
	targetsFile := filepath.Join(t.TempDir(), "targets")
	script := filepath.Join(t.TempDir(), "engine")
	fixture := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argsFile + "'\n" +
		"while [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = --targets-file ]; then cat \"$2\" > '" + targetsFile + "'; exit $?; fi\n  shift\ndone\nexit 1\n"
	if err := os.WriteFile(script, []byte(fixture), 0700); err != nil {
		t.Fatal(err)
	}
	assertTargets := func() {
		t.Helper()
		got, err := os.ReadFile(targetsFile)
		if err != nil || string(got) != strings.Join(targets, "\n")+"\n" {
			t.Fatalf("launcher lost or broadened stored targets: %q %v", got, err)
		}
	}
	a.exe = script
	if err := a.runScan(context.Background(), p[0], "pathfinder"); err != nil {
		t.Fatal(err)
	}
	assertTargets()
	got, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--targets-file", "--builtin-only", "--max-requests", "--duration", "--rate", "--allow-private", "--robots", "--sitemap", "--content-discovery", "--headers-file"} {
		if !strings.Contains(string(got), flag+"\n") {
			t.Errorf("missing engine flag %s in %q", flag, got)
		}
	}
	if strings.Contains(string(got), "secret-test-token") {
		t.Fatal("secret leaked into argv")
	}
	for _, name := range strings.Split(string(got), "\n") {
		if strings.Contains(name, ".ui-headers-") || strings.Contains(name, ".ui-targets-") {
			if _, err := os.Stat(name); !os.IsNotExist(err) {
				t.Fatalf("temporary scan input remained: %s %v", name, err)
			}
		}
	}
	p[0].ExternalTools = true
	p[0].BrowserCrawl = true
	if err := a.runScan(context.Background(), p[0], "scan"); err != nil {
		t.Fatal(err)
	}
	assertTargets()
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

func TestReportShowsSeverityConfidenceAndManualReview(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	const id = "0123456789abcdef01234567"
	if err := a.db.CreateScan(ctx, id, nil); err != nil {
		t.Fatal(err)
	}
	result := model.Result{ID: id, Status: "completed", Findings: []model.Finding{
		{ID: "low", Title: "Confirmed fixture", Status: "verified", Severity: "low"},
		{ID: "high", Title: "Candidate fixture", Status: "potential", CVSS: model.AdvisoryCVSS("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "")},
	}}
	if err := a.db.SaveResult(ctx, result); err != nil {
		t.Fatal(err)
	}
	w := appRequest(a, http.MethodGet, "/reports/"+id, nil)
	if w.Code != 200 {
		t.Fatalf("report returned %d", w.Code)
	}
	html := w.Body.String()
	for _, label := range []string{"severity-critical", "Confidence tentative", "Needs manual check", "CVSS 3.1 base score 9.8", "Confidence certain"} {
		if !strings.Contains(html, label) {
			t.Errorf("report missing %q", label)
		}
	}
	if strings.Index(html, "Candidate fixture") > strings.Index(html, "Confirmed fixture") || strings.Count(html, "Needs manual check") != 1 {
		t.Fatal("report failed to prioritize severity or distinguish a confirmed finding")
	}
}

func TestStatusShowsMeasuredProgress(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	const id = "1234567890abcdef12345678"
	if err := a.db.CreateScan(ctx, id, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.db.SetStatus(ctx, id, "running"); err != nil {
		t.Fatal(err)
	}
	p := store.Progress{Stage: "crawl", Elapsed: 42 * time.Second, TimeRemaining: 75 * time.Second,
		Pages: 21, Requests: 50, Endpoints: 20, Findings: 2}
	if err := a.db.UpdateProgress(ctx, id, p); err != nil {
		t.Fatal(err)
	}
	w := appRequest(a, http.MethodGet, "/api/status", nil)
	var status struct{ Scans []scanProgressView }
	if err := json.Unmarshal(w.Body.Bytes(), &status); w.Code != http.StatusOK || err != nil || len(status.Scans) != 1 {
		t.Fatalf("progress API status=%d scans=%+v error=%v", w.Code, status.Scans, err)
	}
	row := status.Scans[0]
	if row.Percent != nil || row.Stage != "crawl" || row.Pages != 21 || row.Requests != 50 ||
		row.Elapsed != "42s" || row.TimeBudgetLeft != "1m15s" {
		t.Fatalf("show measured progress only: %+v", row)
	}
	w = appRequest(a, http.MethodGet, "/scan/"+id, nil)
	body := w.Body.String()
	for _, label := range []string{"Time budget left", "1m15s", "Pages processed", "42s"} {
		if w.Code != http.StatusOK || !strings.Contains(body, label) {
			t.Errorf("scan view did not render %q (status %d)", label, w.Code)
		}
	}
	for _, test := range []struct {
		status string
		done   bool
	}{{"partial", false}, {"failed", false}, {"completed", true}} {
		row := viewScanProgress(store.Scan{Status: test.status, Progress: p})
		if (row.Percent != nil) != test.done || row.TimeBudgetLeft != "" {
			t.Errorf("status %s: %+v", test.status, row)
		}
	}
}
