package webui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"anubis/internal/model"
	"anubis/internal/store"
)

type App struct {
	db       *store.Store
	home     string
	exe      string
	ctx      context.Context
	profiles profileStore
	csrf     string
	tmpl     *template.Template
	mu       sync.Mutex
	job      jobState
	run      func(context.Context, Profile, string) error
	remote   bool
}

type jobState struct {
	ProfileID string
	Mode      string
	Status    string
	Started   time.Time
	Message   string
}

type scanView struct {
	store.Scan
	Target          string
	ProgressPercent int
}

type activityEntry struct {
	ID, Target, Status, Stage, Message, Time string
	When                                     time.Time
}

type workloadBar struct {
	ID, Target string
	Requests   int
	Width      int
}

type reportFile struct {
	Name, Label string
}

type mapEntry struct {
	Path   string
	Method string
	Status int
	Source string
	Depth  int
}

type viewData struct {
	Title, View, Error, Notice         string
	CSRF, Nonce                        string
	Profiles                           []Profile
	Profile                            Profile
	HasProfile                         bool
	HeadersPresent                     bool
	HeaderNames                        []string
	Scans                              []scanView
	Reports                            []scanView
	Activity                           []activityEntry
	Workload                           []workloadBar
	ReportFiles                        []reportFile
	Scan                               store.Scan
	Result                             model.Result
	HasResult                          bool
	Map                                []mapEntry
	Job                                jobState
	WordlistReady                      bool
	Running, Completed, Partial, Other int
	CompletedPercent, PartialStop      int
	Findings                           int
}

func NewApp(ctx context.Context, db *store.Store, home, exe string) (*App, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	a := &App{db: db, home: home, exe: exe, ctx: ctx,
		profiles: profileStore{path: filepath.Join(home, "ui", "profiles.json")},
		csrf:     hex.EncodeToString(raw[:]), tmpl: template.Must(template.New("app").Funcs(template.FuncMap{
			"join": strings.Join, "duration": func(d time.Duration) string { return d.Round(time.Second).String() },
		}).Parse(appPage))}
	a.run = a.runScan
	return a, nil
}

func ServeApp(ctx context.Context, addr string, db *store.Store, home, exe string) error {
	a, err := NewApp(ctx, db, home, exe)
	if err != nil {
		return err
	}
	return ServeHandler(ctx, addr, a)
}

func ServeAppTLS(ctx context.Context, addr, cert, key string, db *store.Store, home, exe string) error {
	a, err := NewApp(ctx, db, home, exe)
	if err != nil {
		return err
	}
	a.remote = true
	h, err := authenticatedHandler(a, home)
	if err != nil {
		return err
	}
	return ServeHandlerTLS(ctx, addr, cert, key, h)
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if !a.remote && host != "127.0.0.1" && host != "localhost" && host != "::1" {
		http.Error(w, "invalid host", http.StatusForbidden)
		return
	}
	if a.remote && r.TLS == nil {
		http.Error(w, "HTTPS required", http.StatusForbidden)
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && ((!a.remote && !allowedOrigin(origin, r.Host)) || (a.remote && origin != "https://"+r.Host)) {
		http.Error(w, "cross-origin request denied", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var nonceRaw [18]byte
	if _, err := rand.Read(nonceRaw[:]); err != nil {
		http.Error(w, "request initialization failed", 500)
		return
	}
	nonce := hex.EncodeToString(nonceRaw[:])
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+"'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method == http.MethodPost {
		if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			http.Error(w, "form encoding required", http.StatusUnsupportedMediaType)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := r.ParseForm(); err != nil || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(a.csrf)) != 1 {
			http.Error(w, "invalid form or CSRF token", http.StatusForbidden)
			return
		}
	}
	switch {
	case r.URL.Path == "/api/status" && r.Method == http.MethodGet:
		a.statusAPI(w, r)
	case r.URL.Path == "/" && r.Method != http.MethodPost:
		a.dashboard(w, r, nonce)
	case r.URL.Path == "/projects" && r.Method != http.MethodPost:
		a.projects(w, r, nonce)
	case r.URL.Path == "/projects/new" && r.Method != http.MethodPost:
		a.render(w, r, http.StatusOK, viewData{View: "form", Title: "New project", Profile: defaultProfile(), Nonce: nonce})
	case r.URL.Path == "/projects" && r.Method == http.MethodPost:
		a.saveProject(w, r, nonce, Profile{})
	case r.URL.Path == "/scans" && r.Method != http.MethodPost:
		a.scans(w, r, nonce)
	case r.URL.Path == "/reports" && r.Method != http.MethodPost:
		a.reports(w, r, nonce)
	case r.URL.Path == "/reports/delete" && r.Method == http.MethodPost:
		if r.PostForm.Get("confirm_delete") != "1" {
			http.Error(w, "confirm selected report deletion", http.StatusBadRequest)
			return
		}
		ids := r.PostForm["ids"]
		if len(ids) == 0 || len(ids) > 100 {
			http.Error(w, "select 1 to 100 reports", http.StatusBadRequest)
			return
		}
		for _, id := range ids {
			if !validID(id) {
				http.Error(w, "invalid report ID", http.StatusBadRequest)
				return
			}
		}
		if err := a.deleteReports(r.Context(), ids); err != nil {
			a.reportDeleteError(w, r, err)
			return
		}
		http.Redirect(w, r, "/reports", http.StatusSeeOther)
	case strings.HasPrefix(r.URL.Path, "/reports/"):
		a.reportRoute(w, r, nonce)
	case r.URL.Path == "/pathfinder" && r.Method != http.MethodPost:
		a.pathfinder(w, r, nonce)
	case r.URL.Path == "/sitemap" && r.Method != http.MethodPost:
		a.sitemap(w, r, nonce)
	case strings.HasPrefix(r.URL.Path, "/project/"):
		a.projectRoute(w, r, nonce)
	case strings.HasPrefix(r.URL.Path, "/scan/") && r.Method != http.MethodPost:
		a.scanDetail(w, r, nonce)
	default:
		http.NotFound(w, r)
	}
}

func allowedOrigin(origin, requestHost string) bool {
	// The server only accepts a loopback Host, and every mutation still needs its
	// unguessable CSRF token. Browsers may serialize the same local workspace as
	// localhost, 127.0.0.1, or [::1], sometimes with an opaque Origin.
	if origin == "null" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return false
	}
	if u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" {
		return false
	}
	_, port, err := net.SplitHostPort(requestHost)
	if err != nil {
		port = ""
	}
	return u.Port() == port
}

func (a *App) base(r *http.Request, nonce string) (viewData, error) {
	profiles, err := a.profiles.list()
	if err != nil {
		return viewData{}, err
	}
	scans, err := a.db.ListScans(r.Context())
	if err != nil {
		return viewData{}, err
	}
	data := viewData{Profiles: profiles, CSRF: a.csrf, Nonce: nonce, Scans: make([]scanView, 0, len(scans))}
	maxRequests := 0
	for _, scan := range scans {
		maxRequests = max(maxRequests, scan.Progress.Requests)
	}
	for _, scan := range scans {
		var scope struct {
			Include []string `json:"include"`
		}
		_ = json.Unmarshal(scan.Scope, &scope)
		target := "—"
		if len(scope.Include) > 0 {
			target = scope.Include[0]
		}
		item := scanView{Scan: scan, Target: target, ProgressPercent: estimatedProgress(scan)}
		data.Scans = append(data.Scans, item)
		switch scan.Status {
		case "running", "created":
			data.Running++
		case "completed":
			data.Completed++
		case "partial":
			data.Partial++
		}
		if scan.Status != "created" && scan.Status != "running" {
			data.Reports = append(data.Reports, item)
		}
		stage := scan.Progress.Stage
		if stage == "" {
			stage = scan.Status
		}
		message := scan.Progress.Message
		if message == "" {
			message = "Scan " + scan.Status
		}
		when := scan.Progress.UpdatedAt
		if when.IsZero() {
			when, _ = time.Parse(time.RFC3339Nano, scan.CreatedAt)
		}
		data.Activity = append(data.Activity, activityEntry{ID: scan.ID, Target: target, Status: scan.Status, Stage: stage, Message: message, Time: when.Local().Format("02 Jan 15:04"), When: when})
		if len(data.Workload) < 7 {
			width := 0
			if maxRequests > 0 && scan.Progress.Requests > 0 {
				width = max(4, scan.Progress.Requests*100/maxRequests)
			}
			data.Workload = append(data.Workload, workloadBar{ID: scan.ID, Target: target, Requests: scan.Progress.Requests, Width: width})
		}
	}
	sort.SliceStable(data.Activity, func(i, j int) bool { return data.Activity[i].When.After(data.Activity[j].When) })
	if len(data.Activity) > 6 {
		data.Activity = data.Activity[:6]
	}
	if len(scans) > 0 {
		data.CompletedPercent = data.Completed * 100 / len(scans)
		data.PartialStop = (data.Completed + data.Partial) * 100 / len(scans)
	}
	data.Other = len(scans) - data.Completed - data.Partial
	a.mu.Lock()
	data.Job = a.job
	a.mu.Unlock()
	_, err = os.Stat(filepath.Join(a.home, "wordlists", "web-content-common.txt"))
	data.WordlistReady = err == nil
	return data, nil
}

func estimatedProgress(scan store.Scan) int {
	if scan.Status != "running" && scan.Status != "created" {
		return 100
	}
	switch scan.Progress.Stage {
	case "prepare":
		return 5
	case "toolchain":
		return 12
	case "templates":
		return 18
	case "discovery":
		return 28
	case "crawl":
		return 48
	case "verification":
		return 70
	case "sast":
		return 85
	case "oast":
		return 94
	case "complete":
		return 99
	default:
		return 1
	}
}

func (a *App) statusAPI(w http.ResponseWriter, r *http.Request) {
	scans, err := a.db.ListScans(r.Context())
	if err != nil {
		http.Error(w, "status unavailable", http.StatusInternalServerError)
		return
	}
	type row struct {
		ID      string `json:"id"`
		Status  string `json:"status"`
		Stage   string `json:"stage"`
		Percent int    `json:"percent"`
	}
	result := struct {
		Running   int   `json:"running"`
		Completed int   `json:"completed"`
		Partial   int   `json:"partial"`
		Total     int   `json:"total"`
		Scans     []row `json:"scans"`
	}{Scans: make([]row, 0, len(scans)), Total: len(scans)}
	for _, scan := range scans {
		switch scan.Status {
		case "running", "created":
			result.Running++
		case "completed":
			result.Completed++
		case "partial":
			result.Partial++
		}
		result.Scans = append(result.Scans, row{scan.ID, scan.Status, scan.Progress.Stage, estimatedProgress(scan)})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

func (a *App) render(w http.ResponseWriter, r *http.Request, status int, data viewData) {
	base, err := a.base(r, data.Nonce)
	if err != nil {
		http.Error(w, "workspace unavailable", 500)
		return
	}
	data.CSRF, data.Profiles, data.Scans, data.Reports, data.Job = base.CSRF, base.Profiles, base.Scans, base.Reports, base.Job
	data.Activity, data.Workload = base.Activity, base.Workload
	data.Running, data.Completed, data.Partial, data.Other, data.WordlistReady = base.Running, base.Completed, base.Partial, base.Other, base.WordlistReady
	data.CompletedPercent, data.PartialStop = base.CompletedPercent, base.PartialStop
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = a.tmpl.ExecuteTemplate(w, "layout", data)
}

func (a *App) dashboard(w http.ResponseWriter, r *http.Request, nonce string) {
	a.render(w, r, 200, viewData{View: "dashboard", Title: "Dashboard", Nonce: nonce})
}
func (a *App) projects(w http.ResponseWriter, r *http.Request, nonce string) {
	a.render(w, r, 200, viewData{View: "projects", Title: "Projects", Nonce: nonce})
}
func (a *App) scans(w http.ResponseWriter, r *http.Request, nonce string) {
	a.render(w, r, 200, viewData{View: "scans", Title: "Scans", Nonce: nonce})
}
func (a *App) reports(w http.ResponseWriter, r *http.Request, nonce string) {
	a.render(w, r, 200, viewData{View: "reports", Title: "Reports", Nonce: nonce})
}
func (a *App) pathfinder(w http.ResponseWriter, r *http.Request, nonce string) {
	a.render(w, r, 200, viewData{View: "pathfinder", Title: "Path finder", Nonce: nonce})
}

func (a *App) sitemap(w http.ResponseWriter, r *http.Request, nonce string) {
	data := viewData{View: "sitemap", Title: "Site map", Nonce: nonce}
	id := r.URL.Query().Get("scan")
	if id != "" {
		if !validID(id) {
			http.NotFound(w, r)
			return
		}
		result, err := a.db.Result(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			if _, scanErr := a.db.Scan(r.Context(), id); errors.Is(scanErr, sql.ErrNoRows) {
				http.NotFound(w, r)
				return
			} else if scanErr != nil {
				http.Error(w, "database unavailable", 500)
				return
			}
			a.render(w, r, 200, data)
			return
		}
		if err != nil {
			http.Error(w, "database unavailable", 500)
			return
		}
		data.HasResult, data.Result, data.Map = true, result, buildSitemap(result.Endpoints)
	}
	a.render(w, r, 200, data)
}

func validID(id string) bool {
	if len(id) != 24 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func (a *App) projectRoute(w http.ResponseWriter, r *http.Request, nonce string) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/project/"), "/")
	if len(parts) < 1 || len(parts) > 2 || !validID(parts[0]) {
		http.NotFound(w, r)
		return
	}
	p, err := a.profiles.get(parts[0])
	if errors.Is(err, os.ErrNotExist) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "workspace unavailable", 500)
		return
	}
	if len(parts) == 1 && r.Method != http.MethodPost {
		a.render(w, r, 200, viewData{View: "project", Title: p.Name, Profile: p, HasProfile: true, Nonce: nonce, HeadersPresent: len(p.Headers) > 0, HeaderNames: headerNames(p.Headers)})
		return
	}
	if len(parts) == 2 && parts[1] == "edit" && r.Method != http.MethodPost {
		a.render(w, r, 200, viewData{View: "form", Title: "Edit target", Profile: p, HasProfile: true, Nonce: nonce, HeadersPresent: len(p.Headers) > 0, HeaderNames: headerNames(p.Headers)})
		return
	}
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	switch {
	case len(parts) == 1:
		a.saveProject(w, r, nonce, p)
	case len(parts) == 2 && parts[1] == "delete":
		if r.PostForm.Get("confirm_delete") != "1" {
			http.Error(w, "confirm target deletion", http.StatusBadRequest)
			return
		}
		if err := a.profiles.delete(p.ID); err != nil {
			http.Error(w, "delete failed", 500)
			return
		}
		http.Redirect(w, r, "/projects", http.StatusSeeOther)
	case len(parts) == 2 && (parts[1] == "scan" || parts[1] == "pathfinder"):
		if err := a.start(p, parts[1]); err != nil {
			a.render(w, r, 409, viewData{View: "project", Title: p.Name, Profile: p, HasProfile: true, Nonce: nonce, Error: err.Error()})
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	default:
		http.NotFound(w, r)
	}
}

func headerNames(lines []string) []string {
	names := make([]string, 0, len(lines))
	for _, line := range lines {
		name, _, _ := strings.Cut(line, ":")
		names = append(names, name)
	}
	return names
}

func (a *App) saveProject(w http.ResponseWriter, r *http.Request, nonce string, old Profile) {
	if old.ID == "" {
		old = defaultProfile()
	}
	p, err := profileFromForm(r.PostForm, old)
	if err != nil {
		a.render(w, r, 400, viewData{View: "form", Title: "Target settings", Profile: p, HasProfile: old.ID != "", Nonce: nonce, Error: err.Error(), HeadersPresent: len(p.Headers) > 0, HeaderNames: headerNames(p.Headers)})
		return
	}
	p, err = a.profiles.upsert(p)
	if err != nil {
		http.Error(w, "save failed", 500)
		return
	}
	http.Redirect(w, r, "/project/"+p.ID, http.StatusSeeOther)
}

func (a *App) scanDetail(w http.ResponseWriter, r *http.Request, nonce string) {
	id := strings.TrimPrefix(r.URL.Path, "/scan/")
	a.renderScan(w, r, nonce, id, "scan")
}

func (a *App) renderScan(w http.ResponseWriter, r *http.Request, nonce, id, view string) {
	if !validID(id) {
		http.NotFound(w, r)
		return
	}
	scan, err := a.db.Scan(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "database unavailable", 500)
		return
	}
	result, resultErr := a.db.Result(r.Context(), id)
	if resultErr != nil && !errors.Is(resultErr, sql.ErrNoRows) {
		http.Error(w, "database unavailable", 500)
		return
	}
	title := "Scan " + id
	if view == "report" {
		title = "Report " + id
	}
	data := viewData{View: view, Title: title, Nonce: nonce, Scan: scan, Result: result,
		HasResult: resultErr == nil, Map: buildSitemap(result.Endpoints)}
	if view == "report" {
		for _, file := range []reportFile{{"result.json", "JSON"}, {"verified-findings.md", "Verified findings"}, {"potential-findings.md", "Potential findings"}, {"observations.md", "Observations"}} {
			info, err := os.Lstat(filepath.Join(a.home, "artifacts", id, file.Name))
			if err == nil && info.Mode().IsRegular() {
				data.ReportFiles = append(data.ReportFiles, file)
			}
		}
	}
	a.render(w, r, 200, data)
}

func (a *App) reportRoute(w http.ResponseWriter, r *http.Request, nonce string) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/reports/"), "/")
	if len(parts) < 1 || len(parts) > 3 || !validID(parts[0]) {
		http.NotFound(w, r)
		return
	}
	id := parts[0]
	switch {
	case len(parts) == 1 && r.Method != http.MethodPost:
		a.renderScan(w, r, nonce, id, "report")
	case len(parts) == 2 && parts[1] == "delete" && r.Method == http.MethodPost:
		if r.PostForm.Get("confirm_delete") != id {
			http.Error(w, "confirm report deletion with its scan ID", http.StatusBadRequest)
			return
		}
		if err := a.deleteReports(r.Context(), []string{id}); err != nil {
			a.reportDeleteError(w, r, err)
			return
		}
		http.Redirect(w, r, "/reports", http.StatusSeeOther)
	case len(parts) == 3 && parts[1] == "download" && r.Method != http.MethodPost:
		allowed := map[string]bool{"result.json": true, "verified-findings.md": true, "potential-findings.md": true, "observations.md": true}
		if !allowed[parts[2]] {
			http.NotFound(w, r)
			return
		}
		if _, err := a.db.Scan(r.Context(), id); err != nil {
			http.NotFound(w, r)
			return
		}
		path := filepath.Join(a.home, "artifacts", id, parts[2])
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Disposition", "attachment; filename=anubis-"+id+"-"+parts[2])
		http.ServeFile(w, r, path)
	default:
		http.NotFound(w, r)
	}
}

func (a *App) reportDeleteError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		http.NotFound(w, r)
	case errors.Is(err, store.ErrActiveScan):
		http.Error(w, "wait for the active scan to finish before deleting reports", http.StatusConflict)
	default:
		http.Error(w, "report deletion failed", 500)
	}
}

func (a *App) deleteReports(ctx context.Context, ids []string) error {
	if len(ids) == 0 || len(ids) > 100 {
		return errors.New("invalid report selection")
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !validID(id) || seen[id] {
			return errors.New("invalid or repeated report ID")
		}
		seen[id] = true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.job.Status == "running" {
		return store.ErrActiveScan
	}
	lock, err := os.OpenFile(filepath.Join(a.home, "scan.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return store.ErrActiveScan
		}
		return err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	type move struct{ from, to string }
	var candidates []move
	for _, id := range ids {
		scan, err := a.db.Scan(ctx, id)
		if err != nil {
			return err
		}
		if scan.Status == "created" || scan.Status == "running" {
			return store.ErrActiveScan
		}
		dir := filepath.Join(a.home, "artifacts", id)
		if info, statErr := os.Lstat(dir); statErr == nil {
			if !info.IsDir() {
				return errors.New("artifact path is not a directory")
			}
			var suffix [8]byte
			if _, err := rand.Read(suffix[:]); err != nil {
				return err
			}
			candidates = append(candidates, move{from: dir, to: filepath.Join(a.home, "artifacts", ".deleting-"+id+"-"+hex.EncodeToString(suffix[:]))})
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
	}
	var moved []move
	restore := func() {
		for i := len(moved) - 1; i >= 0; i-- {
			_ = os.Rename(moved[i].to, moved[i].from)
		}
	}
	for _, item := range candidates {
		if err := os.Rename(item.from, item.to); err != nil {
			restore()
			return err
		}
		moved = append(moved, item)
	}
	if err := a.db.DeleteScans(ctx, ids); err != nil {
		restore()
		return err
	}
	for _, item := range moved {
		if err := os.RemoveAll(item.to); err != nil {
			return err
		}
	}
	return nil
}

func buildSitemap(endpoints []model.Endpoint) []mapEntry {
	seen := map[string]bool{}
	entries := make([]mapEntry, 0, len(endpoints))
	for _, ep := range endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil || u.Host == "" {
			continue
		}
		path := u.EscapedPath()
		if path == "" {
			path = "/"
		}
		key := ep.Method + " " + u.Host + path
		if seen[key] {
			continue
		}
		seen[key] = true
		entries = append(entries, mapEntry{Path: u.Host + path, Method: ep.Method, Status: ep.StatusCode,
			Source: ep.Source, Depth: min(strings.Count(path, "/"), 6)})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries
}

func (a *App) start(p Profile, mode string) error {
	a.mu.Lock()
	if a.job.Status == "running" {
		a.mu.Unlock()
		return errors.New("a scan is already running in this data home")
	}
	a.job = jobState{ProfileID: p.ID, Mode: mode, Status: "running", Started: time.Now().UTC(), Message: "Starting engine"}
	a.mu.Unlock()
	go func() {
		err := a.run(a.ctx, p, mode)
		a.mu.Lock()
		defer a.mu.Unlock()
		if err != nil {
			a.job.Status, a.job.Message = "failed", "Engine exited with an error; inspect the private log and scan coverage issues."
		} else {
			a.job.Status, a.job.Message = "finished", "Engine run finished. Open the latest scan for findings and coverage."
		}
	}()
	return nil
}

func (a *App) runScan(ctx context.Context, p Profile, mode string) error {
	args := []string{"--home", a.home, "scan", "--no-update",
		"--threads", strconv.Itoa(p.Threads), "--rate", strconv.Itoa(p.Rate),
		"--max-pages", strconv.Itoa(p.MaxPages), "--depth", strconv.Itoa(p.Depth),
		"--max-requests", strconv.Itoa(p.MaxRequests), "--duration", strconv.Itoa(p.DurationSeconds) + "s"}
	includes := p.Includes
	if len(includes) == 0 {
		includes = []string{p.Target}
	}
	for _, target := range concreteTargets(includes) {
		args = append(args, "--target", target)
	}
	if !p.ExternalTools {
		args = append(args, "--builtin-only")
	}
	for _, exclude := range p.Excludes {
		args = append(args, "--exclude", exclude)
	}
	for _, seed := range p.Seeds {
		args = append(args, "--seed", seed)
	}
	if p.AllowPrivate {
		args = append(args, "--allow-private")
	}
	if p.Robots || mode == "pathfinder" {
		args = append(args, "--robots")
	}
	if p.Sitemap || mode == "pathfinder" {
		args = append(args, "--sitemap")
	}
	if p.APICatalog {
		args = append(args, "--api-catalog")
	}
	if p.ContentDiscovery || mode == "pathfinder" {
		args = append(args, "--content-discovery")
	}
	if p.BrowserCrawl {
		args = append(args, "--browser-crawl")
	}
	if err := os.MkdirAll(filepath.Join(a.home, "logs"), 0700); err != nil {
		return err
	}
	var headersFile string
	if len(p.Headers) > 0 {
		f, err := os.CreateTemp(filepath.Join(a.home, "logs"), ".ui-headers-")
		if err != nil {
			return err
		}
		headersFile = f.Name()
		defer os.Remove(headersFile)
		if err = f.Chmod(0600); err == nil {
			_, err = f.WriteString(strings.Join(p.Headers, "\n") + "\n")
		}
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
		args = append(args, "--headers-file", headersFile)
	}
	logFile, err := os.CreateTemp(filepath.Join(a.home, "logs"), "ui-scan-*.log")
	if err != nil {
		return err
	}
	if err = logFile.Chmod(0600); err != nil {
		logFile.Close()
		return err
	}
	defer logFile.Close()
	cmd := exec.CommandContext(ctx, a.exe, args...)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	return cmd.Run()
}
