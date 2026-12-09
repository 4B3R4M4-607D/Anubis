package webui

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"anubis/internal/model"
	"anubis/internal/redact"
	"anubis/internal/store"
)

type reportScope struct {
	ProjectID string `json:"project_id"`
	Namespace string `json:"-"`
	Include   []string
	Exclude   []string
}

func readReportScope(scan store.Scan) reportScope {
	var scope reportScope
	_ = json.Unmarshal(scan.Scope, &scope)
	slices.Sort(scope.Include)
	slices.Sort(scope.Exclude)
	scope.Include = slices.Compact(scope.Include)
	scope.Exclude = slices.Compact(scope.Exclude)
	scope.Namespace = scope.ProjectID
	if scope.Namespace == "" {
		scope.Namespace = digestReview(scope)
	}
	return scope
}

func reviewKey(scan store.Scan, scope reportScope, f model.Finding) string {
	u, err := url.Parse(f.URL)
	if len(scope.Include) == 0 || err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" {
		return digestReview([]string{scan.ID, f.ID})
	}
	u.User, u.Fragment = nil, ""
	u.Host = strings.ToLower(u.Host)
	// Compare the recorded route, preserving other inputs and request context.
	query, err := url.ParseQuery(u.RawQuery)
	if err == nil {
		if query.Has(f.Parameter) && f.Parameter != "" {
			query.Set(f.Parameter, "")
		}
		u.RawQuery = query.Encode()
	}
	method := strings.ToUpper(f.Method)
	if method == "" {
		method = "GET"
	}
	tool, _, _ := strings.Cut(f.Tool, "@")
	contextID := f.ContextID
	if contextID == "scan" {
		contextID = ""
	}
	return digestReview([]string{scope.Namespace, tool, f.Title, u.String(), method, f.Parameter, contextID})
}

func digestReview(value any) string {
	encoded, _ := json.Marshal(value)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

var reviewLabels = map[string]string{
	"confirmed":      "Confirmed",
	"false_positive": "False positive",
	"accepted_risk":  "Accepted risk",
	"needs_review":   "Needs manual check",
}

type findingView struct {
	model.Finding
	Review  string
	History []store.FindingReview
}

func canReview(scan store.Scan) bool {
	return scan.Status != "created" && scan.Status != "running"
}

func (a *App) populateReviews(r *http.Request, data *viewData, scope reportScope) error {
	useReviews := data.View == "report" && canReview(data.Scan)
	data.CanReview = useReviews
	data.PendingOnly = useReviews && r.URL.Query().Get("triage") == "pending"

	keys := make([]string, len(data.Result.Findings))
	var history map[string][]store.FindingReview
	var latest map[string]string
	if useReviews {
		ids := make([]string, len(data.Result.Findings))
		for i, f := range data.Result.Findings {
			keys[i] = reviewKey(data.Scan, scope, f)
			ids[i] = f.ID
		}
		var err error
		history, err = a.db.FindingReviews(r.Context(), keys)
		if err != nil {
			return err
		}
		latest, err = a.db.LatestReviews(r.Context(), data.Scan.ID, ids)
		if err != nil {
			return err
		}
	}

	for i, f := range data.Result.Findings {
		item := findingView{Finding: f, History: history[keys[i]], Review: latest[f.ID]}
		pending := item.Review == "needs_review" || item.Review == "" && f.NeedsManualCheck
		if pending {
			data.PendingReviews++
		}
		if !data.PendingOnly || pending {
			data.FindingRows = append(data.FindingRows, item)
		}
	}
	return nil
}

func (a *App) saveReview(w http.ResponseWriter, r *http.Request, id string) {
	decision, note := r.PostForm.Get("decision"), strings.TrimSpace(r.PostForm.Get("note"))
	if reviewLabels[decision] == "" || !utf8.ValidString(note) || utf8.RuneCountInString(note) > 20000 {
		http.Error(w, "invalid decision or review note", http.StatusBadRequest)
		return
	}
	record, err := a.db.Scan(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "review unavailable", http.StatusInternalServerError)
		return
	}
	if !canReview(record) {
		http.Error(w, "wait for the scan to finish before reviewing findings", http.StatusConflict)
		return
	}
	findingID := r.PostForm.Get("finding_id")
	finding, err := a.db.Finding(r.Context(), id, findingID)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "review unavailable", http.StatusInternalServerError)
		return
	}
	if finding.ID == "" {
		http.NotFound(w, r)
		return
	}
	key := reviewKey(record, readReportScope(record), finding)
	err = a.db.AddFindingReview(r.Context(), key, store.FindingReview{
		ScanID: id, FindingID: finding.ID, Decision: decision, Note: redact.Text(note),
	})
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "review unavailable", http.StatusInternalServerError)
		return
	}
	path := "/reports/" + id
	if r.PostForm.Get("queue") == "pending" {
		path += "?triage=pending"
	}
	http.Redirect(w, r, path+"#findings", http.StatusSeeOther)
}
