package webui

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"anubis/internal/report"
	"anubis/internal/store"
)

func (a *App) retryExport(w http.ResponseWriter, r *http.Request, id string) {
	if !a.acquireExport(w) {
		return
	}
	defer a.exportMu.Unlock()
	lock, err := workspaceLock(a.home)
	if err != nil {
		exportError(w, r, err)
		return
	}
	defer lock.Close()
	record, err := a.db.Scan(r.Context(), id)
	if err != nil {
		exportError(w, r, err)
		return
	}
	if !canReview(record) {
		http.Error(w, "wait for the scan to finish before exporting", http.StatusConflict)
		return
	}
	result, err := a.db.ResultForRebuild(r.Context(), id)
	if errors.Is(err, store.ErrResultTooLarge) {
		http.Error(w, "This result exceeds the 128 MiB rebuild limit. Use a download with reviews from the report page.", http.StatusUnprocessableEntity)
		return
	}
	if err != nil {
		exportError(w, r, err)
		return
	}
	if err := report.Export(filepath.Join(a.home, "artifacts", id), result); err != nil {
		http.Error(w, "export failed; check storage space and permissions, then retry", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/reports/"+id, http.StatusSeeOther)
}

func exportError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		http.NotFound(w, r)
	case errors.Is(err, store.ErrActiveScan):
		http.Error(w, "wait for the active job to finish before rebuilding exports", http.StatusConflict)
	default:
		http.Error(w, "report export unavailable", http.StatusInternalServerError)
	}
}

func (a *App) reviewedExport(w http.ResponseWriter, r *http.Request, id, name string) {
	if !a.acquireExport(w) {
		return
	}
	defer a.exportMu.Unlock()
	record, err := a.db.Scan(r.Context(), id)
	if err != nil {
		exportError(w, r, err)
		return
	}
	if !canReview(record) {
		http.Error(w, "wait for the scan to finish before exporting", http.StatusConflict)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	controller := http.NewResponseController(w)
	_ = controller.SetWriteDeadline(time.Now().Add(10*time.Minute + 10*time.Second))
	// Spool before sending headers, so disk/DB errors never produce a successful
	// partial download. Unlink immediately: process death leaves no export behind.
	file, err := os.CreateTemp(a.home, ".review-export-*")
	if err != nil {
		exportError(w, r, err)
		return
	}
	defer file.Close()
	if err = os.Remove(file.Name()); err != nil {
		exportError(w, r, err)
		return
	}
	buffer := bufio.NewWriterSize(file, 64*1024)
	contentType := "application/json"
	if name == "reviewed-report.json" {
		err = a.db.WriteReviewedJSON(ctx, id, buffer)
	} else {
		contentType = "text/markdown; charset=utf-8"
		err = a.db.WriteReviewedMarkdown(ctx, id, buffer)
	}
	if err == nil {
		err = buffer.Flush()
	}
	if err != nil {
		exportError(w, r, err)
		return
	}
	info, err := file.Stat()
	if err != nil {
		exportError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", "attachment; filename=anubis-"+id+"-"+name)
	_ = controller.SetWriteDeadline(time.Now().Add(10 * time.Minute))
	http.ServeContent(w, r, name, info.ModTime(), file)
}

func (a *App) acquireExport(w http.ResponseWriter) bool {
	if a.exportMu.TryLock() {
		return true
	}
	w.Header().Set("Retry-After", "2")
	http.Error(w, "another report export is in progress; retry shortly", http.StatusServiceUnavailable)
	return false
}
