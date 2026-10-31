package webui

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"strings"
	"time"

	"anubis/internal/store"
)

func Handler(db *store.Store) http.Handler {
	t := template.Must(template.New("index").Parse(page))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		host := r.Host
		if h, _, e := net.SplitHostPort(host); e == nil {
			host = h
		}
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			http.Error(w, "invalid host", 403)
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "read only", 405)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
			http.Error(w, "cross-origin request denied", 403)
			return
		}
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(w, "cross-site request denied", 403)
			return
		}
		if r.URL.Path == "/" {
			scans, e := db.ListScans(r.Context())
			if e != nil {
				http.Error(w, "database error", 500)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_ = t.ExecuteTemplate(w, "index", scans)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/scan/") {
			id := strings.TrimPrefix(r.URL.Path, "/scan/")
			result, e := db.Result(r.Context(), id)
			if errors.Is(e, sql.ErrNoRows) {
				http.NotFound(w, r)
				return
			}
			if e != nil {
				http.Error(w, "database error", 500)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_ = t.ExecuteTemplate(w, "scan", result)
			return
		}
		http.NotFound(w, r)
	})
}

func Serve(ctx context.Context, addr string, db *store.Store) error {
	return ServeHandler(ctx, addr, Handler(db))
}

func ServeHandler(ctx context.Context, addr string, handler http.Handler) error {
	host, _, e := net.SplitHostPort(addr)
	if e != nil {
		return e
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("UI must bind an explicit loopback IP")
	}
	l, e := net.Listen("tcp", addr)
	if e != nil {
		return e
	}
	s := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = s.Shutdown(c)
		case <-done:
		}
	}()
	e = s.Serve(l)
	if e == http.ErrServerClosed {
		return nil
	}
	return e
}

const page = `{{define "style"}}<meta charset="utf-8"><meta name="viewport" content="width=device-width"><style>body{font:16px system-ui;max-width:1100px;margin:3rem auto;padding:0 1rem;background:#121619;color:#e1e8ec}a{color:#73d8b8}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:.8rem;border-bottom:1px solid #364048}pre{white-space:pre-wrap;overflow-wrap:anywhere;padding:1rem;background:#20282d}article{border-top:1px solid #364048;padding:1rem 0}small{color:#aab9c1}</style>{{end}}
{{define "index"}}<!doctype html><html lang="en"><head><title>Anubis scans</title>{{template "style"}}</head><body><h1>Anubis</h1><p>Local report reader. Refresh to see completed scans.</p><table><thead><tr><th>Scan</th><th>Status</th><th>Started</th></tr></thead><tbody>{{range .}}<tr><td><a href="/scan/{{.ID}}">{{.ID}}</a></td><td>{{.Status}}</td><td>{{.CreatedAt}}</td></tr>{{else}}<tr><td colspan="3">No scans yet.</td></tr>{{end}}</tbody></table></body></html>{{end}}
{{define "scan"}}<!doctype html><html lang="en"><head><title>Anubis scan {{.ID}}</title>{{template "style"}}</head><body><a href="/">All scans</a><h1>Scan {{.ID}}</h1><p>{{.Status}} · {{.Duration}} · {{.Requests}} requests · {{len .Endpoints}} endpoints</p><h2>Findings</h2>{{range .Findings}}<article><h3>{{.Title}}</h3><p>{{.Status}} · {{.Severity}} · {{.Tool}}</p><pre>{{.URL}}</pre><p>Evidence</p><pre>{{.Evidence}}</pre><p>Reproduction</p><pre>{{.PoC}}</pre></article>{{else}}<p>No findings. See coverage gaps before drawing conclusions.</p>{{end}}<h2>Coverage gaps and errors</h2>{{range .Issues}}<pre>{{.Stage}}: {{.URL}} {{.Reason}}</pre>{{else}}<p>None recorded within this scan profile.</p>{{end}}<h2>Endpoints</h2>{{range .Endpoints}}<pre>{{.StatusCode}} {{.URL}}</pre>{{end}}</body></html>{{end}}`
