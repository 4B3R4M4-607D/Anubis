package webui

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"strings"
	"time"

	"anubis/internal/model"
	"anubis/internal/store"
)

type scanPage struct {
	Scan      store.Scan
	Result    model.Result
	HasResult bool
	Nonce     string
}

type indexPage struct {
	Scans []store.Scan
	Nonce string
}

func Handler(db *store.Store) http.Handler {
	t := template.Must(template.New("index").Funcs(template.FuncMap{"duration": func(d time.Duration) string {
		if d == 0 {
			return "0s"
		}
		return d.Round(time.Second).String()
	}}).Parse(page))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		var nonceBytes [18]byte
		if _, err := rand.Read(nonceBytes[:]); err != nil {
			http.Error(w, "request initialization failed", 500)
			return
		}
		nonce := hex.EncodeToString(nonceBytes[:])
		w.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+"'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path == "/" {
			scans, e := db.ListScans(r.Context())
			if e != nil {
				http.Error(w, "database error", 500)
				return
			}
			renderTemplate(w, http.StatusOK, t, "index", indexPage{Scans: scans, Nonce: nonce})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/scan/") {
			id := strings.TrimPrefix(r.URL.Path, "/scan/")
			scan, e := db.Scan(r.Context(), id)
			if errors.Is(e, sql.ErrNoRows) {
				http.NotFound(w, r)
				return
			}
			if e != nil {
				http.Error(w, "database error", 500)
				return
			}
			result, resultErr := db.Result(r.Context(), id)
			hasResult := resultErr == nil
			if resultErr != nil && !errors.Is(resultErr, sql.ErrNoRows) {
				http.Error(w, "database error", 500)
				return
			}
			renderTemplate(w, http.StatusOK, t, "scan", scanPage{Scan: scan, Result: result, HasResult: hasResult, Nonce: nonce})
			return
		}
		http.NotFound(w, r)
	})
}

func Serve(ctx context.Context, addr string, db *store.Store) error {
	return ServeHandler(ctx, addr, Handler(db))
}

func ServeHandler(ctx context.Context, addr string, handler http.Handler, moreAddrs ...string) error {
	return serveHandler(ctx, append([]string{addr}, moreAddrs...), handler, nil)
}

func ServeHandlerTLS(ctx context.Context, addr, cert, key string, handler http.Handler, moreAddrs ...string) error {
	if cert == "" || key == "" {
		return fmt.Errorf("TLS certificate and key are required")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return err
	}
	return serveHandler(ctx, append([]string{addr}, moreAddrs...), handler, &tls.Config{Certificates: []tls.Certificate{pair}})
}

func serveHandler(ctx context.Context, addrs []string, handler http.Handler, tlsConfig *tls.Config) error {
	listeners := make([]net.Listener, 0, len(addrs))
	for _, addr := range addrs {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return err
		}
		ip := net.ParseIP(host)
		if tlsConfig == nil && (ip == nil || !ip.IsLoopback()) {
			return fmt.Errorf("UI must bind an explicit loopback IP")
		}
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		defer listener.Close()
		listeners = append(listeners, listener)
	}
	s := &http.Server{Handler: handler, TLSConfig: tlsConfig, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 300 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 16 << 10}
	if tlsConfig != nil {
		s.WriteTimeout = 300 * time.Second
	}
	results := make(chan error, len(listeners))
	for _, listener := range listeners {
		go func() {
			if tlsConfig != nil {
				results <- s.ServeTLS(listener, "", "")
				return
			}
			results <- s.Serve(listener)
		}()
	}
	var err error
	select {
	case err = <-results:
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if shutdownErr := s.Shutdown(shutdownCtx); shutdownErr != nil {
		_ = s.Close()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

const page = `{{define "style"}}<meta charset="utf-8"><meta name="viewport" content="width=device-width"><style>body{font:16px system-ui;max-width:1100px;margin:3rem auto;padding:0 1rem;background:#121619;color:#e1e8ec}a{color:#73d8b8}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:.8rem;border-bottom:1px solid #364048}pre{white-space:pre-wrap;overflow-wrap:anywhere;padding:1rem;background:#20282d}article{border-top:1px solid #364048;padding:1rem 0}small{color:#aab9c1}.progress{padding:1rem;background:#20282d;border-left:4px solid #73d8b8}details{margin:1rem 0;border:1px solid #364048;border-radius:6px;background:#171d21}summary{cursor:pointer;padding:1rem;font-weight:650}details[open]>:not(summary){margin-left:1rem;margin-right:1rem}summary:hover{color:#73d8b8}</style>{{end}}
{{define "section-state"}}<script nonce="{{.Nonce}}">(()=>{const key="anubis:sections:"+location.pathname;const sections=()=>[...document.querySelectorAll("details[data-section]")];const save=()=>{try{sessionStorage.setItem(key,JSON.stringify(Object.fromEntries(sections().map(item=>[item.dataset.section,item.open]))))}catch{}};const restore=()=>{try{const state=JSON.parse(sessionStorage.getItem(key)||"null");if(state&&typeof state==="object")sections().forEach(item=>{if(Object.hasOwn(state,item.dataset.section))item.open=!!state[item.dataset.section]})}catch{}};sections().forEach(item=>item.addEventListener("toggle",save));restore();const poll=async()=>{try{const response=await fetch(location.href,{cache:"no-store",headers:{"X-Anubis-Refresh":"1"}});if(!response.ok)throw new Error("poll failed");const next=new DOMParser().parseFromString(await response.text(),"text/html");const status=next.querySelector("[data-scan-status]");if(status){const current=document.querySelector("[data-scan-status]");if(current)current.textContent=status.textContent;for(const fresh of next.querySelectorAll("details[data-section]")){const old=document.querySelector('details[data-section="'+CSS.escape(fresh.dataset.section)+'"]');if(!old){const added=fresh.cloneNode(true);try{const state=JSON.parse(sessionStorage.getItem(key)||"null");if(state&&Object.hasOwn(state,added.dataset.section))added.open=!!state[added.dataset.section]}catch{}added.addEventListener("toggle",save);document.body.insertBefore(added,document.querySelector("script[nonce]"));continue}const summary=old.querySelector("summary"),newSummary=fresh.querySelector("summary");if(summary&&newSummary)summary.textContent=newSummary.textContent;const content=[...fresh.children].filter(node=>node.tagName!=="SUMMARY");old.replaceChildren(summary,...content.map(node=>node.cloneNode(true)))}const empty=next.querySelector("[data-no-result]");if(!empty){const placeholder=document.querySelector("[data-no-result]");if(placeholder)placeholder.remove()}}else{const fresh=next.querySelector("tbody"),old=document.querySelector("tbody");if(fresh&&old){old.innerHTML=fresh.innerHTML;const a=next.querySelector("details[data-section='scans'] summary"),b=document.querySelector("details[data-section='scans'] summary");if(a&&b)b.textContent=a.textContent}}}catch{}if(!document.querySelector("[data-scan-status]")||document.querySelector("[data-scan-status]").textContent.includes("running"))setTimeout(poll,3000)};if(!document.querySelector("[data-scan-status]")||document.querySelector("[data-scan-status]").textContent.includes("running"))setTimeout(poll,3000)})();</script>{{end}}
{{define "index"}}<!doctype html><html lang="en"><head><title>Anubis scans</title>{{template "style"}}</head><body><h1>Anubis</h1><p>Scan status updates every 3 seconds.</p><details data-section="scans" open><summary>Scans ({{len .Scans}})</summary><table><thead><tr><th>Scan</th><th>Status</th><th>Stage</th><th>Activity</th><th>Started</th></tr></thead><tbody>{{range .Scans}}<tr><td><a href="/scan/{{.ID}}">{{.ID}}</a></td><td>{{.Status}}</td><td>{{.Progress.Stage}}</td><td>{{if .Progress.ActiveTools}}{{range .Progress.ActiveTools}}{{.}} {{end}}{{else}}{{.Progress.Message}}{{end}}</td><td>{{.CreatedAt}}</td></tr>{{else}}<tr><td colspan="5">No scans yet.</td></tr>{{end}}</tbody></table></details>{{template "section-state" .}}</body></html>{{end}}
{{define "scan"}}<!doctype html><html lang="en"><head><title>Anubis scan {{.Scan.ID}}</title>{{template "style"}}</head><body><a href="/">All scans</a><h1>Scan {{.Scan.ID}}</h1><p data-scan-status>Status: {{.Scan.Status}}</p><details data-section="progress" open><summary>Live progress</summary><section class="progress"><p>Stage: {{or .Scan.Progress.Stage "Starting"}}</p><p>{{.Scan.Progress.Message}}</p><p>Elapsed: {{duration .Scan.Progress.Elapsed}}{{if gt .Scan.Progress.TimeRemaining 0}} · time limit remaining: {{duration .Scan.Progress.TimeRemaining}}{{end}}</p><p>Requests: {{.Scan.Progress.Requests}} · Retries: {{.Scan.Progress.Retries}} · Pages fetched: {{.Scan.Progress.Pages}} · Endpoints: {{.Scan.Progress.Endpoints}} · Findings: {{.Scan.Progress.Findings}}</p><p>Active tools: {{if .Scan.Progress.ActiveTools}}{{range .Scan.Progress.ActiveTools}}{{.}} {{end}}{{else}}none{{end}}</p>{{if .Scan.Progress.RequestsByTool}}<p>Tool requests: {{range $name,$count := .Scan.Progress.RequestsByTool}}{{$name}}={{$count}} {{end}}</p>{{end}}<small>Updated {{.Scan.Progress.UpdatedAt}}</small></section></details>{{if .HasResult}}<details data-section="findings"><summary>Findings ({{len .Result.Findings}})</summary>{{range .Result.Findings}}<article><h3>{{.Title}}</h3><p>{{.Status}} · {{.Severity}}{{with .CVSS}} · {{if .Vector}}CVSS {{.Version}} base {{printf "%.1f" .Score}} <code>{{.Vector}}</code>{{else}}reported score {{printf "%.1f" .Score}}{{end}}{{end}}{{if .Confidence}} · Confidence {{.Confidence}}{{end}}{{if .NeedsManualCheck}} · Needs manual check{{end}} · {{.Tool}}</p><pre>{{.URL}}</pre><p>Evidence</p><pre>{{.Evidence}}</pre><p>Reproduction</p><pre>{{.PoC}}</pre></article>{{else}}<p>No findings in the current checkpoint. See coverage gaps before drawing conclusions.</p>{{end}}</details><details data-section="issues"><summary>Coverage gaps and errors ({{len .Result.Issues}})</summary>{{range .Result.Issues}}<pre>{{.Stage}}: {{.URL}} {{.Reason}}</pre>{{else}}<p>None recorded in the current checkpoint.</p>{{end}}</details><details data-section="endpoints"><summary>Endpoints ({{len .Result.Endpoints}})</summary>{{range .Result.Endpoints}}<pre>{{.StatusCode}} {{.URL}}</pre>{{else}}<p>None recorded in the current checkpoint.</p>{{end}}</details>{{else}}<p data-no-result>No scan results have been saved yet. Live progress is shown above.</p>{{end}}{{template "section-state" .}}</body></html>{{end}}`
