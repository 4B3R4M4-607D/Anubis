package webui

// A single local document keeps the UI self-contained: no CDN, assets pipeline
// or browser-side application state is needed for scanner configuration.
const appPage = `{{define "layout"}}<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}} · Anubis</title><style>
:root{color-scheme:dark;--bg:#14191a;--surface:#1b2223;--surface-alt:#222b2c;--line:#354143;--text:#e7e2d7;--muted:#aab2ad;--gold:#d5af71;--gold-strong:#e6c58d;--gold-ink:#211c15;--good:#9fc5af;--warning:#e0bf84;--bad:#e5a7a1;--field:#151c1d}
:root[data-theme="papyrus"]{color-scheme:light;--bg:#f1ede3;--surface:#faf7ef;--surface-alt:#f3eee3;--line:#d4ccbc;--text:#252b2a;--muted:#5b6661;--gold:#8c632d;--gold-strong:#704c20;--gold-ink:#fff9ec;--good:#28694f;--warning:#805d20;--bad:#a13f37;--field:#fffdf7}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 Arial,Helvetica,sans-serif}
a{color:inherit;text-decoration:none}a:hover{color:var(--gold-strong)}
button,input,textarea{font:inherit}button{cursor:pointer}button:disabled{opacity:.5;cursor:not-allowed}
:focus-visible{outline:2px solid var(--gold);outline-offset:3px}
.shell{display:grid;grid-template-columns:228px minmax(0,1fr);min-height:100vh}
.sidebar{display:flex;flex-direction:column;position:sticky;top:0;height:100vh;background:#171d1e;color:#ddd9cf;border-right:1px solid #3a4240;padding:27px 17px}
.brand{display:flex;align-items:center;gap:12px;padding:0 7px 26px;border-bottom:1px solid #394240;color:#d9b57b}
.brand svg{flex:none;width:36px;height:42px}
.brand-name{display:block;font:600 24px/1 Georgia,'Times New Roman',serif;letter-spacing:.055em}
.brand small{display:block;margin-top:5px;color:#a7aaa3;font:10px/1.2 Arial,Helvetica,sans-serif;letter-spacing:.1em;text-transform:uppercase}
.nav{display:grid;gap:2px;margin-top:25px}
.nav a{display:flex;align-items:center;min-height:42px;padding:0 14px;border-left:2px solid transparent;color:#b9c0bb;font-size:13px}
.nav a:hover{background:#242c2b;color:#f3ece0}
.nav a.active{border-color:#d9b57b;background:#252c2b;color:#f0d5a9;font-weight:700}
.sidebar-note{margin:auto 10px 0;padding-top:20px;border-top:1px solid #394240;color:#a8b0ab;font-size:11px;line-height:1.6}
.sidebar-note strong{display:block;margin-bottom:5px;color:#d5af71;font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase}
.main{width:min(100%,1310px);margin:0 auto;padding:39px clamp(25px,4vw,62px) 50px;min-width:0}
.top{display:flex;align-items:end;justify-content:space-between;gap:24px;margin-bottom:28px;padding-bottom:20px;border-bottom:1px solid var(--line)}
.eyebrow{color:var(--gold);font-size:11px;font-weight:700;letter-spacing:.13em;text-transform:uppercase}
.top h1{margin:5px 0 0;font:normal clamp(29px,3vw,38px)/1.15 Georgia,'Times New Roman',serif;letter-spacing:-.015em}
.subtle{margin:8px 0 0;color:var(--muted)}.muted{color:var(--muted)}
.button,button{display:inline-flex;align-items:center;justify-content:center;gap:6px;min-height:36px;padding:7px 12px;border:1px solid var(--line);border-radius:3px;background:var(--surface);color:var(--text);line-height:1.2;white-space:nowrap}
.button:hover,button:hover{border-color:var(--gold);color:var(--gold-strong)}
.button.primary,button.primary{background:var(--gold);border-color:var(--gold);color:var(--gold-ink);font-weight:700}
.button.primary:hover,button.primary:hover{background:var(--gold-strong);border-color:var(--gold-strong);color:var(--gold-ink)}
.button.danger,button.danger{color:var(--bad)}
.actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.actions form{margin:0}
.theme-switch{display:flex;gap:2px;margin:0 0 0 auto;padding:2px;border:1px solid var(--line);border-radius:3px;background:var(--surface)}
.theme-switch button{min-height:30px;padding:5px 9px;border:0;background:transparent;color:var(--muted);font-size:11px}
.theme-switch button[aria-pressed="true"]{background:var(--surface-alt);color:var(--gold-strong);font-weight:700}
.top-actions{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:1px;overflow:hidden;border:1px solid var(--line);background:var(--line)}
.card{min-width:0;padding:17px 20px 19px;background:var(--surface)}
.card span{display:block;color:var(--muted);font-size:12px}
.card strong{display:block;margin:11px 0 2px;font:normal 31px/1.1 Georgia,'Times New Roman',serif;font-variant-numeric:tabular-nums}
.card small{font-size:11px}
.panel{margin-top:18px;padding:22px 24px;border:1px solid var(--line);background:var(--surface);min-width:0}
.panel h2{margin:0 0 16px;font:normal 21px/1.25 Georgia,'Times New Roman',serif}
.section-head{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:15px}
.section-head h2{margin:0}
.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;min-width:530px}
th{text-align:left;color:var(--muted);font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase}
th,td{padding:11px 12px;border-bottom:1px solid var(--line);vertical-align:middle}
th:first-child,td:first-child{padding-left:0}th:last-child,td:last-child{padding-right:0}
tr:last-child td{border-bottom:0}td{font-size:13px}td:first-child{font-weight:600}td small{display:block;margin-top:3px;color:var(--muted);font-size:11px;font-weight:400}
.pill{display:inline-block;padding:3px 7px;border:1px solid var(--line);border-radius:2px;color:var(--good);font-size:11px;line-height:1.2;text-transform:capitalize}
.pill.partial{color:var(--warning)}.pill.failed,.pill.cancelled{color:var(--bad)}
.notice,.error{padding:10px 13px;margin:0 0 18px;border-left:3px solid var(--good);background:var(--surface-alt)}
.error{border-color:var(--bad);color:var(--bad)}
.stack{display:grid;gap:0}.project-card{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:15px 0;border-bottom:1px solid var(--line)}
.project-card:first-child{padding-top:2px}.project-card:last-child{border-bottom:0;padding-bottom:2px}
.project-card h3{margin:0 0 3px;font-size:14px;font-weight:700}.project-card p{margin:0;color:var(--muted);font-size:12px;overflow-wrap:anywhere}
.mono,code,pre{font-family:Consolas,'Liberation Mono',monospace}code{color:var(--gold-strong)}
pre{max-width:100%;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;padding:12px;border:1px solid var(--line);background:var(--field);font-size:12px}
.field{margin:0 0 17px}.field label,.field .label{display:block;margin:0 0 7px;font-size:12px;font-weight:700}
.field small{display:block;margin-top:5px;color:var(--muted);font-size:11px;font-weight:400}
.field input,.field textarea{display:block;width:100%;min-height:38px;padding:9px 10px;border:1px solid var(--line);border-radius:2px;outline:0;background:var(--field);color:var(--text)}
.field input:focus,.field textarea:focus{border-color:var(--gold);box-shadow:0 0 0 1px var(--gold)}
.field input::placeholder,.field textarea::placeholder{color:var(--muted);opacity:.75}
.field textarea{min-height:87px;resize:vertical}.form-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 20px}
.form-section{margin:7px 0 18px;padding-top:16px;border-top:1px solid var(--line)}
.form-section h2{margin:0 0 15px;font:normal 18px Georgia,'Times New Roman',serif}
.checks{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:4px 18px;margin:0 0 20px}
.check{display:flex;align-items:center;gap:8px;min-height:30px;color:var(--text);font-size:12px}.check input{margin:0;accent-color:var(--gold)}
.finding{padding:16px 0;border-top:1px solid var(--line)}.finding:first-of-type{border-top:0}.finding h3{margin:0 0 5px;font-size:14px}.finding p{margin:5px 0}
.map-row{display:grid;grid-template-columns:50px 58px minmax(0,1fr) 130px;gap:10px;align-items:start;padding:9px 0;border-bottom:1px solid var(--line);font-size:12px}
.map-row:last-child{border-bottom:0}.map-row .path{overflow-wrap:anywhere;font-family:Consolas,'Liberation Mono',monospace}.status{color:var(--good)}
details{border-top:1px solid var(--line);padding:2px 0}summary{padding:11px 0;cursor:pointer;font-weight:700}summary:hover{color:var(--gold-strong)}
.empty{padding:25px 6px;color:var(--muted);font-size:12px;text-align:center}
.metric-row{display:flex;gap:16px;flex-wrap:wrap;padding:8px 0;color:var(--muted);font-size:12px}.metric-row b{color:var(--text)}
.details-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 26px;margin:0}.detail{padding:11px 0;border-bottom:1px solid var(--line);min-width:0}.detail dt{margin-bottom:3px;color:var(--muted);font-size:11px}.detail dd{margin:0;overflow-wrap:anywhere;font-size:13px}.detail dd.mono{font-size:12px}.list-plain{margin:0;padding-left:18px}.list-plain li{margin:2px 0}.delete-control{position:relative;border:0;padding:0}.delete-control summary{display:inline-flex;align-items:center;min-height:36px;padding:7px 12px;border:1px solid var(--line);border-radius:3px;color:var(--bad);font-size:13px;font-weight:400;line-height:1.2;list-style:none}.delete-control summary::-webkit-details-marker{display:none}.delete-control[open] summary{border-color:var(--bad)}.delete-confirm{margin-top:8px;padding:12px;border:1px solid var(--line);background:var(--surface-alt);color:var(--text);font-size:12px}.delete-confirm p{margin:0 0 8px}.delete-confirm .check{margin:0 0 9px}.delete-confirm button{width:100%}
.footer{margin-top:35px;padding-top:14px;border-top:1px solid var(--line);color:var(--muted);font-size:11px}.warning{color:var(--warning)}
@media(max-width:900px){.shell{grid-template-columns:1fr}.sidebar{position:static;height:auto;padding:11px 17px}.brand{padding:1px 5px 10px;border:0}.brand svg{width:23px;height:28px}.brand-name{font-size:19px}.brand small,.sidebar-note{display:none}.nav{display:flex;gap:0;margin:0;overflow:auto}.nav a{flex:none;min-height:34px;padding:0 10px;border-left:0;border-bottom:2px solid transparent}.nav a.active{border-bottom-color:#d9b57b}.main{padding:25px 20px}}
@media(max-width:620px){.top{align-items:start;flex-direction:column}.top-actions{width:100%}.theme-switch{margin-left:0}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.form-grid,.checks,.details-grid{grid-template-columns:1fr}.panel{padding:18px}.project-card{align-items:start;flex-direction:column}.map-row{grid-template-columns:45px 48px minmax(0,1fr)}.map-row .muted{display:none}}

.dashboard-layout{display:grid;grid-template-columns:minmax(0,1.65fr) minmax(260px,.85fr);gap:18px;align-items:start}
.dashboard-layout>.panel{margin-top:18px}.dashboard-layout>.activity-panel{height:100%;min-height:430px}
.chart-row{display:flex;align-items:center;gap:26px;padding:7px 0 17px;border-bottom:1px solid var(--line)}
.donut{position:relative;flex:none;width:150px;height:150px;border-radius:50%;background:conic-gradient(var(--good) 0 var(--completed),var(--warning) var(--completed) var(--partial-stop),var(--line) var(--partial-stop) 100%)}
.donut:after{content:"";position:absolute;inset:30px;border-radius:50%;background:var(--surface)}
.donut-number{position:absolute;z-index:1;inset:0;display:grid;place-content:center;text-align:center;font:normal 29px Georgia,'Times New Roman',serif}
.donut-number small{display:block;color:var(--muted);font:11px Arial,Helvetica,sans-serif}
.legend{display:grid;gap:12px;min-width:150px}.legend-item{display:flex;align-items:center;gap:8px;font-size:12px}.legend-item b{margin-left:auto;font-weight:700}
.legend-swatch{width:9px;height:9px;flex:none;background:var(--line)}.legend-swatch.completed{background:var(--good)}.legend-swatch.partial{background:var(--warning)}
.chart-subtitle{margin:20px 0 9px;font-size:12px;font-weight:700}.workload{display:grid;gap:9px}.workload-row{display:grid;grid-template-columns:minmax(80px,150px) minmax(0,1fr) 40px;align-items:center;gap:10px;font-size:11px}.workload-label{overflow:hidden;white-space:nowrap;text-overflow:ellipsis;color:var(--muted)}.bar-track{height:10px;background:var(--surface-alt)}.bar-fill{height:100%;background:var(--gold);min-width:0}
.activity-list{display:grid;gap:0}.activity-item{padding:13px 0;border-bottom:1px solid var(--line)}.activity-item:last-child{border-bottom:0}.activity-item .activity-head{display:flex;justify-content:space-between;gap:8px;color:var(--gold-strong);font-size:11px;font-weight:700}.activity-item p{margin:5px 0 3px;font-size:12px;overflow-wrap:anywhere}.activity-item small{display:block;color:var(--muted);font-size:10px;overflow-wrap:anywhere}
.report-actions{display:flex;gap:7px;align-items:center;flex-wrap:wrap}.report-actions .delete-confirm{min-width:190px}.report-table .mono{font-size:11px}.report-table .select-col{width:30px;min-width:30px}.report-table input[type=checkbox],.bulk-toolbar input[type=checkbox]{accent-color:var(--gold)}.bulk-toolbar{display:flex;align-items:center;justify-content:space-between;gap:15px;flex-wrap:wrap;margin:15px 0;padding:11px 13px;border:1px solid var(--line);background:var(--surface-alt)}.bulk-toolbar .check{margin:0}.bulk-toolbar .actions{gap:14px}
@media(max-width:1050px){.dashboard-layout{grid-template-columns:1fr}.dashboard-layout>.activity-panel{height:auto;min-height:0}}
@media(max-width:620px){.chart-row{gap:15px}.donut{width:120px;height:120px}.donut:after{inset:24px}.workload-row{grid-template-columns:86px minmax(0,1fr) 35px}.report-actions{flex-wrap:nowrap}}
</style></head><body><div class="shell"><aside class="sidebar"><div class="brand"><svg viewBox="0 0 40 48" fill="none" aria-hidden="true"><path d="M8 3 14 14 20 12 25 14 31 2 33 24 38 29 29 34 26 43 20 46 14 43 11 34 2 29 7 24Z" stroke="currentColor" stroke-width="1.6"/><path d="M9 25 16 26 20 29 24 26 31 25M14 34h12M20 29v13" stroke="currentColor" stroke-width="1.3"/><path d="m11 19 6 2m12-2-6 2" stroke="currentColor" stroke-width="2"/></svg><span><span class="brand-name">Anubis</span><small>Web assessment</small></span></div><nav class="nav"><a href="/" {{if eq .View "dashboard"}}class="active"{{end}}>Dashboard</a><a href="/projects" {{if or (eq .View "projects") (eq .View "project") (eq .View "form")}}class="active"{{end}}>Targets</a><a href="/scans" {{if eq .View "scans"}}class="active"{{end}}>Scanner</a><a href="/reports" {{if or (eq .View "reports") (eq .View "report")}}class="active"{{end}}>Reports</a><a href="/pathfinder" {{if eq .View "pathfinder"}}class="active"{{end}}>Path finder</a><a href="/sitemap" {{if eq .View "sitemap"}}class="active"{{end}}>Site map</a></nav><p class="sidebar-note"><strong>Local workspace</strong>Scoped scans and reports stay on this device.</p></aside><main class="main"><header class="top"><div><div class="eyebrow">ANUBIS / {{.View}}</div><h1>{{.Title}}</h1>{{if eq .View "dashboard"}}<p class="subtle">Your targets, scan runs and discovered paths.</p>{{end}}</div><div class="top-actions"><div class="theme-switch" role="group" aria-label="Appearance"><button type="button" data-theme-option="anubis" aria-pressed="true">Obsidian</button><button type="button" data-theme-option="papyrus" aria-pressed="false">Papyrus</button></div>{{if ne .View "form"}}<a class="button primary" href="/projects/new">Add target</a>{{end}}</div></header>{{if .Error}}<p class="error">{{.Error}}</p>{{end}}{{if .Notice}}<p class="notice">{{.Notice}}</p>{{end}}
{{if eq .View "dashboard"}}{{template "dashboard" .}}{{else if eq .View "projects"}}{{template "projects" .}}{{else if eq .View "project"}}{{template "project" .}}{{else if eq .View "form"}}{{template "form" .}}{{else if eq .View "scans"}}{{template "scans" .}}{{else if eq .View "reports"}}{{template "reports" .}}{{else if eq .View "pathfinder"}}{{template "pathfinder" .}}{{else if eq .View "sitemap"}}{{template "sitemap" .}}{{else if or (eq .View "scan") (eq .View "report")}}{{template "scan" .}}{{end}}
<p class="footer">Anubis · supervised local assessment · scope and request limits are enforced by the engine.</p></main></div><script nonce="{{.Nonce}}">(()=>{const buttons=[...document.querySelectorAll("[data-theme-option]")];const apply=t=>{document.documentElement.dataset.theme=t;buttons.forEach(b=>b.setAttribute("aria-pressed",String(b.dataset.themeOption===t)))};let chosen="anubis";try{chosen=localStorage.getItem("anubis:theme")||chosen}catch{}apply(chosen==="papyrus"?"papyrus":"anubis");buttons.forEach(b=>b.addEventListener("click",()=>{apply(b.dataset.themeOption);try{localStorage.setItem("anubis:theme",b.dataset.themeOption)}catch{}}))})();</script>{{if eq .View "reports"}}<script nonce="{{.Nonce}}">(()=>{const all=document.getElementById("select-all"),items=[...document.querySelectorAll("input[name=ids]")],count=document.getElementById("selection-count");if(!all)return;const refresh=()=>{const selected=items.filter(i=>i.checked).length;count.textContent=selected+" selected";all.indeterminate=selected>0&&selected<items.length;all.checked=items.length>0&&selected===items.length};all.addEventListener("change",()=>{items.forEach(i=>i.checked=all.checked);refresh()});items.forEach(i=>i.addEventListener("change",refresh));refresh()})();</script>{{end}}{{if or (eq .Job.Status "running") (eq .Scan.Status "running")}}<script nonce="{{.Nonce}}">setTimeout(()=>location.reload(),4000)</script>{{end}}</body></html>{{end}}
{{define "dashboard"}}
<div class="grid"><div class="card"><span>Targets</span><strong>{{len .Profiles}}</strong><small class="muted">Saved profiles</small></div><div class="card"><span>Scans</span><strong>{{len .Scans}}</strong><small class="muted">Local records</small></div><div class="card"><span>Running</span><strong>{{.Running}}</strong><small class="muted">Active engine</small></div><div class="card"><span>Reports</span><strong>{{len .Reports}}</strong><small class="muted">Finished runs</small></div></div>
<div class="dashboard-layout"><section class="panel"><div class="section-head"><h2>Scan overview</h2><a href="/reports" class="muted">All reports →</a></div>
<div class="chart-row"><div class="donut" role="img" aria-label="Completed {{.Completed}}, partial {{.Partial}}, other scan statuses {{len .Scans}} total" style="--completed:{{.CompletedPercent}}%;--partial-stop:{{.PartialStop}}%"><span class="donut-number">{{len .Scans}}<small>scans</small></span></div>
<div class="legend"><div class="legend-item"><span class="legend-swatch completed"></span>Completed <b>{{.Completed}}</b></div><div class="legend-item"><span class="legend-swatch partial"></span>Partial <b>{{.Partial}}</b></div><div class="legend-item"><span class="legend-swatch"></span>Other <b>{{.Other}}</b></div></div></div>
<div class="chart-subtitle">Requests by recent scan</div><div class="workload">{{range .Workload}}<div class="workload-row"><a class="workload-label" href="/scan/{{.ID}}" title="{{.Target}}">{{.Target}}</a><div class="bar-track"><div class="bar-fill" style="width:{{.Width}}%"></div></div><span>{{.Requests}}</span></div>{{else}}<p class="empty">Run a scan to see request volume.</p>{{end}}</div></section>
<aside class="panel activity-panel"><div class="section-head"><h2>Activity log</h2><span class="muted">Latest</span></div>{{if .Job.Status}}<div class="activity-item"><div class="activity-head"><span>ENGINE · {{.Job.Status}}</span></div><p>{{.Job.Message}}</p><small>{{.Job.Mode}}</small></div>{{end}}<div class="activity-list">{{range .Activity}}<div class="activity-item"><div class="activity-head"><a href="/scan/{{.ID}}">{{.Stage}}</a><span>{{.Status}}</span></div><p>{{.Message}}</p><small>{{.Time}} · {{.Target}}</small></div>{{else}}<p class="empty">No scan activity yet.</p>{{end}}</div></aside></div>
<section class="panel"><div class="section-head"><h2>Recent scans</h2><a href="/scans" class="muted">View all →</a></div>{{template "scan-table" .}}</section>
<section class="panel"><div class="section-head"><h2>Targets</h2><a href="/projects" class="muted">Manage →</a></div>{{template "project-list" .}}</section>{{end}}
{{define "projects"}}<section class="panel"><div class="section-head"><h2>Saved targets</h2><span class="muted">{{len .Profiles}} profiles</span></div>{{template "project-list" .}}</section>{{end}}
{{define "project-list"}}<div class="stack">{{range .Profiles}}
<div class="project-card"><div><h3><a href="/project/{{.ID}}">{{.Name}}</a></h3><p class="mono">{{.Target}}</p></div>
<div class="actions"><a class="button" href="/project/{{.ID}}">View</a><a class="button" href="/project/{{.ID}}/edit">Edit</a>
{{if eq $.View "projects"}}<details class="delete-control"><summary>Delete</summary><form class="delete-confirm" method="post" action="/project/{{.ID}}/delete"><input type="hidden" name="csrf" value="{{$.CSRF}}"><p>Delete this saved target?</p><label class="check"><input type="checkbox" name="confirm_delete" value="1" required>Confirm deletion</label><button class="danger">Delete target</button></form></details>{{end}}
</div></div>{{else}}<div class="empty">No targets yet. Add one to configure a bounded scan.</div>{{end}}</div>{{end}}
{{define "project"}}
<section class="panel"><div class="section-head"><h2>Saved target</h2><div class="actions"><a class="button" href="/projects">All targets</a><a class="button primary" href="/project/{{.Profile.ID}}/edit">Edit target</a></div></div>
<dl class="details-grid">
<div class="detail"><dt>Name</dt><dd>{{.Profile.Name}}</dd></div>
<div class="detail"><dt>Target URL</dt><dd class="mono">{{.Profile.Target}}</dd></div>
<div class="detail"><dt>Threads</dt><dd>{{.Profile.Threads}}</dd></div>
<div class="detail"><dt>Rate limit</dt><dd>{{.Profile.Rate}} requests / second</dd></div>
<div class="detail"><dt>Max pages</dt><dd>{{.Profile.MaxPages}}</dd></div>
<div class="detail"><dt>Crawl depth</dt><dd>{{.Profile.Depth}}</dd></div>
<div class="detail"><dt>Max requests</dt><dd>{{.Profile.MaxRequests}}</dd></div>
<div class="detail"><dt>Duration</dt><dd>{{.Profile.DurationSeconds}} seconds</dd></div>
<div class="detail"><dt>Robots</dt><dd>{{if .Profile.Robots}}On{{else}}Off{{end}}</dd></div>
<div class="detail"><dt>Sitemap</dt><dd>{{if .Profile.Sitemap}}On{{else}}Off{{end}}</dd></div>
<div class="detail"><dt>API catalog</dt><dd>{{if .Profile.APICatalog}}On{{else}}Off{{end}}</dd></div>
<div class="detail"><dt>Directory probes</dt><dd>{{if .Profile.ContentDiscovery}}On{{else}}Off{{end}}</dd></div>
<div class="detail"><dt>Private/loopback targets</dt><dd>{{if .Profile.AllowPrivate}}Allowed{{else}}Blocked{{end}}</dd></div>
<div class="detail"><dt>External scanners</dt><dd>{{if .Profile.ExternalTools}}Enabled{{else}}Disabled{{end}}</dd></div>
<div class="detail"><dt>Browser DOM crawl</dt><dd>{{if .Profile.BrowserCrawl}}Enabled{{else}}Disabled{{end}}</dd></div>
<div class="detail"><dt>Excluded URLs</dt><dd>{{if .Profile.Excludes}}<ul class="list-plain mono">{{range .Profile.Excludes}}<li>{{.}}</li>{{end}}</ul>{{else}}None{{end}}</dd></div>
<div class="detail"><dt>Additional seeds</dt><dd>{{if .Profile.Seeds}}<ul class="list-plain mono">{{range .Profile.Seeds}}<li>{{.}}</li>{{end}}</ul>{{else}}None{{end}}</dd></div>
<div class="detail"><dt>Header names</dt><dd>{{if .HeadersPresent}}{{join .HeaderNames ", "}} <span class="muted">(values hidden)</span>{{else}}None{{end}}</dd></div>
<div class="detail"><dt>Created</dt><dd>{{.Profile.CreatedAt}}</dd></div>
</dl></section>
<section class="panel"><h2>Run engine</h2><div class="actions"><form method="post" action="/project/{{.Profile.ID}}/scan"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="primary">Start scan</button></form><form method="post" action="/project/{{.Profile.ID}}/pathfinder"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Run path finder</button></form></div><p class="muted">Path finder combines scoped crawl, robots/sitemap discovery, and pinned directory probes.</p></section>
<section class="panel"><h2>Delete target</h2><p class="muted">The saved profile is removed. Existing scan reports remain.</p><details class="delete-control"><summary>Delete target</summary><form class="delete-confirm" method="post" action="/project/{{.Profile.ID}}/delete"><input type="hidden" name="csrf" value="{{.CSRF}}"><p>Delete {{.Profile.Name}}?</p><label class="check"><input type="checkbox" name="confirm_delete" value="1" required>Confirm deletion</label><button class="danger">Delete target</button></form></details></section>{{end}}
{{define "form"}}
<section class="panel">
<form method="post" action="{{if .HasProfile}}/project/{{.Profile.ID}}{{else}}/projects{{end}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<div class="form-section" style="border:0;padding-top:0"><h2>Target &amp; scope</h2>
<div class="form-grid">
<div class="field"><label for="name">Target name</label><input id="name" name="name" maxlength="80" required value="{{.Profile.Name}}" placeholder="Production API"></div>
<div class="field"><label for="target">Exact target URL</label><input id="target" name="target" type="url" required value="{{.Profile.Target}}" placeholder="https://app.example.com"></div>
<div class="field"><label for="excludes">Excluded URLs</label><textarea id="excludes" name="excludes" placeholder="https://app.example.com/admin">{{join .Profile.Excludes "\n"}}</textarea><small>One exclusion per line.</small></div>
<div class="field"><label for="seeds">Additional seed URLs</label><textarea id="seeds" name="seeds" placeholder="https://app.example.com/api/docs">{{join .Profile.Seeds "\n"}}</textarea><small>One in-scope URL per line.</small></div>
</div></div>
<div class="form-section"><h2>Request limits</h2><div class="form-grid">
<div class="field"><label for="threads">Threads</label><input id="threads" name="threads" type="number" min="1" max="16" value="{{.Profile.Threads}}"></div>
<div class="field"><label for="rate">Rate / second</label><input id="rate" name="rate" type="number" min="1" max="100" value="{{.Profile.Rate}}"></div>
<div class="field"><label for="max_pages">Max pages</label><input id="max_pages" name="max_pages" type="number" min="1" max="1000" value="{{.Profile.MaxPages}}"></div>
<div class="field"><label for="depth">Crawl depth</label><input id="depth" name="depth" type="number" min="1" max="10" value="{{.Profile.Depth}}"></div>
<div class="field"><label for="max_requests">Max requests</label><input id="max_requests" name="max_requests" type="number" min="10" max="10000" value="{{.Profile.MaxRequests}}"></div>
<div class="field"><label for="duration_seconds">Duration (seconds)</label><input id="duration_seconds" name="duration_seconds" type="number" min="30" max="3600" value="{{.Profile.DurationSeconds}}"></div>
</div></div>
<div class="form-section"><h2>Discovery &amp; tools</h2><div class="checks">
<label class="check"><input type="checkbox" name="robots" {{if .Profile.Robots}}checked{{end}}>Robots</label>
<label class="check"><input type="checkbox" name="sitemap" {{if .Profile.Sitemap}}checked{{end}}>Sitemap</label>
<label class="check"><input type="checkbox" name="api_catalog" {{if .Profile.APICatalog}}checked{{end}}>API catalog</label>
<label class="check"><input type="checkbox" name="content_discovery" {{if .Profile.ContentDiscovery}}checked{{end}}>Directory probes</label>
<label class="check"><input type="checkbox" name="allow_private" {{if .Profile.AllowPrivate}}checked{{end}}>Allow private/loopback targets</label>
<label class="check"><input type="checkbox" name="external_tools" {{if .Profile.ExternalTools}}checked{{end}}>Use installed external scanners</label>
<label class="check"><input type="checkbox" name="browser_crawl" {{if .Profile.BrowserCrawl}}checked{{end}}>Browser DOM crawl (Chromium)</label>
</div></div>
<div class="form-section"><h2>Additional headers</h2><div class="field"><label for="headers">Request headers</label><textarea id="headers" name="headers" placeholder="Authorization: Bearer …"></textarea><small>One Name: value per line. Header values are stored privately and are not shown again.</small>{{if .HeadersPresent}}<small>Saved names: {{join .HeaderNames ", "}}. Leave blank to keep their values.</small><label class="check"><input type="checkbox" name="clear_headers">Clear saved headers</label>{{end}}</div></div>
<p class="muted">Confirm that the target, rate and session headers are authorized for assessment.</p>
<div class="actions"><button class="primary">Save target</button><a class="button" href="/projects">Cancel</a></div>
</form></section>{{end}}
{{define "scans"}}<section class="panel"><div class="section-head"><h2>Scan history</h2><span class="muted">{{len .Scans}} records</span></div>{{template "scan-table" .}}</section>{{end}}
{{define "scan-table"}}<div class="table-wrap"><table><thead><tr><th>Target / scan</th><th>Status</th><th>Stage</th><th>Started</th></tr></thead><tbody>{{range .Scans}}<tr><td><a href="/scan/{{.ID}}">{{.Target}}</a><small class="mono">{{.ID}}</small></td><td><span class="pill {{.Status}}">{{.Status}}</span></td><td>{{or .Progress.Stage "—"}}</td><td class="muted">{{.CreatedAt}}</td></tr>{{else}}<tr><td colspan="4" class="empty">No scans recorded yet.</td></tr>{{end}}</tbody></table></div>{{end}}
{{define "reports"}}<section class="panel"><div class="section-head"><h2>Saved reports</h2><span class="muted">{{len .Reports}} finished runs</span></div>
<form id="bulk-delete" method="post" action="/reports/delete"><input type="hidden" name="csrf" value="{{.CSRF}}"><div class="bulk-toolbar"><div class="actions"><label class="check"><input id="select-all" type="checkbox">Select all</label><span id="selection-count" class="muted">0 selected</span></div><div class="actions"><label class="check"><input type="checkbox" name="confirm_delete" value="1" required>Confirm deletion of selected reports and files</label><button class="danger">Delete selected</button></div></div></form>
<div class="table-wrap"><table class="report-table"><thead><tr><th class="select-col" aria-label="Selection"></th><th>Target / scan</th><th>Status</th><th>Findings</th><th>Requests</th><th>Actions</th></tr></thead><tbody>{{range .Reports}}<tr><td class="select-col"><input type="checkbox" name="ids" value="{{.ID}}" form="bulk-delete" aria-label="Select report {{.ID}}"></td><td><a href="/reports/{{.ID}}">{{.Target}}</a><small class="mono">{{.ID}}</small></td><td><span class="pill {{.Status}}">{{.Status}}</span></td><td>{{.Progress.Findings}}</td><td>{{.Progress.Requests}}</td><td><div class="report-actions"><a class="button" href="/reports/{{.ID}}">View</a><details class="delete-control"><summary>Delete</summary><form class="delete-confirm" method="post" action="/reports/{{.ID}}/delete"><input type="hidden" name="csrf" value="{{$.CSRF}}"><p>Delete this report and its exported files?</p><label class="check"><input type="checkbox" name="confirm_delete" value="{{.ID}}" required>Confirm deletion</label><button class="danger">Delete report</button></form></details></div></td></tr>{{else}}<tr><td colspan="6" class="empty">No finished scan reports yet.</td></tr>{{end}}</tbody></table></div></section>{{end}}
{{define "pathfinder"}}<section class="panel"><h2>Crawl + directory discovery</h2><p class="muted">Runs the built-in crawler, robots.txt and sitemap discovery, then probes up to 25 paths from the pinned web-content-common list. The same scope, rate, duration, and request budget apply.</p>{{if not .WordlistReady}}<p class="warning">The engine will install the pinned wordlist on first use; this requires network access.</p>{{end}}<div class="stack">{{range .Profiles}}<div class="project-card"><div><h3>{{.Name}}</h3><p class="mono">{{.Target}}</p></div><form method="post" action="/project/{{.ID}}/pathfinder"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>Find paths</button></form></div>{{else}}<div class="empty">Add a target before running path finder.</div>{{end}}</div></section>{{end}}
{{define "sitemap"}}<section class="panel"><h2>Choose a scan</h2><div class="table-wrap"><table><thead><tr><th>Target</th><th>Status</th><th>Open map</th></tr></thead><tbody>{{range .Scans}}<tr><td>{{.Target}}<small class="mono">{{.ID}}</small></td><td>{{.Status}}</td><td><a class="button" href="/sitemap?scan={{.ID}}">View paths</a></td></tr>{{else}}<tr><td colspan="3" class="empty">No scans recorded yet.</td></tr>{{end}}</tbody></table></div></section>{{if .HasResult}}<section class="panel"><h2>Discovered paths · {{len .Map}}</h2>{{range .Map}}<div class="map-row"><span class="status">{{.Status}}</span><span>{{.Method}}</span><span class="path">{{.Path}}</span><span class="muted">{{.Source}}</span></div>{{else}}<p class="empty">No endpoints discovered in this scan.</p>{{end}}</section>{{end}}{{end}}
{{define "scan"}}{{if eq .View "report"}}<section class="panel"><div class="section-head"><h2>Exported files</h2><a class="button" href="/reports">All reports</a></div><div class="actions">{{range .ReportFiles}}<a class="button" href="/reports/{{$.Scan.ID}}/download/{{.Name}}">Download {{.Label}}</a>{{else}}<span class="muted">No exported files in this data home.</span>{{end}}</div></section><section class="panel"><h2>Delete report</h2><p class="muted">Removes the scan record and files under its artifact directory.</p><details class="delete-control"><summary>Delete report</summary><form class="delete-confirm" method="post" action="/reports/{{.Scan.ID}}/delete"><input type="hidden" name="csrf" value="{{.CSRF}}"><p>Delete report {{.Scan.ID}}?</p><label class="check"><input type="checkbox" name="confirm_delete" value="{{.Scan.ID}}" required>Confirm deletion</label><button class="danger">Delete report</button></form></details></section>{{end}}<section class="panel"><div class="section-head"><h2>Scan status</h2><span class="pill {{.Scan.Status}}">{{.Scan.Status}}</span></div><p class="mono">{{.Scan.ID}}</p><div class="metric-row"><span>Stage <b>{{or .Scan.Progress.Stage "—"}}</b></span><span>Requests <b>{{.Scan.Progress.Requests}}</b></span><span>Endpoints <b>{{if .HasResult}}{{len .Result.Endpoints}}{{else}}{{.Scan.Progress.Endpoints}}{{end}}</b></span><span>Findings <b>{{if .HasResult}}{{len .Result.Findings}}{{else}}{{.Scan.Progress.Findings}}{{end}}</b></span></div><p class="muted">{{.Scan.Progress.Message}}</p></section>{{if .HasResult}}<section class="panel"><h2>Findings · {{len .Result.Findings}}</h2>{{range .Result.Findings}}<article class="finding"><h3>{{.Title}}</h3><p><span class="pill {{.Status}}">{{.Status}}</span> · {{.Severity}} · {{.Tool}}</p><p class="mono muted">{{.URL}}</p><details><summary>Evidence and reproduction</summary><p>{{.Evidence}}</p><pre>{{.PoC}}</pre></details></article>{{else}}<p class="empty">No findings. Review coverage before drawing conclusions.</p>{{end}}</section><section class="panel"><h2>Site map · {{len .Map}} paths</h2>{{range .Map}}<div class="map-row"><span class="status">{{.Status}}</span><span>{{.Method}}</span><span class="path">{{.Path}}</span><span class="muted">{{.Source}}</span></div>{{else}}<p class="empty">No endpoints discovered.</p>{{end}}</section><section class="panel"><details><summary>Coverage gaps and errors · {{len .Result.Issues}}</summary>{{range .Result.Issues}}<p class="muted"><b>{{.Stage}}</b> · {{.URL}}<br>{{.Reason}}</p>{{else}}<p class="muted">None recorded.</p>{{end}}</details></section>{{else}}<section class="panel"><p class="empty">The engine has not saved a result yet. This page refreshes while the scan is running.</p></section>{{end}}{{end}}`
