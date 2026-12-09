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
.main{width:min(100%,1440px);margin:0 auto;padding:39px clamp(20px,2.5vw,40px) 50px;min-width:0}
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
.field input,.field textarea,.field select{display:block;width:100%;min-height:38px;padding:9px 10px;border:1px solid var(--line);border-radius:2px;outline:0;background:var(--field);color:var(--text);font:inherit}
#timing-preset{width:auto;min-width:132px;max-width:100%}
.field input:focus,.field textarea:focus,.field select:focus{border-color:var(--gold);box-shadow:0 0 0 1px var(--gold)}
.field input::placeholder,.field textarea::placeholder{color:var(--muted);opacity:.75}
.field textarea{min-height:87px;resize:vertical}.form-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 20px}
.field textarea.scope-input{min-height:185px}.help{display:inline-block;vertical-align:middle;margin-left:7px;border:0;padding:0}.help summary{display:inline-grid;place-items:center;width:19px;height:19px;padding:0;border:1px solid var(--line);border-radius:50%;color:var(--muted);font:12px Arial,Helvetica,sans-serif;list-style:none}.help summary::-webkit-details-marker{display:none}.help p{position:absolute;z-index:2;max-width:300px;margin:3px 0 0;padding:10px;border:1px solid var(--line);background:var(--surface-alt);font:12px/1.4 Arial,Helvetica,sans-serif;color:var(--text)}
.form-section{margin:7px 0 18px;padding-top:16px;border-top:1px solid var(--line)}
.form-section h2{margin:0 0 15px;font:normal 18px Georgia,'Times New Roman',serif}
#inventory-results input[type=checkbox]{accent-color:var(--gold)}
#inventory-results .http-status{color:var(--muted);font-variant-numeric:tabular-nums;white-space:nowrap}
#inventory-results .http-code{display:inline-block;min-width:75px;padding:3px 9px;border:1px solid var(--http-border,var(--line));border-radius:4px;background:var(--http-fill,var(--surface-alt));color:var(--http-ink,var(--text));font-weight:700;text-align:center}
#inventory-results [data-http-class="2"]{--http-fill:#18e181;--http-ink:#062418;--http-border:#0ba65b}
#inventory-results [data-http-class="3"]{--http-fill:#ffcf33;--http-ink:#322500;--http-border:#ad7600}
#inventory-results [data-http-class="4"]{--http-fill:#bd2237;--http-ink:#fff;--http-border:#ee5364}
#inventory-results [data-http-class="5"]{--http-fill:#7334cc;--http-ink:#fff;--http-border:#a878f0}
.checks{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:4px 18px;margin:0 0 20px}
.check{display:flex;align-items:center;gap:8px;min-height:30px;color:var(--text);font-size:12px}.check input[type=checkbox]{display:inline-block;width:16px;height:16px;min-height:0;flex:0 0 16px;margin:0;padding:0;accent-color:var(--gold)}
.project-form .field>.check{display:flex;gap:10px;width:fit-content;min-height:36px;margin:10px 0 0;padding:4px 0;font-weight:400}
.project-form .checks{display:flex;flex-wrap:wrap;gap:8px 12px;margin:0 0 16px}
.project-form .checks>.check{min-height:34px;max-width:100%;gap:8px;padding:5px 9px;border:1px solid var(--line);border-radius:4px;background:var(--surface-alt)}
.project-form .inventory-discovery-actions{gap:12px 20px;margin-top:12px}
.project-form .inventory-discovery-actions>.check{min-height:40px}
.job-actions{gap:14px}.job-controls{margin-top:18px;padding-top:16px;border-top:1px solid var(--line)}.asset-coverage-table th{white-space:nowrap}
.finding .pill{color:var(--text)}.finding .severity-critical,.finding .severity-high{color:var(--bad)}.finding .severity-medium,.finding .manual-check{color:var(--warning)}.finding .severity-low{color:var(--good)}
.finding{padding:16px 0;border-top:1px solid var(--line)}.finding:first-of-type{border-top:0}.finding h3{margin:0 0 5px;font-size:14px}.finding p{margin:5px 0}
.map-row{display:grid;grid-template-columns:50px 58px minmax(0,1fr) 130px;gap:10px;align-items:start;padding:9px 0;border-bottom:1px solid var(--line);font-size:12px}
.map-row:last-child{border-bottom:0}.map-row .path{overflow-wrap:anywhere;font-family:Consolas,'Liberation Mono',monospace}.status{color:var(--good)}
details{border-top:1px solid var(--line);padding:2px 0}summary{padding:11px 0;cursor:pointer;font-weight:700}summary:hover{color:var(--gold-strong)}
.empty{padding:25px 6px;color:var(--muted);font-size:12px;text-align:center}
.metric-row{display:flex;gap:16px;flex-wrap:wrap;padding:8px 0;color:var(--muted);font-size:12px}.metric-row b{color:var(--text)}
.details-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 26px;margin:0}.detail{padding:11px 0;border-bottom:1px solid var(--line);min-width:0}.detail dt{margin-bottom:3px;color:var(--muted);font-size:11px}.detail dd{margin:0;overflow-wrap:anywhere;font-size:13px}.detail dd.mono{font-size:12px}.list-plain{margin:0;padding-left:18px}.list-plain li{margin:2px 0}.delete-control{position:relative;border:0;padding:0}.delete-control summary{display:inline-flex;align-items:center;min-height:36px;padding:7px 12px;border:1px solid var(--line);border-radius:3px;color:var(--bad);font-size:13px;font-weight:400;line-height:1.2;list-style:none}.delete-control summary::-webkit-details-marker{display:none}.delete-control[open] summary{border-color:var(--bad)}.delete-confirm{margin-top:8px;padding:12px;border:1px solid var(--line);background:var(--surface-alt);color:var(--text);font-size:12px}.delete-confirm p{margin:0 0 8px}.delete-confirm .check{margin:0 0 9px}.delete-confirm button{width:100%}
.footer{margin-top:35px;padding-top:14px;border-top:1px solid var(--line);color:var(--muted);font-size:11px}.warning{color:var(--warning)}
@media(max-width:900px){.shell{grid-template-columns:minmax(0,1fr)}.sidebar{position:static;height:auto;padding:11px 17px}.brand{padding:1px 5px 10px;border:0}.brand svg{width:23px;height:28px}.brand-name{font-size:19px}.brand small,.sidebar-note{display:none}.nav{display:flex;gap:0;margin:0;overflow:auto}.nav a{flex:none;min-height:34px;padding:0 10px;border-left:0;border-bottom:2px solid transparent}.nav a.active{border-bottom-color:#d9b57b}.main{padding:25px 20px}}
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
.dashboard-charts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px;align-items:start;margin-top:18px}
.dashboard-charts .panel{margin:0}.dashboard-bars{list-style:none;margin:12px 0 0;padding:0;display:grid;gap:10px}
.dashboard-bar{display:grid;grid-template-columns:minmax(6.5rem,1fr) minmax(2rem,1fr) 3.2rem;align-items:center;gap:10px;font-size:12px}
.dashboard-bar .bar-label{overflow-wrap:anywhere}.dashboard-bar .bar-count{text-align:right;font-variant-numeric:tabular-nums}.finding-chart .bar-label{text-transform:capitalize}
.finding-chart .bar-fill.critical,.finding-chart .bar-fill.high{background:var(--bad)}.finding-chart .bar-fill.medium{background:var(--warning)}.finding-chart .bar-fill.low{background:var(--good)}.finding-chart .bar-fill.info,.finding-chart .bar-fill.none,.finding-chart .bar-fill.unrated{background:var(--muted)}
@media(max-width:840px){.dashboard-charts{grid-template-columns:1fr}}
@media(max-width:620px){.chart-row{gap:15px}.donut{width:120px;height:120px}.donut:after{inset:24px}.workload-row{grid-template-columns:86px minmax(0,1fr) 35px}.report-actions{flex-wrap:nowrap}}
.pagination{justify-content:flex-end;margin-top:14px;padding-top:12px;border-top:1px solid var(--line)}
.pagination .button{min-height:32px}
.report-overview .mono,.finding .mono{overflow-wrap:anywhere}
.coverage-issue{padding:8px 0;border-bottom:1px solid var(--line);overflow-wrap:anywhere}
.coverage-issue:last-child{border-bottom:0}
</style></head><body><div class="shell"><aside class="sidebar"><div class="brand"><svg viewBox="0 0 40 48" fill="none" aria-hidden="true"><path d="M8 3 14 14 20 12 25 14 31 2 33 24 38 29 29 34 26 43 20 46 14 43 11 34 2 29 7 24Z" stroke="currentColor" stroke-width="1.6"/><path d="M9 25 16 26 20 29 24 26 31 25M14 34h12M20 29v13" stroke="currentColor" stroke-width="1.3"/><path d="m11 19 6 2m12-2-6 2" stroke="currentColor" stroke-width="2"/></svg><span><span class="brand-name">Anubis</span><small>Web assessment</small></span></div><nav class="nav"><a href="/" {{if eq .View "dashboard"}}class="active"{{end}}>Dashboard</a><a href="/projects" {{if or (eq .View "projects") (eq .View "project") (eq .View "form")}}class="active"{{end}}>Projects</a><a href="/reports" {{if or (eq .View "reports") (eq .View "report")}}class="active"{{end}}>Reports</a><a href="/pathfinder" {{if eq .View "pathfinder"}}class="active"{{end}}>Path finder</a><a href="/sitemap" {{if eq .View "sitemap"}}class="active"{{end}}>Site map</a><a href="/settings" {{if eq .View "settings"}}class="active" aria-current="page"{{end}}>Settings</a></nav><p class="sidebar-note"><strong>Local workspace</strong>Scoped scans and reports stay on this device.</p></aside><main class="main"><header class="top"><div><div class="eyebrow">ANUBIS / {{.View}}</div><h1>{{.Title}}</h1>{{if eq .View "dashboard"}}<p class="subtle">Your targets, scan runs and discovered paths.</p>{{end}}</div><div class="top-actions">{{if .Remote}}<form method="post" action="/logout"><button>Sign out</button></form>{{end}}<div class="theme-switch" role="group" aria-label="Appearance"><button type="button" data-theme-option="anubis" aria-pressed="true">Obsidian</button><button type="button" data-theme-option="papyrus" aria-pressed="false">Papyrus</button></div>{{if ne .View "form"}}<a class="button primary" href="/projects/new">Add project</a>{{end}}</div></header>{{if .Error}}<p class="error">{{.Error}}</p>{{end}}{{if .Notice}}<p class="notice">{{.Notice}}</p>{{end}}
{{if eq .View "dashboard"}}{{template "dashboard" .}}{{else if eq .View "projects"}}{{template "projects" .}}{{else if eq .View "project"}}{{template "project" .}}{{else if eq .View "form"}}{{template "form" .}}{{else if eq .View "scans"}}{{template "scans" .}}{{else if eq .View "reports"}}{{template "reports" .}}{{else if eq .View "pathfinder"}}{{template "pathfinder" .}}{{else if eq .View "sitemap"}}{{template "sitemap" .}}{{else if eq .View "settings"}}{{template "settings" .}}{{else if or (eq .View "scan") (eq .View "report")}}{{template "scan" .}}{{end}}
<p class="footer">Anubis · supervised local assessment · scope and request limits are enforced by the engine.</p></main></div><script nonce="{{.Nonce}}">(()=>{const buttons=[...document.querySelectorAll("[data-theme-option]")];const apply=t=>{document.documentElement.dataset.theme=t;buttons.forEach(b=>b.setAttribute("aria-pressed",String(b.dataset.themeOption===t)))};let chosen="anubis";try{chosen=localStorage.getItem("anubis:theme")||chosen}catch{}apply(chosen==="papyrus"?"papyrus":"anubis");buttons.forEach(b=>b.addEventListener("click",()=>{apply(b.dataset.themeOption);try{localStorage.setItem("anubis:theme",b.dataset.themeOption)}catch{}}))})();</script>{{if eq .View "reports"}}<script nonce="{{.Nonce}}">(()=>{const all=document.getElementById("select-all"),items=[...document.querySelectorAll("input[name=ids]")],count=document.getElementById("selection-count");if(!all)return;const refresh=()=>{const selected=items.filter(i=>i.checked).length;count.textContent=selected+" selected";all.indeterminate=selected>0&&selected<items.length;all.checked=items.length>0&&selected===items.length};all.addEventListener("change",()=>{items.forEach(i=>i.checked=all.checked);refresh()});items.forEach(i=>i.addEventListener("change",refresh));refresh()})();</script>{{end}}{{if or (eq .View "dashboard") (eq .View "projects") (eq .View "project") (eq .View "scan") (eq .View "report") (eq .View "scans")}}
<script nonce="{{.Nonce}}">
(()=>{
  const patch=(attribute,id,value)=>document.querySelectorAll("["+attribute+'="'+id+'"]').forEach(node=>node.textContent=value);
  const poll=async()=>{
    try {
      const ids=[...new Set([...document.querySelectorAll("[data-scan-status]")].map(n=>n.dataset.scanStatus))];
      const query=new URLSearchParams();ids.slice(0,100).forEach(id=>query.append("id",id));
      const response=await fetch("/api/status?"+query.toString(),{cache:"no-store"});
      if(!response.ok)return;
      const data=await response.json();
      const totals={total:data.total,running:data.running,completed:data.completed,partial:data.partial,other:data.total-data.completed-data.partial};
      for(const [key,value] of Object.entries(totals)) patch("data-summary",key,String(value));
      const donut=document.querySelector("[data-overview-donut]");
      if(donut){
        donut.style.setProperty("--completed",(data.total?100*data.completed/data.total:0)+"%");
        donut.style.setProperty("--partial-stop",(data.total?100*(data.completed+data.partial)/data.total:0)+"%");
      }
      const job=document.querySelector("[data-project-job]");
      if(job){
        job.hidden=job.dataset.projectJob!==data.job.profile_id;
        if(!job.hidden) job.textContent="Project job "+data.job.status+" · Wall time "+(data.job.elapsed||"—")+" · Active "+(data.job.active_elapsed||"—")+" · Paused "+(data.job.paused_elapsed||"—");
      }
      const controls=document.querySelector("[data-job-controls]");
      if(controls){
        const owned=controls.dataset.jobControls===data.job.profile_id;
        const pausable=owned&&data.job.pause_supported;
        controls.querySelector("[data-job-pause]").disabled=!(pausable&&data.job.status==="running");
        controls.querySelector("[data-job-resume]").disabled=!(pausable&&data.job.status==="paused");
        controls.querySelector("[data-job-stop]").disabled=!(owned&&(data.job.status==="running"||data.job.status==="paused"));
      }
      for(const row of data.scans){
        document.querySelectorAll('[data-scan-status="'+row.id+'"]').forEach(node=>{
          node.textContent=row.status;
          node.className="pill "+row.status;
        });
        const values={stage:row.stage||"—",elapsed:row.elapsed||"—",budget:row.time_budget_left||"—",
          pages:row.pages,requests:row.requests,endpoints:row.endpoints,findings:row.findings,execution:row.execution,eta:row.eta};
        for(const [key,value] of Object.entries(values)) patch("data-scan-"+key,row.id,String(value));
      }
    }catch{}
  };
  setInterval(poll,4000);
})();
</script>{{end}}</body></html>{{end}}
{{define "dashboard"}}
<div class="grid"><div class="card"><span>Projects</span><strong>{{len .Profiles}}</strong><small class="muted">Saved profiles</small></div><div class="card"><span>Scans</span><strong data-summary="total">{{.Total}}</strong><small class="muted">Local records</small></div><div class="card"><span>Running</span><strong data-summary="running">{{.Running}}</strong><small class="muted">Active engine</small></div><div class="card"><span>Reports</span><strong>{{.ReportTotal}}</strong><small class="muted">Finished runs</small></div></div>
<div class="dashboard-layout"><section class="panel"><div class="section-head"><h2>Scan overview</h2><a href="/reports" class="muted">All reports →</a></div>
<div class="chart-row"><div class="donut" data-overview-donut role="img" aria-label="Completed {{.Completed}}, partial {{.Partial}}, other scan statuses {{.Total}} total" style="--completed:{{.CompletedPercent}}%;--partial-stop:{{.PartialStop}}%"><span class="donut-number"><span data-summary="total">{{.Total}}</span><small>scans</small></span></div>
<div class="legend"><div class="legend-item"><span class="legend-swatch completed"></span>Completed <b data-summary="completed">{{.Completed}}</b></div><div class="legend-item"><span class="legend-swatch partial"></span>Partial <b data-summary="partial">{{.Partial}}</b></div><div class="legend-item"><span class="legend-swatch"></span>Other <b data-summary="other">{{.Other}}</b></div></div></div>
<div class="chart-subtitle">Requests by recent scan</div><div class="workload">{{range .Workload}}<div class="workload-row"><a class="workload-label" href="/scan/{{.ID}}" title="{{.Target}}">{{.Target}}</a><div class="bar-track"><div class="bar-fill" style="width:{{.Width}}%"></div></div><span>{{.Requests}}</span></div>{{else}}<p class="empty">Run a scan to see request volume.</p>{{end}}</div></section>
<aside class="panel activity-panel"><div class="section-head"><h2>Activity log</h2><span class="muted">Latest</span></div>{{if .Job.Status}}<div class="activity-item"><div class="activity-head"><span>ENGINE · {{.Job.Status}}</span></div><p>{{.Job.Message}}</p><small>{{.Job.Mode}}</small></div>{{end}}<div class="activity-list">{{range .Activity}}<div class="activity-item"><div class="activity-head"><a href="/scan/{{.ID}}">{{.Stage}}</a><span>{{.Status}}</span></div><p>{{.Message}}</p><small>{{.Time}} · {{.Target}}</small></div>{{else}}<p class="empty">No scan activity yet.</p>{{end}}</div></aside></div>
<div class="dashboard-charts">
<section class="panel"><div class="section-head"><h2>Scans by project</h2><a href="/projects" class="muted">All projects →</a></div>{{if .ProjectChart}}<p class="muted">Scan records across history{{if gt (len .Profiles) (len .ProjectChart)}} · Top {{len .ProjectChart}} projects{{end}}</p><ul class="dashboard-bars">{{range .ProjectChart}}{{template "dashboard-bar" .}}{{end}}</ul>{{else}}<p class="empty">No saved projects yet.</p>{{end}}</section>
<section class="panel finding-chart"><div class="section-head"><h2>Findings by severity</h2><a href="/reports" class="muted">Reports →</a></div>{{if .FindingChartTotal}}<p class="muted">{{.FindingChartTotal}} saved across runs. The same finding may appear in multiple runs.</p><ul class="dashboard-bars">{{range .FindingChart}}{{template "dashboard-bar" .}}{{end}}</ul>{{else}}<p class="empty">No findings in saved runs yet.</p>{{end}}</section>
</div>
<section class="panel"><div class="section-head"><h2>Recent scans</h2><a href="/projects#scans" class="muted">View all →</a></div>{{template "scan-table" .}}</section>
<section class="panel"><div class="section-head"><h2>Projects</h2><a href="/projects" class="muted">Manage →</a></div>{{template "project-list" .}}</section>{{end}}
{{define "dashboard-bar"}}<li class="dashboard-bar">{{if .Link}}<a class="bar-label" href="{{.Link}}">{{.Label}}</a>{{else}}<span class="bar-label">{{.Label}}</span>{{end}}<div class="bar-track" aria-hidden="true"><div class="bar-fill {{.Severity}}" style="width:{{.Width}}%"></div></div><span class="bar-count">{{.Count}}</span></li>{{end}}
{{define "projects"}}<section class="panel"><div class="section-head"><h2>Saved projects</h2><span class="muted">{{len .Profiles}} profiles</span></div>{{template "project-list" .}}</section><section class="panel" id="scans"><div class="section-head"><h2>Recent scans</h2><a href="/scans">All scan history</a></div>{{template "scan-table" .}}</section>{{end}}
{{define "project-list"}}<div class="stack">{{range .Profiles}}
<div class="project-card"><div><h3><a href="/project/{{.ID}}">{{.Name}}</a></h3><p class="mono">{{.Target}}</p></div>
<div class="actions"><a class="button" href="/project/{{.ID}}">View</a><a class="button" href="/project/{{.ID}}/edit">Edit</a>
{{if eq $.View "projects"}}<details class="delete-control"><summary>Delete</summary><form class="delete-confirm" method="post" action="/project/{{.ID}}/delete"><input type="hidden" name="csrf" value="{{$.CSRF}}"><p>Delete this project?</p><label class="check"><input type="checkbox" name="confirm_delete" value="1" required>Confirm deletion</label><button class="danger">Delete project</button></form></details>{{end}}
</div></div>{{else}}<div class="empty">No projects yet. Add one to configure a scan.</div>{{end}}</div>{{end}}
{{define "project"}}
<section class="panel"><div class="section-head"><h2>Project</h2><div class="actions"><a class="button" href="/projects">All projects</a><a class="button" href="/project/{{.Profile.ID}}/discovery">Subdomain Discovery</a><a class="button primary" href="/project/{{.Profile.ID}}/edit">Edit project</a></div></div>
<dl class="details-grid">
<div class="detail"><dt>Name</dt><dd>{{.Profile.Name}}</dd></div>
<div class="detail"><dt>In scope</dt><dd class="mono">{{if .Profile.Includes}}<ul class="list-plain">{{range .Profile.Includes}}<li>{{.}}</li>{{end}}</ul>{{else}}{{.Profile.Target}}{{end}}</dd></div>
<div class="detail"><dt>Threads</dt><dd>{{.Profile.Threads}}</dd></div>
<div class="detail"><dt>Rate limit</dt><dd>{{.Profile.Rate}} requests / second</dd></div>
<div class="detail"><dt>Max pages</dt><dd>{{if .Profile.MaxPages}}{{.Profile.MaxPages}}{{else}}Unlimited{{end}}</dd></div>
<div class="detail"><dt>Crawl depth</dt><dd>{{if .Profile.Depth}}{{.Profile.Depth}}{{else}}Unlimited{{end}}</dd></div>
<div class="detail"><dt>Max requests</dt><dd>{{if .Profile.MaxRequests}}{{.Profile.MaxRequests}}{{else}}Unlimited{{end}}</dd></div>
<div class="detail"><dt>Scan duration</dt><dd>{{if .Profile.DurationSeconds}}{{.Profile.DurationSeconds}} seconds{{else}}Unlimited{{end}}</dd></div>
<div class="detail"><dt>API catalog</dt><dd>{{if .Profile.APICatalog}}On{{else}}Off{{end}}</dd></div>
<div class="detail"><dt>Directory probes</dt><dd>{{if .Profile.ContentDiscovery}}On{{else}}Off{{end}}</dd></div>
<div class="detail"><dt>Private/loopback targets</dt><dd>{{if .Profile.AllowPrivate}}Allowed{{else}}Blocked{{end}}</dd></div>
<div class="detail"><dt>Plugins</dt><dd>{{if .Profile.ExternalTools}}Enabled{{else}}Disabled{{end}}</dd></div>
<div class="detail"><dt>Browser DOM crawl</dt><dd>{{if .Profile.BrowserCrawl}}Enabled{{else}}Disabled{{end}}</dd></div>
<div class="detail"><dt>Out of scope</dt><dd>{{if .Profile.Excludes}}<ul class="list-plain mono">{{range .Profile.Excludes}}<li>{{.}}</li>{{end}}</ul>{{else}}None{{end}}</dd></div>
<div class="detail"><dt>Additional seeds</dt><dd>{{if .Profile.Seeds}}<ul class="list-plain mono">{{range .Profile.Seeds}}<li>{{.}}</li>{{end}}</ul>{{else}}None{{end}}</dd></div>
<div class="detail"><dt>Header names</dt><dd>{{if .HeadersPresent}}{{join .HeaderNames ", "}} <span class="muted">(values hidden)</span>{{else}}None{{end}}</dd></div>
<div class="detail"><dt>Created</dt><dd>{{.Profile.CreatedAt}}</dd></div>
</dl></section>
<section class="panel"><h2>Run engine</h2><details><summary>Active targets · {{len .ProjectTargets}}</summary><p class="muted">Scan and Path Finder receive these stored URLs. Wildcard rules apply to discovery and do not create active targets.</p><ul class="list-plain mono">{{range .ProjectTargets}}<li>{{.}}</li>{{end}}</ul></details><div class="actions job-actions"><form method="post" action="/project/{{.Profile.ID}}/scan"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="primary">Start scan</button></form><form method="post" action="/project/{{.Profile.ID}}/pathfinder"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Run path finder</button></form></div><div class="actions job-actions job-controls" data-job-controls="{{.Profile.ID}}">
<form method="post" action="/project/{{.Profile.ID}}/pause"><input type="hidden" name="csrf" value="{{.CSRF}}"><button data-job-pause {{if not (and (eq .ProjectJob.ProfileID .Profile.ID) .ProjectJob.PauseSupported (eq .ProjectJob.Status "running"))}}disabled{{end}}>Pause scan</button></form>
<form method="post" action="/project/{{.Profile.ID}}/resume"><input type="hidden" name="csrf" value="{{.CSRF}}"><button data-job-resume {{if not (and (eq .ProjectJob.ProfileID .Profile.ID) .ProjectJob.PauseSupported (eq .ProjectJob.Status "paused"))}}disabled{{end}}>Resume scan</button></form>
<form method="post" action="/project/{{.Profile.ID}}/stop"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="danger" data-job-stop {{if not (and (eq .ProjectJob.ProfileID .Profile.ID) (or (eq .ProjectJob.Status "running") (eq .ProjectJob.Status "paused")))}}disabled{{end}}>Stop scan</button></form>
</div><p class="muted">Stop ends the current job. Pause is available for built-in jobs without browser crawl. Requests already sent and wall-clock deadlines continue during a pause.</p>
<p class="muted" data-project-job="{{.Profile.ID}}" {{if ne .ProjectJob.ProfileID .Profile.ID}}hidden{{end}}>Project job {{.ProjectJob.Status}} · Wall time {{or .ProjectJob.Elapsed "—"}} · Active {{or .ProjectJob.ActiveElapsed "—"}} · Paused {{or .ProjectJob.PausedElapsed "—"}}</p><p class="muted">Path finder combines scoped crawl, robots/sitemap discovery, and pinned directory probes.</p></section>
<section class="panel"><h2>Delete project</h2><p class="muted">The saved project is removed. Existing scan reports remain.</p><details class="delete-control"><summary>Delete project</summary><form class="delete-confirm" method="post" action="/project/{{.Profile.ID}}/delete"><input type="hidden" name="csrf" value="{{.CSRF}}"><p>Delete {{.Profile.Name}}?</p><label class="check"><input type="checkbox" name="confirm_delete" value="1" required>Confirm deletion</label><button class="danger">Delete project</button></form></details></section>{{end}}
{{define "settings"}}
<section class="panel">
<h2>Local CPU</h2>
<div class="metric-row"><span>Active Go workers <b>{{.Settings.Workers}}</b></span><span>Available workers <b>{{.Settings.Available}}</b></span></div>
<form method="post" action="/settings">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label class="check"><input type="checkbox" role="switch" name="full_power" value="1" aria-describedby="full-power-help" {{if .Settings.FullPower}}checked{{end}}>Anubis Full Power</label>
<p class="muted" id="full-power-help">Use all available Go CPU workers in this Web UI process for local inventory and report processing. Scan processes use their own CPU and request settings. This setting does not impose a hard CPU or memory limit and does not allocate GPU resources.</p>
<button class="primary">Save settings</button>
</form>
</section>{{end}}
{{define "form"}}
<section class="panel">
<form class="project-form" method="post" action="{{if .HasProfile}}/project/{{.Profile.ID}}{{if .DiscoveryForm}}/discovery{{end}}{{else}}/projects{{end}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<div class="form-section" id="project-scope" style="border:0;padding-top:0"><h2>Project scope <details class="help"><summary aria-label="Scope help" title="Scope help">?</summary><p>Enter one rule per line. An exact domain selects one host. Wildcard rules filter scope; add at least one exact domain or URL to start a scan. Exclusions take precedence.</p></details></h2>
<div class="form-grid">
{{if not .DiscoveryForm}}<div class="field" style="grid-column:1/-1"><label for="name">Project name</label><input id="name" name="name" maxlength="80" required value="{{.Profile.Name}}" placeholder="Production API"></div>{{end}}
<div class="field"><label for="in_scope">In scope</label><textarea class="scope-input" id="in_scope" name="in_scope" required placeholder="https://portal.example.com&#10;api-*.example.com&#10;service.*.example.net">{{if .Profile.Includes}}{{join .Profile.Includes "\n"}}{{else}}{{.Profile.Target}}{{end}}</textarea><small>One domain, URL or wildcard pattern per line. Include an exact host for scanning.</small></div>
<div class="field"><label for="out_of_scope">Out of scope</label><textarea class="scope-input" id="out_of_scope" name="out_of_scope" placeholder="https://portal.example.com/admin&#10;api-internal.example.com&#10;service.dev.example.net">{{join .Profile.Excludes "\n"}}</textarea><small>One exclusion per line; exclusions always win.</small></div>
{{if not .DiscoveryForm}}<div class="field"><label for="seeds">Additional seed URLs</label><textarea id="seeds" name="seeds" placeholder="https://portal.example.com/help">{{join .Profile.Seeds "\n"}}</textarea><small>One in-scope URL per line.</small></div>{{end}}
</div>{{template "scope-inventory" .}}</div>
{{if not .DiscoveryForm}}
<div class="form-section"><h2>Request limits</h2><div class="form-grid">
<div class="field" style="grid-column:1/-1">
<label for="timing-preset">Timing preset</label>
<select id="timing-preset" aria-describedby="timing-preset-help">
<option value="">Custom</option>
<option value="0" data-threads="1" data-rate="1">Paranoid</option>
<option value="1" data-threads="1" data-rate="3">Sneaky</option>
<option value="2" data-threads="2" data-rate="5">Polite</option>
<option value="3" data-threads="4" data-rate="10">Normal</option>
<option value="4" data-threads="8" data-rate="25">Aggressive</option>
<option value="5" data-threads="64" data-rate="500">Insane</option>
</select>
<small id="timing-preset-help">Choosing a preset fills Threads and Rate / second. Custom restores your previous values. Insane is meant for localhost or lab targets you own.</small>
<small id="timing-preset-status" role="status"></small>
</div>
<div class="field"><label for="threads">Threads</label><input id="threads" name="threads" type="number" min="1" max="512" value="{{.Profile.Threads}}"></div>
<div class="field"><label for="rate">Rate / second</label><input id="rate" name="rate" type="number" min="1" max="5000" value="{{.Profile.Rate}}"></div>
<div class="field"><label for="max_pages">Max pages</label><input id="max_pages" name="max_pages" type="number" min="0" max="1000000" data-default="100" value="{{.Profile.MaxPages}}"><label class="check"><input type="checkbox" id="max_pages_unlimited" name="max_pages_unlimited" {{if eq .Profile.MaxPages 0}}checked{{end}}>Unlimited</label></div>
<div class="field"><label for="depth">Crawl depth</label><input id="depth" name="depth" type="number" min="0" max="1000" data-default="3" value="{{.Profile.Depth}}"><label class="check"><input type="checkbox" id="depth_unlimited" name="depth_unlimited" {{if eq .Profile.Depth 0}}checked{{end}}>Unlimited</label></div>
<div class="field"><label for="max_requests">Max requests</label><input id="max_requests" name="max_requests" type="number" min="0" max="100000000" data-default="1000" value="{{.Profile.MaxRequests}}"><label class="check"><input type="checkbox" id="max_requests_unlimited" name="max_requests_unlimited" {{if eq .Profile.MaxRequests 0}}checked{{end}}>Unlimited</label></div>
<div class="field"><label for="duration_seconds">Scan duration (seconds)</label><input id="duration_seconds" name="duration_seconds" type="number" min="0" max="86400" data-default="1800" value="{{.Profile.DurationSeconds}}"><label class="check"><input type="checkbox" id="duration_seconds_unlimited" name="duration_seconds_unlimited" {{if eq .Profile.DurationSeconds 0}}checked{{end}}>Unlimited</label></div>
</div></div>
<script nonce="{{.Nonce}}">
(()=>{
  const preset = document.getElementById("timing-preset");
  const status = document.getElementById("timing-preset-status");
  const fields = ["threads", "rate"].map(id => document.getElementById(id));
  let limits = fields.map(field => field.value);
  for (const field of fields) {
    field.addEventListener("input", () => {
      limits = fields.map(input => input.value);
      preset.value = "";
      status.textContent = "";
    });
  }
  preset.addEventListener("change", () => {
    if (preset.value === "") {
      fields.forEach((field, index) => { field.value = limits[index]; });
      status.textContent = "";
      return;
    }
    const {threads, rate} = preset.selectedOptions[0].dataset;
    fields[0].value = threads;
    fields[1].value = rate;
    status.textContent = threads + " threads · " + rate + " requests / second";
  });
  // "Unlimited" checkboxes submit 0, which the scanner treats as no cap.
  for (const [inputId, boxId] of [["max_pages", "max_pages_unlimited"], ["depth", "depth_unlimited"], ["max_requests", "max_requests_unlimited"], ["duration_seconds", "duration_seconds_unlimited"]]) {
    const input = document.getElementById(inputId), box = document.getElementById(boxId);
    if (!input || !box) continue;
    input.addEventListener("input", () => { if (!box.checked && input.value !== "") input.dataset.last = input.value; });
    box.addEventListener("change", () => {
      if (box.checked) {
        if (input.value !== "0" && input.value !== "") input.dataset.last = input.value;
        input.value = "0";
        input.disabled = true;
      } else {
        input.disabled = false;
        input.value = input.dataset.last || input.dataset.default || "";
      }
    });
    if (box.checked) { input.value = "0"; input.disabled = true; }
  }
})();
</script>
<div class="form-section"><h2>Discovery &amp; plugins <details class="help"><summary aria-label="Discovery help" title="Discovery help">?</summary><p>Robots and sitemap discovery are always enabled. Unlimited request or page caps keep crawling until discovery finishes, so set a scan duration when you remove every cap.</p></details></h2><div class="checks">
<label class="check"><input type="checkbox" name="api_catalog" {{if .Profile.APICatalog}}checked{{end}}>API catalog</label>
<label class="check"><input type="checkbox" name="content_discovery" {{if .Profile.ContentDiscovery}}checked{{end}}>Directory probes</label>
<label class="check"><input type="checkbox" name="allow_private" {{if .Profile.AllowPrivate}}checked{{end}}>Allow private/loopback targets</label>
<label class="check"><input type="checkbox" name="external_tools" {{if .Profile.ExternalTools}}checked{{end}}>Use installed plugins</label>
<label class="check"><input type="checkbox" name="browser_crawl" {{if .Profile.BrowserCrawl}}checked{{end}}>Browser DOM crawl (Chromium)</label>
</div></div>
<div class="form-section"><h2>Additional headers</h2><div class="field"><label for="headers">Request headers</label><textarea id="headers" name="headers" placeholder="Authorization: Bearer …"></textarea><small>One Name: value per line. Header values are stored privately and are not shown again.</small>{{if .HeadersPresent}}<small>Saved names: {{join .HeaderNames ", "}}. Leave blank to keep their values.</small><label class="check"><input type="checkbox" name="clear_headers">Clear saved headers when saving</label>{{end}}</div></div>
{{end}}
<p class="muted">Confirm that the target, rate and session headers are authorized for assessment.</p>
<div class="actions"><button class="primary">Save project</button><a class="button" href="{{if .HasProfile}}/project/{{.Profile.ID}}{{else}}/projects{{end}}">Cancel</a></div>
</form></section>{{end}}
{{define "scope-inventory"}}
<div class="form-section" id="scope-inventory">
<h3>Subdomain Discovery</h3>
<p class="muted">Look up wildcard domain suffixes in certificate logs and passive indexes, optionally resolving wordlist candidates with DNS. Select candidates to check for an HTTP response.</p>
<div class="actions inventory-discovery-actions">
<label class="check"><input type="checkbox" id="inventory-auto-check" checked>Check HTTP during discovery</label>
<label class="check"><input type="checkbox" id="inventory-dns-brute">DNS brute force</label>
<button type="button" id="inventory-discover">Discover subdomains</button>
</div>
<div class="field"><label for="inventory-wordlist">DNS wordlist</label><input id="inventory-wordlist" spellcheck="false" placeholder="/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"><small>Used only by DNS brute force. Empty uses the SecLists top-5000 list; candidates are resolved with wildcard DNS filtering and merged with passive sources.</small></div>
<div class="field"><label for="inventory-max-words">Brute labels per root</label><input id="inventory-max-words" type="number" min="100" max="20000" value="2500"><small>How many wordlist entries are resolved per wildcard root. DNS throughput is shared, so 2500 finishes a 20-root scope in about two minutes; raise it for smaller scopes.</small></div>
<p id="inventory-status" class="muted" role="status"></p>
<div class="table-wrap" id="inventory-results" hidden>
<table><thead><tr><th scope="col"><label class="check"><input type="checkbox" id="inventory-select-all">Select all</label></th><th scope="col">Candidate URL</th><th scope="col">Sources</th><th scope="col">Scope decision</th><th scope="col">HTTP response</th></tr></thead>
<tbody id="inventory-rows"></tbody></table>
<div class="actions"><button type="button" id="inventory-check" disabled>Check selected HTTP</button><button type="button" id="inventory-remove" disabled>Remove selected</button><button type="button" id="inventory-add" disabled>Add responding to In scope</button></div>
</div>
<details id="inventory-coverage" hidden><summary id="inventory-coverage-summary">Discovery details</summary><ul class="list-plain" id="inventory-roots"></ul><ul class="list-plain" id="inventory-warnings" hidden></ul></details>
{{if .DiscoveryForm}}<details class="form-section">
<summary>Review an existing URL list</summary>
<div class="field"><label for="inventory-import-urls">URLs, one per line</label><textarea id="inventory-import-urls" spellcheck="false"></textarea><small>Check an existing list against the scope rules on this page.</small></div>
<button type="button" id="inventory-import-review">Review against scope</button>
<p class="muted" id="inventory-import-status" role="status"></p>
<ul class="list-plain mono" id="inventory-import-results"></ul>
</details>{{end}}</div>
<script nonce="{{.Nonce}}">
(()=>{
  const get = id => document.getElementById(id);
  const include = get("in_scope"), exclude = get("out_of_scope");
  const discover = get("inventory-discover");
  const autoCheck = get("inventory-auto-check");
  const brute = get("inventory-dns-brute"), wordlist = get("inventory-wordlist"), maxWords = get("inventory-max-words");
  const status = get("inventory-status"), warnings = get("inventory-warnings");
  const coverage = get("inventory-coverage"), coverageSummary = get("inventory-coverage-summary"), roots = get("inventory-roots");
  const results = get("inventory-results"), rows = get("inventory-rows"), add = get("inventory-add");
  const check = get("inventory-check"), remove = get("inventory-remove"), all = get("inventory-select-all");
  const csrf = discover.form.elements.csrf.value;
  const responseCells = new Map(), responding = new Set();
  let request;

  const selections = () => [...rows.querySelectorAll("input:checked")].map(input => input.value);
  function updateButtons() {
    const selected = selections();
    const total = rows.querySelectorAll("input").length;
    autoCheck.disabled = !!request;
    check.disabled = remove.disabled = !!request || selected.length === 0;
    all.disabled = !!request || total === 0;
    all.checked = total > 0 && selected.length === total;
    all.indeterminate = selected.length > 0 && selected.length < total;
    add.disabled = !!request || !selected.some(target => responding.has(target));
  }
  function removeRows(targets) {
    for (const target of targets) {
      responseCells.get(target).closest("tr").remove();
      responseCells.delete(target);
      responding.delete(target);
    }
    results.hidden = rows.rows.length === 0;
    updateButtons();
  }

  function post(path, current, fields) {
    const body = new URLSearchParams({csrf, in_scope: include.value, out_of_scope: exclude.value});
    for (const [key, value] of fields) body.append(key, value);
    return fetch(path, {
      method: "POST",
      headers: {"Content-Type": "application/x-www-form-urlencoded"},
      body,
      signal: current.signal,
    });
  }

  const importInput = get("inventory-import-urls"), importReview = get("inventory-import-review");
  const importStatus = get("inventory-import-status"), importResults = get("inventory-import-results");
  let importRequest;
  function clearImportReview() {
    if (!importReview) return;
    importRequest?.abort();
    importResults.replaceChildren();
    importStatus.textContent = "";
  }
  if (importReview) for (const field of [importInput, include, exclude]) field.addEventListener("input", clearImportReview);
  importReview?.addEventListener("click", async () => {
    clearImportReview();
    if (!importInput.value.trim()) {
      importStatus.textContent = "Paste at least one HTTP or HTTPS URL.";
      return;
    }
    const current = new AbortController();
    importRequest = current;
    importStatus.textContent = "Checking scope rules…";
    try {
      const response = await post("/api/scope/review-import", current, [["urls", importInput.value]]);
      if (!response.headers.get("Content-Type")?.startsWith("application/json")) throw new Error("Could not read the list. Try a smaller paste.");
      const data = await response.json();
      if (current.signal.aborted) return;
      if (!response.ok) throw new Error(data.error || "Could not review the list.");
      importStatus.textContent = data.matches.length + " in scope · " + data.outside + " outside scope · " + data.invalid + " invalid · " + data.duplicates + " duplicate lines";
      const entries = document.createDocumentFragment();
      for (const target of data.matches) {
        const item = document.createElement("li");
        item.textContent = target;
        entries.append(item);
      }
      importResults.replaceChildren(entries);
    } catch (error) {
      if (!current.signal.aborted) importStatus.textContent = error.message;
    }
  });

  function clearResults() {
    request?.abort();
    request = undefined;
    rows.replaceChildren();
    warnings.replaceChildren();
    roots.replaceChildren();
    responseCells.clear();
    responding.clear();
    warnings.hidden = results.hidden = coverage.hidden = true;
    coverage.open = false;
    updateButtons();
    discover.disabled = false;
  }

  function showRow(row) {
    const tr = rows.insertRow();
    const choice = tr.insertCell();
    if (row.status === "eligible") {
      const input = document.createElement("input");
      input.type = "checkbox";
      input.value = row.target;
      input.setAttribute("aria-label", "Select " + row.target);
      choice.append(input);
    }
    const target = tr.insertCell();
    target.className = "mono";
    target.textContent = row.target;
    tr.insertCell().textContent = row.sources.join(", ");
    const decision = tr.insertCell();
    decision.textContent = row.status === "eligible" ? "Matches scope · not added" : "Already in scope as an exact target";
    const rule = document.createElement("small");
    rule.className = "mono";
    rule.textContent = row.rule;
    decision.append(rule);
    const response = tr.insertCell();
    response.className = "http-status";
    response.textContent = row.status === "eligible" ? "Unchecked" : "—";
    responseCells.set(row.target, response);
  }

  rows.addEventListener("change", updateButtons);
  all.addEventListener("change", () => {
    for (const input of rows.querySelectorAll("input")) input.checked = all.checked;
    updateButtons();
  });
  remove.addEventListener("click", () => {
    const targets = selections();
    removeRows(targets);
    status.textContent = targets.length + " candidates removed from the preview.";
  });
  for (const field of [include, exclude]) {
    field.addEventListener("input", () => {
      if (request || status.textContent) {
        clearResults();
        status.textContent = "Scope changed. Run discovery again to refresh the results.";
      }
    });
  }
  discover.addEventListener("click", async () => {
    clearResults();
    const current = new AbortController();
    request = current;
    discover.disabled = true;
    updateButtons();
    status.textContent = brute.checked ? "Looking up passive sources and resolving wordlist candidates…" : "Looking up subdomains in passive sources…";
    try {
      const fields = [];
      if (brute.checked) {
        fields.push(["dns_brute", "1"]);
        if (wordlist.value.trim()) fields.push(["wordlist", wordlist.value.trim()]);
        if (maxWords.value.trim()) fields.push(["max_words", maxWords.value.trim()]);
      }
      const response = await post("/api/scope/inventory", current, fields);
      if (request !== current) return;
      if (!response.headers.get("Content-Type")?.startsWith("application/json")) throw new Error();
      const data = await response.json();
      if (request !== current) return;
      if (!response.ok) {
        status.textContent = data.error || "Inventory lookup failed.";
        return;
      }
      for (const message of data.warnings) {
        const item = document.createElement("li");
        item.textContent = message;
        warnings.append(item);
      }
      warnings.hidden = !data.warnings.length;
      const rootRows = data.roots || [];
      const queried = rootRows.filter(root => root.status !== "Not queried").length;
      coverageSummary.textContent = rootRows.length
        ? "Discovery details · " + queried + "/" + rootRows.length + " roots queried"
        : "Discovery details";
      for (const root of rootRows) {
        const item = document.createElement("li");
        item.textContent = root.name + " · " + root.status;
        roots.append(item);
      }
      coverage.hidden = !rootRows.length && !data.warnings.length;
      for (const row of data.rows) showRow(row);
      results.hidden = !data.rows.length;
      status.textContent = data.rows.length ? data.rows.length + " matching URLs found." : "No matching URLs found.";
      const targets = data.rows.filter(row => row.status === "eligible").map(row => row.target);
      if (autoCheck.checked && targets.length > 0) {
        await runHTTPChecks(targets, current);
      }
    } catch {
      if (request === current) status.textContent = "Inventory lookup failed.";
    } finally {
      if (request === current) {
        request = undefined;
        discover.disabled = false;
        updateButtons();
      }
    }
  });
  async function runHTTPChecks(targets, current) {
    status.textContent = "Checking URLs for an HTTP response…";
    for (const target of targets) {
      responding.delete(target);
      const cell = responseCells.get(target);
      delete cell.dataset.httpClass;
      cell.textContent = "Checking…";
    }
    try {
      let count = 0;
      const started = performance.now();
      // Send smaller requests to report progress while large selections run.
      const requestSize = 9;
      for (let offset = 0; offset < targets.length; offset += requestSize) {
        const group = targets.slice(offset, offset + requestSize);
        const response = await post("/api/scope/inventory/check", current, group.map(target => ["target", target]));
        if (!response.headers.get("Content-Type")?.startsWith("application/json")) throw new Error("HTTP check failed.");
        const data = await response.json();
        if (request !== current) return;
        if (!response.ok) throw new Error(data.error || "HTTP check failed.");
        for (const item of data.results) {
          const cell = responseCells.get(item.target);
          if (item.status === "responding") {
            responding.add(item.target);
            count++;
            const badge = document.createElement("span");
            badge.className = "http-code";
            badge.textContent = "HTTP " + item.status_code;
            cell.replaceChildren(badge);
            cell.dataset.httpClass = Math.floor(item.status_code / 100);
          } else {
            cell.textContent = {blocked: "Blocked by scope", no_response: "No HTTP response", unchecked: "Unchecked"}[item.status];
          }
        }
        const done = offset + group.length;
        const remaining = Math.ceil((performance.now() - started) / 1000 * (targets.length - done) / done);
        const estimate = done < targets.length && remaining > 0
          ? " · about " + (remaining < 60 ? remaining + "s" : Math.ceil(remaining / 60) + " min") + " left"
          : "";
        status.textContent = done + " of " + targets.length + " checked · " + count + " responding" + estimate + ".";
      }
      status.textContent = count + " of " + targets.length + " checked URLs returned an HTTP response (any status).";
    } catch (error) {
      if (request === current) {
        for (const target of targets) {
          const cell = responseCells.get(target);
          if (cell.textContent === "Checking…") cell.textContent = "Unchecked";
        }
        status.textContent = error.message || "HTTP check failed.";
      }
    }
  }
  check.addEventListener("click", async () => {
    const targets = selections();
    const current = new AbortController();
    request = current;
    discover.disabled = true;
    updateButtons();
    try {
      await runHTTPChecks(targets, current);
    } finally {
      if (request === current) {
        request = undefined;
        discover.disabled = false;
        updateButtons();
      }
    }
  });
  add.addEventListener("click", () => {
    const targets = selections().filter(target => responding.has(target));
    const existing = include.value.split("\n").map(rule => rule.trim()).filter(Boolean);
    const combined = [...new Set([...existing, ...targets])];
    include.value = combined.join("\n");
    clearImportReview();
    removeRows(targets);
    status.textContent = targets.length + " targets added. Save the project to keep them.";
  });
})();
</script>{{end}}
{{define "pagination"}}{{if or .Previous .Next}}<nav class="actions pagination" aria-label="Pagination">{{if .Previous}}<a class="button" href="{{.Previous}}" rel="prev">Previous</a>{{end}}<span class="muted" aria-current="page">Page {{.Number}}</span>{{if .Next}}<a class="button" href="{{.Next}}" rel="next">Next</a>{{end}}</nav>{{end}}{{end}}
{{define "scans"}}<section class="panel"><div class="section-head"><h2>Scan history</h2><span class="muted">{{len .Scans}} records</span></div>{{template "scan-table" .}}{{template "pagination" .HistoryPage}}</section>{{end}}
{{define "scan-table"}}<div class="table-wrap"><table><thead><tr><th>Target / scan</th><th>Status</th><th>Progress</th><th>Started</th></tr></thead><tbody>{{range .Scans}}<tr><td><a href="/scan/{{.ID}}">{{.Target}}</a>{{if gt .TargetCount 1}}<small>{{.TargetCount}} scope entries</small>{{end}}<small class="mono">{{.ID}}</small></td><td><span data-scan-status="{{.ID}}" class="pill {{.Status}}">{{.Status}}</span></td><td><span data-scan-stage="{{.ID}}">{{or .Live.Stage "—"}}</span><small><span data-scan-pages="{{.ID}}">{{.Live.Pages}}</span> pages · <span data-scan-requests="{{.ID}}">{{.Live.Requests}}</span> requests · <span data-scan-elapsed="{{.ID}}">{{or .Live.Elapsed "—"}}</span></small></td><td class="muted">{{.CreatedAt}}</td></tr>{{else}}<tr><td colspan="4" class="empty">No scans recorded yet.</td></tr>{{end}}</tbody></table></div>{{end}}
{{define "reports"}}<section class="panel"><div class="section-head"><h2>Saved reports</h2><span class="muted">{{len .Reports}} saved runs</span></div>
<form id="bulk-delete" method="post" action="/reports/delete"><input type="hidden" name="csrf" value="{{.CSRF}}"><div class="bulk-toolbar"><div class="actions"><label class="check"><input id="select-all" type="checkbox">Select all</label><span id="selection-count" class="muted">0 selected</span></div><div class="actions"><label class="check"><input type="checkbox" name="confirm_delete" value="1" required>Confirm deletion of selected reports and files</label><button class="danger">Delete selected</button></div></div></form>
<div class="table-wrap"><table class="report-table"><thead><tr><th class="select-col" aria-label="Selection"></th><th>Target / scan</th><th>Status</th><th>Findings</th><th>Requests</th><th>Actions</th></tr></thead><tbody>{{range .Reports}}<tr><td class="select-col"><input type="checkbox" name="ids" value="{{.ID}}" form="bulk-delete" aria-label="Select report {{.ID}}"></td><td><a href="/reports/{{.ID}}">{{.Target}}</a>{{if gt .TargetCount 1}}<small>{{.TargetCount}} scope entries</small>{{end}}<small class="mono">{{.ID}}</small></td><td><span class="pill {{.Status}}">{{.Status}}</span></td><td>{{.Progress.Findings}}</td><td>{{.Progress.Requests}}</td><td><div class="report-actions"><a class="button" href="/reports/{{.ID}}">View</a><details class="delete-control"><summary>Delete</summary><form class="delete-confirm" method="post" action="/reports/{{.ID}}/delete"><input type="hidden" name="csrf" value="{{$.CSRF}}"><p>Delete this report and its exported files?</p><label class="check"><input type="checkbox" name="confirm_delete" value="{{.ID}}" required>Confirm deletion</label><button class="danger">Delete report</button></form></details></div></td></tr>{{else}}<tr><td colspan="6" class="empty">No finished scan reports yet.</td></tr>{{end}}</tbody></table></div>{{template "pagination" .HistoryPage}}</section>{{end}}
{{define "pathfinder"}}<section class="panel"><h2>Crawl + directory discovery</h2><p class="muted">Runs the built-in crawler, robots.txt and sitemap discovery, then probes up to 25 paths from the pinned web-content-common list. The same scope, rate, duration, and request budget apply.</p>{{if not .WordlistReady}}<p class="warning">The engine will install the pinned wordlist on first use; this requires network access.</p>{{end}}<div class="stack">{{range .Profiles}}<div class="project-card"><div><h3>{{.Name}}</h3><p class="mono">{{.Target}}</p></div><form method="post" action="/project/{{.ID}}/pathfinder"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>Find paths</button></form></div>{{else}}<div class="empty">Add a target before running path finder.</div>{{end}}</div></section>{{end}}
{{define "sitemap"}}<section class="panel"><h2>Choose a scan</h2><div class="table-wrap"><table><thead><tr><th>Target</th><th>Status</th><th>Open map</th></tr></thead><tbody>{{range .Scans}}<tr><td>{{.Target}}<small class="mono">{{.ID}}</small></td><td>{{.Status}}</td><td><a class="button" href="/sitemap?scan={{.ID}}">View paths</a></td></tr>{{else}}<tr><td colspan="3" class="empty">No scans recorded yet.</td></tr>{{end}}</tbody></table></div>{{template "pagination" .HistoryPage}}</section>{{if .HasResult}}<section class="panel"><h2>Discovered paths · {{.MapTotal}}</h2>{{range .Map}}<div class="map-row"><span class="status">{{.Status}}</span><span>{{.Method}}</span><span class="path">{{.Path}}</span><span class="muted">{{.Source}}</span></div>{{else}}<p class="empty">No endpoints discovered in this scan.</p>{{end}}</section>{{end}}{{end}}
{{define "scan"}}
{{if eq .View "report"}}
<section class="panel report-overview">
<div class="section-head"><h2>Report summary</h2><a class="button" href="/reports">All reports</a></div>
<dl class="details-grid">
<div class="detail"><dt>Target scope</dt><dd>{{with .RecordedIncludes}}<span class="mono">{{index . 0}}</span>{{if and $.HasResult (gt (len .) 1)}} · <a href="#recorded-scope">{{len .}} scope entries</a>{{end}}{{else}}Unavailable{{end}}</dd></div>
<div class="detail"><dt>Scan status</dt><dd><span data-scan-status="{{.Scan.ID}}" class="pill {{.Scan.Status}}">{{.Scan.Status}}</span>{{with .Result.CoverageStatus}} · Coverage {{.}}{{end}}</dd></div>
{{if .HasResult}}<div class="detail"><dt>Findings</dt><dd><a href="#findings">{{.FindingTotal}} recorded</a>{{if .CanReview}} · {{.PendingReviews}} awaiting review{{end}}</dd></div>
<div class="detail"><dt>Coverage gaps and errors</dt><dd><a href="#coverage-gaps">{{.IssueTotal}} recorded</a></dd></div>{{end}}
</dl>
{{template "pagination" .DetailPage}}
</section>
{{else}}{{template "scan-status" .}}{{template "recorded-scope" .}}{{end}}
{{if .HasResult}}
{{if ne .View "report"}}{{template "asset-coverage" .}}{{end}}
{{template "report-findings" .}}
{{if eq .View "report"}}
{{template "coverage-gaps" .}}
{{template "recorded-scope" .}}
{{template "asset-coverage" .}}
{{end}}
{{template "report-paths" .}}
{{if ne .View "report"}}{{template "coverage-gaps" .}}{{end}}
{{else}}
{{if eq .View "report"}}{{template "recorded-scope" .}}{{end}}
<section class="panel"><p class="empty">The engine has not saved a result yet.</p></section>
{{end}}
{{if eq .View "report"}}
{{template "scan-status" .}}
<section class="panel"><div class="section-head"><h2>Exported files</h2><span class="muted">Status · {{.ExportState}}</span></div><div class="actions">{{range .ReportFiles}}<a class="button" href="/reports/{{$.Scan.ID}}/download/{{.Name}}">Download {{.Label}}</a>{{else}}<span class="muted">No exported files in this data home.</span>{{end}}{{if .CanReview}}<form method="post" action="/reports/{{.Scan.ID}}/export"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Rebuild exported files</button></form>{{end}}</div></section>
<section class="panel"><h2>Delete report</h2><p class="muted">Removes the scan record and files under its artifact directory.</p><details class="delete-control"><summary>Delete report</summary><form class="delete-confirm" method="post" action="/reports/{{.Scan.ID}}/delete"><input type="hidden" name="csrf" value="{{.CSRF}}"><p>Delete report {{.Scan.ID}}?</p><label class="check"><input type="checkbox" name="confirm_delete" value="{{.Scan.ID}}" required>Confirm deletion</label><button class="danger">Delete report</button></form></details></section>
{{end}}
{{end}}
{{define "coverage-gaps"}}
<section class="panel" id="coverage-gaps">
<h2>Coverage gaps and errors · {{.IssueTotal}}</h2>
{{range .IssueRows}}<div class="coverage-issue"><strong>{{.Stage}}</strong>{{if .URL}} · <span class="mono">{{.URL}}</span>{{end}}<p class="muted">{{.Reason}}</p></div>{{else}}<p class="muted">{{if .IssueTotal}}No entries on this page.{{else}}None recorded.{{end}}</p>{{end}}
</section>
{{end}}
{{define "report-paths"}}
<section class="panel"><h2>Site map · {{.MapTotal}} paths</h2>{{range .Map}}<div class="map-row"><span class="status">{{.Status}}</span><span>{{.Method}}</span><span class="path">{{.Path}}</span><span class="muted">{{.Source}}</span></div>{{else}}<p class="empty">{{if .MapTotal}}No paths on this page.{{else}}No endpoints discovered.{{end}}</p>{{end}}
{{if ne .View "report"}}{{template "pagination" .DetailPage}}{{end}}</section>
{{end}}
{{define "scan-status"}}
<section class="panel"><div class="section-head"><h2>{{if eq .View "report"}}Scan details{{else}}Scan status{{end}}</h2>{{if ne .View "report"}}<span data-scan-status="{{.Scan.ID}}" class="pill {{.Scan.Status}}">{{.Scan.Status}}</span>{{end}}</div><div class="metric-row">
<span>Stage <b data-scan-stage="{{.Scan.ID}}">{{or .ScanLive.Stage "—"}}</b></span>
<span>Execution <b {{if not .Result.ExecutionStatus}}data-scan-execution="{{.Scan.ID}}"{{end}}>{{or .Result.ExecutionStatus .ScanLive.Execution}}</b></span>
{{if .Result.CoverageStatus}}<span>Coverage <b>{{.Result.CoverageStatus}}</b></span>{{end}}
<span>Elapsed <b data-scan-elapsed="{{.Scan.ID}}">{{or .ScanLive.Elapsed "—"}}</b></span>
<span>Time budget left <b data-scan-budget="{{.Scan.ID}}">{{or .ScanLive.TimeBudgetLeft "—"}}</b></span>
<span>Estimated finish <b data-scan-eta="{{.Scan.ID}}">{{.ScanLive.ETA}}</b></span>
<span>Pages processed <b data-scan-pages="{{.Scan.ID}}">{{.ScanLive.Pages}}</b></span>
<span>Requests {{if .HasResult}}<b>{{.Result.Requests}}</b>{{if .Result.RequestLimitSet}} / {{if .Result.RequestLimit}}{{.Result.RequestLimit}}{{else}}no recorded cap{{end}}{{end}}{{else}}<b data-scan-requests="{{.Scan.ID}}">{{.ScanLive.Requests}}</b>{{end}}</span>
<span>Endpoints {{if .HasResult}}<b>{{.MapTotal}}</b>{{else}}<b data-scan-endpoints="{{.Scan.ID}}">{{.ScanLive.Endpoints}}</b>{{end}}</span>
<span>Findings {{if .HasResult}}<b>{{.FindingTotal}}</b>{{else}}<b data-scan-findings="{{.Scan.ID}}">{{.ScanLive.Findings}}</b>{{end}}</span>
</div>{{with .Scan.Progress.Message}}<p class="muted">{{.}}</p>{{end}}</section>
{{end}}
{{define "recorded-scope"}}
{{with .RecordedIncludes}}<section class="panel" id="recorded-scope"><h2>Recorded scan scope · {{len .}} entries</h2><ul class="list-plain mono">{{range .}}<li>{{.}}</li>{{end}}</ul></section>{{end}}
{{end}}
{{define "report-findings"}}
<section class="panel" id="findings"><h2>Findings · {{.FindingTotal}}</h2>
{{if .CanReview}}<div class="actions"><a class="button" href="/reports/{{.Scan.ID}}#findings" {{if not .PendingOnly}}aria-current="true"{{end}}>All findings</a><a class="button" href="/reports/{{.Scan.ID}}?triage=pending#findings" {{if .PendingOnly}}aria-current="true"{{end}}>Review queue · {{.PendingReviews}}</a></div>{{end}}
{{range .FindingRows}}<article class="finding"><h3>{{.Title}}</h3><p><span class="pill severity-{{.Severity}}">{{.Severity}}</span> <span class="pill">{{.Status}}</span>{{if .Confidence}} <span class="pill">Confidence {{.Confidence}}</span>{{end}}{{if .Review}} <span class="pill">{{reviewLabel .Review}}</span>{{else if .NeedsManualCheck}} <span class="pill manual-check">Needs manual check</span>{{end}} · {{.Tool}}</p>{{with .CVSS}}<p class="muted">{{if .Vector}}CVSS {{.Version}} base score {{printf "%.1f" .Score}} · <code>{{.Vector}}</code>{{else}}Reported score {{printf "%.1f" .Score}} · vector unavailable{{end}}</p>{{else}}{{if .SeverityBasis}}<p class="muted">Assessment rating</p>{{end}}{{end}}<p class="mono muted">{{.URL}}</p><details><summary>Evidence and reproduction</summary>{{with .Evidence}}<h4>Evidence</h4><pre>{{.}}</pre>{{end}}{{with .PoC}}<h4>Reproduction</h4><pre>{{.}}</pre>{{end}}{{if not (or .Evidence .PoC)}}<p class="muted">No details recorded.</p>{{end}}</details>
{{if and $.CanReview .ID}}<details><summary>Manual review</summary>
<form class="stack" method="post" action="/reports/{{$.Scan.ID}}/triage">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="finding_id" value="{{.ID}}">
{{if $.PendingOnly}}<input type="hidden" name="queue" value="pending">{{end}}
<label>Decision <select name="decision" required>
<option value="" disabled {{if not .Review}}selected{{end}}>Choose a decision</option>
<option value="confirmed" {{if eq .Review "confirmed"}}selected{{end}}>Confirmed</option>
<option value="false_positive" {{if eq .Review "false_positive"}}selected{{end}}>False positive</option>
<option value="accepted_risk" {{if eq .Review "accepted_risk"}}selected{{end}}>Accepted risk</option>
<option value="needs_review" {{if eq .Review "needs_review"}}selected{{end}}>Reopen for review</option>
</select></label>
<label>Note <textarea name="note" rows="2" maxlength="2000"></textarea></label>
<div><button>Save review</button></div>
</form>
{{if .History}}<h4>Review history</h4><p class="muted">Showing up to 20 recent entries. Download each report with reviews for its complete history.</p>
<ul>{{range .History}}<li><strong>{{reviewLabel .Decision}}</strong> · <time datetime="{{.ReviewedAt}}">{{.ReviewedAt}}</time> · <a href="/reports/{{.ScanID}}#findings">{{.ScanID}}</a>{{if .Note}}<p>{{.Note}}</p>{{end}}</li>{{end}}</ul>{{end}}
</details>{{end}}</article>{{else}}<p class="empty">{{if or .DetailPage.Previous (and .PendingOnly .PendingReviews)}}No findings on this page.{{else if .PendingOnly}}No findings awaiting manual review.{{else}}No findings recorded. Review the scan coverage before drawing conclusions.{{end}}</p>{{end}}
</section>
{{end}}
{{define "asset-coverage"}}
<section class="panel"><h2>Asset coverage · {{.AssetTotal}}</h2>
{{if not .Result.AssetAttemptTelemetry}}<p class="muted">This result predates per-asset attempt tracking. Attempt counts are unavailable.</p>{{end}}
<p class="muted">Counts are grouped by hostname. An attempt can fail before an HTTP response is saved. A zero in Verify means no verification request was recorded for that host.</p>
<div class="table-wrap"><table class="asset-coverage-table">
<thead><tr><th>Host</th><th>Recorded activity</th><th>HTTP responses</th><th>Crawl / Verify / Tool attempts</th><th>Issues by stage</th><th>Saved GETs / Resumable / Needs input</th></tr></thead>
<tbody>{{range .AssetRows}}<tr>
<td class="mono">{{.Host}}{{if .ExplicitScope}}<small>Explicit scope</small>{{end}}</td><td>{{if and $.Result.AssetAttemptTelemetry (not .Responses) (not .Attempts)}}No request attempt recorded{{else}}{{.State}}{{end}}</td>
<td>{{.Responses}}{{if .Cached}}<small>Cache hits {{.Cached}}</small>{{end}}{{if .AccessErrors}}<small>401/403 {{.AccessErrors}}</small>{{end}}{{if .ServerErrors}}<small>5xx {{.ServerErrors}}</small>{{end}}</td>
<td>{{if $.Result.AssetAttemptTelemetry}}{{index .Attempts "crawl"}} / {{index .Attempts "verify"}} / {{index .Attempts "tool"}}{{else}}—{{end}}</td>
<td>{{range $stage, $count := .IssueCounts}}<small>{{$stage}} {{$count}}</small>{{else}}—{{end}}</td>
<td>{{.SavedGETs}} / {{.ResumableGETs}} / {{.InputGETs}}</td>
</tr>{{else}}<tr><td colspan="6" class="empty">No host-level activity recorded.</td></tr>{{end}}</tbody></table></div>
</section>
<section class="panel"><h2>Recovery</h2>
{{with .Result.ResumeOf}}<p>Resumed from <a href="/reports/{{.}}">{{.}}</a>.</p>{{end}}
{{if .Result.FrontierVersion}}
{{if .FrontierTotal}}<p>{{.FrontierTotal}} saved GET entries · {{.ResumableGETs}} resumable.</p>{{else}}<p>The saved GET queue is empty.</p>{{end}}
{{if .Result.FrontierLimited}}<p class="warning">The saved queue was truncated. Some pending work is missing from the checkpoint.</p>{{end}}
<p class="muted">Entries marked Needs input require operator review. Verification and optional tools have separate stage records.</p>
{{else}}<p class="muted">No versioned GET checkpoint is available for this result.</p>{{end}}
{{if .Result.ToolRuns}}<details><summary>Tool runs</summary><ul>
{{range .Result.ToolRuns}}<li>{{.Name}}{{with .Version}} {{.}}{{end}} · {{.Status}} · {{.Requests}} requests{{with .TemplateSHA256}}<br>Template snapshot <code>{{.}}</code>{{end}}</li>{{end}}
</ul></details>{{end}}
{{if .Result.ToolStages}}<details><summary>Saved tool stages</summary><ul>{{range .Result.ToolStages}}<li>{{.Name}} · {{.Status}}{{if .Reusable}} · reusable artifact{{end}}{{if .ReusedFrom}} · reused from {{.ReusedFrom}}{{end}}{{if .Reason}} · {{.Reason}}{{end}}</li>{{end}}</ul></details>{{end}}
</section>
{{end}}`
