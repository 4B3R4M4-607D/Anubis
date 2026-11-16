# 🔱 Anubis Engine — Comprehensive Review Report

**Auditor**: AI Security Code Reviewer (Auditor / QA / GC / End-User)  
**Date**: 2026-11-02  
**Scope**: Full codebase, documentation, architecture, testing, and operational readiness  
**Codebase Stats**: ~15,162 LoC (Go source) | ~7,602 LoC (tests) | 50 test files | 2 external deps

---

## Executive Summary

Anubis is a **remarkably well-engineered** local web vulnerability scanner orchestrator written in Go. Its design philosophy — deterministic, supervised, zero-LLM, zero-AI-token — is sound and unusual in the best way. The codebase demonstrates deep security awareness from someone who genuinely understands both offensive security *and* defensive software engineering.

However, being a comprehensive auditor, I found areas ranging from minor code quality issues to a few architectural decisions that deserve rethinking before broader deployment. This review covers **kelebihan** (strengths), **kekurangan** (weaknesses), **cacat logika** (logic flaws), **bug potensial**, **design issues**, and a **prioritized action plan**.

> [!IMPORTANT]
> **Overall Grade: B+ (Strong Beta)**
> The engine is ready for supervised greybox testing but has specific gaps that must be closed before any unattended or production use. The documentation quality alone puts this ahead of many commercial tools.

---

## 1. 🏆 Kelebihan (Strengths)

### 1.1 Security Architecture — Exceptional

| Aspect | Assessment |
|--------|-----------|
| **Scope enforcement** | ✅ Exclusions always win. URL ambiguity (dot segments, encoded slashes) rejected. IP validation includes CGN, documentation, benchmarking ranges. |
| **DNS pinning** | ✅ Resolve-then-dial pattern prevents DNS rebinding/TOCTOU. Private IP blocking configurable. |
| **Verdict discipline** | ✅ Three-tier system (verified/potential/observation) with explicit controls is industry-leading for a local tool. No false "verified XSS" claims. |
| **Credential handling** | ✅ Runtime-only secrets, scrubber pipeline, curl PoC placeholders, never persisted to SQLite/artifacts. |
| **Process isolation** | ✅ No shell execution, `Setpgid: true`, SIGKILL to process group, minimal environment inheritance. |
| **OAST design** | ✅ Three-phase separation (collect/inject/correlate) prevents conflating callback receipt with exploitability. |
| **Budget accounting** | ✅ Reserved verifier tail, `verify=0` detection, per-stage tracking — prevents the classic "crawler ate all budget" problem. |

### 1.2 Code Quality

- **Minimal dependencies**: Only `go-sqlite3` and `golang.org/x/net`. This is *excellent* — tiny attack surface, trivial to audit.
- **Consistent error handling**: Budget exhaustion vs. reserved budget distinction is thoughtfully separated.
- **Race-safe design**: Proper mutex usage around shared state (fetcher, post form schemas, gateway issues).
- **No magic**: Every behavior is explicit. No hidden AI calls, no phone-home, no implicit network activity.

### 1.3 Documentation — Best-in-Class

The documentation is **extraordinarily thorough**. 26+ markdown files covering architecture, operations, readiness, progress, developer handoff, and lab procedures. The [readiness.md](file:///home/aberama/Tools/Anubis/docs/readiness.md) with its go/no-go matrix is the kind of honest self-assessment most commercial tools lack.

### 1.4 Testing Infrastructure

- 69-case labelled benchmark corpus with TP/FP/FN/TN accounting
- Hostile-network behavior tests (429, redirect chains, WAF, TLS, hanging handlers)
- 7 Docker lab applications with reproducible training scripts
- Paired vulnerable/patched test fixtures — the gold standard for scanner testing

### 1.5 Operational Safety

- `--fail-on` pipeline gate
- `--builtin-only` for safe first passes
- `safeRoute()` blocks destructive paths (logout, delete, password change, etc.)
- POST form submission requires explicit operator authorization
- Gateway denies unauthorized tool POST actions

---

## 2. 🔴 Kekurangan & Cacat (Critical/High Issues)

### 2.1 🔴 CRITICAL: `Engine` struct fields lack concurrency protection

**File**: [`scan.go`](file:///home/aberama/Tools/Anubis/internal/scan/scan.go#L57-L87)

The `Engine` struct has many fields that are read/written during `Run()` from the main goroutine AND from concurrent content-discovery goroutines (line 432-437):

```go
go func() {
    child := &Engine{options: e.options, policy: e.policy, http: e.http, secrets: e.secrets, ...}
    child.discoverContentPaths(ctx, ...)
    contentResults <- child.result
}()
```

While the child creates its own `Engine`, it **shares** `e.http` (the fetcher) and `e.secrets`. The fetcher has its own mutex, but `e.secrets` is a shared slice with no synchronization. If `discoverContentPaths` calls `e.Scrub()` which reads `secrets`, and the main goroutine modifies `secrets` (it doesn't currently, but the design is fragile), this would race.

**More critically**: `e.options.Requests` is mutated (lines 343-356) while content discovery goroutines may read `e.options`. The `options` struct is shared by value BUT contains reference types (slices, maps) that can still alias.

**Severity**: 🔴 Critical (potential data race under specific conditions)  
**Fix**: Either deep-copy all shared state for child engines, or use sync primitives.

### 2.2 🔴 CRITICAL: `sqlProbeLimit()` division by zero potential

**File**: [`sqli.go`](file:///home/aberama/Tools/Anubis/internal/scan/sqli.go#L31-L33)

```go
func (e *Engine) sqlProbeLimit() int {
    return max(8, min(e.options.MaxRequests/12, maxSQLParameters))
}
```

When `MaxRequests` is 0 (unlimited), this returns `max(8, min(0, 40))` = `max(8, 0)` = 8. That's fine arithmetically, but **semantically wrong**: an unlimited budget should NOT cap SQL probes at 8. The intent is clearly to scale probes with budget, but unlimited mode gets the minimum.

**Severity**: 🟡 High (functional — reduces detection coverage in default mode)  
**Fix**: Handle `MaxRequests == 0` as unlimited explicitly:
```go
func (e *Engine) sqlProbeLimit() int {
    if e.options.MaxRequests == 0 {
        return maxSQLParameters
    }
    return max(8, min(e.options.MaxRequests/12, maxSQLParameters))
}
```

### 2.3 🔴 HIGH: SQL budget check uses wrong comparison when unlimited

**File**: [`sqli.go`](file:///home/aberama/Tools/Anubis/internal/scan/sqli.go#L139-L148)

```go
e.http.mu.Lock()
used := e.http.requests
e.http.mu.Unlock()
if used >= e.http.maxRequests*3/4 {
```

When `maxRequests` is 0 (unlimited), `0*3/4 = 0`, so this check becomes `used >= 0` which is **always true** after the first request. This means SQL injection probing is silently skipped for most parameters in unlimited mode!

**Severity**: 🔴 Critical (functionally broken in default unlimited mode)  
**Fix**: Guard with `maxRequests > 0`:
```go
if e.http.maxRequests > 0 && used >= e.http.maxRequests*3/4 {
```

### 2.4 🟡 HIGH: WebUI has no CSRF protection for state-reading operations

**File**: [`server.go`](file:///home/aberama/Tools/Anubis/internal/webui/server.go#L17-L70)

The WebUI checks `Origin` and `Sec-Fetch-Site` headers but:
1. `Origin` is only present on cross-origin requests — same-origin requests don't send it
2. The check `origin != "http://"+r.Host` fails for HTTPS or when behind a reverse proxy
3. Old browsers may not send `Sec-Fetch-Site`

While the UI is GET-only/loopback-only and low risk, a local attacker could read scan results via DNS rebinding (the host check uses string comparison, not IP resolution).

**Severity**: 🟡 Medium (mitigated by loopback binding, but not zero-risk)  
**Fix**: Add a random bearer token required on each request, printed at startup.

### 2.5 🟡 HIGH: Redaction regex has a bypass

**File**: [`redact.go`](file:///home/aberama/Tools/Anubis/internal/redact/redact.go#L9)

```go
var secrets = regexp.MustCompile(`(?i)(authorization|password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|cookie)([\"'\s:=]+)([^\s\"'<>;,]+)`)
```

This misses:
- `API_SECRET=value` (no "key" in the name)
- `jwt=eyJhbGciOi...` (JWT tokens without "token" in name)
- `x-api-key: value` (the `x-` prefix is common)
- Multi-line values in JSON (`"secret":\n"value"`)

The URL redactor also misses `auth` as a parameter keyword — `?auth=token123` passes through.

**Severity**: 🟡 High (credential leak in reports/artifacts)  
**Fix**: Expand patterns and add `auth`, `jwt`, `bearer`, `credential` to both text and URL redactors.

---

## 3. 🟡 Medium Issues

### 3.1 `bodySimilarity()` has hash collision potential

**File**: [`sqli.go`](file:///home/aberama/Tools/Anubis/internal/scan/sqli.go#L344-L370)

The shingle-based Jaccard similarity uses 4-byte FNV1a windows stored in `map[uint64]struct{}`. With a 4-byte window, the FNV1a output space maps well, but for large pages (200KB+), the `step` optimization skips bytes, potentially causing false similarity.

**Impact**: Could produce false-positive or false-negative boolean SQLi differentials.  
**Fix**: Low priority but worth monitoring — add a length-ratio pre-check.

### 3.2 `gitConfigSignature()` compiles regex per call

**File**: [`exposure.go`](file:///home/aberama/Tools/Anubis/internal/scan/exposure.go#L104)

```go
if section == "[core]" && regexp.MustCompile(`^repositoryformatversion\s*=\s*[01]$`).MatchString(line) {
```

`regexp.MustCompile` inside a loop is a performance anti-pattern. This function is called for every page's control comparison.

**Fix**: Hoist to a package-level compiled regex.

### 3.3 Gateway CONNECT only serves one request per TLS connection

**File**: [`gateway.go`](file:///home/aberama/Tools/Anubis/internal/scan/gateway.go#L413)

```go
// Each connection serves one request, simplifying bounded lifetime/cancellation.
```

This is documented but means HTTPS tool traffic pays TLS handshake cost per request. For Nuclei with 14,000+ templates, this multiplied cost is significant.

**Fix**: Support HTTP/1.1 keep-alive on the decrypted connection with a bounded request count.

### 3.4 No context-scoped logging infrastructure

The engine uses `Progress func(string)` callbacks and `issue()` for diagnostics, but there's no structured logging. When debugging scan behavior, operators have only the final `result.json` and markdown files.

**Fix**: Add `slog`-based structured logging with a `--verbose` flag.

### 3.5 `controlURL()` slug generation is weak

**File**: [`exposure.go`](file:///home/aberama/Tools/Anubis/internal/scan/exposure.go#L330-L350)

The control URL includes the scan ID, which is good for uniqueness, but the slug transformation `strings.NewReplacer("/", "-", ".", "", "..", "")` processes `".."` after `"."` has already been replaced (they're applied in order by `Replacer`). This is harmless but sloppy.

### 3.6 `connectionWriter` accumulates body in memory

**File**: [`gateway.go`](file:///home/aberama/Tools/Anubis/internal/scan/gateway.go#L425-L451)

The `connectionWriter` buffers the entire response body in a `strings.Builder` before flushing. For large responses (up to 2MB), this doubles memory usage.

---

## 4. 🟢 Low/Info Issues

### 4.1 No graceful shutdown for scan goroutines

`Engine.Run()` uses `sync.WaitGroup` for batch parallelism, but content-discovery goroutines (line 432) have no explicit shutdown path — they rely on context cancellation.

### 4.2 Report markdown doesn't escape all content

**File**: [`report.go`](file:///home/aberama/Tools/Anubis/internal/report/report.go#L204-L207)

The `escape()` function handles `<`, `>`, `[`, `]`, `` ` ``, `#`, but not `|` (table cell break) or `---` (horizontal rule).

### 4.3 `request.go` is too large

At 1,592 lines, [`request.go`](file:///home/aberama/Tools/Anubis/internal/scan/request.go) contains HTML parsing, parameter fuzzing, content discovery, path traversal, JSON probing, form discovery, XSS detection, and more. This should be split into focused files.

### 4.4 Magic numbers throughout

`65536` (body limit), `16<<20` (JS budget), `256` (value length cap), `4096` (evidence truncation) — these should be named constants.

### 4.5 No request timeout differentiation

All requests use the same 20-second client timeout regardless of purpose (crawl, verify, tool proxy). A verification request to a known-responsive server could use a shorter timeout.

---

## 5. 🏗️ Design Assessment

### 5.1 What's Excellent

```mermaid
flowchart LR
    A["Scope Policy"] --> B["Guarded Fetcher"]
    B --> C["DNS Pin + IP Check"]
    C --> D["Rate Limiter"]
    D --> E["Budget Accounting"]
    E --> F["Request Execution"]
    F --> G["Credential Scrub"]
    G --> H["Persistence"]
    
    style A fill:#2d5016
    style B fill:#2d5016
    style C fill:#2d5016
    style D fill:#2d5016
    style E fill:#2d5016
    style F fill:#2d5016
    style G fill:#2d5016
    style H fill:#2d5016
```

The entire request pipeline is a **single chokepoint** — no path bypasses scope, rate, or budget checks. This is exactly right.

### 5.2 What Needs Rethinking

```mermaid
flowchart TD
    A["Engine.Run - 350+ lines"] --> B["Crawl loop"]
    A --> C["Metadata discovery"]
    A --> D["Content discovery goroutines"]
    A --> E["Workflow execution"]
    A --> F["Request file execution"]
    A --> G["Source map analysis"]
    
    style A fill:#8B0000
    style B fill:#8B4513
    style C fill:#8B4513
    style D fill:#8B4513
    style E fill:#8B4513
    style F fill:#8B4513
    style G fill:#8B4513
```

`Engine.Run()` is a 350-line monolith that owns too many concerns. Each phase should be a separate method or module with clear input/output contracts.

### 5.3 Missing Abstractions

| Need | Current State | Recommendation |
|------|---------------|----------------|
| Plugin system for detectors | Hardcoded in `request.go` and `exposure.go` | Define a `Detector` interface |
| Scan lifecycle events | Ad-hoc `Progress` callback | Event emitter pattern |
| Result aggregation | Direct field access on `model.Result` | Builder pattern with validation |
| Configuration management | Flat `Options` struct with 30+ fields | Nested config sections |

---

## 6. 📋 Prioritized Action Plan

### Phase 1: Critical Fixes (Do Now)

| # | Task | File(s) | Effort |
|---|------|---------|--------|
| 1 | Fix SQL probe limit returning 8 when unlimited | `sqli.go` | 5 min |
| 2 | Fix SQL budget check always-true when unlimited | `sqli.go` | 5 min |
| 3 | Deep-copy shared state for content-discovery child engines | `scan.go` | 30 min |
| 4 | Add `auth`, `jwt`, `bearer` to redaction patterns | `redact.go` | 15 min |

### Phase 2: High Priority (This Sprint)

| # | Task | Effort |
|---|------|--------|
| 5 | Hoist compiled regex in `gitConfigSignature()` | 5 min |
| 6 | Add structured logging (`slog`) | 2-3 hours |
| 7 | Split `request.go` into focused files | 2-3 hours |
| 8 | Add WebUI anti-CSRF token | 1 hour |
| 9 | Extract named constants for magic numbers | 1 hour |

### Phase 3: Architecture Improvements (Next Milestone)

| # | Task | Effort |
|---|------|--------|
| 10 | Refactor `Engine.Run()` into composable phases | 1-2 days |
| 11 | Define `Detector` interface for pluggable checks | 1 day |
| 12 | Support HTTP/1.1 keep-alive in gateway CONNECT | 4-6 hours |
| 13 | Add `--verbose` structured log output | 2-3 hours |
| 14 | Implement per-purpose request timeouts | 2 hours |

### Phase 4: Feature Additions (Roadmap)

| # | Feature | Priority |
|---|---------|----------|
| 15 | **Browser-based XSS verification** (Chromium CDP) | High — the biggest detection gap |
| 16 | **Time-based blind SQLi** detection | Medium |
| 17 | **Public OAST provider** end-to-end validation | Medium |
| 18 | **Technology fingerprinting** for Nuclei template selection | Medium |
| 19 | **Multi-platform builds** (macOS, Windows) | Medium |
| 20 | **Signed releases** with cosign/sigstore | Low-Medium |
| 21 | **CI/CD pipeline** with automated regression | Medium |
| 22 | **HTML report** generation (beyond markdown) | Low |
| 23 | **Session management** (auto-refresh expired tokens) | Low |
| 24 | **GraphQL** endpoint discovery and probing | Low |
| 25 | **WebSocket** security testing | Low |

---

## 7. 🧪 Test Coverage Assessment

### Current State
- **50 test files**, ~7,602 lines — roughly **50% test-to-code ratio** ✅
- Race testing (`-race`) ✅
- Labelled corpus with TP/FP/FN/TN ✅
- Hostile network simulation ✅

### Gaps

| Gap | Risk | Priority |
|-----|------|----------|
| No fuzz testing (`testing/F`) for parsers (HTML, JSON, URL) | Parser bugs from malformed input | High |
| No integration test for full scan lifecycle | Regressions in orchestration | Medium |
| No benchmark tests (`testing/B`) for performance regression | Performance degradation | Low |
| Missing test for redaction bypass scenarios | Credential leaks | High |
| No test for concurrent scan operations | Data races | Medium |

**Recommended**: Add Go 1.18+ fuzz targets for:
- `scope.Parse()`
- `discoverHTML()`
- `replaceJSONField()`
- `sourceMapSignature()`
- `redact.Text()` and `redact.URL()`

---

## 8. 📊 End-User Experience Assessment

### As a Pentester

| Aspect | Grade | Notes |
|--------|-------|-------|
| Installation | A | `make build` + single binary. Beautiful. |
| First scan | A | `lab serve` + documented scan command. Instant feedback. |
| Understanding results | A- | Three markdown files + localhost reader. Could use severity color coding. |
| Debugging scan behavior | C+ | No verbose mode, no request trace. Hard to understand why something wasn't scanned. |
| Custom checks | D | No plugin system. Must modify Go source. |
| Reporting to clients | C | Markdown only. Need PDF/HTML with branding. |

### As a Developer Extending the Engine

| Aspect | Grade | Notes |
|--------|-------|-------|
| Code navigation | B | Good package structure, but `request.go` and `scan.go` are too large |
| Adding a new detector | C | Must understand the monolithic `Run()` loop and hardcoded detector calls |
| Adding a new tool adapter | B+ | Clear adapter pattern in `internal/adapters` |
| Understanding data flow | B | Architecture docs are excellent but code-level flow is implicit |

---

## 9. 🔬 Comparative Position

```mermaid
flowchart LR
    subgraph "Scanner Landscape"
        A["Anubis"]
        B["Nikto"]
        C["Wapiti"]
        D["Burp Suite"]
        E["OWASP ZAP"]
    end
    
    A -->|"Better: Safety, Verdicts"| B
    A -->|"Better: Budget Control"| C  
    D -->|"Better: Browser, Scope"| A
    E -->|"Better: Active Scan, Plugins"| A
    A -->|"Better: Determinism, Audit"| E
```

| Capability | Anubis | Nikto | Wapiti | Burp | ZAP |
|-----------|--------|-------|--------|------|-----|
| Verdict discipline | ⭐⭐⭐ | ⭐ | ⭐⭐ | ⭐⭐⭐ | ⭐⭐ |
| Browser execution | ❌ | ❌ | ❌ | ✅ | ✅ |
| Budget control | ⭐⭐⭐ | ❌ | ⭐ | ⭐⭐ | ⭐ |
| Credential safety | ⭐⭐⭐ | ⭐ | ⭐ | ⭐⭐ | ⭐⭐ |
| Local/offline | ✅ | ✅ | ✅ | ❌ | ✅ |
| Extensibility | ⭐ | ⭐ | ⭐⭐ | ⭐⭐⭐ | ⭐⭐⭐ |

---

## 10. Final Verdict

> [!TIP]
> **Anubis is one of the most security-conscious scanner implementations I've reviewed.** The philosophical commitment to never claiming more than the evidence supports (no "verified XSS" without a browser, no "confirmed SSRF" from a callback alone) is rare and valuable. The documentation is production-grade even though the tool self-classifies as beta.

> [!WARNING]
> **The two critical bugs in `sqli.go` (§2.2 and §2.3) silently disable SQL injection detection in the default unlimited-budget mode.** This is the highest-priority fix — it means most users running without `--max-requests` get reduced SQLi coverage without any warning.

### Summary Scores

| Category | Score |
|----------|-------|
| Security Architecture | 9/10 |
| Code Quality | 7.5/10 |
| Documentation | 9.5/10 |
| Test Coverage | 7/10 |
| Detection Capability | 6/10 |
| Operational Readiness | 7/10 |
| End-User Experience | 6.5/10 |
| **Overall** | **7.5/10** |

The gap between architecture quality (9/10) and detection capability (6/10) reflects the honest state of the project: the *engine* is mature and safe, but the *detector set* is intentionally narrow. The path forward is clear: fix the critical bugs, add browser execution for XSS verification, and build a plugin system for community-contributed detectors.

**Kamu sudah bangun fondasi yang sangat solid, bro. Engine ini punya arsitektur keamanan yang lebih baik dari banyak tool komersial. Fokuskan perbaikan di 4 critical fix dulu, lalu browser execution sebagai fitur breakthrough berikutnya.** 🔱
