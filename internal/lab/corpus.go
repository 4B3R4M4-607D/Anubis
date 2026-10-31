package lab

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"
	"sync"
	"time"

	"anubis/internal/model"
	"anubis/internal/scan"
)

type Case struct {
	ID                string `json:"id"`
	Category          string `json:"category"`
	Description       string `json:"description"`
	ExpectedVerified  int    `json:"expected_verified"`
	ExpectedPotential int    `json:"expected_potential"`
	Variant           string `json:"-"`
}

// Each case creates a fresh application and counters: no state crosses cases.
func Cases() []Case {
	return []Case{
		{"git-symbolic-head", "git-exposure", "Symbolic HEAD is repeatedly public", 1, 0, "symbolic"},
		{"git-detached-head", "git-exposure", "Detached SHA-1 HEAD is repeatedly public", 1, 0, "detached"},
		{"git-sha256-head", "git-exposure", "Detached SHA-256 HEAD is repeatedly public", 1, 0, "sha256"},
		{"git-crlf-head", "git-exposure", "Valid symbolic HEAD uses CRLF", 1, 0, "crlf"},
		{"git-patched-404", "git-exposure", "Git metadata is unavailable", 0, 0, "patched"},
		{"git-forbidden", "git-exposure", "HEAD body exists behind HTTP 403", 0, 0, "forbidden"},
		{"git-soft404", "git-exposure", "Every unknown path returns identical Git-looking bytes", 0, 0, "soft404"},
		{"git-html-decoy", "git-exposure", "HTML page quotes a Git reference", 0, 0, "html-decoy"},
		{"git-invalid-reference", "git-exposure", "Git-looking but invalid reference", 0, 0, "invalid"},
		{"git-flaky", "git-exposure", "Initial exposure disappears on confirmation", 0, 0, "flaky"},
		{"redirect-302", "redirect", "External parameter controls HTTP 302 Location", 1, 0, "302"},
		{"redirect-307", "redirect", "External parameter controls HTTP 307 Location", 1, 0, "307"},
		{"redirect-308", "redirect", "External parameter controls HTTP 308 Location", 1, 0, "308"},
		{"redirect-allowlist", "redirect", "Only local relative destinations accepted", 0, 0, "allowlist"},
		{"redirect-relative-only", "redirect", "External input converted to local path", 0, 0, "relative"},
		{"redirect-body-only", "redirect", "URL appears in body but is not a redirect", 0, 0, "body"},
		{"redirect-status200", "redirect", "Location on HTTP 200 is not an HTTP redirect", 0, 0, "status200"},
		{"redirect-constant", "redirect", "Constant external Location is not controlled by input", 0, 0, "constant"},
		{"redirect-flaky", "redirect", "Only the first verification redirects externally", 0, 0, "flaky"},
		{"reflection-html", "html-reflection", "Unescaped HTML input, execution unverified", 0, 1, "raw"},
		{"reflection-escaped", "html-reflection", "HTML entities encode the input", 0, 0, "escaped"},
		{"reflection-text", "html-reflection", "Raw input in text/plain is not executable HTML", 0, 0, "text"},
		{"reflection-json", "html-reflection", "Raw input in JSON is not executable HTML", 0, 0, "json"},
		{"reflection-csp", "html-reflection", "CSP does not prove a reflection is exploitable", 0, 1, "csp"},
		{"reflection-dynamic", "html-reflection", "Nonce changes per response, marker still reflected", 0, 1, "dynamic"},
		{"reflection-attribute", "html-reflection", "Attribute reflection remains a candidate, not verified XSS", 0, 1, "attribute"},
		{"reflection-comment", "html-reflection", "Comment reflection is not enough to verify XSS", 0, 1, "comment"},
		{"reflection-forbidden", "html-reflection", "Reflection occurs only on a forbidden error response", 0, 0, "forbidden"},
	}
}

func (c Case) Handler() http.Handler {
	var mu sync.Mutex
	hits := map[string]int{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Anubis-Lab", "synthetic")
		mu.Lock()
		hits[r.URL.Path]++
		hit := hits[r.URL.Path]
		mu.Unlock()
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			switch c.Category {
			case "redirect":
				fmt.Fprint(w, `<a href="/redirect?next=/">link</a>`)
			case "html-reflection":
				fmt.Fprint(w, `<a href="/search?q=hello">link</a>`)
			default:
				fmt.Fprint(w, "<p>Git fixture</p>")
			}
			return
		}
		if c.Category == "git-exposure" {
			body := "ref: refs/heads/main\n"
			if c.Variant == "soft404" {
				fmt.Fprint(w, body)
				return
			}
			if r.URL.Path != "/.git/HEAD" {
				http.NotFound(w, r)
				return
			}
			switch c.Variant {
			case "patched":
				http.NotFound(w, r)
				return
			case "forbidden":
				w.WriteHeader(403)
			case "detached":
				body = strings.Repeat("a", 40) + "\n"
			case "sha256":
				body = strings.Repeat("b", 64) + "\n"
			case "crlf":
				body = "ref: refs/heads/main\r\n"
			case "html-decoy":
				body = "<html><p>ref: refs/heads/main</p></html>"
			case "invalid":
				body = "ref: no-such-type/HEAD\n"
			case "flaky":
				if hit > 1 {
					http.NotFound(w, r)
					return
				}
			}
			fmt.Fprint(w, body)
			return
		}
		if c.Category == "redirect" && r.URL.Path == "/redirect" {
			next := r.URL.Query().Get("next")
			status := 302
			switch c.Variant {
			case "307":
				status = 307
			case "308":
				status = 308
			case "allowlist":
				if strings.Contains(next, ":") {
					http.Error(w, "blocked", 400)
					return
				}
			case "relative":
				if strings.Contains(next, ":") {
					next = "/local"
				}
			case "body":
				w.Header().Set("Content-Type", "text/plain")
				fmt.Fprint(w, next)
				return
			case "status200":
				status = 200
			case "constant":
				next = "https://fixed.example.invalid/"
			case "flaky":
				if hit > 3 {
					next = "/local"
				}
			}
			w.Header().Set("Location", next)
			w.WriteHeader(status)
			return
		}
		if c.Category == "html-reflection" && r.URL.Path == "/search" {
			q := r.URL.Query().Get("q")
			switch c.Variant {
			case "escaped":
				q = html.EscapeString(q)
			case "text":
				w.Header().Set("Content-Type", "text/plain")
			case "json":
				w.Header().Set("Content-Type", "application/json")
				q = strings.ReplaceAll(q, "\"", "\\\"")
			case "csp":
				w.Header().Set("Content-Security-Policy", "default-src 'none'")
			case "dynamic":
				q = fmt.Sprintf("%d %s", hit, q)
			case "attribute":
				q = `<input value="` + q + `">`
			case "comment":
				q = "<!-- " + q + " -->"
			case "forbidden":
				w.WriteHeader(403)
			}
			fmt.Fprint(w, q)
			return
		}
		http.NotFound(w, r)
	})
}

type CaseResult struct {
	Case                Case `json:"case"`
	Verified, Potential int
	Passed              bool         `json:"passed"`
	Result              model.Result `json:"result"`
}
type Matrix struct{ TP, FP, FN, TN int }
type Benchmark struct {
	Started              time.Time     `json:"started"`
	Duration             time.Duration `json:"duration_ns"`
	Passed, Failed       int
	Verified, Reflection Matrix
	Cases                []CaseResult `json:"cases"`
}

func RunBenchmark(ctx context.Context) (Benchmark, error) {
	b := Benchmark{Started: time.Now().UTC(), Cases: []CaseResult{}}
	for _, c := range Cases() {
		if ctx.Err() != nil {
			return b, ctx.Err()
		}
		r, err := RunCase(ctx, c)
		if err != nil {
			return b, err
		}
		cr := CaseResult{Case: c, Result: r}
		for _, f := range r.Findings {
			if f.Status == "verified" {
				cr.Verified++
			}
			if f.Status == "potential" {
				cr.Potential++
			}
		}
		expectedStatus := "completed"
		if c.ID == "reflection-forbidden" {
			expectedStatus = "partial"
		}
		cr.Passed = cr.Verified == c.ExpectedVerified && cr.Potential == c.ExpectedPotential && r.Status == expectedStatus && len(r.Endpoints) > 0
		if cr.Passed {
			b.Passed++
		} else {
			b.Failed++
		}
		if c.Category != "html-reflection" {
			record(&b.Verified, c.ExpectedVerified > 0, cr.Verified > 0)
		} else {
			record(&b.Reflection, c.ExpectedPotential > 0, cr.Potential > 0)
		}
		b.Cases = append(b.Cases, cr)
	}
	b.Duration = time.Since(b.Started)
	if b.Failed > 0 {
		return b, fmt.Errorf("%d/%d regression cases failed", b.Failed, len(b.Cases))
	}
	return b, nil
}

func record(m *Matrix, expected, actual bool) {
	switch {
	case expected && actual:
		m.TP++
	case !expected && actual:
		m.FP++
	case expected && !actual:
		m.FN++
	default:
		m.TN++
	}
}
func RunCase(ctx context.Context, c Case) (model.Result, error) {
	e, err := scan.New(scan.Options{Include: []string{"http://lab.example"}, Threads: 2, Rate: 1000, MaxPages: 15, MaxDepth: 2, MaxRequests: 100, Transport: InMemoryTransport{c.Handler()}})
	if err != nil {
		return model.Result{}, err
	}
	return e.Run(ctx), nil
}
func EncodeBenchmark(b Benchmark) ([]byte, error) { return json.MarshalIndent(b, "", "  ") }
