package lab

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"

	"anubis/internal/scan"
)

func TestVulnerableAndPatched(t *testing.T) {
	for _, patched := range []bool{false, true} {
		r, err := Run(context.Background(), patched)
		if err != nil {
			t.Fatal(err)
		}
		verified, potential := 0, 0
		for _, f := range r.Findings {
			if f.Status == "verified" {
				verified++
			}
			if f.Status == "potential" {
				potential++
			}
			if strings.Contains(f.URL, "/patched") && f.Status != "observation" {
				t.Fatal("escaped endpoint false positive", f)
			}
		}
		if !patched && (verified != 2 || potential != 1) {
			t.Fatalf("vulnerable: verified=%d potential=%d: %+v", verified, potential, r)
		}
		if patched && (verified != 0 || potential != 0) {
			t.Fatalf("patched false positives: %+v", r.Findings)
		}
		if r.Requests == 0 {
			t.Fatal("no requests exercised")
		}
		attempts := r.AssetAttempts["lab.example"]
		if !r.AssetAttemptTelemetry || attempts["crawl"] == 0 || attempts["verify"] == 0 {
			t.Fatalf("missing per-host request telemetry: %+v", r.AssetAttempts)
		}
		if total := attempts["crawl"] + attempts["verify"]; total != r.Requests {
			t.Fatalf("per-host attempts %d, total requests %d", total, r.Requests)
		}
	}
}

func TestLabelledCorpus(t *testing.T) {
	b, err := RunBenchmark(context.Background())
	if err != nil {
		for _, c := range b.Cases {
			if !c.Passed {
				t.Errorf("%s: expected verified=%d potential=%d, got %d/%d: %s", c.Case.ID, c.Case.ExpectedVerified, c.Case.ExpectedPotential, c.Verified, c.Potential, strings.Join(c.Failures, "; "))
			}
		}
		t.Fatal(err)
	}
	if b.Passed != len(Cases()) || b.Failed != 0 {
		t.Fatalf("corpus count %d/%d, want %d", b.Passed, b.Passed+b.Failed, len(Cases()))
	}
	// A labelled corpus with no negative controls would prove nothing.
	if b.Verified.TN == 0 || b.Reflection.TN == 0 || b.Coverage.TN == 0 {
		t.Fatalf("corpus lacks patched controls: %+v", b)
	}
	if len(b.CorpusSHA256) != 64 || b.TemplateSnapshot != "not_used" {
		t.Fatalf("invalid benchmark provenance: %q, %q", b.CorpusSHA256, b.TemplateSnapshot)
	}
	for name, want := range map[string]Matrix{
		"git-head": {TP: 4, TN: 6}, "dotenv": {TP: 2, TN: 4}, "api-json-echo": {TP: 1, TN: 1},
		"sqli-error": {TP: 3, TN: 4}, "sqli-boolean": {TP: 1, TN: 2},
		"access": {TP: 1, TN: 2}, "availability": {TP: 1, TN: 1},
	} {
		if got := b.Detectors[name].Matrix; got != want {
			t.Errorf("%s matrix %+v, want %+v", name, got, want)
		}
	}
	n := 0
	for _, d := range b.Detectors {
		m := d.Matrix
		n += m.TP + m.FP + m.FN + m.TN
	}
	if n != b.Passed+b.Failed {
		t.Errorf("detector matrices score %d cases, corpus ran %d", n, b.Passed+b.Failed)
	}
	if b.APIReflection != (Matrix{TP: 1, TN: 1}) {
		t.Fatalf("API echo observations lack a positive/negative pair: %+v", b.APIReflection)
	}
}

func TestOOSNeverFetched(t *testing.T) {
	var mu sync.Mutex
	visited := []string{}
	h := Handler(false)
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		visited = append(visited, r.URL.String())
		mu.Unlock()
		h.ServeHTTP(w, r)
	})
	e, err := scan.New(scan.Options{Include: []string{"http://lab.example"}, Exclude: []string{"http://lab.example/excluded"}, Threads: 4, Rate: 1000, MaxPages: 20, MaxDepth: 3, MaxRequests: 100, Transport: InMemoryTransport{wrapped}})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	for _, u := range visited {
		if strings.Contains(u, "/excluded") || strings.Contains(u, "oos.example.invalid") || strings.Contains(u, ".example.invalid/anubis") {
			t.Fatal("scope escape", u)
		}
	}
	found := false
	for _, issue := range r.Issues {
		if issue.Stage == "scope" {
			found = true
		}
	}
	if !found {
		t.Fatal("OOS skip not recorded")
	}
}
