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
	}
}

func TestLabelledCorpus(t *testing.T) {
	b, err := RunBenchmark(context.Background())
	if err != nil {
		for _, c := range b.Cases {
			if !c.Passed {
				t.Errorf("%s: expected verified=%d potential=%d; got verified=%d potential=%d", c.Case.ID, c.Case.ExpectedVerified, c.Case.ExpectedPotential, c.Verified, c.Potential)
			}
		}
		t.Fatal(err)
	}
	if b.Passed != 28 {
		t.Fatal("unexpected corpus count", b.Passed)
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
