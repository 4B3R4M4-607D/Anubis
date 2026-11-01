package scan

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestRuntimeSecretsAreScrubbed(t *testing.T) {
	const token = "wpscan-api-token-canary-12345"
	e, err := New(Options{Include: []string{"https://lab.example"}, Threads: 1, Rate: 1, MaxPages: 1, MaxRequests: 10, RuntimeSecrets: []string{token}})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.Scrub("token=" + token); strings.Contains(got, token) || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("runtime token was not scrubbed: %q", got)
	}
}

func TestMaskSecret(t *testing.T) {
	masked := maskSecret("AKIAIOSFODNN7EXAMPLE")
	if !strings.HasPrefix(masked, "AKIA") || strings.Contains(masked, "IOSFODNN7EXAMPLE") {
		t.Fatalf("mask leaked too much: %s", masked)
	}
	if !strings.Contains(masked, "20 chars") {
		t.Fatalf("mask lost length metadata: %s", masked)
	}
	if short := maskSecret("AKIA"); strings.Contains(short, "AKIA") {
		t.Fatalf("short value leaked: %s", short)
	}
}

// A detected credential must reach evidence only in masked form, and the finding
// title must survive the generic credential scrubber unchanged.
func TestSecretObservationIsMaskedAndScrubSafe(t *testing.T) {
	const canary = "AKIAIOSFODNN7EXAMPLE"
	transport := roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/app.js" {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/javascript"}}, Body: io.NopCloser(strings.NewReader("const k='" + canary + "';\n")), Request: r}, nil
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(`<html><body><script src="/app.js"></script></body></html>`)), Request: r}, nil
	})
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 5, MaxDepth: 1, MaxRequests: 40, Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	found := false
	for _, f := range r.Findings {
		if !strings.HasPrefix(f.Title, "Hardcoded JavaScript credential") {
			continue
		}
		found = true
		if f.Status != "observation" {
			t.Fatalf("credential surfaced as %s; presence alone is not verified impact", f.Status)
		}
		for _, text := range []string{f.Evidence, f.Title, f.PoC, f.URL} {
			if strings.Contains(text, canary) {
				t.Fatalf("raw credential leaked into result text: %q", text)
			}
		}
		if strings.Contains(f.Title, "[REDACTED]") {
			t.Fatalf("title was mangled by the generic scrubber: %q", f.Title)
		}
		if !strings.Contains(f.Evidence, "AKIA********") {
			t.Fatalf("evidence lacks the masked prefix: %q", f.Evidence)
		}
	}
	if !found {
		t.Fatalf("no credential observation recorded: %+v", r.Findings)
	}
}

// Test prefixes and short decoys must not produce observations.
func TestSecretDecoysAreIgnored(t *testing.T) {
	transport := roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/app.js" {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/javascript"}}, Body: io.NopCloser(strings.NewReader("const c={stripe:'sk_test_51H8x',aws:'AKIA-short',note:'AKIA placeholders'};\n")), Request: r}, nil
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(`<html><body><script src="/app.js"></script></body></html>`)), Request: r}, nil
	})
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 5, MaxDepth: 1, MaxRequests: 40, Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range e.Run(context.Background()).Findings {
		if strings.HasPrefix(f.Title, "Hardcoded JavaScript credential") {
			t.Fatalf("decoy produced an observation: %s (%s)", f.Title, f.Evidence)
		}
	}
}
