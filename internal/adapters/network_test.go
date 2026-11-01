package adapters

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"anubis/internal/scope"
)

func TestNucleiFallbackTemplateDigest(t *testing.T) {
	digest := sha256.Sum256([]byte(gitHeadTemplate))
	want := hex.EncodeToString(digest[:])
	if got := NucleiFallbackTemplateSHA256(); got != want || len(got) != 64 {
		t.Fatalf("fallback template digest = %q, want SHA-256 %q", got, want)
	}
}

func TestNucleiParseIsNotVerification(t *testing.T) {
	p, _ := scope.New([]string{"https://lab.example"}, nil)
	findings, e := parseNuclei(`{"template-id":"git-head","matched-at":"https://lab.example/.git/HEAD","info":{"name":"Git","severity":"medium"}}`, "test", p)
	if e != nil || len(findings) != 1 || findings[0].Status != "potential" {
		t.Fatal(findings, e)
	}
	if _, e = parseNuclei(`{"matched-at":"https://lab.example/"}`, "test", p); e == nil {
		t.Fatal("missing field accepted")
	}
	findings, e = parseNuclei(`{"template-id":"x","matched-at":"https://outside.example/","info":{}}`, "test", p)
	if e != nil || len(findings) != 0 {
		t.Fatal(findings, e)
	}
}

func TestNucleiArgumentsCanRestrictPinnedTemplateIDs(t *testing.T) {
	args := nucleiArguments("targets.txt", "snapshot", "http://127.0.0.1:1234", 2, 3, []string{"owasp-juice-shop-detect", "git-head"})
	joined := strings.Join(args, " ")
	for _, required := range []string{"-id owasp-juice-shop-detect,git-head", "-pt http", "-ni", "-rl 3", "-timeout 10", "-retries 0"} {
		if !strings.Contains(joined, required) {
			t.Fatalf("Nuclei args missing %q: %s", required, joined)
		}
	}
	if strings.Contains(joined, "-code") || strings.Contains(joined, "-headless") {
		t.Fatalf("restricted HTTP scan enabled unsupported protocols: %s", joined)
	}
}

func TestDalfoxCandidateAndMalformedOutput(t *testing.T) {
	p, _ := scope.New([]string{"https://lab.example"}, nil)
	findings, e := parseDalfox(`{"type":"V","param":"q","poc":"controlled fixture"}`, "test", "https://lab.example/?q=1", p)
	if e != nil || len(findings) != 1 || findings[0].Status != "potential" {
		t.Fatal(findings, e)
	}
	if _, e = parseDalfox("not json", "test", "https://lab.example", p); e == nil {
		t.Fatal("bad output accepted")
	}
}

func TestDalfoxV3MetaAndReproducibleURL(t *testing.T) {
	p, _ := scope.New([]string{"http://lab.example"}, nil)
	data := `{"meta":{"dalfox_version":"3.2.4","findings_count":1}}` + "\n" +
		`{"type":"V","param":"q","payload":"<svg onload=alert(1)>","data":"http://lab.example/search?q=%3Csvg%20onload%3Dalert%281%29%3E","message_str":"DOM verification successful"}`
	findings, err := parseDalfox(data, "v3.2.4", "http://lab.example/search?q=baseline", p)
	if err != nil || len(findings) != 1 {
		t.Fatal(findings, err)
	}
	f := findings[0]
	if f.Status != "potential" || f.Parameter != "q" || !strings.Contains(f.URL, "%3Csvg") || !strings.Contains(f.PoC, "%3Csvg") || !strings.Contains(f.Evidence, "DOM verification successful") {
		t.Fatalf("v3 structured evidence/PoC not preserved: %+v", f)
	}
}

func TestDalfoxToolOutputCannotRedirectPoCOutOfScope(t *testing.T) {
	p, _ := scope.New([]string{"http://lab.example"}, nil)
	data := `{"type":"V","param":"q","payload":"probe","data":"https://outside.example/?q=probe","message_str":"matched"}`
	findings, err := parseDalfox(data, "v3.2.4", "http://lab.example/search?q=x", p)
	if err != nil || len(findings) != 1 {
		t.Fatal(findings, err)
	}
	if strings.Contains(findings[0].URL, "outside.example") || strings.Contains(findings[0].PoC, "outside.example") {
		t.Fatalf("out-of-scope tool output reached report/PoC: %+v", findings[0])
	}
}

func TestDalfoxVersionSpecificBoundedArguments(t *testing.T) {
	contains := func(args []string, want string) bool {
		for _, arg := range args {
			if arg == want {
				return true
			}
		}
		return false
	}
	getOnly := func(args []string) bool {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "--method" {
				return args[i+1] == "GET"
			}
		}
		return false
	}
	v3 := dalfoxArguments("v3.2.4", "http://lab.example/?q=x", "http://127.0.0.1:12345", 1, 2)
	if !getOnly(v3) {
		t.Fatalf("v3 Dalfox must be constrained to the supplied GET URL: %v", v3)
	}
	for _, want := range []string{"--workers", "--rate-limit", "--skip-mining", "--skip-discovery", "--param", "q", "--scan-timeout", "30", "--retries", "0"} {
		if !contains(v3, want) {
			t.Fatalf("v3 args missing %q: %v", want, v3)
		}
	}
	selected := dalfoxArguments("v3.2.4", "http://lab.example/?firstname=x&lastname=y&form=submit", "http://127.0.0.1:12345", 1, 1, "firstname")
	selectedParams := []string{}
	for i := 0; i+1 < len(selected); i++ {
		if selected[i] == "--param" {
			selectedParams = append(selectedParams, selected[i+1])
		}
	}
	if strings.Join(selectedParams, ",") != "firstname" {
		t.Fatalf("fuzzed parameter must be the only Dalfox parameter: %v", selected)
	}
	for _, obsolete := range []string{"--worker", "--skip-headless", "--skip-mining-all", "--skip-bav"} {
		if contains(v3, obsolete) {
			t.Fatalf("v3 args contain obsolete option %q: %v", obsolete, v3)
		}
	}
	v2 := dalfoxArguments("2.13.0", "http://lab.example/?q=x", "http://127.0.0.1:12345", 1, 2)
	if !getOnly(v2) {
		t.Fatalf("v2 Dalfox must be constrained to the supplied GET URL: %v", v2)
	}
	for _, want := range []string{"--worker", "--delay", "500", "--skip-headless", "--skip-mining-all", "--skip-bav"} {
		if !contains(v2, want) {
			t.Fatalf("v2 args missing %q: %v", want, v2)
		}
	}
}

func TestDalfoxV2DoesNotInventV3ParameterFlags(t *testing.T) {
	// Selected-parameter mode has an adapter version guard; generic v2 arguments
	// must never receive the v3-only --param flag.
	if dalfoxSupportsParameterSelector("2.13.0") || !dalfoxSupportsParameterSelector("v3.2.4") {
		t.Fatal("Dalfox parameter-selector compatibility check is wrong")
	}
	args := dalfoxArguments("2.13.0", "http://lab.example/?q=x", "proxy", 1, 1, "q")
	for _, arg := range args {
		if arg == "--param" {
			t.Fatalf("v2 selected parameter must not be silently broadened: %v", args)
		}
	}
}
