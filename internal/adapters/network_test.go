package adapters

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"anubis/internal/scope"
)

func TestCancelledKatanaRetainsCompleteScopedRecords(t *testing.T) {
	policy, _ := scope.New([]string{"https://lab.example"}, nil)
	stdout := "{\"request\":{\"endpoint\":\"https://lab.example/a\"}}\n" +
		"{\"request\":{\"endpoint\":\"https://outside.example/\"}}\n" +
		"{\"request\":{\"endpoint\":\"https://lab.example/a\"}}\n" +
		"{\"request\":{\"endpoint\":\"https://lab.example/incomplete"
	urls, err := parseKatanaOutput(stdout, context.Canceled, policy)
	if !errors.Is(err, context.Canceled) || len(urls) != 1 || urls[0] != "https://lab.example/a" {
		t.Fatalf("partial discovery lost or escaped scope: %v %v", urls, err)
	}
	// Completed tools may emit a valid final record without a newline.
	urls, err = parseKatanaOutput(`{"request":{"endpoint":"https://lab.example/final"}}`, nil, policy)
	if err != nil || len(urls) != 1 {
		t.Fatalf("completed final record lost: %v %v", urls, err)
	}
	_, err = parseKatanaOutput("invalid json\n", context.Canceled, policy)
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "OUTPUT_SCHEMA_MISMATCH") {
		t.Fatalf("diagnostics lost: %v", err)
	}
}

func TestInterruptedSubfinderDoesNotInventTrailingHost(t *testing.T) {
	policy, _ := scope.New([]string{"*.example.com"}, nil)
	urls := parseSubfinderOutput(completeOutputLines("a.example.com\noutside.invalid\nb.example.com"), "example.com", policy)
	if len(urls) != 2 || strings.Contains(strings.Join(urls, ","), "b.example.com") {
		t.Fatalf("incomplete host accepted: %v", urls)
	}
	if completeOutputLines("unfinished") != "" {
		t.Fatal("partial first line retained")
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

func TestKatanaReceivesExplicitIncludeAndExcludeScope(t *testing.T) {
	policy, err := scope.New([]string{"*.example.test"}, []string{"https://private.example.test/admin"})
	if err != nil {
		t.Fatal(err)
	}
	args := katanaScopeArgs(policy)
	if len(args) == 0 || args[0] != "-ns" {
		t.Fatalf("Katana default registered-domain scope was not replaced by explicit policy scope: %v", args)
	}
	var include, exclude *regexp.Regexp
	for i := 0; i < len(args); i++ {
		if args[i] == "-cs" && i+1 < len(args) {
			include, err = regexp.Compile(args[i+1])
		}
		if args[i] == "-cos" && i+1 < len(args) {
			exclude, err = regexp.Compile(args[i+1])
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if include == nil || exclude == nil {
		t.Fatalf("missing Katana include/exclude regexes: %v", args)
	}
	for _, raw := range []string{"https://example.test/", "http://portal.example.test/path", "https://foo.bar.example.test:8443/"} {
		if !include.MatchString(raw) {
			t.Errorf("in-scope URL did not match Katana scope: %s pattern=%s", raw, include)
		}
	}
	for _, raw := range []string{"https://youtube.com/", "https://notexample.test/", "https://example.test.evil.test/"} {
		if include.MatchString(raw) {
			t.Errorf("external URL matched Katana scope: %s pattern=%s", raw, include)
		}
	}
	if !exclude.MatchString("https://private.example.test/admin/users") || exclude.MatchString("https://private.example.test/admin-tools") {
		t.Fatalf("Katana exclude regex does not respect path boundary: %s", exclude)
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

func TestNucleiDefaultUsesWholeManagedSnapshot(t *testing.T) {
	args := nucleiArguments("targets.txt", "snapshot", "http://127.0.0.1:1234", 2, 3, nil)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-t snapshot") || strings.Contains(joined, "-id") {
		t.Fatalf("default Nuclei args should select the managed corpus without an ID filter: %s", joined)
	}
}

func TestNucleiRefusesSingleTemplateFallbackWithoutSnapshot(t *testing.T) {
	_, err := (NetworkOptions{}).Nuclei(context.Background(), []string{"https://lab.example/"}, nil)
	if err == nil || !strings.Contains(err.Error(), "managed Nuclei template snapshot unavailable") {
		t.Fatalf("missing template snapshot was not reported clearly: %v", err)
	}
}

func TestKatanaUsesOperatorDepthAndNoImplicitDurationOrEndpointCap(t *testing.T) {
	args := katanaArguments("https://lab.example/", "http://127.0.0.1:1234", 25, 25, 0)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-d "+strconv.Itoa(int(^uint(0)>>1))) {
		t.Fatalf("unbounded default depth was not passed to Katana: %s", joined)
	}
	if strings.Contains(joined, "-ct") {
		t.Fatalf("Katana got an implicit crawl-duration cap: %s", joined)
	}
	args = katanaArguments("https://lab.example/", "http://127.0.0.1:1234", 4, 5, 7)
	if !strings.Contains(strings.Join(args, " "), "-d 7") {
		t.Fatalf("operator depth was not passed to Katana: %v", args)
	}
}

func TestSubfinderParserDoesNotCapDiscoveredHosts(t *testing.T) {
	policy, err := scope.New([]string{"*.example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	for i := 0; i < 501; i++ {
		fmt.Fprintf(&output, "host-%d.example.com\n", i)
	}
	output.WriteString("host-0.example.com\n")
	urls := parseSubfinderOutput(output.String(), "example.com", policy)
	if len(urls) != 1002 {
		t.Fatalf("discovered URL seeds = %d, want 1002 (501 unique hosts x 2 schemes)", len(urls))
	}
}

func TestWPScanArgumentsUseRequestedLowHangingProfileAndDefaultDetection(t *testing.T) {
	args := wpScanArguments("https://wp.example/blog/", "http://127.0.0.1:3456", "/tmp/out.json", 2)
	joined := strings.Join(args, " ")
	for _, required := range []string{"--enumerate vp,dbe,u,vt", "--wp-content-dir wp-content", "--max-threads 1", "--throttle 500", "--proxy-target-only", "--no-update", "--format json"} {
		if !strings.Contains(joined, required) {
			t.Fatalf("WPScan args missing %q: %s", required, joined)
		}
	}
	for _, prohibited := range []string{"--passwords", "--username", "--random-user-agent", "--detection-mode", "--plugins-detection", "--plugins-version-detection"} {
		if strings.Contains(joined, prohibited) {
			t.Fatalf("WPScan args include unapproved action %q: %s", prohibited, joined)
		}
	}
}

func TestWPScanParserEmitsBoundedPotentialAndHonorsScope(t *testing.T) {
	p, err := scope.New([]string{"https://wp.example/blog"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	data := `{"version":{"number":"6.7.1","vulnerabilities":[{"title":"WordPress core issue","fixed_in":"6.7.2","references":{"cve":["CVE-2026-1234"]},"cvss":{"score":"8.1"}}]},"plugins":{"example-plugin":{"name":"Example Plugin","version":{"number":"1.2.0","vulnerabilities":[{"title":"Plugin issue","references":{"url":["https://advisory.example/one"]}}]}}}}`
	findings, err := parseWPScan(data, "4.2.0", "https://wp.example/blog/", p)
	if err != nil || len(findings) != 3 {
		t.Fatalf("WPScan output parse failed: %+v %v", findings, err)
	}
	if findings[0].Status != "observation" || findings[0].Severity != "info" {
		t.Fatalf("WordPress version was not recorded as an observation: %+v", findings[0])
	}
	if findings[1].Status != "potential" || findings[1].Severity != "high" || findings[1].Tool != "wpscan/4.2.0" || !strings.Contains(findings[1].Evidence, "CVE-2026-1234") {
		t.Fatalf("core advisory was not normalized safely: %+v", findings[1])
	}
	if findings[2].Status != "potential" || findings[2].Severity != "medium" || findings[2].URL != "https://wp.example/blog/" {
		t.Fatalf("plugin advisory was not normalized safely: %+v", findings[2])
	}
	if _, err = parseWPScan(data, "4.2.0", "https://outside.example/", p); err == nil {
		t.Fatal("out-of-scope report target accepted")
	}
	if _, err = parseWPScan("not-json", "4.2.0", "https://wp.example/blog/", p); err == nil {
		t.Fatal("malformed WPScan report accepted")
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

func TestKatanaPatternScopeDoesNotDiscardMatchingHost(t *testing.T) {
	r, err := scope.Parse("https://api.*.example.org")
	if err != nil {
		t.Fatal(err)
	}
	expression := regexp.MustCompile(katanaRulePattern(r))
	if !expression.MatchString("https://api.prod.example.org/path") {
		t.Fatal("matching host filtered before gateway")
	}
	if expression.MatchString("https://api.prod.other.org/path") {
		t.Fatal("out-of-scope host matched")
	}
}
