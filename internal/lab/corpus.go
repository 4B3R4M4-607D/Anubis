package lab

import (
	"context"
	"encoding/binary"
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

// ExpectFinding asserts that at least one finding with Status exists whose title
// contains TitleContains. EvidenceNotContains is a leak control: a detector that
// echoes a secret or credential into evidence fails the case.
type ExpectFinding struct {
	Status              string `json:"status"`
	Severity            string `json:"severity,omitempty"`
	TitleContains       string `json:"title_contains"`
	EvidenceContains    string `json:"evidence_contains,omitempty"`
	EvidenceNotContains string `json:"evidence_not_contains,omitempty"`
}

// ExpectIssue asserts a coverage/access/availability gap. A detector that reports
// nothing about an unavailable application hides a false negative.
type ExpectIssue struct {
	Stage          string `json:"stage"`
	ReasonContains string `json:"reason_contains,omitempty"`
}

type Case struct {
	ID                  string `json:"id"`
	Category            string `json:"category"`
	Detector            string `json:"detector"`
	Description         string `json:"description"`
	ExpectedVerified    int    `json:"expected_verified"`
	ExpectedPotential   int    `json:"expected_potential"`
	ExpectedObservation int    `json:"expected_observation,omitempty"`
	// ExpectStatus defaults to "completed". A coverage gap intentionally marks a
	// scan "partial", so cases that assert gaps must state it explicitly.
	ExpectStatus      string          `json:"expect_status,omitempty"`
	ExpectFindings    []ExpectFinding `json:"expect_findings,omitempty"`
	ExpectIssues      []ExpectIssue   `json:"expect_issues,omitempty"`
	ForbidIssueStages []string        `json:"forbid_issue_stages,omitempty"`
	// ForbidFindings rejects observation-stage false positives such as a secret
	// pattern matched inside a decoy or a test key.
	ForbidFindings []ExpectFinding `json:"forbid_findings,omitempty"`
	// ForbidInResult is a raw canary that must never survive redaction into the
	// persisted result (evidence, PoC, URL or issue text).
	ForbidInResult []string           `json:"forbid_in_result,omitempty"`
	Requests       []scan.RequestSpec `json:"-"`
	Variant        string             `json:"-"`
}

func apiReflectionRequest() scan.RequestSpec {
	return scan.RequestSpec{
		URL: "http://lab.example/api/search", Method: http.MethodPost,
		Headers: http.Header{"Content-Type": []string{"application/json"}},
		Body:    `{"query":"baseline","meta":{"page":1,"apiKey":"lab-api-key-canary"}}`,
	}
}

// Each case creates a fresh application and counters: no state crosses cases.
// Every case needs positive and patched controls so a detector change cannot
// silently trade a false negative for a false positive.
func Cases() []Case {
	return []Case{
		{ID: "git-symbolic-head", Detector: "git-head", Category: "git-exposure", Description: "Symbolic HEAD is repeatedly public", ExpectedVerified: 1, Variant: "symbolic"},
		{ID: "git-detached-head", Detector: "git-head", Category: "git-exposure", Description: "Detached SHA-1 HEAD is repeatedly public", ExpectedVerified: 1, Variant: "detached"},
		{ID: "git-sha256-head", Detector: "git-head", Category: "git-exposure", Description: "Detached SHA-256 HEAD is repeatedly public", ExpectedVerified: 1, Variant: "sha256"},
		{ID: "git-crlf-head", Detector: "git-head", Category: "git-exposure", Description: "Valid symbolic HEAD uses CRLF", ExpectedVerified: 1, Variant: "crlf"},
		{ID: "git-patched-404", Detector: "git-head", Category: "git-exposure", Description: "Git metadata is unavailable", Variant: "patched"},
		{ID: "git-forbidden", Detector: "git-head", Category: "git-exposure", Description: "HEAD body exists behind HTTP 403", Variant: "forbidden"},
		{ID: "git-soft404", Detector: "git-head", Category: "git-exposure", Description: "Every unknown path returns identical Git-looking bytes", Variant: "soft404"},
		{ID: "git-html-decoy", Detector: "git-head", Category: "git-exposure", Description: "HTML page quotes a Git reference", Variant: "html-decoy"},
		{ID: "git-invalid-reference", Detector: "git-head", Category: "git-exposure", Description: "Git-looking but invalid reference", Variant: "invalid"},
		{ID: "git-flaky", Detector: "git-head", Category: "git-exposure", Description: "Initial exposure disappears on confirmation", Variant: "flaky"},
		{ID: "redirect-302", Detector: "redirect", Category: "redirect", Description: "External parameter controls HTTP 302 Location", ExpectedVerified: 1, Variant: "302"},
		{ID: "redirect-307", Detector: "redirect", Category: "redirect", Description: "External parameter controls HTTP 307 Location", ExpectedVerified: 1, Variant: "307"},
		{ID: "redirect-308", Detector: "redirect", Category: "redirect", Description: "External parameter controls HTTP 308 Location", ExpectedVerified: 1, Variant: "308"},
		{ID: "redirect-allowlist", Detector: "redirect", Category: "redirect", Description: "Only local relative destinations accepted", Variant: "allowlist"},
		{ID: "redirect-relative-only", Detector: "redirect", Category: "redirect", Description: "External input converted to local path", Variant: "relative"},
		{ID: "redirect-body-only", Detector: "redirect", Category: "redirect", Description: "URL appears in body but is not a redirect", Variant: "body"},
		{ID: "redirect-status200", Detector: "redirect", Category: "redirect", Description: "Location on HTTP 200 is not an HTTP redirect", Variant: "status200"},
		{ID: "redirect-constant", Detector: "redirect", Category: "redirect", Description: "Constant external Location is not controlled by input", Variant: "constant"},
		{ID: "redirect-flaky", Detector: "redirect", Category: "redirect", Description: "Only the first verification redirects externally", Variant: "flaky"},
		{ID: "reflection-html", Detector: "html-reflection", Category: "html-reflection", Description: "Unescaped HTML input, execution unverified", ExpectedPotential: 1, Variant: "raw"},
		{ID: "reflection-escaped", Detector: "html-reflection", Category: "html-reflection", Description: "HTML entities encode the input", Variant: "escaped"},
		{ID: "reflection-text", Detector: "html-reflection", Category: "html-reflection", Description: "Raw input in text/plain is not executable HTML", Variant: "text"},
		{ID: "reflection-json", Detector: "html-reflection", Category: "html-reflection", Description: "Raw input in JSON is not executable HTML", Variant: "json"},
		{ID: "reflection-csp", Detector: "html-reflection", Category: "html-reflection", Description: "CSP does not prove a reflection is exploitable", ExpectedPotential: 1, Variant: "csp"},
		{ID: "reflection-dynamic", Detector: "html-reflection", Category: "html-reflection", Description: "Nonce changes per response, marker still reflected", ExpectedPotential: 1, Variant: "dynamic"},
		{ID: "reflection-attribute", Detector: "html-reflection", Category: "html-reflection", Description: "Attribute reflection remains a candidate, not verified XSS", ExpectedPotential: 1, Variant: "attribute"},
		{ID: "reflection-comment", Detector: "html-reflection", Category: "html-reflection", Description: "Comment reflection is not enough to verify XSS", ExpectedPotential: 1, Variant: "comment"},
		{ID: "reflection-forbidden", Detector: "html-reflection", Category: "html-reflection", Description: "Reflection occurs only on a forbidden error response", ExpectStatus: "partial", Variant: "forbidden"},
		{ID: "api-json-echo", Detector: "api-json-echo", Category: "api-reflection", Description: "JSON API echoes an explicitly supplied scalar as data; echo is observation only", ExpectedObservation: 1,
			ExpectFindings: []ExpectFinding{{Status: "observation", Severity: "info", TitleContains: "JSON request input reflection", EvidenceContains: "API input echo only"}},
			ForbidFindings: []ExpectFinding{{Status: "potential", TitleContains: "JSON request input reflection"}}, ForbidInResult: []string{"lab-api-key-canary"}, Requests: []scan.RequestSpec{apiReflectionRequest()}, Variant: "echo"},
		{ID: "api-json-no-echo", Detector: "api-json-echo", Category: "api-reflection", Description: "JSON API does not echo request fields", ForbidFindings: []ExpectFinding{{Status: "potential", TitleContains: "JSON request input reflection"}, {Status: "observation", TitleContains: "JSON request input reflection"}}, ForbidInResult: []string{"lab-api-key-canary"}, Requests: []scan.RequestSpec{apiReflectionRequest()}, Variant: "no-echo"},
		// Access/coverage gates: HTTP 200 does not prove the authenticated workflow
		// was assessed. These cases assert gaps, not vulnerabilities.
		{ID: "access-login-200", Detector: "access", Category: "coverage", Description: "HTTP 200 login form signals a session/workflow gap", ExpectStatus: "partial",
			ExpectIssues: []ExpectIssue{{Stage: "access", ReasonContains: "login form"}}, Variant: "login"},
		{ID: "access-login-get", Detector: "access", Category: "coverage", Description: "GET search form is not a login submission", ExpectStatus: "partial", ForbidIssueStages: []string{"access"}, Variant: "login-get"},
		{ID: "access-registration-200", Detector: "access", Category: "coverage", Description: "Registration form is not reported as a login gap", ExpectStatus: "partial", ForbidIssueStages: []string{"access"}, Variant: "registration"},
		{ID: "availability-db-error", Detector: "availability", Category: "coverage", Description: "HTTP 200 body reports a database connection failure", ExpectStatus: "partial",
			ExpectIssues: []ExpectIssue{{Stage: "availability", ReasonContains: "database"}}, Variant: "db-error"},
		{ID: "availability-db-timeout", Detector: "availability", Category: "coverage", Description: "Generic database timeout is not asserted as unavailable", ForbidIssueStages: []string{"availability"}, Variant: "db-timeout"},
		// File/source retrieval checks need patched or decoy controls so a
		// signature change cannot turn a 200-OK response into a finding.
		{ID: "env-exposed", Detector: "dotenv", Category: "file-exposure", Description: "Dotenv-formatted file is readable; secret impact is not established", ExpectedVerified: 0,
			ExpectFindings: []ExpectFinding{{Status: "observation", Severity: "info", TitleContains: "Environment configuration file exposed", EvidenceContains: "security impact were not established", EvidenceNotContains: "lab-canary-value"}},
			ForbidInResult: []string{"lab-canary-value"}, Variant: "env"},
		{ID: "env-patched-404", Detector: "dotenv", Category: "file-exposure", Description: "Dotenv file is not served", Variant: "env-patched"},
		{ID: "env-html-decoy", Detector: "dotenv", Category: "file-exposure", Description: "HTML error page mentions KEY=value", Variant: "env-html-decoy"},
		{ID: "env-soft404", Detector: "dotenv", Category: "file-exposure", Description: "Every path returns the same dotenv body", Variant: "env-soft404"},
		{ID: "env-after-redirect", Detector: "dotenv", Category: "file-exposure", Description: "Root redirects to a landing page, dotenv remains readable", ExpectedVerified: 0,
			ExpectFindings: []ExpectFinding{{Status: "observation", Severity: "info", TitleContains: "Environment configuration file exposed", EvidenceContains: "security impact were not established", EvidenceNotContains: "lab-canary-value"}},
			ForbidInResult: []string{"lab-canary-value"}, Variant: "env-redirect"},
		{ID: "gitconfig-exposed", Detector: "git-config", Category: "file-exposure", Description: "Git repository config is public", ExpectedVerified: 1,
			ExpectFindings: []ExpectFinding{{Status: "verified", TitleContains: "Git config disclosure"}}, Variant: "gitconfig"},
		{ID: "gitconfig-patched-404", Detector: "git-config", Category: "file-exposure", Description: "Git config is not served", Variant: "gitconfig-patched"},
		{ID: "dsstore-exposed", Detector: "ds-store", Category: "file-exposure", Description: "Structurally valid Finder metadata file is public", ExpectedVerified: 1,
			ExpectFindings: []ExpectFinding{{Status: "verified", TitleContains: ".DS_Store disclosure"}}, Variant: "dsstore"},
		{ID: "dsstore-text-decoy", Detector: "ds-store", Category: "file-exposure", Description: "Text file starts with Bud1 but lacks the binary magic", Variant: "dsstore-decoy"},
		{ID: "dsstore-malformed-header", Detector: "ds-store", Category: "file-exposure", Description: "Magic-prefixed blob has invalid allocator structure", Variant: "dsstore-malformed"},
		{ID: "dsstore-allocator-oob", Detector: "ds-store", Category: "file-exposure", Description: "Allocator offset points outside the response", Variant: "dsstore-allocator-oob"},
		{ID: "dsstore-no-dsdb", Detector: "ds-store", Category: "file-exposure", Description: "Allocator directory has no DSDB master block", Variant: "dsstore-no-dsdb"},
		{ID: "dsstore-invalid-master", Detector: "ds-store", Category: "file-exposure", Description: "DSDB master block has an invalid page size", Variant: "dsstore-invalid-master"},
		{ID: "sourcemap-exposed", Detector: "source-map", Category: "file-exposure", Description: "JavaScript source map is public; impact unverified", ExpectedVerified: 0,
			ExpectFindings: []ExpectFinding{{Status: "observation", TitleContains: "source map disclosure"}},
			ForbidInResult: []string{"lab-source-canary"}, Variant: "sourcemap"},
		{ID: "sourcemap-patched-404", Detector: "source-map", Category: "file-exposure", Description: "Source map is not served", Variant: "sourcemap-patched"},
		{ID: "sourcemap-html-decoy", Detector: "source-map", Category: "file-exposure", Description: "HTML page mentions mappings", Variant: "sourcemap-decoy"},
		{ID: "gitlogs-exposed", Detector: "git-reflog", Category: "file-exposure", Description: "Git reflog is public", ExpectedVerified: 1,
			ExpectFindings: []ExpectFinding{{Status: "verified", TitleContains: "Git reflog disclosure"}}, Variant: "gitlogs"},
		{ID: "gitlogs-text-decoy", Detector: "git-reflog", Category: "file-exposure", Description: "Prose with hex ids is not a reflog", Variant: "gitlogs-decoy"},
		{ID: "htpasswd-exposed", Detector: "htpasswd", Category: "file-exposure", Description: "htpasswd hash file is public", ExpectedVerified: 1,
			ExpectFindings: []ExpectFinding{{Status: "verified", TitleContains: "htpasswd-format hash file disclosure", EvidenceNotContains: "labhashedcanary1234567"}},
			ForbidInResult: []string{"labhashedcanary1234567"}, Variant: "htpasswd"},
		{ID: "privatekey-exposed", Detector: "private-key", Category: "file-exposure", Description: "PEM private key is public", ExpectedVerified: 1,
			ExpectFindings: []ExpectFinding{{Status: "verified", TitleContains: "Private key disclosure", EvidenceNotContains: "lab-key-canary"}},
			ForbidInResult: []string{"lab-key-canary"}, Variant: "privatekey"},
		{ID: "envlocal-html-decoy", Detector: "dotenv", Category: "file-exposure", Description: "HTML response at .env.local is not a dotenv file", Variant: "envlocal-decoy"},
		// Static JavaScript secrets stay observations: presence does not prove the
		// credential is valid, and the value must never reach evidence.
		{ID: "js-secret-aws-key", Detector: "js-key-material", Category: "js-secret", Description: "AWS access key id shipped in public JavaScript",
			ExpectFindings: []ExpectFinding{{Status: "observation", TitleContains: "JavaScript key material: AWS key identifier", EvidenceNotContains: "AKIAIOSFODNN7EXAMPLE"}},
			ForbidInResult: []string{"AKIAIOSFODNN7EXAMPLE"}, Variant: "aws"},
		{ID: "js-secret-private-key", Detector: "js-key-material", Category: "js-secret", Description: "Private key block shipped in public JavaScript",
			ExpectFindings: []ExpectFinding{{Status: "observation", TitleContains: "JavaScript key material: private key block", EvidenceNotContains: "MIIEowIBAAKCAQEA"}},
			ForbidInResult: []string{"MIIEowIBAAKCAQEA"}, Variant: "pem"},
		{ID: "js-secret-clean", Detector: "js-key-material", Category: "js-secret", Description: "Test key prefixes and short decoys are not secrets",
			ForbidFindings: []ExpectFinding{{Status: "observation", TitleContains: "JavaScript key material"}}, Variant: "clean"},
		// SQL injection. Error-based detection is verified only with a positive
		// signature, a control request that stays clean and a repeated identical
		// observation. Boolean differential stays potential: application logic can
		// produce the same shape.
		{ID: "sqli-error-mysql", Detector: "sqli-error", Category: "sqli", Description: "Single quote produces a repeated MySQL syntax error",
			ExpectedVerified: 1, ExpectFindings: []ExpectFinding{{Status: "verified", TitleContains: "Error-based SQL injection"}}, Variant: "error"},
		{ID: "sqli-error-patched", Detector: "sqli-error", Category: "sqli", Description: "Input is escaped and no driver error appears", Variant: "patched"},
		{ID: "sqli-error-decoy", Detector: "sqli-error", Category: "sqli", Description: "Documentation page always quotes a driver error", Variant: "decoy"},
		{ID: "sqli-error-flaky", Detector: "sqli-error", Category: "sqli", Description: "Driver error appears once and not on confirmation", Variant: "flaky"},
		{ID: "sqli-error-waf", Detector: "sqli-error", Category: "sqli", Description: "Web application firewall blocks the probe with HTTP 403", Variant: "waf"},
		{ID: "sqli-error-http500", Detector: "sqli-error", Category: "sqli", Description: "Driver error is returned with HTTP 500", ExpectedVerified: 1,
			ExpectFindings: []ExpectFinding{{Status: "verified", TitleContains: "Error-based SQL injection"}}, Variant: "http500"},
		{ID: "sqli-error-distinct-control", Detector: "sqli-error", Category: "sqli", Description: "Control raises a different unrelated database error", ExpectedVerified: 1,
			ExpectFindings: []ExpectFinding{{Status: "verified", TitleContains: "Error-based SQL injection"}}, Variant: "other-control"},
		{ID: "sqli-boolean-numeric", Detector: "sqli-boolean", Category: "sqli", Description: "Falsified conjunct removes result rows", ExpectedPotential: 1,
			ExpectFindings: []ExpectFinding{{Status: "potential", TitleContains: "Boolean-based SQL injection differential"}}, Variant: "boolean"},
		{ID: "sqli-boolean-constant", Detector: "sqli-boolean", Category: "sqli", Description: "Conjuncts do not change the response", Variant: "constant"},
		{ID: "sqli-boolean-dynamic", Detector: "sqli-boolean", Category: "sqli", Description: "Per-request nonce defeats the differential comparison", Variant: "dynamic"},
	}
}

// labDSStoreFixture builds the minimum bounded structure understood by the
// scanner: Bud1 header, allocator with a DSDB directory entry, and master block.
func labDSStoreFixture() []byte {
	const allocatorOffset = uint32(32) // relative to byte 4
	const blockOffset = uint32(4096)   // relative to byte 4
	const blockSizeExp = uint32(5)     // 32-byte block
	packed := (blockOffset/32)<<5 | blockSizeExp
	allocator := make([]byte, 0, 1200)
	put32 := func(value uint32) {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], value)
		allocator = append(allocator, b[:]...)
	}
	put32(1) // allocator block count
	put32(0) // reserved
	put32(packed)
	for range 255 { // allocator table is padded to 256 block entries
		put32(0)
	}
	put32(1) // directory count
	allocator = append(allocator, 4)
	allocator = append(allocator, []byte("DSDB")...)
	put32(0)       // DSDB uses block zero
	for range 32 { // free-list counts
		put32(0)
	}

	file := make([]byte, 36)
	binary.BigEndian.PutUint32(file[0:4], 1)
	copy(file[4:8], "Bud1")
	binary.BigEndian.PutUint32(file[8:12], allocatorOffset)
	binary.BigEndian.PutUint32(file[12:16], uint32(len(allocator)))
	binary.BigEndian.PutUint32(file[16:20], allocatorOffset)
	for offset := 20; offset < 36; offset += 4 {
		binary.BigEndian.PutUint32(file[offset:offset+4], packed)
	}
	file = append(file, allocator...)
	masterStart := 4 + int(blockOffset) + 4
	if len(file) < masterStart+32 {
		file = append(file, make([]byte, masterStart+32-len(file))...)
	}
	binary.BigEndian.PutUint32(file[masterStart:masterStart+4], 0)   // root block
	binary.BigEndian.PutUint32(file[masterStart+4:masterStart+8], 0) // tree levels
	binary.BigEndian.PutUint32(file[masterStart+8:masterStart+12], 0)
	binary.BigEndian.PutUint32(file[masterStart+12:masterStart+16], 1)
	binary.BigEndian.PutUint32(file[masterStart+16:masterStart+20], 4096)
	return file
}

const (
	labEnvBody = "APP_ENV=lab\nAPP_KEY=lab-canary-value-9f2c\nDB_PASSWORD=lab-canary-value-9f2c\n"
	labGitConf = "[core]\n	repositoryformatversion = 0\n	filemode = true\n[remote \"origin\"]\n	url = https://git.example.invalid/repo\n"
	labMapBody = `{"version":3,"file":"app.js","sources":["src/app.ts"],"sourcesContent":["// lab-source-canary"],"mappings":"AAAA"}`
)

// serveExposure renders the file-exposure fixtures. Positive bodies carry a
// canary so the case can prove the body never reaches evidence or PoC text.
func (c Case) serveExposure(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	switch c.Variant {
	case "env-soft404":
		fmt.Fprint(w, labEnvBody)
		return
	case "env-redirect":
		// The application root redirects to a landing page; probes must still run.
		if r.URL.Path == "/" {
			w.Header().Set("Location", "/home")
			w.WriteHeader(302)
			return
		}
		if r.URL.Path == "/home" {
			fmt.Fprint(w, `<html><body>Welcome</body></html>`)
			return
		}
		if r.URL.Path == "/.env" {
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, labEnvBody)
			return
		}
	case "sourcemap", "sourcemap-patched", "sourcemap-decoy":
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><body><script src="/app.js"></script>app</body></html>`)
			return
		}
		if r.URL.Path == "/app.js" {
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `document.body.textContent="app"`)
			return
		}
		if r.URL.Path == "/app.js.map" && c.Variant == "sourcemap" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, labMapBody)
			return
		}
		if r.URL.Path == "/app.js.map" && c.Variant == "sourcemap-decoy" {
			fmt.Fprint(w, `<html><body>mappings and sources are documented here</body></html>`)
			return
		}
	}
	if r.URL.Path == "/" {
		fmt.Fprint(w, "<p>Exposure fixture</p>")
		return
	}
	switch {
	case r.URL.Path == "/.env" && c.Variant == "env":
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, labEnvBody)
	case r.URL.Path == "/.env" && c.Variant == "env-html-decoy":
		fmt.Fprint(w, "<html><body>Configuration error: APP_KEY=lab-canary-value-9f2c</body></html>")
	case r.URL.Path == "/.git/config" && c.Variant == "gitconfig":
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, labGitConf)
	case r.URL.Path == "/.DS_Store" && c.Variant == "dsstore":
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(labDSStoreFixture())
	case r.URL.Path == "/.DS_Store" && c.Variant == "dsstore-decoy":
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "Bud1 is not a real Finder header\n")
	case r.URL.Path == "/.DS_Store" && strings.HasPrefix(c.Variant, "dsstore-") && c.Variant != "dsstore-decoy":
		w.Header().Set("Content-Type", "application/octet-stream")
		body := labDSStoreFixture()
		switch c.Variant {
		case "dsstore-malformed":
			body = make([]byte, 96)
			copy(body, []byte{0, 0, 0, 1, 'B', 'u', 'd', '1'})
		case "dsstore-allocator-oob":
			binary.BigEndian.PutUint32(body[8:12], ^uint32(0))
			binary.BigEndian.PutUint32(body[16:20], ^uint32(0))
		case "dsstore-no-dsdb":
			copy(body[36+8+256*4+4+1:36+8+256*4+4+5], "NOPE")
		case "dsstore-invalid-master":
			binary.BigEndian.PutUint32(body[4+4096+4+16:4+4096+4+20], 0x1234)
		}
		w.Write(body)
	case r.URL.Path == "/.git/logs/HEAD" && c.Variant == "gitlogs-decoy":
		fmt.Fprint(w, "<html><body>Example: 0000 aaaa refs/heads/main mentions a reflog</body></html>")
	case r.URL.Path == "/.git/logs/HEAD" && c.Variant == "gitlogs":
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "0000000000000000000000000000000000000000 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa Fixture Dev <dev@lab.example.invalid> 1700000000 +0700	commit (initial): lab\n")
	case r.URL.Path == "/.htpasswd" && c.Variant == "htpasswd":
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "admin:$apr1$ab12cd34$labhashedcanary1234567\n")
	case r.URL.Path == "/id_rsa" && c.Variant == "privatekey":
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "-----BEGIN OPENSSH PRIVATE KEY-----\nlab-key-canary-8f3d2c1b\n-----END OPENSSH PRIVATE KEY-----\n")
	case r.URL.Path == "/.env.local" && c.Variant == "envlocal-decoy":
		fmt.Fprint(w, "<html><body>Not found</body></html>")
	default:
		http.NotFound(w, r)
	}
}

// serveSecret renders the static JavaScript fixtures. The "clean" variant holds
// test-key prefixes and short decoys that must not match a secret rule.
func (c Case) serveSecret(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	if r.URL.Path == "/" {
		fmt.Fprint(w, `<html><body><script src="/app.js"></script>app</body></html>`)
		return
	}
	if r.URL.Path != "/app.js" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript")
	switch c.Variant {
	case "aws":
		fmt.Fprint(w, "const cfg={region:'eu-west-1',accessKeyId:'AKIAIOSFODNN7EXAMPLE'};\n")
	case "pem":
		fmt.Fprint(w, "const k=`-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAfakecanarykeymaterial\n-----END RSA PRIVATE KEY-----`;\n")
	default:
		fmt.Fprint(w, "const cfg={stripe:'sk_test_51H8xExampleTestKey',aws:'AKIA-short',note:'do not use AKIA placeholders'};\n")
	}
}

// serveSQLi renders the injection fixtures. "error" emits a real MySQL driver
// message only for a quote-bearing value; "decoy" always prints the same text as
// documentation so a baseline comparison must suppress it; "waf" answers 403.
func (c Case) serveSQLi(w http.ResponseWriter, r *http.Request, quotedHits, hit int) {
	w.Header().Set("Content-Type", "text/html")
	if r.URL.Path == "/" {
		link := "1"
		if c.Variant == "other-control" {
			link = "abc"
		}
		fmt.Fprintf(w, `<html><body><a href="/item?id=%s">item</a></body></html>`, link)
		return
	}
	if r.URL.Path != "/item" {
		http.NotFound(w, r)
		return
	}
	id := r.URL.Query().Get("id")
	quoted := strings.ContainsAny(id, `'"`)
	rows := ""
	for i := 1; i <= 20; i++ {
		rows += fmt.Sprintf("<tr><td>%d</td><td>fixture row %d</td></tr>\n", i, i)
	}
	page := "<html><body><table>" + rows + "</table></body></html>"
	switch c.Variant {
	case "error":
		if quoted {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"code":"ER_PARSE_ERROR","errno":1064,"sqlMessage":"You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near '''' at line 1","sqlState":"42000"}`)
			return
		}
	case "patched":
		page = "<html><body><table><tr><td>" + html.EscapeString(id) + "</td></tr></table></body></html>"
	case "decoy":
		// Documentation prose that happens to quote a driver error, present for
		// every request including the baseline.
		page = `<html><body><pre>error example: You have an error in your SQL syntax; check the manual</pre><table>` + rows + "</table></body></html>"
	case "flaky":
		if quoted && quotedHits == 1 {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"code":"ER_PARSE_ERROR","sqlMessage":"You have an error in your SQL syntax"}`)
			return
		}
	case "waf":
		if quoted {
			w.WriteHeader(403)
			fmt.Fprint(w, "<html><body>Blocked: You have an error in your SQL syntax signature detected</body></html>")
			return
		}
	case "http500":
		if quoted {
			w.WriteHeader(500)
			fmt.Fprint(w, `<b>Fatal error</b>: Uncaught mysqli_sql_exception: You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near '' at line 1`)
			return
		}
	case "other-control":
		// The application passes the value into a numeric column without quoting, so
		// any non-numeric value raises "Unknown column". That is a *different* error
		// from the syntax error the quote produces and must not invalidate the probe.
		if quoted {
			w.WriteHeader(500)
			fmt.Fprint(w, `<b>Fatal error</b>: Uncaught mysqli_sql_exception: You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near '' at line 1`)
			return
		}
		if id != "abc" {
			w.WriteHeader(500)
			fmt.Fprintf(w, `<b>Fatal error</b>: Uncaught mysqli_sql_exception: Unknown column '%s' in 'where clause'`, id)
			return
		}
	case "boolean":
		if strings.Contains(id, "AND 1=2") {
			page = "<html><body><table><tr><td>no rows</td></tr></table></body></html>"
			return
		}
		if strings.Contains(id, "AND 1=1") {
			fmt.Fprint(w, page)
			return
		}
	case "dynamic":
		page = fmt.Sprintf("<html><body><p>nonce %d-%d</p><table>%s</table></body></html>", hit, len(id), rows)
	}
	fmt.Fprint(w, page)
}

func (c Case) Handler() http.Handler {
	var mu sync.Mutex
	hits := map[string]int{}
	quoted := 0
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Anubis-Lab", "synthetic")
		if c.Category == "api-reflection" {
			w.Header().Set("Content-Security-Policy", "default-src 'none'")
		}
		mu.Lock()
		hits[r.URL.Path]++
		hit := hits[r.URL.Path]
		if r.URL.Path == "/item" && strings.ContainsAny(r.URL.Query().Get("id"), `'"`) {
			quoted++
		}
		quotedHits := quoted
		mu.Unlock()
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "text/html")
		if c.Category == "api-reflection" && r.URL.Path == "/api/search" {
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
				w.WriteHeader(http.StatusUnsupportedMediaType)
				return
			}
			var input map[string]any
			decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
			if err := decoder.Decode(&input); err != nil {
				http.Error(w, "invalid JSON", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			if c.Variant == "echo" {
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"echo": input["query"]}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"results": []any{}}})
			return
		}
		if c.Category == "file-exposure" {
			c.serveExposure(w, r)
			return
		}
		if c.Category == "js-secret" {
			c.serveSecret(w, r)
			return
		}
		if c.Category == "sqli" {
			c.serveSQLi(w, r, quotedHits, hit)
			return
		}
		if r.URL.Path == "/" {
			switch c.Category {
			case "redirect":
				fmt.Fprint(w, `<a href="/redirect?next=/">link</a>`)
			case "html-reflection":
				fmt.Fprint(w, `<a href="/search?q=hello">link</a>`)
			case "api-reflection":
				fmt.Fprint(w, "<p>JSON API fixture</p>")
			case "coverage":
				switch c.Variant {
				case "login", "login-get":
					fmt.Fprint(w, `<a href="/login">Sign in</a><a href="/app?q=x">App</a>`)
				case "registration":
					fmt.Fprint(w, `<a href="/register">Register</a><a href="/app?q=x">App</a>`)
				case "db-error":
					fmt.Fprint(w, "Connection failed: Unknown database 'labfix'\n")
				case "db-timeout":
					fmt.Fprint(w, "Connection failed: timeout occurred\n")
				default:
					fmt.Fprint(w, "<p>Coverage fixture</p>")
				}
			default:
				fmt.Fprint(w, "<p>Git fixture</p>")
			}
			return
		}
		if c.Category == "coverage" {
			switch {
			case r.URL.Path == "/login" && c.Variant == "login":
				fmt.Fprint(w, `<html><body><form method="post" action="/login"><input name="username"><input type="password" name="password"><input type="submit" value="Sign in"></form></body></html>`)
				return
			case r.URL.Path == "/login" && c.Variant == "login-get":
				// A GET form with a password field is not a credential submission.
				fmt.Fprint(w, `<html><body><form method="get" action="/login"><input name="user"><input type="password" name="password"><input type="submit" value="Sign in"></form></body></html>`)
				return
			case r.URL.Path == "/register" && c.Variant == "registration":
				fmt.Fprint(w, `<html><body><form method="post" action="/register"><input name="email"><input type="password" name="password"><input type="submit" value="Create account"></form></body></html>`)
				return
			case r.URL.Path == "/app":
				fmt.Fprint(w, `<html><body>App page</body></html>`)
				return
			}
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
	Case                              Case `json:"case"`
	Verified, Potential, Observations int
	Passed                            bool         `json:"passed"`
	Failures                          []string     `json:"failures,omitempty"`
	Result                            model.Result `json:"result"`
}
type Matrix struct{ TP, FP, FN, TN int }
type Benchmark struct {
	Build                BenchmarkBuild              `json:"build"`
	CorpusSHA256         string                      `json:"corpus_sha256"`
	TemplateSnapshot     string                      `json:"template_snapshot"`
	Detectors            map[string]DetectorAccuracy `json:"detectors"`
	Started              time.Time                   `json:"started"`
	Duration             time.Duration               `json:"duration_ns"`
	Passed, Failed       int
	Verified, Reflection Matrix
	APIReflection        Matrix `json:"api_input_echo"`
	// Coverage counts access/availability/coverage expectations. Failing to report
	// an unavailable application is a false negative, not a clean scan.
	Coverage Matrix
	Cases    []CaseResult `json:"cases"`
}

func (c Case) expectedStatus() string {
	if c.ExpectStatus == "" {
		return "completed"
	}
	return c.ExpectStatus
}

// Check evaluates the labelled expectations. Every mismatch is returned so a
// failed training run explains itself instead of only counting.
func (c Case) Check(r model.Result) (bool, []string) {
	failures := []string{}
	verified, potential, observations := 0, 0, 0
	for _, f := range r.Findings {
		switch f.Status {
		case "verified":
			verified++
		case "potential":
			potential++
		case "observation":
			observations++
		}
	}
	if verified != c.ExpectedVerified {
		failures = append(failures, fmt.Sprintf("verified %d, want %d", verified, c.ExpectedVerified))
	}
	if potential != c.ExpectedPotential {
		failures = append(failures, fmt.Sprintf("potential %d, want %d", potential, c.ExpectedPotential))
	}
	if c.ExpectedObservation > 0 && observations != c.ExpectedObservation {
		failures = append(failures, fmt.Sprintf("observation %d, want %d", observations, c.ExpectedObservation))
	}
	if want := c.expectedStatus(); r.Status != want {
		failures = append(failures, fmt.Sprintf("status %q, want %q", r.Status, want))
	}
	if len(r.Endpoints) == 0 {
		failures = append(failures, "no endpoint was fetched")
	}
	for _, want := range c.ExpectFindings {
		matched := false
		for _, f := range r.Findings {
			if f.Status != want.Status || want.Severity != "" && f.Severity != want.Severity || !strings.Contains(f.Title, want.TitleContains) {
				continue
			}
			if want.EvidenceContains != "" && !strings.Contains(f.Evidence, want.EvidenceContains) {
				continue
			}
			if want.EvidenceNotContains != "" && (strings.Contains(f.Evidence, want.EvidenceNotContains) || strings.Contains(f.PoC, want.EvidenceNotContains) || strings.Contains(f.URL, want.EvidenceNotContains)) {
				failures = append(failures, fmt.Sprintf("finding %q leaked %q", f.Title, want.EvidenceNotContains))
				continue
			}
			matched = true
		}
		if !matched {
			failures = append(failures, fmt.Sprintf("missing %s finding containing %q", want.Status, want.TitleContains))
		}
	}
	for _, want := range c.ExpectIssues {
		matched := false
		for _, i := range r.Issues {
			if i.Stage == want.Stage && strings.Contains(strings.ToLower(i.Reason), strings.ToLower(want.ReasonContains)) {
				matched = true
			}
		}
		if !matched {
			failures = append(failures, fmt.Sprintf("missing %s issue containing %q", want.Stage, want.ReasonContains))
		}
	}
	for _, forbidden := range c.ForbidIssueStages {
		for _, i := range r.Issues {
			if i.Stage == forbidden {
				failures = append(failures, fmt.Sprintf("unexpected %s issue: %s", i.Stage, i.Reason))
			}
		}
	}
	for _, unwanted := range c.ForbidFindings {
		for _, f := range r.Findings {
			if f.Status == unwanted.Status && strings.Contains(f.Title, unwanted.TitleContains) {
				failures = append(failures, fmt.Sprintf("unexpected %s finding %q", f.Status, f.Title))
			}
		}
	}
	if len(c.ForbidInResult) > 0 {
		encoded := strings.Join([]string{r.Status, fmt.Sprint(r.Requests)}, " ")
		for _, f := range r.Findings {
			encoded += f.Title + f.URL + f.Evidence + f.PoC
		}
		for _, i := range r.Issues {
			encoded += i.URL + i.Reason
		}
		for _, canary := range c.ForbidInResult {
			if canary != "" && strings.Contains(encoded, canary) {
				failures = append(failures, fmt.Sprintf("result leaked canary %q", canary))
			}
		}
	}
	return len(failures) == 0, failures
}

func RunBenchmark(ctx context.Context) (Benchmark, error) {
	b := Benchmark{
		Started: time.Now().UTC(), Cases: []CaseResult{},
		TemplateSnapshot: "not_used", Detectors: make(map[string]DetectorAccuracy),
	}
	cases := Cases()
	corpusHash, err := benchmarkCorpusHash(cases)
	if err != nil {
		return b, err
	}
	b.CorpusSHA256 = corpusHash
	for _, c := range cases {
		label, ok := detectors[c.Detector]
		if !ok {
			return b, fmt.Errorf("case %s has unknown detector %q", c.ID, c.Detector)
		}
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
			if f.Status == "observation" {
				cr.Observations++
			}
		}
		cr.Passed, cr.Failures = c.Check(r)
		if cr.Passed {
			b.Passed++
		} else {
			b.Failed++
		}
		switch c.Category {
		case "html-reflection":
			record(&b.Reflection, c.ExpectedPotential > 0, cr.Potential > 0)
		case "api-reflection":
			record(&b.APIReflection, c.ExpectedObservation > 0, cr.Observations > 0)
		case "coverage":
			record(&b.Coverage, len(c.ExpectIssues) > 0, hasStage(r, c.ExpectIssues))
		default:
			record(&b.Verified, c.ExpectedVerified > 0, cr.Verified > 0)
		}
		metric := b.Detectors[c.Detector]
		metric.Verdict = label.verdict
		if label.stage != "" {
			metric.Verdict = "coverage_issue"
		}
		expected, actual := label.observe(c, r)
		record(&metric.Matrix, expected, actual)
		b.Detectors[c.Detector] = metric
		b.Cases = append(b.Cases, cr)
	}
	b.Duration = time.Since(b.Started)
	if b.Failed > 0 {
		return b, fmt.Errorf("%d/%d regression cases failed", b.Failed, len(b.Cases))
	}
	return b, nil
}

func hasStage(r model.Result, wants []ExpectIssue) bool {
	for _, want := range wants {
		found := false
		for _, i := range r.Issues {
			if i.Stage == want.Stage && strings.Contains(strings.ToLower(i.Reason), strings.ToLower(want.ReasonContains)) {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return len(wants) > 0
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
	e, err := scan.New(scan.Options{Include: []string{"http://lab.example"}, Requests: c.Requests, Threads: 2, Rate: 1000, MaxPages: 15, MaxDepth: 2, MaxRequests: 100, Transport: InMemoryTransport{c.Handler()}})
	if err != nil {
		return model.Result{}, err
	}
	return e.Run(ctx), nil
}
func EncodeBenchmark(b Benchmark) ([]byte, error) { return json.MarshalIndent(b, "", "  ") }
