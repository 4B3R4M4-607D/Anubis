package scan

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Client-side JavaScript frequently ships live-looking credentials. A match is an
// observation, never a verified finding: presence does not prove validity, scope
// or exploitability, and the value must never be reproduced in evidence.
//
// Finding titles avoid generic redactor trigger words followed by a value, so a
// detector label is not mistaken for a runtime credential assignment.
type secretRule struct {
	name     string
	severity string
	note     string
	re       *regexp.Regexp
}

func secretRules() []secretRule {
	return []secretRule{
		{name: "AWS key identifier", severity: "medium", note: "An AWS key identifier appears in public JavaScript. Permissions are unverified; validate the credential's scope through an approved channel before claiming impact, and never rotate it from the scanner.", re: regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|ANPA|ANVA)[0-9A-Z]{16}\b`)},
		{name: "Google API credential", severity: "medium", note: "A Google API credential appears in public JavaScript. API restrictions decide whether it is usable; verify restrictions before reporting.", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
		{name: "Stripe live credential", severity: "medium", note: "A Stripe live credential appears in public JavaScript. Do not exercise it; escalate for rotation immediately.", re: regexp.MustCompile(`\bsk_live_[0-9A-Za-z]{16,}\b`)},
		{name: "Slack token", severity: "medium", note: "A Slack token appears in public JavaScript. Do not call Slack to validate it; escalate for rotation.", re: regexp.MustCompile(`\bxox[abprs]-[0-9A-Za-z-]{10,}\b`)},
		{name: "private key block", severity: "high", note: "A private key block appears in public JavaScript. Key material is intentionally not reproduced here; escalate for rotation.", re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`)},
	}
}

// maskSecret keeps only a short prefix and the length: enough for an operator to
// locate the value, not enough to reconstruct or replay it.
func maskSecret(value string) string {
	if len(value) <= 8 {
		return "**** (" + strconv.Itoa(len(value)) + " chars)"
	}
	return value[:4] + strings.Repeat("*", 8) + " (" + strconv.Itoa(len(value)) + " chars)"
}

// secretScan records one observation per rule per source. Bodies are bounded by
// the fetcher, so the regexp pass stays cheap and deterministic.
func (e *Engine) secretScan(raw, body string) {
	if len(body) == 0 {
		return
	}
	for _, rule := range secretRules() {
		span := rule.re.FindStringIndex(body)
		if span == nil {
			continue
		}
		match := body[span[0]:span[1]]
		evidence := "Static pattern match in public JavaScript: " + rule.name + " (" + maskSecret(match) + "). " + rule.note
		line := strings.Count(body[:span[0]], "\n") + 1
		column := span[0] - strings.LastIndex(body[:span[0]], "\n")
		evidence += fmt.Sprintf(" Source location: line %d, byte column %d (1-based); byte offset %d (0-based). Response SHA-256: %x. Retrieve the source URL and compare the response digest before using this location; offsets refer to the decoded response body, not prettified JavaScript.", line, column, span[0], sha256.Sum256([]byte(body)))
		if len(rule.re.FindAllString(body, 5)) > 1 {
			evidence += " Several candidates are present in this response; only the first is summarised."
		}
		if len(e.headerNames(raw)) > 0 {
			evidence += " This script was fetched with operator-supplied headers; public exposure has not been established."
		}
		e.add("observation", "info", "JavaScript key material: "+rule.name, raw, "", evidence)
	}
}
