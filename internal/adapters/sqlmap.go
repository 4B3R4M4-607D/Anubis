package adapters

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"anubis/internal/model"
	"anubis/internal/redact"
)

// SQLMap performs targeted detection only. No enumeration/dump/takeover options.
func (o NetworkOptions) SQLMap(ctx context.Context, target, parameter string) ([]model.Finding, error) {
	if !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,127}$`).MatchString(parameter) {
		return nil, fmt.Errorf("sqlmap requires an explicit parameter")
	}
	if ok, _ := o.Policy.Allows(target); !ok {
		return nil, fmt.Errorf("sqlmap target outside scope")
	}
	u, parseErr := url.Parse(target)
	if parseErr != nil || !u.Query().Has(parameter) {
		return nil, fmt.Errorf("sqlmap parameter is absent from target query")
	}
	r, version, err := o.execute(ctx, "sqlmap", []string{"-u", target, "-p", parameter, "--batch", "--level=1", "--risk=1", "--technique=BE", "--threads=1", "--timeout=10", "--retries=0", "--disable-coloring", "--proxy=" + o.Proxy})
	if err != nil {
		return nil, err
	}
	// Preserve tool evidence without equating an advisory message with confirmation.
	if !strings.Contains(r.Stdout, "Parameter: "+parameter+" (GET)") || !strings.Contains(r.Stdout, "Payload:") {
		return nil, nil
	}
	proofURL := target
	for _, line := range strings.Split(r.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Payload:") {
			q, err := url.ParseQuery(strings.TrimSpace(strings.TrimPrefix(line, "Payload:")))
			u, parseErr := url.Parse(target)
			if err == nil && parseErr == nil && q.Has(parameter) {
				u.RawQuery = q.Encode()
				proofURL = u.String()
				break
			}
		}
	}
	sum := sha256.Sum256([]byte(target + "|" + parameter + "|sqlmap"))
	evidence := o.clean(r.Stdout)
	if len(evidence) > 4096 {
		evidence = evidence[:4096] + "\n[truncated; see execution audit]"
	}
	return []model.Finding{{ID: hex.EncodeToString(sum[:16]), Status: "potential", Severity: "high", Title: "sqlmap SQL injection evidence", URL: redact.URL(proofURL), Parameter: parameter, Tool: "sqlmap/" + version, Evidence: "Detection-only tool evidence; independently reproduce the emitted payload before reporting.\n" + evidence, PoC: "curl --globoff --max-time 20 -i -- " + redact.Shell(redact.URL(proofURL))}}, nil
}
