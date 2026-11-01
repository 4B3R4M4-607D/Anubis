package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"anubis/internal/model"
	"anubis/internal/oast"
	"anubis/internal/redact"
)

// oastProbeTTL is the default correlation window for one injected token.
const oastProbeTTL = 10 * time.Minute

// OASTProbeSpec injects one unique callback URL into an explicitly named scalar
// parameter of an operator-authorized request. The request itself is unchanged
// apart from that value, so only reversible checks belong here.
type OASTProbeSpec struct {
	Parameter  string `json:"parameter"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
}

func validateOASTProbe(spec RequestSpec) error {
	p := spec.OASTProbe
	if p == nil {
		return nil
	}
	if spec.ContentDiscovery != nil || spec.ParameterDiscovery != nil || spec.ParameterFuzzing != nil || spec.XSSPayloadFuzzing != nil || spec.PathTraversal != nil {
		return fmt.Errorf("oast probe cannot be combined with another wordlist-driven check")
	}
	if !validOASTParameter(spec, p.Parameter) {
		return fmt.Errorf("oast probe requires a non-sensitive, well-formed parameter name or JSON pointer")
	}
	if p.TTLSeconds < 0 || p.TTLSeconds > 3600 {
		return fmt.Errorf("oast probe ttl_seconds must be 0..3600")
	}
	values, ok := requestScalarValues(spec)
	if !ok {
		return fmt.Errorf("oast probe requires a bounded GET query or urlencoded/JSON request body")
	}
	if len(values[p.Parameter]) != 1 {
		return fmt.Errorf("oast probe requires exactly one scalar value for the selected parameter")
	}
	return nil
}

// validOASTParameter accepts a plain query/form name or, for JSON bodies, an
// RFC 6901 pointer whose final segment must not look like a credential.
func validOASTParameter(spec RequestSpec, name string) bool {
	segments := []string{name}
	if strings.HasPrefix(name, "/") {
		if !strings.HasPrefix(strings.ToLower(spec.Headers.Get("Content-Type")), "application/json") {
			return false
		}
		parsed, ok := parseJSONPointer(name)
		if !ok || len(parsed) == 0 || len(parsed) > jsonProbeDepthLimit {
			return false
		}
		segments = parsed
		for _, segment := range segments {
			if !parameterFuzzNamePattern.MatchString(segment) {
				return false
			}
		}
		return !sensitiveInput(segments[len(segments)-1])
	}
	return parameterFuzzNamePattern.MatchString(name) && !sensitiveInput(name)
}

// requestScalarValues returns the inputs an explicit request already carries.
func requestScalarValues(spec RequestSpec) (url.Values, bool) {
	if spec.Method == "GET" {
		u, err := url.Parse(spec.URL)
		if err != nil {
			return nil, false
		}
		return u.Query(), true
	}
	if strings.HasPrefix(strings.ToLower(spec.Headers.Get("Content-Type")), "application/json") {
		values, valid, _ := jsonScalarValues(spec.Body)
		return values, valid
	}
	if strings.HasPrefix(strings.ToLower(spec.Headers.Get("Content-Type")), "application/x-www-form-urlencoded") {
		values, err := url.ParseQuery(spec.Body)
		if err != nil {
			return nil, false
		}
		return values, true
	}
	return nil, false
}

// prepareOASTProbe replaces the operator's placeholder with a unique callback URL
// and returns the token that binds the value to this exact request.
func (e *Engine) prepareOASTProbe(contextID string, spec RequestSpec) (RequestSpec, *oast.Token, error) {
	if spec.OASTProbe == nil {
		return spec, nil, nil
	}
	if e.oastBase == "" {
		return spec, nil, fmt.Errorf("oast_probe requires an explicit --oast-callback base URL")
	}
	ttl := oastProbeTTL
	if spec.OASTProbe.TTLSeconds > 0 {
		ttl = time.Duration(spec.OASTProbe.TTLSeconds) * time.Second
	}
	issued := time.Now().UTC()
	token, err := oast.NewToken(e.ID(), contextID, spec.Method, e.Scrub(redact.URL(spec.URL)), spec.OASTProbe.Parameter, issued, ttl)
	if err != nil {
		return spec, nil, err
	}
	injected, ok := setRequestValue(spec, spec.OASTProbe.Parameter, oast.CallbackURL(e.oastBase, token.Token))
	if !ok {
		return spec, nil, fmt.Errorf("oast probe could not bind the selected parameter; unsupported body shape")
	}
	return injected, &token, nil
}

// OASTRegistry returns the injected token registry for private persistence.
func (e *Engine) OASTRegistry() oast.Registry {
	registry := oast.Registry{SchemaVersion: oast.SchemaVersion, ScanID: e.ID(), Callback: e.oastBase, Correlation: oast.CorrelationNote, IssuedAt: time.Now().UTC()}
	registry.Tokens = append(registry.Tokens, e.oastRegistry.Tokens...)
	return registry
}

func (e *Engine) registerOASTToken(token oast.Token) {
	if err := e.oastRegistry.Add(token); err != nil {
		e.issue("oast", token.URL, "callback token not registered: "+err.Error())
	}
}

// CorrelateOAST maps collected callbacks to the requests that carried each token.
// It returns potential leads only: an arriving callback proves an out-of-band
// request, not data access, protocol support or exploitability.
func (e *Engine) CorrelateOAST(hits oast.Hits, now time.Time) ([]model.Finding, model.OASTSummary) {
	registry := e.OASTRegistry()
	correlation := oast.Correlate(registry, hits, now)
	summary := model.OASTSummary{
		Callback: e.oastBase, Tokens: len(registry.Tokens), CollectedHits: len(hits.Hits),
		Matched: len(correlation.Matched), ExpiredTokens: correlation.ExpiredTokens,
		UnknownHits: correlation.UnknownHits, ExpiredHits: correlation.ExpiredHits,
		DuplicateHits: correlation.DuplicateHits, OutsideWindow: correlation.OutsideWindow,
		Truncated: hits.Truncated, Status: "correlated", Note: oast.CorrelationNote,
	}
	findings := []model.Finding{}
	for _, match := range correlation.Matched {
		methods := "unspecified"
		if len(match.Methods) > 0 {
			methods = strings.Join(match.Methods, ",")
		}
		evidence := fmt.Sprintf("The target requested the unique callback URL %d time(s) between %s and %s (methods: %s). It was injected into parameter %q of %s. Callback reception proves an out-of-band request reached the collector; it does not establish data access, protocol support, or exploitability.",
			match.HitCount, match.First.Format(time.RFC3339), match.Last.Format(time.RFC3339), methods, match.Token.Parameter, match.Token.RequestID)
		finding, added := e.newFinding(match.Token.RequestID, "potential", "medium", "Target-originated OAST callback", match.Token.URL, match.Token.Parameter, evidence)
		if added {
			findings = append(findings, finding)
		}
	}
	return findings, summary
}

// newFinding mirrors addContext hashing and scrubbing for verdict stages that run
// after the crawl result was already materialised.
func (e *Engine) newFinding(contextID, status, severity, title, raw, param, evidence string) (model.Finding, bool) {
	u, _ := url.Parse(raw)
	keyURL := raw
	if u != nil {
		q := u.Query()
		for k := range q {
			q.Set(k, "")
		}
		u.RawQuery = q.Encode()
		keyURL = u.String()
	}
	sum := sha256.Sum256([]byte(contextID + "|" + title + "|" + keyURL + "|" + param))
	id := hex.EncodeToString(sum[:16])
	if e.seenFindings[id] {
		return model.Finding{}, false
	}
	e.seenFindings[id] = true
	return model.Finding{ContextID: contextID, ID: id, Status: status, Severity: severity, Title: e.Scrub(title), URL: e.Scrub(redact.URL(raw)), Parameter: e.Scrub(param), Tool: "anubis-builtin/0.2", Evidence: e.Scrub(evidence), PoC: e.CurlPoC(raw)}, true
}

// OASTTokens returns the tokens in deterministic order for CLI output.
func (e *Engine) OASTTokens() []oast.Token {
	tokens := append([]oast.Token(nil), e.oastRegistry.Tokens...)
	sort.SliceStable(tokens, func(i, j int) bool { return tokens[i].Issued.Before(tokens[j].Issued) })
	return tokens
}
