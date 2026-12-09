package scan

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"anubis/internal/redact"
)

// SQL injection verification is deliberately two-tiered.
//
// Error-based detection can be *verified* because a database driver emitted a
// concrete syntax-error string for the injected value that the original value
// and a benign-suffix control did not produce, and the same signature appeared
// again on a repeat request. That is a positive signature plus a control plus a
// repeated identical observation -- the same evidence bar as the disclosure
// probes.
//
// Boolean differential detection cannot reach that bar from the outside: a body
// that changes when `AND 1=1` becomes `AND 1=2` is consistent with injection but
// also with application logic. It therefore stays `potential` and says so.
const maxSQLParameters = 500

// sqlProbeLimit scales the number of parameters that receive SQL probes with the
// scan budget: a 40-request scan cannot afford 40 candidates, and a 500-request
// scan would leave most real endpoints unassessed at the old fixed cap of 12.
func (e *Engine) sqlProbeLimit() int {
	if e.options.MaxRequests == 0 {
		return maxSQLParameters
	}
	return max(8, min(e.options.MaxRequests/8, maxSQLParameters))
}

// Database error signatures are concrete driver/framework phrases. Generic words
// ("sql", "error", "syntax") are deliberately absent: a page that merely mentions
// SQL in prose must not be reported as injectable.
var dbErrorPatterns = []struct {
	family string
	re     *regexp.Regexp
}{
	{"MySQL/MariaDB", regexp.MustCompile(`(?i)you have an error in your sql syntax`)},
	{"MySQL unknown column", regexp.MustCompile(`(?i)mysqli_sql_exception:\s*Unknown column`)},
	{"MySQL driver", regexp.MustCompile(`(?i)"?\bER_(PARSE_ERROR|BAD_FIELD_ERROR|NO_SUCH_TABLE|OPERAND_COLUMNS|SP_|TRUNCATED_WRONG_VALUE)\b"?`)},
	{"MariaDB driver", regexp.MustCompile(`(?i)MariaDB server version for the right syntax`)},
	{"PostgreSQL", regexp.MustCompile(`(?i)(pg_query\(\)|pg_exec\(\)|unterminated quoted string at or near|syntax error at or near)`)},
	{"MSSQL", regexp.MustCompile(`(?i)(unclosed quotation mark after the character string|incorrect syntax near|microsoft ole db provider for sql server|system\.data\.sqlclient)`)},
	{"Oracle", regexp.MustCompile(`(?i)(ORA-0(09\d{2}|10\d{2}|17\d{2})|quoted string not properly terminated)`)},
	{"SQLite", regexp.MustCompile(`(?i)(SQLITE_(ERROR|MISUSE)|sqlite3?\.(operational|programming)error|near "[^"]{0,64}": syntax error)`)},
	{"PDO/SQLSTATE", regexp.MustCompile(`(?i)(SQLSTATE\[[0-9A-Z]{5}\]|PDOException)`)},
	{"Sequelize", regexp.MustCompile(`(?i)sequelizedatabaseerror`)},
	{"Hibernate", regexp.MustCompile(`(?i)org\.hibernate\.(exception|QueryException)`)},
	{"H2", regexp.MustCompile(`(?i)org\.h2\.jdbc\.JdbcSQLSyntaxErrorException`)},
	{"Django", regexp.MustCompile(`(?i)django\.db\.utils\.(OperationalError|ProgrammingError)`)},
}

// databaseError returns the family of the first concrete database error signature
// in the body, or "" when there is none.
func databaseError(body []byte) string {
	for _, p := range dbErrorPatterns {
		if p.re.Match(body) {
			return p.family
		}
	}
	return ""
}

// sqlTarget is one replayable parameter context: a GET query parameter,
// urlencoded POST form field, or top-level scalar in an explicit JSON POST.
type sqlTarget struct {
	ContextID     string
	Method        string
	URL           string
	Headers       http.Header
	TokenSource   string
	TokenField    string
	Values        url.Values
	JSONBody      string
	Key           string
	Baseline      response
	BaselineKnown bool
}

// replay resends the same request with the parameter set to value. Everything
// else (method, body fields, headers, token preflight) is preserved so the
// comparison isolates the parameter.
func (e *Engine) replayWith(ctx context.Context, t sqlTarget, value string) (response, error) {
	if t.JSONBody != "" {
		body, ok := replaceJSONField(t.JSONBody, t.Key, value)
		if !ok {
			return response{}, fmt.Errorf("cannot replace JSON scalar %q", t.Key)
		}
		headers := http.Header{}
		for k, vs := range t.Headers {
			headers[k] = append([]string(nil), vs...)
		}
		return e.http.request(ctx, RequestSpec{URL: t.URL, Method: "POST", Headers: headers, Body: body, TokenSourceURL: t.TokenSource, TokenField: t.TokenField}, stageVerify)
	}
	values := url.Values{}
	for k, vs := range t.Values {
		values[k] = append([]string(nil), vs...)
	}
	values.Set(t.Key, value)
	if t.Method == "POST" {
		headers := http.Header{}
		for k, vs := range t.Headers {
			headers[k] = append([]string(nil), vs...)
		}
		if headers.Get("Content-Type") == "" {
			headers.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		return e.http.request(ctx, RequestSpec{URL: t.URL, Method: "POST", Headers: headers, Body: values.Encode(), TokenSourceURL: t.TokenSource, TokenField: t.TokenField}, stageVerify)
	}
	u, err := url.Parse(t.URL)
	if err != nil {
		return response{}, err
	}
	u.RawQuery = values.Encode()
	// A GET probe must repeat the same token preflight as the original request.
	// Without it, a token-protected endpoint answers with an error page and the
	// comparison would silently test the wrong response.
	return e.http.request(ctx, RequestSpec{URL: u.String(), Method: "GET", Headers: t.Headers.Clone(), TokenSourceURL: t.TokenSource, TokenField: t.TokenField}, stageVerify)
}

// sqlInjection runs the bounded probe set for one parameter. It never reports a
// finding without a control response that behaves differently.
func (e *Engine) sqlInjection(ctx context.Context, t sqlTarget) {
	if ctx.Err() != nil || t.Key == "" || sensitiveInput(t.Key) {
		return
	}
	if e.sqlProbes >= e.sqlProbeLimit() {
		if !e.sqlLimitNoted {
			e.issue("coverage", "", fmt.Sprintf("SQL injection probes limited to %d parameters per scan; later parameters are unassessed", e.sqlProbeLimit()))
			e.sqlLimitNoted = true
		}
		return
	}
	// Leave the last quarter of the budget for the disclosure and source-map
	// verifiers: injection probing is unbounded work and must not starve them.
	e.http.mu.Lock()
	used := e.http.requests
	e.http.mu.Unlock()
	if e.http.maxRequests > 0 && used >= e.http.maxRequests*3/4 {
		if !e.sqlBudgetNoted {
			e.issue("coverage", "", "SQL injection probing stopped early to leave request budget for the remaining built-in verifiers; later parameters are unassessed")
			e.sqlBudgetNoted = true
		}
		return
	}
	e.sqlProbes++
	if e.sqlSeen == nil {
		e.sqlSeen = map[string]bool{}
	}
	// One finding per path+parameter: the same injectable field discovered through
	// two query-string shapes is one vulnerability, and re-probing it only spends
	// the verification budget.
	if u, err := url.Parse(t.URL); err == nil {
		seen := u.Scheme + "://" + u.Host + u.Path + "|" + t.Method + "|" + t.Key
		if e.sqlSeen[seen] {
			return
		}
		e.sqlSeen[seen] = true
	}
	original := t.Values.Get(t.Key)
	if len(original) > 1024 {
		return
	}
	baseline := t.Baseline
	if !t.BaselineKnown {
		return
	}
	// An error page is not a baseline: the comparison would attribute a
	// pre-existing driver error to the injected quote.
	if databaseError(baseline.Body) != "" {
		return
	}
	if e.sqlErrorBased(ctx, t, original) {
		return
	}
	e.sqlBooleanDifferential(ctx, t, original)
}

var numericValue = regexp.MustCompile(`^-?[0-9]{1,18}$`)

// controlValue picks a benign variant of the same parameter. A numeric context
// must stay numeric: appending letters to `1` produces `1anubisq`, which is itself
// a SQL syntax error in `WHERE id = 1anubisq` and would invalidate the control.
func controlValue(original string) string {
	if numericValue.MatchString(original) {
		return original + "0"
	}
	return original + "anubisq"
}

// sqlErrorBased returns true when it produced a verified finding.
func (e *Engine) sqlErrorBased(ctx context.Context, t sqlTarget, original string) bool {
	if t.Baseline.Truncated || t.Baseline.Status < 200 || t.Baseline.Status >= 300 {
		return false
	}
	payload := original + "'"
	probe, err := e.replayWith(ctx, t, payload)
	if err != nil {
		e.fetchIssue("sqli", t.URL, err)
		return false
	}
	family := databaseError(probe.Body)
	if family == "" || probe.Truncated {
		return false
	}
	// A matching status is the normal case. A server error is also accepted because
	// the classic PHP/Java failure mode returns HTTP 500 with the driver message in
	// the body; a 4xx (a WAF or a validation rejection) is not, because a block page
	// can quote an arbitrary signature without the query ever reaching the database.
	if probe.Status != t.Baseline.Status && (probe.Status < 500 || t.Baseline.Status >= 400) {
		return false
	}
	// Control: a benign variant of the same value must not produce the same driver
	// error. A *different* error is informative (for example "unknown column" for a
	// non-numeric value versus a syntax error for the quote) and does not invalidate
	// the probe, because it proves the quote itself changed the parse.
	control, err := e.replayWith(ctx, t, controlValue(original))
	if err != nil {
		e.fetchIssue("sqli", t.URL, err)
		return false
	}
	controlFamily := databaseError(control.Body)
	if control.Truncated || control.Status < 200 || control.Status >= 300 && !(control.Status >= 500 && controlFamily != "") {
		e.issue("coverage", t.URL, "SQL comparison control was incomplete or did not establish a comparable application response; error-based verification withheld")
		return false
	}
	if controlFamily == family {
		return false
	}
	// Confirmation: the identical signature must appear again on the same status.
	confirm, err := e.replayWith(ctx, t, payload)
	if err != nil {
		e.fetchIssue("sqli", t.URL, err)
		return false
	}
	if confirm.Truncated || confirm.Status != probe.Status || databaseError(confirm.Body) != family {
		return false
	}
	target := t.URL
	if t.Method != "POST" {
		u, err := url.Parse(t.URL)
		if err != nil {
			return false
		}
		q := u.Query()
		q.Set(t.Key, payload)
		u.RawQuery = q.Encode()
		target = u.String()
	}
	evidence := fmt.Sprintf("A single-quote suffix on parameter %q produced a %s syntax-error signature that the original value and a benign-suffix control did not; the identical signature appeared again on a repeat request. The driver message is not reproduced here because it can quote the server-side query. Manual exploitation is still required to establish impact.", t.Key, family)
	e.addSQLFinding(t, "verified", "high", "Error-based SQL injection", target, payload, evidence)
	return true
}

// booleanVariants keeps request cost proportional to the likely context. Numeric
// values get the numeric conjunct pair; other values additionally get the
// quote-closed pair, because a numeric conjunct cannot complete a string literal.
func booleanVariants(original string) []struct{ name, truthy, falsy string } {
	variants := []struct{ name, truthy, falsy string }{{"numeric", " AND 1=1", " AND 1=2"}}
	if !numericValue.MatchString(original) {
		variants = append(variants, struct{ name, truthy, falsy string }{"quoted", "' AND '1'='1' -- ", "' AND '1'='2' -- "})
	}
	return variants
}

// sqlBooleanDifferential records a `potential` verdict when the falsy conjunct
// changes the response, the truthy conjunct matches the original response and the
// falsy response is stable. Application logic can produce the same pattern, so
// this never becomes verified without an independent channel (OAST or manual
// exploitation).
func (e *Engine) sqlBooleanDifferential(ctx context.Context, t sqlTarget, original string) {
	if len(t.Baseline.Body) < 256 || t.Baseline.Truncated || t.Baseline.Status != 200 {
		return
	}
	for _, variant := range booleanVariants(original) {
		truthy, err := e.replayWith(ctx, t, original+variant.truthy)
		if err != nil {
			e.fetchIssue("sqli", t.URL, err)
			return
		}
		falsy, err := e.replayWith(ctx, t, original+variant.falsy)
		if err != nil {
			e.fetchIssue("sqli", t.URL, err)
			return
		}
		if truthy.Status != 200 || falsy.Status != 200 || truthy.Truncated || falsy.Truncated {
			continue
		}
		if bodySimilarity(t.Baseline.Body, truthy.Body) < 0.95 || bodySimilarity(t.Baseline.Body, falsy.Body) > 0.90 {
			continue
		}
		repeat, err := e.replayWith(ctx, t, original+variant.falsy)
		if err != nil {
			e.fetchIssue("sqli", t.URL, err)
			return
		}
		if repeat.Truncated || repeat.Status != falsy.Status || bodySimilarity(falsy.Body, repeat.Body) < 0.95 {
			continue
		}
		target := t.URL
		if t.Method != "POST" {
			u, err := url.Parse(t.URL)
			if err != nil {
				return
			}
			q := u.Query()
			q.Set(t.Key, original+variant.falsy)
			u.RawQuery = q.Encode()
			target = u.String()
		}
		evidence := fmt.Sprintf("Parameter %q (%s variant) returned a response matching the original when a truthy conjunct was appended, and a different but stable response when the conjunct was falsified. This is a differential signal: it is consistent with SQL injection but can also be produced by application logic, so it is not a verified vulnerability. Confirm manually with a comment-truncated payload and evaluate impact.", t.Key, variant.name)
		e.addSQLFinding(t, "potential", "medium", "Boolean-based SQL injection differential", target, original+variant.falsy, evidence)
		return
	}
}

// addSQLFinding records the finding and, for a POST probe, rebuilds the curl PoC
// with the exact body that was sent so the operator can replay it by hand.
func (e *Engine) addSQLFinding(t sqlTarget, status, severity, title, target, payload, evidence string) {
	before := len(e.result.Findings)
	e.addContext(t.ContextID, status, severity, title, target, t.Key, evidence)
	if len(e.result.Findings) == before {
		return
	}
	f := &e.result.Findings[len(e.result.Findings)-1]
	for name := range t.Headers {
		f.RequiredHeaders = append(f.RequiredHeaders, http.CanonicalHeaderKey(name))
	}
	sort.Strings(f.RequiredHeaders)
	if t.Method != "POST" {
		return
	}
	values := url.Values{}
	for k, vs := range t.Values {
		values[k] = append([]string(nil), vs...)
	}
	values.Set(t.Key, payload)
	f.Method = "POST"
	base, _, _ := strings.Cut(e.CurlPoC(t.URL), " -- ")
	if t.JSONBody != "" {
		body, ok := replaceJSONField(t.JSONBody, t.Key, payload)
		if !ok {
			return
		}
		f.PoC = base + " --request POST -H 'Content-Type: application/json' --data-raw " + redactShell(e.scrubRequestBody(body, "application/json", t.TokenField)) + " -- " + redactShell(e.Scrub(redact.URL(t.URL)))
		return
	}
	f.PoC = base + " --request POST -H 'Content-Type: application/x-www-form-urlencoded' --data-raw " + redactShell(e.Scrub(values.Encode())) + " -- " + redactShell(e.Scrub(redact.URL(t.URL)))
}

func redactShell(s string) string { return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'" }

// bodySimilarity is a shingle Jaccard ratio over 4-byte windows. It is stable for
// pages whose only difference is an injected string and drops sharply when a page
// genuinely changes shape (a result row disappearing, an error page).
func bodySimilarity(a, b []byte) float64 {
	if len(a) == 0 || len(b) == 0 {
		if len(a) == 0 && len(b) == 0 {
			return 1
		}
		return 0
	}
	step := 1
	if n := max(len(a), len(b)); n > 2_000_000 {
		step = n/200_000 + 1
	}
	sa, sb := shingles(a, step), shingles(b, step)
	if len(sa) == 0 || len(sb) == 0 {
		return 0
	}
	common := 0
	for s := range sa {
		if _, ok := sb[s]; ok {
			common++
		}
	}
	union := len(sa) + len(sb) - common
	if union == 0 {
		return 1
	}
	return float64(common) / float64(union)
}

func shingles(body []byte, step int) map[uint64]struct{} {
	const width = 4
	set := make(map[uint64]struct{}, min(len(body)/step+1, 210000))
	if len(body) < width {
		set[fnv1a(body)] = struct{}{}
		return set
	}
	for i := 0; i+width <= len(body); i += step {
		set[fnv1a(body[i:i+width])] = struct{}{}
	}
	return set
}

func fnv1a(b []byte) uint64 {
	const offset, prime = 14695981039346656037, 1099511628211
	h := uint64(offset)
	for _, c := range b {
		h ^= uint64(c)
		h *= prime
	}
	return h
}
