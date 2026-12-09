package scan

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestSQLGetReplayPreservesRequestHeaders(t *testing.T) {
	for _, cap := range []int{0, 40} {
		for _, vulnerable := range []bool{false, true} {
			t.Run(fmt.Sprintf("cap=%d/vulnerable=%t", cap, vulnerable), func(t *testing.T) {
				calls := 0
				baseline := strings.Repeat("stable results ", 20)
				e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxRequests: cap, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					calls++
					if r.Header.Get("X-Lab-Session") != "fixture-session" || r.Header.Get("Accept") != "application/json" {
						t.Errorf("request context lost on SQL replay: %v", r.Header)
					}
					body := baseline
					if vulnerable && strings.HasSuffix(r.URL.Query().Get("id"), "'") {
						body = "You have an error in your SQL syntax"
					}
					return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
				})})
				if err != nil {
					t.Fatal(err)
				}
				e.sqlInjection(context.Background(), sqlTarget{Method: "GET", URL: "http://lab.example/search?id=1", Key: "id", Headers: http.Header{"X-Lab-Session": {"fixture-session"}, "Accept": {"application/json"}}, Values: url.Values{"id": {"1"}}, Baseline: response{Status: 200, Body: []byte(baseline)}, BaselineKnown: true})
				verified := 0
				e.SanitizeResult(&e.result)
				e.SanitizeResult(&e.result)
				for _, finding := range e.result.Findings {
					if finding.Status == "verified" {
						verified++
						if strings.Count(finding.PoC, "X-Lab-Session: [REDACTED]") != 1 || strings.Count(finding.PoC, "Accept: [REDACTED]") != 1 || strings.Contains(finding.PoC, "fixture-session") {
							t.Fatalf("request header reproduction context lost or leaked: %s", finding.PoC)
						}
					}
				}
				want := 0
				if vulnerable {
					want = 1
				}
				if calls == 0 || verified != want {
					t.Fatalf("calls=%d verified=%d want=%d", calls, verified, want)
				}
			})
		}
	}
}

func TestUnlimitedSQLProbingIsNotBlockedByZeroRequestBudget(t *testing.T) {
	if got := (&Engine{}).sqlProbeLimit(); got != maxSQLParameters {
		t.Fatalf("unlimited SQL parameter allowance = %d, want %d", got, maxSQLParameters)
	}
	calls := 0
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(strings.Repeat("stable baseline body ", 20)))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.sqlInjection(context.Background(), sqlTarget{
		Method: "GET", URL: "http://lab.example/search?q=baseline", Key: "q",
		Values:        url.Values{"q": []string{"baseline"}},
		Baseline:      response{Status: 200, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: []byte(strings.Repeat("stable baseline body ", 20))},
		BaselineKnown: true,
	})
	if e.sqlProbes != 1 || calls == 0 {
		t.Fatalf("unlimited SQL probe was skipped: probes=%d requests=%d issues=%+v", e.sqlProbes, calls, e.result.Issues)
	}
}

func TestDatabaseErrorSignatures(t *testing.T) {
	positive := map[string]string{
		"mysql":      `{"code":"ER_PARSE_ERROR","sqlMessage":"You have an error in your SQL syntax; check the manual"}`,
		"postgres":   `ERROR: syntax error at or near "'"`,
		"mssql":      `System.Data.SqlClient.SqlException: Unclosed quotation mark after the character string ''.`,
		"oracle":     `ORA-00933: SQL command not properly ended`,
		"sqlite":     `near "'": syntax error`,
		"sequelize":  `SequelizeDatabaseError: ER_BAD_FIELD_ERROR`,
		"php-pdo":    `PDOException: SQLSTATE[42000]: Syntax error`,
		"postgresql": `unterminated quoted string at or near "'"`,
		"h2":         `org.h2.jdbc.JdbcSQLSyntaxErrorException: Syntax error in SQL statement`,
	}
	for name, body := range positive {
		if databaseError([]byte(body)) == "" {
			t.Errorf("%s signature not recognised", name)
		}
	}
	// Prose, generic error pages and framework noise must not match: a scanner that
	// reports these as SQL injection is unusable.
	for _, body := range []string{
		`<p>This page explains SQL injection and how to prevent it.</p>`,
		`<p>SQL error handling guide</p>`,
		`PHP Parse error: syntax error, unexpected '}' in /var/www/index.php`,
		`<p>Database connection failed: timeout</p>`,
		`<html><body>Invalid input, please try again</body></html>`,
		`Warning: mysql_fetch_array() expects parameter 1 to be resource`,
		`org.h2.jdbc.JdbcSQLDataException: Data conversion error converting "null"`,
	} {
		if family := databaseError([]byte(body)); family != "" {
			t.Errorf("false positive %q for %q", family, body)
		}
	}
}

func TestSQLControlMustBeComparable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"normal", 200, "ordinary response", true},
		{"session-expired", 401, "login required", false},
		{"waf", 403, "access denied", false},
		{"rate-limit", 429, "slow down", false},
		{"upstream-failure", 502, "bad gateway", false},
		{"distinct-driver-error", 500, "ER_BAD_FIELD_ERROR", true},
		{"distinct-mysqli-error", 500, "mysqli_sql_exception: Unknown column 'abc' in 'where clause'", true},
		{"same-driver-error", 500, "You have an error in your SQL syntax", false},
		{"truncated-control", 200, strings.Repeat("x", 9<<20), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				status, body := 500, "You have an error in your SQL syntax"
				if r.URL.Query().Get("id") == "10" {
					status, body = tc.status, tc.body
				}
				return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})})
			if err != nil {
				t.Fatal(err)
			}
			target := sqlTarget{Method: "GET", URL: "http://lab.example/search?id=1", Key: "id", Values: url.Values{"id": {"1"}}, Baseline: response{Status: 200, Body: []byte("ordinary response")}, BaselineKnown: true}
			if got := e.sqlErrorBased(context.Background(), target, "1"); got != tc.want {
				t.Fatalf("verified=%t want=%t", got, tc.want)
			}
		})
	}
}

func TestControlValueKeepsNumericContext(t *testing.T) {
	cases := map[string]string{
		"1":      "10",
		"-7":     "-70",
		"000123": "0001230",
		"abc":    "abcanubisq",
		"1.5":    "1.5anubisq",
		"1e3":    "1e3anubisq",
	}
	for in, want := range cases {
		if got := controlValue(in); got != want {
			t.Errorf("controlValue(%q)=%q want %q", in, got, want)
		}
	}
}

func TestBodySimilarityShape(t *testing.T) {
	base := []byte("<html><body><table><tr><td>1</td><td>row one</td></tr></table></body></html>")
	same := []byte("<html><body><table><tr><td>1</td><td>row one</td></tr></table></body></html>")
	dropped := []byte("<html><body><table></table></body></html>")
	if bodySimilarity(base, same) != 1 {
		t.Fatal("identical bodies are not similar")
	}
	if bodySimilarity(base, dropped) > 0.9 {
		t.Fatal("a removed result table was still treated as similar")
	}
	if bodySimilarity(nil, nil) != 1 || bodySimilarity(nil, base) != 0 {
		t.Fatal("empty body handling changed")
	}
}

func TestBooleanVariantsFollowValueShape(t *testing.T) {
	if got := booleanVariants("1"); len(got) != 1 || got[0].name != "numeric" {
		t.Fatalf("numeric value got %+v", got)
	}
	if got := booleanVariants("admin"); len(got) != 2 || got[1].name != "quoted" {
		t.Fatalf("string value got %+v", got)
	}
}
