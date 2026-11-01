package scan

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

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
