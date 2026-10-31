package redact

import (
	"net/url"
	"regexp"
	"strings"
)

var secrets = regexp.MustCompile(`(?i)(authorization|password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|cookie)(["'\s:=]+)([^\s"'<>;,]+)`)
var ansi = regexp.MustCompile("\x1b\\[[0-9;]*[a-zA-Z]")
var auth = regexp.MustCompile(`(?i)(authorization|proxy-authorization)\s*[:=]\s*(Bearer|Basic)\s+[^\s"'<>]+`)
var headers = regexp.MustCompile(`(?im)^(authorization|proxy-authorization|cookie|set-cookie)\s*:[^\r\n]*`)

func Text(s string) string {
	s = headers.ReplaceAllString(s, "$1: [REDACTED]")
	s = auth.ReplaceAllString(s, "$1: [REDACTED]")
	s = ansi.ReplaceAllString(s, "")
	s = strings.Map(func(r rune) rune {
		if r < 32 && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, s)
	return secrets.ReplaceAllString(s, "$1$2[REDACTED]")
}

func URL(raw string) string {
	u, e := url.Parse(raw)
	if e != nil {
		return Text(raw)
	}
	u.User = nil
	q := u.Query()
	for k := range q {
		l := strings.ToLower(k)
		if strings.Contains(l, "token") || strings.Contains(l, "secret") || strings.Contains(l, "pass") || strings.Contains(l, "key") || strings.Contains(l, "session") {
			q.Set(k, "REDACTED")
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func Shell(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
