package scan

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"anubis/internal/model"
	"anubis/internal/redact"
)

var headerName = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

func validHeaderValue(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] == 127 || value[i] < 32 && value[i] != '\t' {
			return false
		}
	}
	return true
}

// ParseHeaders accepts repeatable curl-style header lines without exposing values
// in validation errors. Routing and hop-by-hop headers cannot override the gateway.
func ParseHeaders(lines []string) (http.Header, error) {
	h := http.Header{}
	for i, line := range lines {
		name, value, ok := strings.Cut(line, ":")
		if !ok || !headerName.MatchString(name) || !validHeaderValue(value) {
			return nil, fmt.Errorf("invalid header at entry %d: expected Name: value without control characters", i+1)
		}
		switch strings.ToLower(name) {
		case "host", "content-length", "transfer-encoding", "connection", "upgrade", "proxy-authorization", "proxy-connection", "proxy-authenticate", "keep-alive", "te", "trailer", "accept-encoding":
			return nil, fmt.Errorf("header at entry %d overrides transport or routing and is unsupported", i+1)
		}
		h.Add(name, strings.TrimSpace(value))
	}
	return h, nil
}

func origin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || strings.Contains(u.Hostname(), "*") || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	p := u.Port()
	if p == "" {
		p = "80"
		if u.Scheme == "https" {
			p = "443"
		}
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")), p)
}

func (e *Engine) headerNames(raw string) []string {
	if !e.http.headerOrigins[origin(raw)] {
		return nil
	}
	names := []string{}
	for name := range e.options.Headers {
		names = append(names, name)
	}
	if e.options.Cookies != nil {
		names = append(names, "Cookie")
	}
	sort.Strings(names)
	return names
}

// CurlPoC deliberately requires the operator to supply credentials again.
func (e *Engine) CurlPoC(raw string) string {
	cmd := "curl --globoff --path-as-is --max-time 20 -i"
	for _, name := range e.headerNames(raw) {
		for range e.options.Headers[name] {
			cmd += " -H " + redact.Shell(name+": [REDACTED]")
		}
	}
	if e.options.Cookies != nil && e.http.headerOrigins[origin(raw)] {
		cmd += " --cookie /path/to/private-cookies.txt"
	}
	return cmd + " -- " + redact.Shell(e.Scrub(redact.URL(raw)))
}

// Scrub removes configured values, token/cookie components and common encodings
// before generic redaction. Configured values are immutable; runtime values are
// copied under the fetcher lock for concurrent gateway use.
func (e *Engine) Scrub(s string) string {
	e.http.mu.Lock()
	dynamic := append([]string(nil), e.http.dynamicSecrets...)
	e.http.mu.Unlock()
	for _, secret := range dynamic {
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
	}
	for _, secret := range e.secrets {
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
	}
	return redact.Text(s)
}

func headerSecrets(h http.Header) []string {
	set := map[string]bool{}
	add := func(s string) {
		// Short public settings (e.g. security=low, X-Retry: 1) must not
		// destroy unrelated URLs or prose by global substring replacement.
		// Complete header lines are scrubbed separately below.
		if len(s) < 6 {
			return
		}
		set[s] = true
		set[url.QueryEscape(s)] = true
		set[url.PathEscape(s)] = true
		b, _ := json.Marshal(s)
		set[string(b[1:len(b)-1])] = true
	}
	for name, values := range h {
		for _, value := range values {
			set[name+": "+value] = true
			set[name+":"+value] = true
			set[strings.ToLower(name)+": "+value] = true
			set[strings.ToLower(name)+":"+value] = true
			add(value)
			if strings.EqualFold(name, "Authorization") {
				_, token, ok := strings.Cut(value, " ")
				if ok {
					add(strings.TrimSpace(token))
				}
			}
			if strings.EqualFold(name, "Cookie") {
				for _, part := range strings.Split(value, ";") {
					_, v, ok := strings.Cut(strings.TrimSpace(part), "=")
					if ok {
						add(strings.Trim(v, "\""))
					}
				}
			}
		}
	}
	secrets := []string{}
	for s := range set {
		secrets = append(secrets, s)
	}
	sort.Slice(secrets, func(i, j int) bool {
		if len(secrets[i]) == len(secrets[j]) {
			return secrets[i] < secrets[j]
		}
		return len(secrets[i]) > len(secrets[j])
	})
	return secrets
}

// SanitizeResult covers external-tool results as well as built-in evidence.
// It never modifies classification, IDs, timestamps or counts.
func (e *Engine) SanitizeResult(r *model.Result) {
	for i := range r.Endpoints {
		p := &r.Endpoints[i]
		p.URL = e.Scrub(redact.URL(p.URL))
		p.ContentType = e.Scrub(p.ContentType)
		p.Source = e.Scrub(p.Source)
	}
	for i := range r.Surfaces {
		p := &r.Surfaces[i]
		p.URL = e.Scrub(redact.URL(p.URL))
		p.Source = e.Scrub(p.Source)
		p.Reason = e.Scrub(p.Reason)
		for j := range p.Inputs {
			p.Inputs[j] = e.Scrub(p.Inputs[j])
		}
	}
	for i := range r.Findings {
		p := &r.Findings[i]
		// Rebuild authenticated tool PoCs before scrubbing the finding URL.
		if len(e.headerNames(p.URL)) > 0 && !strings.Contains(p.PoC, "--request POST") {
			p.PoC = e.CurlPoC(p.URL)
		}
		// Preserve request-specific context after rebuilding global auth hints.
		// Values never enter the finding; the operator supplies them at replay.
		if len(p.RequiredHeaders) > 0 {
			base, target, ok := strings.Cut(p.PoC, " -- ")
			if ok {
				for _, name := range p.RequiredHeaders {
					if !headerName.MatchString(name) {
						continue
					}
					needle := " -h " + strings.ToLower(redact.Shell(name+": "))
					needle = strings.TrimSuffix(needle, "'")
					if !strings.Contains(strings.ToLower(base), needle) {
						base += " -H " + redact.Shell(name+": [REDACTED]")
					}
				}
				p.PoC = base + " -- " + target
			}
		}
		p.Title = e.Scrub(p.Title)
		p.URL = e.Scrub(redact.URL(p.URL))
		p.Parameter = e.Scrub(p.Parameter)
		p.Evidence = e.Scrub(p.Evidence)
		p.PoC = e.Scrub(p.PoC)
		p.Tool = e.Scrub(p.Tool)
	}
	for i := range r.Issues {
		p := &r.Issues[i]
		p.URL = e.Scrub(redact.URL(p.URL))
		p.Reason = e.Scrub(p.Reason)
	}
}
