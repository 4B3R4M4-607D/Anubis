// Package scope implements explicit host and URL scope rules. Exclusions win.
package scope

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"strings"
)

type Rule struct {
	Host     string `json:"host"`
	Wildcard bool   `json:"wildcard"`
	Pattern  bool   `json:"pattern,omitempty"`
	Scheme   string `json:"scheme,omitempty"`
	Port     string `json:"port,omitempty"`
	Path     string `json:"path,omitempty"`
}

type Policy struct{ Include, Exclude []Rule }

func Parse(raw string) (Rule, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Rule{}, fmt.Errorf("empty scope rule")
	}
	if strings.HasPrefix(raw, "http://.") || strings.HasPrefix(raw, "https://.") {
		scheme, rest, _ := strings.Cut(raw, "://")
		raw = scheme + "://*" + rest
	}
	if strings.HasPrefix(raw, "*.") && !strings.Contains(raw[2:], "*") {
		h, err := host(raw[2:])
		if err != nil {
			return Rule{}, err
		}
		if net.ParseIP(h) != nil {
			return Rule{}, fmt.Errorf("wildcard IP is not supported")
		}
		return Rule{Host: h, Wildcard: true}, nil
	}
	if !strings.Contains(raw, "://") {
		if strings.Contains(raw, "*") {
			pattern, err := hostPattern(raw)
			return Rule{Host: pattern, Pattern: true}, err
		}
		h, err := host(raw)
		return Rule{Host: h}, err
	}
	u, err := parseURL(raw)
	if err != nil {
		return Rule{}, err
	}
	if strings.HasPrefix(u.Hostname(), "*.") && !strings.Contains(u.Hostname()[2:], "*") {
		h, err := host(u.Hostname()[2:])
		if err != nil || net.ParseIP(h) != nil {
			return Rule{}, fmt.Errorf("invalid wildcard host")
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return Rule{}, fmt.Errorf("scope URL must not contain query or fragment")
		}
		return Rule{Host: h, Wildcard: true, Scheme: u.Scheme, Port: port(u), Path: strings.TrimSuffix(u.Path, "/")}, nil
	}
	if strings.Contains(u.Hostname(), "*") {
		pattern, err := hostPattern(u.Hostname())
		if err != nil {
			return Rule{}, err
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return Rule{}, fmt.Errorf("scope URL must not contain query or fragment")
		}
		return Rule{Host: pattern, Pattern: true, Scheme: u.Scheme, Port: port(u), Path: strings.TrimSuffix(u.Path, "/")}, nil
	}
	h, err := host(u.Hostname())
	if err != nil {
		return Rule{}, err
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return Rule{}, fmt.Errorf("scope URL must not contain query or fragment; provide the endpoint path")
	}
	return Rule{Host: h, Scheme: u.Scheme, Port: port(u), Path: strings.TrimSuffix(u.Path, "/")}, nil
}

func New(include, exclude []string) (Policy, error) {
	p := Policy{}
	if len(include) == 0 {
		return p, fmt.Errorf("at least one include rule is required")
	}
	for _, raw := range include {
		r, e := Parse(raw)
		if e != nil {
			return p, fmt.Errorf("include %q: %w", raw, e)
		}
		p.Include = append(p.Include, r)
	}
	for _, raw := range exclude {
		r, e := Parse(raw)
		if e != nil {
			return p, fmt.Errorf("exclude %q: %w", raw, e)
		}
		p.Exclude = append(p.Exclude, r)
	}
	return p, nil
}

// AllowsCandidate is for offline asset lists. A bare host means its HTTPS
// origin; explicit HTTP URLs retain their scheme and path.
func (p Policy) AllowsCandidate(raw string) (bool, string) {
	if strings.Contains(raw, "://") {
		return p.Allows(raw)
	}
	h, err := host(raw)
	if err != nil {
		return false, "invalid-host"
	}
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	return p.Allows("https://" + h + "/")
}

func (p Policy) Allows(raw string) (bool, string) {
	u, e := parseURL(raw)
	if e != nil {
		return false, "invalid-url"
	}
	h, e := host(u.Hostname())
	if e != nil {
		return false, "invalid-host"
	}
	for _, r := range p.Exclude {
		if r.matches(u, h) {
			return false, "explicitly-out-of-scope"
		}
	}
	for _, r := range p.Include {
		if r.matches(u, h) {
			return true, "in-scope"
		}
	}
	return false, "not-in-scope"
}

func (r Rule) matches(u *url.URL, h string) bool {
	if !r.matchesHost(h) {
		return false
	}
	if r.Scheme != "" && (u.Scheme != r.Scheme || port(u) != r.Port) {
		return false
	}
	path := u.Path
	return r.Path == "" || path == r.Path || strings.HasPrefix(path, r.Path+"/")
}

func (r Rule) matchesHost(h string) bool {
	if r.Pattern {
		return matchHostPattern(r.Host, h)
	}
	return h == r.Host || r.Wildcard && strings.HasSuffix(h, "."+r.Host)
}

// AllowsAuthority checks whether an HTTPS proxy tunnel can carry any path for
// the requested authority. Full URL scope and exclusions are checked per request.
func (p Policy) AllowsAuthority(scheme, hostname, port string) bool {
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	for _, r := range p.Include {
		if r.matchesHost(hostname) && (r.Scheme == "" || r.Scheme == scheme && r.Port == port) {
			return true
		}
	}
	return false
}

func hostPattern(raw string) (string, error) {
	raw = strings.ToLower(strings.TrimSpace(raw))
	labels := strings.Split(raw, ".")
	if len(labels) < 2 || len(raw) > 253 || !strings.Contains(raw, "*") {
		return "", fmt.Errorf("invalid wildcard host")
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || strings.Trim(label, "*") == "" && label != "*" {
			return "", fmt.Errorf("invalid wildcard label")
		}
		for _, c := range label {
			if c != '*' && c != '-' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
				return "", fmt.Errorf("invalid wildcard host")
			}
		}
	}
	if strings.Contains(labels[len(labels)-1], "*") {
		return "", fmt.Errorf("wildcard top-level domain is not supported")
	}
	return raw, nil
}

func matchHostPattern(pattern, hostname string) bool {
	want, got := strings.Split(pattern, "."), strings.Split(hostname, ".")
	if len(want) != len(got) {
		return false
	}
	for i := range want {
		ok, err := path.Match(want[i], got[i])
		if err != nil || !ok || got[i] == "" {
			return false
		}
	}
	return true
}

func parseURL(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u == nil {
		return nil, fmt.Errorf("invalid URL")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return nil, fmt.Errorf("expected HTTP(S) URL with host and no credentials")
	}
	if u.Port() != "" {
		// net.LookupPort also validates numeric ports without resolving the host.
		if _, e := net.LookupPort("tcp", u.Port()); e != nil {
			return nil, fmt.Errorf("invalid port")
		}
	}
	// Avoid ambiguous path scopes; clients and servers may decode/normalize these differently.
	for _, segment := range strings.Split(u.Path, "/") {
		if segment == "." || segment == ".." {
			return nil, fmt.Errorf("dot segments are not supported")
		}
	}
	lower := strings.ToLower(u.EscapedPath())
	if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%25") || strings.Contains(u.Path, "\\") {
		return nil, fmt.Errorf("ambiguous path encoding")
	}
	return u, nil
}

func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

func host(s string) (string, error) {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if ip := net.ParseIP(s); ip != nil {
		return ip.String(), nil
	}
	if len(s) == 0 || len(s) > 253 {
		return "", fmt.Errorf("invalid hostname")
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid hostname")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", fmt.Errorf("invalid hostname; use ASCII/punycode without port or path")
			}
		}
	}
	return s, nil
}
