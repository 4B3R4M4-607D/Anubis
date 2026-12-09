package scope

import "testing"

func TestScopeBoundary(t *testing.T) {
	p, err := New([]string{"*.example.com"}, []string{"admin.example.com", "https://api.example.com/private"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		url  string
		want bool
	}{
		{"https://example.com", true}, {"https://a.b.example.com", true},
		{"https://example.com.evil.test", false}, {"https://evilexample.com", false},
		{"https://admin.example.com", false}, {"https://api.example.com/private", false},
		{"https://api.example.com/private/a", false}, {"https://api.example.com/%70rivate", false},
		{"https://api.example.com/privateish", true}, {"https://api.example.com:443/private", false},
		{"https://api.example.com/a/../private", false}, {"https://api.example.com/%252e%252e/private", false},
		{"https://api.example.com/private%2fsecret", false}, {"https://api.example.com@evil.test", false},
		{"https:///xxx", false}, {"file:///etc/passwd", false}, {"http://api.example.com:99999", false},
	} {
		t.Run(tt.url, func(t *testing.T) {
			got, _ := p.Allows(tt.url)
			if got != tt.want {
				t.Errorf("got %t want %t", got, tt.want)
			}
		})
	}
}

func TestSingleDomainDoesNotExpand(t *testing.T) {
	p, e := New([]string{"example.com"}, nil)
	if e != nil {
		t.Fatal(e)
	}
	if ok, _ := p.Allows("https://api.example.com"); ok {
		t.Fatal("single domain expanded")
	}
}

func TestBoundedHostPatternsAndExclusion(t *testing.T) {
	p, err := New([]string{"https://.example.com", "api.*.example.org", "web-*.example.net"},
		[]string{"internal.*.example.org", "web-admin.example.net"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		url     string
		allowed bool
	}{
		{"https://a.example.com", true}, {"http://a.example.com", false},
		{"https://api.a.example.org", true}, {"https://api.a.b.example.org", false},
		{"https://web-test.example.net", true}, {"https://web-admin.example.net", false},
		{"https://internal.a.example.org", false}, {"https://web.example.net", false},
	} {
		if got, _ := p.Allows(tc.url); got != tc.allowed {
			t.Errorf("%s: got %t want %t", tc.url, got, tc.allowed)
		}
	}
}

func TestURLOriginAndPath(t *testing.T) {
	p, e := New([]string{"https://example.com/api"}, nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, u := range []string{"http://example.com/api", "https://example.com:8443/api", "https://example.com/apiv2"} {
		if ok, _ := p.Allows(u); ok {
			t.Fatal("allowed", u)
		}
	}
	if ok, _ := p.Allows("https://example.com:443/api/v1?q=x"); !ok {
		t.Fatal("valid child rejected")
	}
}

func TestInvalidRules(t *testing.T) {
	for _, raw := range []string{"", "*.127.0.0.1", "example.com/path", "https:///xxx", "https://u:p@example.com", "https://example.com?q=1"} {
		if _, e := Parse(raw); e == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestCompoundWildcardAuthorityAndExclusions(t *testing.T) {
	p, err := New([]string{"*.apps.example.com", "portal.*.example.com", "api-*.example.com", "https://.example.com"},
		[]string{"admin.apps.example.com", "internal.*.example.com", "api-internal.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host string
		want bool
	}{
		{"api.apps.example.com", true}, {"admin.apps.example.com", false},
		{"portal.dev.example.com", true}, {"internal.dev.example.com", false},
		{"api-prod.example.com", true}, {"api-internal.example.com", false},
	} {
		if got, _ := p.Allows("https://" + tc.host); got != tc.want {
			t.Errorf("%s allowed=%v want=%v", tc.host, got, tc.want)
		}
	}
	if !p.AllowsAuthority("https", "API-PROD.EXAMPLE.COM", "443") {
		t.Fatal("pattern CONNECT authority rejected")
	}
	if p.AllowsAuthority("https", "outside.test", "443") {
		t.Fatal("out-of-scope CONNECT authority accepted")
	}
	compound, err := Parse("https://*.api.*.example.org")
	if err != nil || !compound.Pattern {
		t.Fatalf("compound wildcard parse: %+v %v", compound, err)
	}
}

func TestOfflineBareHostCandidateUsesHTTPSAndExclusions(t *testing.T) {
	p, err := New([]string{"*.example.com"}, []string{"private.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		input   string
		allowed bool
	}{{"api.example.com", true}, {"private.example.com", false}, {"https://api.example.com/path", true}, {"api.example.com/path", false}} {
		ok, _ := p.AllowsCandidate(tc.input)
		if ok != tc.allowed {
			t.Fatalf("candidate %q allowed=%v", tc.input, ok)
		}
	}
}

func TestOfflineBareIPv6Candidate(t *testing.T) {
	p, err := New([]string{"2001:db8::1", "2001:db8::2"}, []string{"https://[2001:db8::2]"})
	if err != nil {
		t.Fatal(err)
	}
	if ok, reason := p.AllowsCandidate("2001:db8::1"); !ok {
		t.Fatalf("bare IPv6 rejected: %s", reason)
	}
	if ok, reason := p.AllowsCandidate("2001:db8::2"); ok || reason != "explicitly-out-of-scope" {
		t.Fatalf("IPv6 exclusion missed: %t, %s", ok, reason)
	}
}
