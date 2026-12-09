package webui

import (
	"net/url"
	"testing"

	"anubis/internal/scope"
)

func TestProjectScopeFormKeepsExclusionsAndDefaultDiscovery(t *testing.T) {
	v := url.Values{
		"name":         {"Scoped project"},
		"in_scope":     {"app.example.com\n*.example.com\napi.*.example.com"},
		"out_of_scope": {"internal.example.com\napi.dev.example.com"},
		"threads":      {"1"}, "rate": {"1"}, "max_pages": {"30"}, "depth": {"2"}, "max_requests": {"120"},
		"duration_seconds": {"1800"},
	}
	p, err := profileFromForm(v, defaultProfile())
	if err != nil {
		t.Fatal(err)
	}
	if !p.Robots || !p.Sitemap || p.Target != "https://app.example.com" {
		t.Fatalf("unexpected project defaults: %+v", p)
	}
	policy, err := scope.New(p.Includes, p.Excludes)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"https://internal.example.com", "https://api.dev.example.com"} {
		if ok, _ := policy.Allows(target); ok {
			t.Fatalf("excluded target allowed: %s", target)
		}
	}
	if ok, _ := policy.Allows("https://api.prod.example.com"); !ok {
		t.Fatal("matching wildcard rejected")
	}
}
