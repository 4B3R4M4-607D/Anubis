package inventory

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestSubdomainsKeepsScopedResultsAfterProviderPageFails(t *testing.T) {
	local := filepath.Join(t.TempDir(), "inventory.txt")
	if err := os.WriteFile(local, []byte("# provided by the owner\nhttps://local.example.com/path\noutside.invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: fixtureTransport(func(req *http.Request) (*http.Response, error) {
		var body string
		status := http.StatusOK
		query := req.URL.Query()
		switch req.URL.Host {
		case "crt.sh":
			if query.Get("q") != "%.example.com" || query.Get("output") != "json" || req.Header.Get("Authorization") != "" {
				t.Errorf("unexpected crt.sh request")
			}
			body = `[{"name_value":"API.Example.COM.\nshop.example.com\n*.ghost.example.com\nexample.com\nhttps://fake.example.com\nnotexample.com\nadmin.example.com\nbad..example.com"}]`
		case "api.certspotter.com":
			if query.Get("domain") != "example.com" || query.Get("include_subdomains") != "true" ||
				query.Get("expand") != "dns_names" || req.Header.Get("Authorization") != "Bearer fixture" {
				t.Errorf("unexpected Cert Spotter request")
			}
			switch query.Get("after") {
			case "":
				body = `[{"id":"23","dns_names":["new.example.com","api.example.com","api.example.com"]}]`
			case "23":
				status = http.StatusTooManyRequests
				body = `{"message":"fixture must stay out of diagnostics"}`
			default:
				t.Errorf("unexpected cursor")
				status = http.StatusBadRequest
			}
		case "api.hackertarget.com":
			body = "dns-index.example.com,192.0.2.1\n"
		case "otx.alienvault.com":
			if req.URL.Path != "/api/v1/indicators/domain/example.com/passive_dns" ||
				req.Header.Get("Authorization") != "Bearer otx-token" {
				t.Errorf("unexpected OTX request")
			}
			body = `{"passive_dns":[{"hostname":"otx.example.com"},{"hostname":"outside.invalid"}]}`
		case "dns.projectdiscovery.io":
			if req.URL.Path != "/dns/example.com/subdomains" || req.Header.Get("Authorization") != "chaos-token" {
				t.Errorf("unexpected Chaos request")
			}
			body = `{"domain":"example.com","subdomains":["chaos","deep.chaos","admin"]}`
		case "api.securitytrails.com":
			if req.URL.Path != "/v1/domain/example.com/subdomains" || req.Header.Get("APIKEY") != "trails-token" {
				t.Errorf("unexpected SecurityTrails request")
			}
			body = `{"subdomains":["trails","shared.example.com."]}`
		case "web.archive.org":
			if query.Get("matchType") != "domain" || query.Get("url") != "example.com" {
				t.Errorf("unexpected archive query")
			}
			switch query.Get("resumeKey") {
			case "":
				body = `[["original"],["https://Api.Example.com/path"],["https://archive.example.com/"],[],["com%2Cexample%29%2F+20220101"]]`
			case "com,example)/ 20220101":
				body = `[["original"],["https://old.example.com/"],["https://example.com.invalid/"],["https://admin.example.com/"]]`
			default:
				t.Errorf("unexpected archive cursor")
				status = http.StatusBadRequest
			}
		case "urlscan.io":
			if query.Get("q") != "task.visibility:public AND (page.domain:example.com OR task.domain:example.com)" ||
				req.Header.Get("api-key") != "search-token" {
				t.Errorf("unexpected public search query or token")
			}
			switch query.Get("search_after") {
			case "":
				row := `{"page":{"domain":"shop.example.com"},"task":{"domain":"public.example.com"},"sort":[1740012345678,"page-id"]}`
				body = `{"results":[` + strings.Repeat(row+",", 99) + row + "]}"
			case "1740012345678,page-id":
				body = `{"results":[{"page":{"domain":"another.example.com"},"task":{"domain":"outside.invalid"}}]}`
			default:
				t.Errorf("unexpected search cursor")
				status = http.StatusBadRequest
			}
		case "anubisdb.com":
			body = `["anubisdb.example.com","outside.invalid"]`
		case "api.subdomain.center":
			if query.Get("domain") != "example.com" {
				t.Errorf("unexpected subdomain.center query")
			}
			body = `["center.example.com"]`
		case "crt.name":
			if query.Get("apex") != "example.com" {
				t.Errorf("unexpected crt.name query")
			}
			body = "crtname.example.com\n*.wild.example.com\n"
		case "rapiddns.io":
			body = `<table><tr><td><a href="https://rapid.example.com/">rapid.example.com</a></td></tr></table>`
		case "www.sitedossier.com":
			body = `<a href="dossier.example.com">dossier.example.com</a>`
		case "www.virustotal.com":
			if req.URL.Path != "/api/v3/domains/example.com/subdomains" || req.Header.Get("x-apikey") != "dns-token" {
				t.Errorf("unexpected domain lookup")
			}
			switch query.Get("cursor") {
			case "":
				body = `{"data":[{"id":"dns.example.com"}],"links":{"next":"https://outside.invalid/?cursor=page-2"}}`
			case "page-2":
				body = `{"data":[{"id":"new.example.com"}],"links":{}}`
			default:
				t.Errorf("unexpected domain cursor")
				status = http.StatusBadRequest
			}
		default:
			t.Errorf("request went to a non-provider host: %s", req.URL.Host)
			status = http.StatusBadRequest
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}

	tokens := providerTokens{
		certSpotter: "fixture", urlScan: "search-token", virusTotal: "dns-token",
		alienVault: "otx-token", chaos: "chaos-token", securityTrails: "trails-token",
		localInventory: local,
	}
	got, err := subdomains(context.Background(), client, "Example.COM.", []string{"admin.example.com"}, "", tokens)
	if err == nil || err.Error() != "certspotter: provider returned HTTP 429" {
		t.Fatalf("unexpected diagnostic: %v", err)
	}
	want := []Host{
		{Name: "another.example.com", Sources: []string{"urlscan"}},
		{Name: "anubisdb.example.com", Sources: []string{"anubisdb"}},
		{Name: "api.example.com", Sources: []string{"certspotter", "crtsh", "wayback"}},
		{Name: "archive.example.com", Sources: []string{"wayback"}},
		{Name: "center.example.com", Sources: []string{"subdomaincenter"}},
		{Name: "chaos.example.com", Sources: []string{"chaos"}},
		{Name: "crtname.example.com", Sources: []string{"crtname"}},
		{Name: "deep.chaos.example.com", Sources: []string{"chaos"}},
		{Name: "dns-index.example.com", Sources: []string{"hackertarget"}},
		{Name: "dns.example.com", Sources: []string{"virustotal"}},
		{Name: "dossier.example.com", Sources: []string{"sitedossier"}},
		{Name: "local.example.com", Sources: []string{"local"}},
		{Name: "new.example.com", Sources: []string{"certspotter", "virustotal"}},
		{Name: "old.example.com", Sources: []string{"wayback"}},
		{Name: "otx.example.com", Sources: []string{"alienvault"}},
		{Name: "public.example.com", Sources: []string{"urlscan"}},
		{Name: "rapid.example.com", Sources: []string{"rapiddns"}},
		{Name: "shared.example.com", Sources: []string{"securitytrails"}},
		{Name: "shop.example.com", Sources: []string{"crtsh", "urlscan"}},
		{Name: "trails.example.com", Sources: []string{"securitytrails"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("hosts = %+v, want %+v", got, want)
	}
}

func TestSubdomainsRejectsInvalidDomainBeforeSendingRequests(t *testing.T) {
	client := &http.Client{Transport: fixtureTransport(func(req *http.Request) (*http.Response, error) {
		t.Errorf("unexpected request to %s", req.URL.Host)
		return nil, context.Canceled
	})}
	for _, domain := range []string{"https://example.com", "*.example.com", "127.0.0.1", "localhost", "example.com:443"} {
		if got, err := subdomains(context.Background(), client, domain, nil, "", providerTokens{}); err == nil || got != nil {
			t.Errorf("domain %q: hosts=%v err=%v", domain, got, err)
		}
	}
}

func TestURLScanReportsLimitedHistoryWithoutDroppingHosts(t *testing.T) {
	client := &http.Client{Transport: fixtureTransport(func(req *http.Request) (*http.Response, error) {
		body := `{"results":[{"page":{"domain":"one.example.com"}}],"search_date_limit_days":30}`
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	hosts, err := subdomains(context.Background(), client, "example.com", nil, "urlscan", providerTokens{})
	if err == nil || !strings.Contains(err.Error(), "limits search history to 30 days") ||
		len(hosts) != 1 || hosts[0].Name != "one.example.com" {
		t.Fatalf("hosts=%+v err=%v", hosts, err)
	}
}
