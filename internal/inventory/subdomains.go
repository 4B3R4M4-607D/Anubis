// Package inventory reads passive sources for asset inventories.
package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"anubis/internal/scope"
)

const (
	crtSHURL         = "https://crt.sh/"
	certSpotterURL   = "https://api.certspotter.com/v1/issuances"
	maxResponseBytes = 64 << 20
	maxProviderPages = 50
)

type Host struct {
	Name    string   `json:"host"`
	Sources []string `json:"sources"`
}

const SourceChoices = "crtsh, certspotter, wayback, urlscan, virustotal, hackertarget, alienvault, chaos, securitytrails, anubisdb, subdomaincenter, crtname, rapiddns, sitedossier, or local"

type providerTokens struct {
	certSpotter, urlScan, virusTotal  string
	alienVault, chaos, securityTrails string
	localInventory                    string
}

type provider struct {
	name    string
	token   string
	enabled bool
	lookup  func(context.Context, *http.Client, string, string) ([]string, error)
}

func passiveProviders(tokens providerTokens) []provider {
	return []provider{
		{"crtsh", "", true, crtSH},
		{"certspotter", tokens.certSpotter, tokens.certSpotter != "", certSpotter},
		{"wayback", "", true, waybackHosts},
		{"urlscan", tokens.urlScan, true, urlScanHosts},
		{"virustotal", tokens.virusTotal, tokens.virusTotal != "", virusTotalHosts},
		{"hackertarget", "", true, hackerTargetHosts},
		{"alienvault", tokens.alienVault, tokens.alienVault != "", alienVaultHosts},
		{"chaos", tokens.chaos, tokens.chaos != "", chaosHosts},
		{"securitytrails", tokens.securityTrails, tokens.securityTrails != "", securityTrailsHosts},
		// Free sources ported from subfinder/assetfinder; these keep working
		// when paid-provider keys are absent.
		{"anubisdb", "", true, anubisDBHosts},
		{"subdomaincenter", "", true, subdomainCenterHosts},
		{"crtname", "", true, crtNameHosts},
		{"rapiddns", "", true, rapidDNSHosts},
		{"sitedossier", "", true, siteDossierHosts},
		{"local", tokens.localInventory, tokens.localInventory != "", localInventoryHosts},
	}
}

// Subdomains returns hostnames from passive indexes and any provider errors.
// A failed provider or later page can leave a partial inventory.
func Subdomains(ctx context.Context, domain string, exclude []string, source string) ([]Host, error) {
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	env := func(name string) string { return strings.TrimSpace(os.Getenv(name)) }
	return subdomains(ctx, client, domain, exclude, source, providerTokens{
		certSpotter:    env("ANUBIS_CERTSPOTTER_TOKEN"),
		urlScan:        env("ANUBIS_URLSCAN_TOKEN"),
		virusTotal:     env("ANUBIS_VIRUSTOTAL_TOKEN"),
		alienVault:     env("ANUBIS_ALIENVAULT_TOKEN"),
		chaos:          env("ANUBIS_CHAOS_TOKEN"),
		securityTrails: env("ANUBIS_SECURITYTRAILS_TOKEN"),
		localInventory: env("ANUBIS_SUBDOMAIN_INVENTORY_FILE"),
	})
}

func subdomains(ctx context.Context, client *http.Client, domain string, exclude []string, source string, tokens providerTokens) ([]Host, error) {
	root, err := scope.Parse(domain)
	if err != nil || root.Scheme != "" || root.Wildcard || root.Pattern ||
		net.ParseIP(root.Host) != nil || !strings.Contains(root.Host, ".") {
		return nil, fmt.Errorf("provide a DNS domain such as example.com")
	}
	policy, err := scope.New([]string{"*." + root.Host}, exclude)
	if err != nil {
		return nil, err
	}
	for _, rule := range policy.Exclude {
		if rule.Scheme != "" {
			return nil, fmt.Errorf("inventory exclusions must be hostnames or host patterns")
		}
	}
	providers := passiveProviders(tokens)
	selected := make([]provider, 0, len(providers))
	for _, p := range providers {
		if source == "" && p.enabled || source == p.name {
			if !p.enabled && source != "certspotter" {
				return nil, fmt.Errorf("configure credentials or an inventory file for source %s", source)
			}
			selected = append(selected, p)
		}
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("source must be %s", SourceChoices)
	}

	type result struct {
		source string
		names  []string
		err    error
	}
	results := make(chan result, len(selected))
	for _, p := range selected {
		go func(p provider) {
			// One slow or hostile provider must not consume the whole root
			// budget; each source gets its own hard deadline.
			lookupCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			names, err := p.lookup(lookupCtx, client, root.Host, p.token)
			results <- result{p.name, names, err}
		}(p)
	}
	found := map[string][]string{}
	failures := map[string]error{}
	for range selected {
		res := <-results
		if res.err != nil {
			failures[res.source] = fmt.Errorf("%s: %w", res.source, res.err)
		}
		for _, name := range res.names {
			// A wildcard certificate is not evidence for a concrete host.
			name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
			if !strings.HasSuffix(name, "."+root.Host) {
				continue
			}
			host, err := scope.Parse(name)
			if err != nil || host.Host != name || host.Scheme != "" || host.Wildcard || host.Pattern {
				continue
			}
			if allowed, _ := policy.AllowsCandidate(name); !allowed {
				continue
			}
			sources := found[name]
			if len(sources) == 0 || sources[len(sources)-1] != res.source {
				found[name] = append(sources, res.source)
			}
		}
	}
	hosts := make([]Host, 0, len(found))
	for name, sources := range found {
		sort.Strings(sources)
		hosts = append(hosts, Host{Name: name, Sources: sources})
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Name < hosts[j].Name })
	errs := make([]error, 0, len(failures))
	for _, p := range providers {
		if err := failures[p.name]; err != nil {
			errs = append(errs, err)
		}
	}
	return hosts, errors.Join(errs...)
}

func crtSH(ctx context.Context, client *http.Client, domain, _ string) ([]string, error) {
	query := url.Values{"q": {"%." + domain}, "output": {"json"}}
	var records []struct {
		NameValue string `json:"name_value"`
	}
	// crt.sh frequently answers 502 under load; one bounded retry recovers most
	// transient failures without hiding a persistent outage.
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		if err = getJSON(ctx, client, crtSHURL, query, "", "", &records); err == nil {
			break
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if attempt == 0 {
			timer := time.NewTimer(750 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, record := range records {
		names = append(names, strings.Split(record.NameValue, "\n")...)
	}
	return names, nil
}

func certSpotter(ctx context.Context, client *http.Client, domain, token string) ([]string, error) {
	query := url.Values{"domain": {domain}, "include_subdomains": {"true"}, "expand": {"dns_names"}}
	var names []string
	seenCursors := map[string]bool{}
	for range maxProviderPages {
		var records []struct {
			ID       string   `json:"id"`
			DNSNames []string `json:"dns_names"`
		}
		if err := getJSON(ctx, client, certSpotterURL, query, "Authorization", bearer(token), &records); err != nil {
			return names, err
		}
		if len(records) == 0 {
			return names, nil
		}
		for _, record := range records {
			names = append(names, record.DNSNames...)
		}
		cursor := records[len(records)-1].ID
		if cursor == "" || seenCursors[cursor] {
			return names, fmt.Errorf("invalid pagination cursor")
		}
		seenCursors[cursor] = true
		query.Set("after", cursor)
	}
	return names, fmt.Errorf("pagination reached the %d-request limit", maxProviderPages)
}

func bearer(token string) string {
	if token == "" {
		return ""
	}
	return "Bearer " + token
}

func getJSON(ctx context.Context, client *http.Client, endpoint string, query url.Values, key, token string, dst any) error {
	body, err := providerBody(ctx, client, endpoint, query, key, token, "application/json")
	if err != nil {
		return err
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 || bytes.Equal(body, []byte("null")) || json.Unmarshal(body, dst) != nil {
		return fmt.Errorf("provider returned invalid records")
	}
	return nil
}

func providerBody(ctx context.Context, client *http.Client, endpoint string, query url.Values, key, token, accept string) ([]byte, error) {
	if encoded := query.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "anubis-inventory")
	if token != "" {
		req.Header.Set(key, token)
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Transport errors can contain a request URL or invalid header data.
		return nil, fmt.Errorf("provider request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("provider returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read provider response: %w", err)
	}
	if len(body) > maxResponseBytes {
		return nil, fmt.Errorf("provider response exceeded %d MiB", maxResponseBytes>>20)
	}
	return body, nil
}
