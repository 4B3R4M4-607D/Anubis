package inventory

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Endpoints studied from projectdiscovery/subfinder and tomnomnom/assetfinder.
// Every source below works without an API key, which is the point: a missing
// key must not silently reduce an engagement to zero hosts.
const (
	anubisDBEndpoint        = "https://anubisdb.com/anubis/subdomains/"
	subdomainCenterEndpoint = "https://api.subdomain.center/"
	crtNameEndpoint         = "https://crt.name/v1/search"
	rapidDNSEndpoint        = "https://rapiddns.io/subdomain/"
	siteDossierEndpoint     = "http://www.sitedossier.com/parentdomain/"
)

const (
	rapidDNSMaxPages    = 3
	siteDossierMaxPages = 3
)

var (
	rapidDNSPagePattern    = regexp.MustCompile(`class="page-link" href="/subdomain/[^"]+\?page=(\d+)">`)
	siteDossierNextPattern = regexp.MustCompile(`<a href="([A-Za-z0-9/.]+)"><b>`)
)

// domainExtractor mirrors subfinder's regex extractor: it accepts wildcard and
// underscore labels and rejects matches that continue into a longer hostname.
func newDomainExtractor(domain string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)[a-zA-Z0-9*_.-]+\.` + regexp.QuoteMeta(domain))
}

func extractHosts(text, domain string) []string {
	matcher := newDomainExtractor(domain)
	indices := matcher.FindAllStringIndex(text, -1)
	hosts := make([]string, 0, len(indices))
	for _, index := range indices {
		if hostnameContinues(text, index[1]) {
			continue
		}
		hosts = append(hosts, strings.ToLower(text[index[0]:index[1]]))
	}
	return hosts
}

func hostnameContinues(text string, end int) bool {
	if end >= len(text) {
		return false
	}
	next := text[end]
	if isLabelByte(next) {
		return true
	}
	if next == '.' {
		return end+1 < len(text) && isLabelStart(text[end+1])
	}
	return false
}

func isLabelByte(b byte) bool {
	return isLabelStart(b) || b == '-' || b == '_'
}

func isLabelStart(b byte) bool {
	return 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9'
}

// anubisDBHosts queries ProjectDiscovery's own passive database (also used by
// subfinder) and decodes the plain JSON array it returns.
func anubisDBHosts(ctx context.Context, client *http.Client, domain, _ string) ([]string, error) {
	var names []string
	if err := getJSON(ctx, client, anubisDBEndpoint+url.PathEscape(domain), nil, "", "", &names); err != nil {
		return nil, err
	}
	return names, nil
}

// subdomainCenterHosts queries the anonymous tier of cuttlefish, a subfinder
// default source. It answers with a JSON array even without a key.
func subdomainCenterHosts(ctx context.Context, client *http.Client, domain, _ string) ([]string, error) {
	query := url.Values{"domain": {domain}, "engine": {"cuttlefish"}}
	var names []string
	if err := getJSON(ctx, client, subdomainCenterEndpoint, query, "", "", &names); err != nil {
		return nil, err
	}
	return names, nil
}

// crtNameHosts reads crt.name's newline-delimited certificate inventory.
func crtNameHosts(ctx context.Context, client *http.Client, domain, _ string) ([]string, error) {
	body, err := providerBody(ctx, client, crtNameEndpoint, url.Values{"apex": {domain}}, "", "", "text/plain")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "*.") {
			continue
		}
		names = append(names, line)
	}
	return names, nil
}

// rapidDNSHosts scrapes the RapidDNS HTML tables and follows its page links.
// The markup is stable enough that an extractor over the body is safer than
// parsing individual <td> cells.
func rapidDNSHosts(ctx context.Context, client *http.Client, domain, _ string) ([]string, error) {
	var names []string
	pages := 1
	for page := 1; page <= pages && page <= rapidDNSMaxPages; page++ {
		endpoint := fmt.Sprintf("%s%s?page=%d&full=1", rapidDNSEndpoint, url.PathEscape(domain), page)
		body, err := providerBody(ctx, client, endpoint, nil, "", "", "text/html")
		if err != nil {
			return names, err
		}
		names = append(names, extractHosts(string(body), domain)...)
		if page == 1 {
			for _, match := range rapidDNSPagePattern.FindAllStringSubmatch(string(body), -1) {
				if last, err := strconv.Atoi(match[1]); err == nil && last > pages {
					pages = last
				}
			}
		}
	}
	return names, nil
}

// siteDossierHosts scrapes SiteDossier's parent-domain pages, including the
// "next results" links, like seclists-era recon workflows expect.
func siteDossierHosts(ctx context.Context, client *http.Client, domain, _ string) ([]string, error) {
	var names []string
	endpoint := siteDossierEndpoint + url.PathEscape(domain)
	visited := map[string]bool{}
	for page := 0; page < siteDossierMaxPages && endpoint != ""; page++ {
		if visited[endpoint] {
			break
		}
		visited[endpoint] = true
		body, err := providerBody(ctx, client, endpoint, nil, "", "", "text/html")
		if err != nil {
			return names, err
		}
		text := string(body)
		names = append(names, extractHosts(text, domain)...)
		next := ""
		if match := siteDossierNextPattern.FindStringSubmatch(text); len(match) > 1 {
			next = match[1]
			if strings.HasPrefix(next, "/") {
				next = "http://www.sitedossier.com" + next
			}
		}
		endpoint = next
	}
	return names, nil
}
