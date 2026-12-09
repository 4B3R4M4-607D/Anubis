package inventory

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
)

func hackerTargetHosts(ctx context.Context, client *http.Client, domain, _ string) ([]string, error) {
	query := url.Values{"q": {domain}}
	body, err := providerBody(ctx, client, "https://api.hackertarget.com/hostsearch/", query, "", "", "text/plain")
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(body))
	if text == "" || strings.EqualFold(text, "no records found") {
		return nil, nil
	}
	var names []string
	for _, line := range strings.Split(text, "\n") {
		host, address, ok := strings.Cut(line, ",")
		if !ok || net.ParseIP(strings.TrimSpace(address)) == nil {
			return names, fmt.Errorf("unexpected host search response or provider quota exhausted")
		}
		names = append(names, host)
	}
	if len(names) >= 5000 {
		return names, fmt.Errorf("host search reached the public result limit")
	}
	return names, nil
}

func alienVaultHosts(ctx context.Context, client *http.Client, domain, token string) ([]string, error) {
	var data struct {
		Error   string
		Records []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	endpoint := "https://otx.alienvault.com/api/v1/indicators/domain/" + domain + "/passive_dns"
	if err := getJSON(ctx, client, endpoint, nil, "Authorization", bearer(token), &data); err != nil {
		return nil, err
	}
	if data.Error != "" || data.Records == nil {
		return nil, fmt.Errorf("provider did not return passive DNS records")
	}
	var names []string
	for _, item := range data.Records {
		names = append(names, item.Hostname)
	}
	return names, nil
}

func chaosHosts(ctx context.Context, client *http.Client, domain, token string) ([]string, error) {
	var data struct {
		Domain     string   `json:"domain"`
		Subdomains []string `json:"subdomains"`
	}
	endpoint := "https://dns.projectdiscovery.io/dns/" + domain + "/subdomains"
	if err := getJSON(ctx, client, endpoint, nil, "Authorization", token, &data); err != nil {
		return nil, err
	}
	if !strings.EqualFold(data.Domain, domain) || data.Subdomains == nil {
		return nil, fmt.Errorf("provider returned an invalid domain inventory")
	}
	return qualifiedHostnames(data.Subdomains, domain), nil
}

func securityTrailsHosts(ctx context.Context, client *http.Client, domain, token string) ([]string, error) {
	var data struct {
		Subdomains []string `json:"subdomains"`
	}
	endpoint := "https://api.securitytrails.com/v1/domain/" + domain + "/subdomains"
	if err := getJSON(ctx, client, endpoint, nil, "APIKEY", token, &data); err != nil {
		return nil, err
	}
	if data.Subdomains == nil {
		return nil, fmt.Errorf("provider did not return domain records")
	}
	return qualifiedHostnames(data.Subdomains, domain), nil
}

func qualifiedHostnames(labels []string, domain string) []string {
	var names []string
	for _, label := range labels {
		label = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(label), "."))
		if label == "" || label == domain {
			continue
		}
		if !strings.HasSuffix(label, "."+domain) {
			label += "." + domain
		}
		names = append(names, label)
	}
	return names
}

func localInventoryHosts(ctx context.Context, _ *http.Client, _, path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("configured inventory must be a readable regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open the configured inventory")
	}
	defer file.Close()
	var names []string
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		if err := ctx.Err(); err != nil {
			return names, err
		}
		name := strings.TrimSpace(lines.Text())
		if name == "" || strings.HasPrefix(name, "#") {
			continue
		}
		if strings.Contains(name, "://") {
			parsed, err := url.Parse(name)
			if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" {
				continue
			}
			name = parsed.Hostname()
		}
		names = append(names, name)
	}
	return names, lines.Err()
}
