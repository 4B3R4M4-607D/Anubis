package cli

import (
	"net"
	"net/url"
	"strings"

	"anubis/internal/model"
	"anubis/internal/scope"
)

const maxWPScanTargets = 50

func selectWPScanTargets(includes []string, endpoints []model.Endpoint, policy scope.Policy) []string {
	selected := []string{}
	seen := map[string]bool{}
	for _, raw := range includes {
		rule, err := scope.Parse(raw)
		if err != nil || rule.Wildcard {
			continue
		}
		scheme := rule.Scheme
		if scheme == "" {
			scheme = observedScheme(rule, endpoints)
		}
		if scheme == "" {
			scheme = "https"
		}
		host := rule.Host
		port := rule.Port
		if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
			port = ""
		}
		if port != "" {
			host = net.JoinHostPort(rule.Host, port)
		} else if strings.Contains(host, ":") {
			host = "[" + strings.Trim(host, "[]") + "]"
		}
		path := rule.Path
		if path == "" {
			path = "/"
		} else if !strings.HasSuffix(path, "/") {
			path += "/"
		}
		target := (&url.URL{Scheme: scheme, Host: host, Path: path}).String()
		if allowed, _ := policy.Allows(target); !allowed || seen[target] {
			continue
		}
		seen[target] = true
		selected = append(selected, target)
		if len(selected) == maxWPScanTargets {
			break
		}
	}
	return selected
}

func selectContentDiscoveryTargets(includes []string, maxTargets int) []string {
	selected := []string{}
	seen := map[string]bool{}
	for _, raw := range includes {
		rule, err := scope.Parse(raw)
		if err != nil || rule.Wildcard {
			continue
		}
		scheme := rule.Scheme
		if scheme == "" {
			scheme = "https"
		}
		host := rule.Host
		port := rule.Port
		if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
			port = ""
		}
		if port != "" {
			host = net.JoinHostPort(rule.Host, port)
		} else if strings.Contains(host, ":") {
			host = "[" + strings.Trim(host, "[]") + "]"
		}
		path := rule.Path
		if path == "" {
			path = "/"
		}
		if !strings.HasSuffix(path, "/") {
			path += "/"
		}
		target := (&url.URL{Scheme: scheme, Host: host, Path: path}).String()
		if !seen[target] {
			seen[target] = true
			selected = append(selected, target)
			if len(selected) >= maxTargets {
				break
			}
		}
	}
	return selected
}

func observedScheme(rule scope.Rule, endpoints []model.Endpoint) string {
	for _, endpoint := range endpoints {
		u, err := url.Parse(endpoint.URL)
		if err != nil || !strings.EqualFold(u.Hostname(), rule.Host) {
			continue
		}
		port := u.Port()
		if port == "" && u.Scheme == "https" {
			port = "443"
		} else if port == "" && u.Scheme == "http" {
			port = "80"
		}
		if rule.Port != "" && port != rule.Port {
			continue
		}
		if u.Scheme == "http" || u.Scheme == "https" {
			return u.Scheme
		}
	}
	return ""
}
