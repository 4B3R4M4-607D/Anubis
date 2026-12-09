package model

import (
	"net"
	"net/url"
	"sort"
	"strings"
)

// AssetCoverage counts saved evidence and network attempts by hostname.
type AssetCoverage struct {
	Host          string         `json:"host"`
	ExplicitScope bool           `json:"explicit_scope,omitempty"`
	Responses     int            `json:"responses"`
	Cached        int            `json:"cached"`
	AccessErrors  int            `json:"access_errors"`
	ServerErrors  int            `json:"server_errors"`
	Attempts      map[string]int `json:"attempts_by_stage,omitempty"`
	IssueCounts   map[string]int `json:"issues_by_stage,omitempty"`
	SavedGETs     int            `json:"saved_gets"`
	ResumableGETs int            `json:"resumable_gets"`
	InputGETs     int            `json:"get_entries_requiring_input"`
}

func AssetHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if ip := net.ParseIP(strings.Trim(raw, "[]")); ip != nil {
		return ip.String()
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	host := u.Hostname()
	if strings.Contains(host, "*") {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

func (a AssetCoverage) State() string {
	switch {
	case a.Attempts["verify"] > 0:
		return "Verification attempted"
	case a.Responses > 0:
		return "HTTP response recorded"
	case len(a.Attempts) > 0:
		return "Attempted · no saved HTTP response"
	default:
		return "No HTTP activity recorded"
	}
}

func BuildAssetCoverage(r Result, includes []string) []AssetCoverage {
	rows := map[string]*AssetCoverage{}
	row := func(host string) *AssetCoverage {
		if rows[host] == nil {
			rows[host] = &AssetCoverage{Host: host}
		}
		return rows[host]
	}
	for _, raw := range includes {
		if host := AssetHost(raw); host != "" {
			row(host).ExplicitScope = true
		}
	}
	for host, attempts := range r.AssetAttempts {
		if host != "" {
			row(host).Attempts = attempts
		}
	}
	for _, endpoint := range r.Endpoints {
		if host := AssetHost(endpoint.URL); host != "" && endpoint.StatusCode > 0 {
			a := row(host)
			a.Responses++
			if endpoint.Cached {
				a.Cached++
			}
			switch {
			case endpoint.StatusCode == 401 || endpoint.StatusCode == 403:
				a.AccessErrors++
			case endpoint.StatusCode >= 500:
				a.ServerErrors++
			}
		}
	}
	for _, pending := range r.Frontier {
		if host := AssetHost(pending.URL); host != "" {
			a := row(host)
			a.SavedGETs++
			if pending.ResumeAllowed {
				a.ResumableGETs++
			} else {
				a.InputGETs++
			}
		}
	}
	for _, issue := range r.Issues {
		if a := rows[AssetHost(issue.URL)]; a != nil {
			if a.IssueCounts == nil {
				a.IssueCounts = make(map[string]int)
			}
			a.IssueCounts[issue.Stage] += max(1, issue.Count)
		}
	}
	out := make([]AssetCoverage, 0, len(rows))
	for _, a := range rows {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}
