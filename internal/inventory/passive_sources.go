package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const (
	waybackEndpoint    = "https://web.archive.org/cdx/search/cdx"
	urlScanEndpoint    = "https://urlscan.io/api/v1/search/"
	virusTotalEndpoint = "https://www.virustotal.com/api/v3/domains/"
)

func waybackHosts(ctx context.Context, client *http.Client, domain, _ string) ([]string, error) {
	query := url.Values{
		"url": {domain}, "matchType": {"domain"}, "output": {"json"},
		"fl": {"original"}, "collapse": {"urlkey"}, "limit": {"1000"}, "showResumeKey": {"true"},
	}
	var names []string
	seen := map[string]bool{}
	for range maxProviderPages {
		var page [][]string
		if err := getJSON(ctx, client, waybackEndpoint, query, "", "", &page); err != nil {
			return names, err
		}
		if len(page) == 0 {
			return names, nil
		}
		if len(page[0]) != 1 || page[0][0] != "original" {
			return names, fmt.Errorf("unexpected archive record format")
		}
		more := len(page) >= 3 && len(page[len(page)-2]) == 0 && len(page[len(page)-1]) == 1
		next := ""
		if more {
			next = page[len(page)-1][0]
			page = page[:len(page)-2]
		}
		for _, row := range page[1:] {
			if len(row) != 1 {
				return names, fmt.Errorf("unexpected archive record format")
			}
			if parsed, err := url.Parse(row[0]); err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") {
				names = append(names, parsed.Hostname())
			}
		}
		if !more {
			return names, nil
		}
		if strings.Contains(next, "%") {
			decoded, err := url.QueryUnescape(next)
			if err != nil {
				return names, fmt.Errorf("invalid archive cursor")
			}
			next = decoded
		}
		if err := advanceCursor(query, seen, "resumeKey", next); err != nil {
			return names, err
		}
	}
	return names, fmt.Errorf("archive pagination reached %d requests", maxProviderPages)
}

func urlScanHosts(ctx context.Context, client *http.Client, domain, token string) ([]string, error) {
	domain = strings.ReplaceAll(domain, "-", "\\-")
	const pageSize = 100
	query := url.Values{
		"q":    {"task.visibility:public AND (page.domain:" + domain + " OR task.domain:" + domain + ")"},
		"size": {fmt.Sprint(pageSize)},
	}
	type endpoint struct {
		Domain string `json:"domain"`
	}
	var names []string
	seen := map[string]bool{}
	historyDays := 0
	for range maxProviderPages {
		var page struct {
			Results []struct {
				Page endpoint          `json:"page"`
				Task endpoint          `json:"task"`
				Sort []json.RawMessage `json:"sort"`
			} `json:"results"`
			HistoryDays int `json:"search_date_limit_days"`
		}
		if err := getJSON(ctx, client, urlScanEndpoint, query, "api-key", token, &page); err != nil {
			return names, err
		}
		if page.Results == nil {
			return names, fmt.Errorf("missing search results")
		}
		if page.HistoryDays > 0 && (historyDays == 0 || page.HistoryDays < historyDays) {
			historyDays = page.HistoryDays
		}
		for _, item := range page.Results {
			names = append(names, item.Page.Domain, item.Task.Domain)
		}
		if len(page.Results) < pageSize {
			if historyDays > 0 {
				return names, fmt.Errorf("provider limits search history to %d days", historyDays)
			}
			return names, nil
		}
		var cursor []string
		for _, encoded := range page.Results[len(page.Results)-1].Sort {
			var field string
			if json.Unmarshal(encoded, &field) != nil {
				var number json.Number
				if json.Unmarshal(encoded, &number) != nil {
					return names, fmt.Errorf("invalid search cursor")
				}
				field = number.String()
			}
			if field == "" || strings.Contains(field, ",") {
				return names, fmt.Errorf("invalid search cursor")
			}
			cursor = append(cursor, field)
		}
		if err := advanceCursor(query, seen, "search_after", strings.Join(cursor, ",")); err != nil {
			return names, err
		}
	}
	return names, fmt.Errorf("search pagination reached %d requests", maxProviderPages)
}

func virusTotalHosts(ctx context.Context, client *http.Client, domain, token string) ([]string, error) {
	endpoint := virusTotalEndpoint + domain + "/subdomains"
	query := url.Values{"limit": {"40"}}
	var names []string
	seen := map[string]bool{}
	for range maxProviderPages {
		var page struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
			Links struct {
				Next string `json:"next"`
			} `json:"links"`
		}
		if err := getJSON(ctx, client, endpoint, query, "x-apikey", token, &page); err != nil {
			return names, err
		}
		if page.Data == nil {
			return names, fmt.Errorf("missing domain records")
		}
		for _, item := range page.Data {
			names = append(names, item.ID)
		}
		if page.Links.Next == "" {
			return names, nil
		}
		next, err := url.Parse(page.Links.Next)
		if err != nil {
			return names, fmt.Errorf("invalid domain cursor")
		}
		// Request the same API endpoint on every page, including when a next URL is returned.
		if err := advanceCursor(query, seen, "cursor", next.Query().Get("cursor")); err != nil {
			return names, err
		}
	}
	return names, fmt.Errorf("domain pagination reached %d requests", maxProviderPages)
}

func advanceCursor(query url.Values, seen map[string]bool, key, cursor string) error {
	if cursor == "" || seen[cursor] {
		return fmt.Errorf("missing or repeated pagination cursor")
	}
	seen[cursor] = true
	query.Set(key, cursor)
	return nil
}
