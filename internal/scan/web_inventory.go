package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"anubis/internal/scope"

	"golang.org/x/net/html"
)

type WebInventoryOptions struct {
	Exclude      []string
	MaxPages     int // Zero inspects only the explicitly supplied URL.
	AllowPrivate bool
	Title        bool
	UseGET       bool
}

type WebInventoryPage struct {
	URL         string `json:"url"`
	StatusCode  int    `json:"status_code"`
	ContentType string `json:"content_type,omitempty"`
	Title       string `json:"title,omitempty"`
}

// InspectWeb collects metadata from an explicit URL or walks HTML navigation on
// that origin. Its results are returned to the caller without scheduling scans.
func InspectWeb(ctx context.Context, raw string, opts WebInventoryOptions) ([]WebInventoryPage, error) {
	transport := safeTransport(opts.AllowPrivate, nil)
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return inspectWeb(ctx, client, raw, opts)
}

func inspectWeb(ctx context.Context, client *http.Client, raw string, opts WebInventoryOptions) ([]WebInventoryPage, error) {
	rule, err := scope.Parse(raw)
	seed, parseErr := url.Parse(raw)
	if err != nil || parseErr != nil || rule.Scheme == "" || rule.Wildcard || rule.Pattern ||
		seed.ForceQuery || !safeRoute(seed) {
		return nil, fmt.Errorf("provide one exact HTTP(S) URL without query or fragment")
	}
	if opts.MaxPages < 0 || opts.MaxPages > 100_000 {
		return nil, fmt.Errorf("page limit must be between 0 and 100000")
	}
	if seed.Path == "" {
		seed.Path = "/"
	}
	seed.Scheme, seed.Host = rule.Scheme, rule.Host
	if seed.Scheme == "http" && rule.Port != "80" || seed.Scheme == "https" && rule.Port != "443" {
		seed.Host = net.JoinHostPort(rule.Host, rule.Port)
	} else if strings.Contains(rule.Host, ":") {
		seed.Host = "[" + rule.Host + "]"
	}
	raw = seed.String()
	site := origin(raw)
	policy, err := scope.New([]string{seed.Scheme + "://" + seed.Host}, opts.Exclude)
	if err != nil {
		return nil, err
	}
	if allowed, reason := policy.Allows(raw); !allowed {
		return nil, fmt.Errorf("scope blocked: %s", reason)
	}
	method, limit := http.MethodHead, 1
	if opts.MaxPages > 0 || opts.Title || opts.UseGET {
		method, limit = http.MethodGet, max(1, opts.MaxPages)
	}
	pages := []WebInventoryPage{}
	pending, seen := []string{raw}, map[string]bool{raw: true}
	var issues []error
	limited := false
	for i := 0; i < len(pending); i++ {
		if i > 0 {
			if err := pause(ctx, 200*time.Millisecond); err != nil {
				issues = append(issues, err)
				break
			}
		}
		current := pending[i]
		page, links, incomplete, err := inspectInventoryPage(ctx, client, method, current, opts.Title, opts.MaxPages > 0)
		if err != nil {
			issues = append(issues, fmt.Errorf("%s: %w", current, err))
		}
		if page.StatusCode != 0 {
			pages = append(pages, page)
		}
		limited = limited || incomplete
		for _, link := range links {
			u, err := url.Parse(link)
			if err != nil || u.RawQuery != "" || u.ForceQuery || origin(link) != site || !safeRoute(u) {
				continue
			}
			if u.Path == "" {
				u.Path = "/"
			}
			u.Scheme, u.Host = seed.Scheme, seed.Host
			candidate := u.String()
			if allowed, _ := policy.Allows(candidate); !allowed || seen[candidate] {
				continue
			}
			if len(pending) == limit {
				limited = true
				continue
			}
			seen[candidate] = true
			pending = append(pending, candidate)
		}
	}
	if limited {
		issues = append(issues, fmt.Errorf("inventory incomplete: page or HTML limit reached"))
	}
	return pages, errors.Join(issues...)
}

func inspectInventoryPage(ctx context.Context, client *http.Client, method, raw string, title, followLinks bool) (WebInventoryPage, []string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, method, raw, nil)
	if err != nil {
		return WebInventoryPage{}, nil, false, err
	}
	req.Header.Set("User-Agent", "anubis-inventory")
	resp, err := client.Do(req)
	if err != nil {
		return WebInventoryPage{}, nil, false, err
	}
	defer resp.Body.Close()
	ct := resp.Header.Get("Content-Type")
	page := WebInventoryPage{URL: raw, StatusCode: resp.StatusCode, ContentType: ct}
	mediaType, _, _ := mime.ParseMediaType(ct)
	if !title && !followLinks || method != http.MethodGet || resp.StatusCode < 200 || resp.StatusCode >= 300 || mediaType != "text/html" {
		return page, nil, false, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return page, nil, false, err
	}
	truncated := len(body) > maxBody
	body = body[:min(len(body), maxBody)]
	if title {
		page.Title = inventoryPageTitle(body)
	}
	if !followLinks {
		return page, nil, truncated, nil
	}
	doc := discoverHTML(raw, body)
	links := []string{}
	for _, link := range doc.Links {
		if link.Kind == "html" {
			links = append(links, link.URL)
		}
	}
	return page, links, doc.Limited || truncated, nil
}

func inventoryPageTitle(body []byte) string {
	document, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		return ""
	}
	for node := range document.Descendants() {
		if node.Type != html.ElementNode || node.Data != "title" || node.Parent.Data != "head" {
			continue
		}
		var title strings.Builder
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == html.TextNode {
				title.WriteString(child.Data)
			}
		}
		value := []rune(strings.Join(strings.Fields(title.String()), " "))
		return string(value[:min(len(value), 200)])
	}
	return ""
}
