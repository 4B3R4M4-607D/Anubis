package scan

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
)

func sitemapLocations(body []byte) ([]string, bool, error) {
	d := xml.NewDecoder(strings.NewReader(string(body)))
	root := ""
	locations := []string{}
	for {
		token, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false, err
		}
		if _, ok := token.(xml.Directive); ok {
			return nil, false, fmt.Errorf("XML directives unsupported")
		}
		if start, ok := token.(xml.StartElement); ok {
			if root == "" {
				root = start.Name.Local
				if root != "urlset" && root != "sitemapindex" {
					return nil, false, fmt.Errorf("not a sitemap document")
				}
			}
			if start.Name.Local == "loc" {
				var value string
				if err := d.DecodeElement(&value, &start); err != nil {
					return nil, false, err
				}
				locations = append(locations, strings.TrimSpace(value))
				if len(locations) > 200 {
					return locations[:200], root == "sitemapindex", fmt.Errorf("sitemap URL limit exceeded")
				}
			}
		}
	}
	if root == "" {
		return nil, false, fmt.Errorf("empty sitemap")
	}
	return locations, root == "sitemapindex", nil
}

func (e *Engine) discoverMetadata(ctx context.Context, push func(string, string, int)) {
	origins := map[string]bool{}
	for _, raw := range e.options.Include {
		if o := origin(raw); o != "" {
			origins[o] = true
		}
	}
	maps := []string{}
	ordered := []string{}
	for base := range origins {
		ordered = append(ordered, base)
	}
	sort.Strings(ordered)
	for _, base := range ordered {
		if e.options.Sitemap {
			maps = append(maps, base+"/sitemap.xml")
		}
		if !e.options.Robots {
			continue
		}
		raw := base + "/robots.txt"
		r, err := e.http.get(ctx, raw)
		if err != nil {
			e.issue("discovery", raw, "robots unavailable or outside scope")
			continue
		}
		if r.Status != 200 {
			continue
		}
		if r.Truncated {
			e.issue("coverage", raw, "robots body truncated")
			continue
		}
		count := 0
		for _, line := range strings.Split(string(r.Body), "\n") {
			line = strings.SplitN(line, "#", 2)[0]
			key, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			value = strings.TrimSpace(value)
			key = strings.ToLower(strings.TrimSpace(key))
			if value == "" || strings.ContainsAny(value, "*$") {
				continue
			}
			target, err := resolve(raw, value)
			if err != nil {
				continue
			}
			if key == "sitemap" && e.options.Sitemap {
				maps = append(maps, target)
			}
			if key == "allow" || key == "disallow" {
				push(target, "robots", 1)
			}
			count++
			if count >= 200 {
				e.issue("coverage", raw, "robots directive limit reached")
				break
			}
		}
	}
	seen := map[string]bool{}
	for len(maps) > 0 && len(seen) < 10 && ctx.Err() == nil {
		raw := maps[0]
		maps = maps[1:]
		if seen[raw] {
			continue
		}
		seen[raw] = true
		u, err := url.Parse(raw)
		if err != nil || !safeRoute(u) {
			continue
		}
		r, err := e.http.get(ctx, raw)
		if err != nil {
			e.issue("discovery", raw, "sitemap unavailable or outside scope")
			continue
		}
		if r.Status != 200 {
			continue
		}
		if r.Truncated {
			e.issue("coverage", raw, "sitemap body truncated")
			continue
		}
		locations, index, err := sitemapLocations(r.Body)
		if err != nil {
			e.issue("coverage", raw, "sitemap parse failed or limit reached")
			continue
		}
		for _, loc := range locations {
			target, err := resolve(raw, loc)
			if err != nil {
				continue
			}
			if index {
				maps = append(maps, target)
			} else {
				push(target, "sitemap", 1)
			}
		}
	}
	if len(maps) > 0 {
		e.issue("coverage", "", "sitemap document limit reached")
	}
}
