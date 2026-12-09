package scan

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

func (f *fetcher) withFreshToken(ctx context.Context, spec RequestSpec, stage string) (RequestSpec, error) {
	if err := validateRequest(spec); err != nil {
		return spec, err
	}
	source, err := f.request(ctx, RequestSpec{URL: spec.TokenSourceURL, Method: "GET", Headers: spec.Headers}, stage)
	if err != nil {
		return spec, err
	}
	if source.Status != 200 || source.Truncated {
		return spec, fmt.Errorf("token source unavailable")
	}
	doc, err := html.Parse(strings.NewReader(string(source.Body)))
	if err != nil {
		return spec, fmt.Errorf("token source parse failed")
	}
	token := ""
	count := 0
	walk(doc, func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "input" && attr(n, "name") == spec.TokenField && !hasAttr(n, "disabled") {
			token = attr(n, "value")
			count++
		}
	})
	if count != 1 || token == "" || len(token) > 65536 {
		return spec, fmt.Errorf("token field absent, ambiguous or oversized")
	}
	// Token traffic uses the same limiter/budget. Keep values only in memory.
	f.mu.Lock()
	f.dynamicSecrets = append(f.dynamicSecrets, headerSecrets(http.Header{"X-Token": []string{token}})...)
	f.mu.Unlock()
	if spec.Method == "GET" {
		u, _ := url.Parse(spec.URL)
		q := u.Query()
		q.Set(spec.TokenField, token)
		u.RawQuery = q.Encode()
		spec.URL = u.String()
	} else {
		if !strings.HasPrefix(spec.Headers.Get("Content-Type"), "application/x-www-form-urlencoded") {
			return spec, fmt.Errorf("token refresh requires urlencoded POST")
		}
		q, err := url.ParseQuery(spec.Body)
		if err != nil {
			return spec, fmt.Errorf("invalid form body")
		}
		q.Set(spec.TokenField, token)
		spec.Body = q.Encode()
	}
	spec.TokenSourceURL = "" // The preflight itself never recursively refreshes.
	return spec, nil
}
