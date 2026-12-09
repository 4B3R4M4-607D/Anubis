package scan

import (
	"net/url"
	"strings"
	"time"
)

type cacheEntry struct {
	value   response
	expires time.Time
	order   uint64
}

// Cache is local to one immutable session/fetcher. It never serves verification,
// workflow, tool, query-bearing, HTML, Set-Cookie or truncated responses.
func cacheEligible(spec RequestSpec, stage string) bool {
	if stage != stageCrawl || spec.Method != "GET" || spec.Body != "" || len(spec.Headers) > 0 || spec.TokenSourceURL != "" {
		return false
	}
	u, err := url.Parse(spec.URL)
	return err == nil && u.RawQuery == "" && (strings.HasSuffix(u.Path, ".js") || strings.HasSuffix(u.Path, ".css"))
}
func cloneResponse(r response) response {
	r.Header = r.Header.Clone()
	r.Body = append([]byte(nil), r.Body...)
	return r
}
func (f *fetcher) cacheGet(raw string) (response, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	entry, ok := f.cache[raw]
	if !ok {
		return response{}, false
	}
	if time.Now().After(entry.expires) {
		f.cacheBytes -= len(entry.value.Body)
		delete(f.cache, raw)
		return response{}, false
	}
	f.cacheSequence++
	entry.order = f.cacheSequence
	f.cache[raw] = entry
	f.cacheHits++
	value := cloneResponse(entry.value)
	value.Cached = true
	return value, true
}
func (f *fetcher) cachePut(raw string, r response) {
	control := strings.ToLower(r.Header.Get("Cache-Control"))
	// Request headers and cookies can change during a scan. A Vary response
	// needs a secondary key that this small discovery cache does not maintain.
	if strings.Contains(control, "no-cache") || strings.Contains(control, "max-age=0") || len(r.Header.Values("Vary")) > 0 {
		return
	}
	if r.Status != 200 || r.Truncated || len(r.Header.Values("Set-Cookie")) > 0 || strings.Contains(strings.ToLower(r.Header.Get("Cache-Control")), "no-store") {
		return
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if !isJavaScriptContentType(ct) && !strings.Contains(ct, "text/css") {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.cache[raw]; exists {
		return
	}
	for len(f.cache) >= 256 || f.cacheBytes+len(r.Body) > 64<<20 {
		key := ""
		oldest := ^uint64(0)
		for k, v := range f.cache {
			if v.order < oldest {
				oldest = v.order
				key = k
			}
		}
		if key == "" {
			return
		}
		f.cacheBytes -= len(f.cache[key].value.Body)
		delete(f.cache, key)
	}
	f.cacheSequence++
	f.cache[raw] = cacheEntry{value: cloneResponse(r), expires: time.Now().Add(30 * time.Second), order: f.cacheSequence}
	f.cacheBytes += len(r.Body)
}
func (e *Engine) CacheHits() int { e.http.mu.Lock(); defer e.http.mu.Unlock(); return e.http.cacheHits }
