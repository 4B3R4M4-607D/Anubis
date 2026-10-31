package adapters

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// Passive Subfinder queries providers, then locally filters every returned host.
func (o NetworkOptions) Subfinder(ctx context.Context, domain string) ([]string, error) {
	r, _, e := o.execute(ctx, "subfinder", []string{"-d", domain, "-silent", "-duc", "-rl", strconv.Itoa(o.Rate)})
	if e != nil {
		return nil, fmt.Errorf("subfinder: %v\nstderr: %s", e, o.clean(r.Stderr))
	}
	if r.Truncated {
		return nil, fmt.Errorf("Subfinder output truncated")
	}
	urls := []string{}
	for _, line := range strings.Split(r.Stdout, "\n") {
		h := strings.TrimSpace(line)
		if h == "" {
			continue
		}
		if h != domain && !strings.HasSuffix(h, "."+domain) {
			continue
		}
		for _, scheme := range []string{"https://", "http://"} {
			raw := scheme + h
			if ok, _ := o.Policy.Allows(raw); ok {
				urls = append(urls, raw)
			}
		}
		if len(urls) >= 1000 {
			return urls, fmt.Errorf("Subfinder discovery limit reached")
		}
	}
	return urls, nil
}
