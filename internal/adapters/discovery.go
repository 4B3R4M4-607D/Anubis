package adapters

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"anubis/internal/scope"
)

// Passive Subfinder queries providers, then locally filters every returned host.
func (o NetworkOptions) Subfinder(ctx context.Context, domain string) ([]string, error) {
	r, _, e := o.execute(ctx, "subfinder", []string{"-d", domain, "-silent", "-duc", "-rl", strconv.Itoa(o.Rate)})
	if e != nil {
		return parseSubfinderOutput(completeOutputLines(r.Stdout), domain, o.Policy), fmt.Errorf("subfinder: %w\nstderr: %s", e, o.clean(r.Stderr))
	}
	if r.Truncated {
		return parseSubfinderOutput(completeOutputLines(r.Stdout), domain, o.Policy), fmt.Errorf("Subfinder output truncated")
	}
	return parseSubfinderOutput(r.Stdout, domain, o.Policy), nil
}

func parseSubfinderOutput(stdout, domain string, policy scope.Policy) []string {
	urls := []string{}
	seen := map[string]bool{}
	for _, line := range strings.Split(stdout, "\n") {
		h := strings.TrimSpace(line)
		if h == "" {
			continue
		}
		if h != domain && !strings.HasSuffix(h, "."+domain) {
			continue
		}
		for _, scheme := range []string{"https://", "http://"} {
			raw := scheme + h
			if ok, _ := policy.Allows(raw); ok && !seen[raw] {
				seen[raw] = true
				urls = append(urls, raw)
			}
		}
	}
	return urls
}
