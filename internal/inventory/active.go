package inventory

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"anubis/internal/scope"
)

// DefaultBruteWordlist is the curated SecLists list the operator asked Anubis
// to use for active DNS candidate resolution. When it is missing the built-in
// fallback labels keep the feature usable.
const DefaultBruteWordlist = "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"

// BruteSource labels hosts discovered by resolving wordlist candidates.
const BruteSource = "dns-brute"

// BruteOptions tunes active DNS resolution. Zero values pick safe defaults.
type BruteOptions struct {
	Wordlist string
	Workers  int
	Timeout  time.Duration
	// MaxWords caps how many labels are resolved per root. DNS throughput is
	// the bottleneck when many roots run at once, so a bounded slice of the
	// same wordlist keeps multi-root discovery finishing.
	MaxWords int
}

type hostLookup func(context.Context, string) ([]string, error)

// dnsSlots bounds resolver concurrency across every root brute-forcing in
// parallel; otherwise dozens of roots multiply into thousands of concurrent
// queries and the resolver starts dropping packets.
var dnsSlots = make(chan struct{}, 256)

func boundedLookup(ctx context.Context, lookup hostLookup, name string, timeout time.Duration) ([]string, error) {
	select {
	case dnsSlots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-dnsSlots }()
	queryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return lookup(queryCtx, name)
}

// Brute resolves wordlist candidates below one registered domain. Unlike
// passive-only discovery it does not depend on third-party provider quotas.
func Brute(ctx context.Context, domain string, opts BruteOptions) ([]Host, error) {
	root, err := scope.Parse(domain)
	if err != nil || root.Scheme != "" || root.Wildcard || root.Pattern ||
		net.ParseIP(root.Host) != nil || !strings.Contains(root.Host, ".") {
		return nil, fmt.Errorf("provide a DNS domain such as example.com")
	}
	words, err := bruteWords(opts.Wordlist)
	if err != nil {
		return nil, err
	}
	if opts.MaxWords > 0 && len(words) > opts.MaxWords {
		words = words[:opts.MaxWords]
	}
	return bruteWithLookup(ctx, root.Host, words, opts, resolveHost)
}

func bruteWords(path string) ([]string, error) {
	if path != "" {
		words, err := readWords(path)
		if err != nil {
			return nil, fmt.Errorf("wordlist: %w", err)
		}
		if len(words) == 0 {
			return nil, fmt.Errorf("wordlist %s has no usable labels", path)
		}
		return words, nil
	}
	if words, err := readWords(DefaultBruteWordlist); err == nil && len(words) > 0 {
		return words, nil
	}
	return append([]string(nil), fallbackWords...), nil
}

func readWords(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	seen := map[string]bool{}
	var words []string
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for scanner.Scan() {
		label := strings.ToLower(strings.TrimSpace(scanner.Text()))
		if label == "" || strings.HasPrefix(label, "#") {
			continue
		}
		// A wordlist holds DNS labels, not paths or wildcard patterns.
		if strings.ContainsAny(label, " \t/*?") || strings.Contains(label, "..") {
			continue
		}
		if seen[label] {
			continue
		}
		seen[label] = true
		words = append(words, label)
	}
	return words, scanner.Err()
}

var fallbackWords = []string{
	"www", "api", "app", "web", "mail", "smtp", "imap", "pop", "webmail",
	"dev", "development", "staging", "stage", "test", "testing", "qa", "uat",
	"prod", "production", "beta", "alpha", "demo", "sandbox", "preview",
	"admin", "administrator", "portal", "dashboard", "panel", "manage",
	"vpn", "remote", "gateway", "proxy", "gw", "edge", "cdn", "static",
	"assets", "media", "img", "images", "upload", "uploads", "files", "docs",
	"support", "help", "status", "monitor", "metrics", "grafana", "prometheus",
	"git", "gitlab", "github", "jenkins", "ci", "cd", "build", "deploy",
	"db", "database", "mysql", "postgres", "redis", "cache", "search", "es",
	"kibana", "logs", "log", "backup", "bak", "old", "new", "v1", "v2", "v3",
	"internal", "intranet", "extranet", "secure", "sso", "auth", "login",
	"id", "account", "accounts", "billing", "pay", "payment", "shop", "store",
	"careers", "jobs", "recruit", "hr", "crm", "erp", "m", "mobile", "wap",
	"download", "downloads", "ftp", "sftp", "ns1", "ns2", "dns", "mx", "mail1",
	"mail2", "autodiscover", "owa", "exchange", "lyncdiscover", "meet", "zoom",
	"chat", "wiki", "confluence", "jira", "sharepoint", "teams", "office",
}

// Merge unions host inventories, preserving every source label.
func Merge(groups ...[]Host) []Host {
	sources := map[string]map[string]bool{}
	for _, group := range groups {
		for _, host := range group {
			name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host.Name), "."))
			if name == "" {
				continue
			}
			if sources[name] == nil {
				sources[name] = map[string]bool{}
			}
			for _, source := range host.Sources {
				if source = strings.TrimSpace(source); source != "" {
					sources[name][source] = true
				}
			}
		}
	}
	hosts := make([]Host, 0, len(sources))
	for name, set := range sources {
		labels := make([]string, 0, len(set))
		for source := range set {
			labels = append(labels, source)
		}
		sort.Strings(labels)
		hosts = append(hosts, Host{Name: name, Sources: labels})
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Name < hosts[j].Name })
	return hosts
}

// resolveHost resolves A/AAAA records through a round-robin pool of trusted
// resolvers, the way subfinder's resolve client does. The system stub resolver
// starts dropping answers once dozens of roots brute-force in parallel.
func resolveHost(ctx context.Context, host string) ([]string, error) {
	addresses, err := pooledResolver().LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	records := make([]string, 0, len(addresses))
	for _, address := range addresses {
		records = append(records, address.String())
	}
	return records, nil
}

const defaultResolvers = "1.1.1.1:53,8.8.8.8:53,9.9.9.9:53,208.67.222.222:53"

var (
	resolverOnce sync.Once
	resolver     *net.Resolver
	resolverPick atomic.Uint64
	resolverList []string
)

func pooledResolver() *net.Resolver {
	resolverOnce.Do(func() {
		configured := strings.TrimSpace(os.Getenv("ANUBIS_DNS_RESOLVERS"))
		if configured == "" {
			configured = defaultResolvers
		}
		for _, item := range strings.Split(configured, ",") {
			if server := strings.TrimSpace(item); server != "" {
				if _, _, err := net.SplitHostPort(server); err != nil {
					server = net.JoinHostPort(server, "53")
				}
				resolverList = append(resolverList, server)
			}
		}
		if len(resolverList) == 0 {
			resolverList = []string{"1.1.1.1:53"}
		}
		resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			server := resolverList[int(resolverPick.Add(1))%len(resolverList)]
			dialer := net.Dialer{Timeout: 2 * time.Second}
			return dialer.DialContext(ctx, "udp", server)
		}}
	})
	return resolver
}

func bruteWithLookup(ctx context.Context, domain string, words []string, opts BruteOptions, lookup hostLookup) ([]Host, error) {
	if lookup == nil {
		lookup = resolveHost
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	workers := opts.Workers
	if workers < 1 {
		workers = 64
	}
	if workers > 1024 {
		workers = 256
	}

	// Wildcard DNS answers every label, so record the sinkhole addresses first
	// and drop candidates that resolve only to them.
	wildcard := map[string]bool{}
	for range 3 {
		label, err := randomLabel()
		if err != nil {
			break
		}
		addresses, err := boundedLookup(ctx, lookup, label+"."+domain, timeout)
		if err == nil {
			for _, address := range addresses {
				wildcard[address] = true
			}
		}
	}

	candidates := make(chan string)
	var mu sync.Mutex
	found := map[string][]string{}
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for name := range candidates {
				if ctx.Err() != nil {
					continue
				}
				addresses, err := boundedLookup(ctx, lookup, name, timeout)
				if err != nil || len(addresses) == 0 {
					continue
				}
				if len(wildcard) > 0 && onlyWildcard(addresses, wildcard) {
					continue
				}
				mu.Lock()
				found[name] = addresses
				mu.Unlock()
			}
		}()
	}
	seen := map[string]bool{}
	for _, label := range words {
		if ctx.Err() != nil {
			break
		}
		name := strings.ToLower(label) + "." + domain
		if seen[name] {
			continue
		}
		seen[name] = true
		select {
		case candidates <- name:
		case <-ctx.Done():
		}
	}
	close(candidates)
	wg.Wait()
	// Keep whatever resolved before the deadline: a partial wordlist pass is
	// still coverage, and discarding it was why parallel roots returned zero
	// brute hosts.
	hosts := make([]Host, 0, len(found))
	for name := range found {
		hosts = append(hosts, Host{Name: name, Sources: []string{BruteSource}})
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Name < hosts[j].Name })
	return hosts, ctx.Err()
}

func onlyWildcard(addresses []string, wildcard map[string]bool) bool {
	for _, address := range addresses {
		if !wildcard[address] {
			return false
		}
	}
	return true
}

func randomLabel() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "anubis-" + hex.EncodeToString(raw[:]), nil
}
