package webui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"anubis/internal/inventory"
	"anubis/internal/scope"

	"golang.org/x/net/publicsuffix"
)

const (
	inventorySearchTimeout  = 300 * time.Second
	inventoryRootTimeout    = 240 * time.Second
	inventoryRootWorkers    = 20
	inventoryBruteWorkers   = 24
	inventoryBruteWords     = 2500
	inventoryPassiveWorkers = 5
	inventoryPassiveTimeout = 45 * time.Second
)

type inventoryRow struct {
	Target  string   `json:"target"`
	Sources []string `json:"sources"`
	Rule    string   `json:"rule"`
	Status  string   `json:"status"`
}

type inventoryPreview struct {
	Rows     []inventoryRow  `json:"rows"`
	Warnings []string        `json:"warnings"`
	Roots    []inventoryRoot `json:"roots"`
	Error    string          `json:"error,omitempty"`
}

type inventoryRoot struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type inventoryPreviewOptions struct {
	RootsConcurrency int
	RootTimeout      time.Duration
	Brute            bool
	Wordlist         string
	BruteWorkers     int
	BruteWords       int
	PassiveWorkers   int
	PassiveTimeout   time.Duration
}

func (o inventoryPreviewOptions) withDefaults() inventoryPreviewOptions {
	if o.RootsConcurrency < 1 {
		o.RootsConcurrency = inventoryRootWorkers
	}
	if o.RootTimeout <= 0 {
		o.RootTimeout = inventoryRootTimeout
	}
	if o.BruteWorkers < 1 {
		o.BruteWorkers = inventoryBruteWorkers
	}
	if o.BruteWords <= 0 {
		o.BruteWords = inventoryBruteWords
	}
	if o.PassiveWorkers < 1 {
		o.PassiveWorkers = inventoryPassiveWorkers
	}
	if o.PassiveTimeout <= 0 {
		o.PassiveTimeout = inventoryPassiveTimeout
	}
	return o
}

func (a *App) scopeInventory(w http.ResponseWriter, r *http.Request) {
	includes := splitLines(r.PostForm.Get("in_scope"))
	excludes := splitLines(r.PostForm.Get("out_of_scope"))
	options := inventoryPreviewOptions{
		Brute:    r.PostForm.Get("dns_brute") == "1",
		Wordlist: strings.TrimSpace(r.PostForm.Get("wordlist")),
	}
	if words, err := strconv.Atoi(strings.TrimSpace(r.PostForm.Get("max_words"))); err == nil && words > 0 {
		options.BruteWords = words
	}
	w.Header().Set("Content-Type", "application/json")
	// Provider lookup and wordlist resolution have their own deadline
	// independent from ordinary UI writes.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(inventorySearchTimeout + 10*time.Second))
	ctx, cancel := context.WithTimeout(r.Context(), inventorySearchTimeout)
	defer cancel()
	preview, err := a.previewInventoryWithOptions(ctx, includes, excludes, options)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		preview.Error = err.Error()
	}
	_ = json.NewEncoder(w).Encode(preview)
}

func (a *App) previewInventory(ctx context.Context, includes, excludes []string) (inventoryPreview, error) {
	return a.previewInventoryWithOptions(ctx, includes, excludes, inventoryPreviewOptions{})
}

func (a *App) previewInventoryWithOptions(ctx context.Context, includes, excludes []string, options inventoryPreviewOptions) (inventoryPreview, error) {
	options = options.withDefaults()
	result := inventoryPreview{Rows: []inventoryRow{}, Warnings: []string{}}
	policy, err := scope.New(includes, excludes)
	if err != nil {
		return result, err
	}
	var roots []string
	rulesByRoot := map[string][]int{}
	exactByHost := map[string][]scope.Rule{}
	exclusions := scope.Policy{Include: policy.Exclude}
	for i, rule := range policy.Include {
		if !rule.Wildcard && !rule.Pattern {
			exactByHost[rule.Host] = append(exactByHost[rule.Host], rule)
			continue
		}
		root := rule.Host
		if rule.Pattern {
			_, root, _ = strings.Cut(root[strings.LastIndexByte(root, '*')+1:], ".")
		}
		if _, err := publicsuffix.EffectiveTLDPlusOne(root); err != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("Add a registered domain suffix to discover hosts for %s.", includes[i]))
			continue
		}
		if _, seen := rulesByRoot[root]; !seen {
			roots = append(roots, root)
		}
		rulesByRoot[root] = append(rulesByRoot[root], i)
	}
	if len(roots) == 0 {
		return result, fmt.Errorf("add a wildcard with a registered domain suffix, such as *.example.com")
	}
	result.Roots = make([]inventoryRoot, len(roots))
	for i, root := range roots {
		result.Roots[i] = inventoryRoot{Name: root, Status: "Not queried"}
	}

	// Roots are independent lookups. Querying them sequentially made the first
	// few roots consume the whole deadline, so the rest were never attempted.
	type rootOutcome struct {
		hosts    []inventory.Host
		err      error
		started  bool
		timedOut bool
	}
	outcomes := make([]rootOutcome, len(roots))
	// Passive providers throttle aggressively when twenty roots hit them at
	// once, so provider traffic is capped while DNS brute stays fully parallel.
	passiveSem := make(chan struct{}, options.PassiveWorkers)
	lookupRoot := func(i int, root string) {
		outcomes[i].started = true
		var (
			passiveHosts, bruteHosts []inventory.Host
			passiveErr, bruteErr     error
			passiveDone, bruteDone   sync.WaitGroup
		)
		passiveDone.Add(1)
		go func() {
			defer passiveDone.Done()
			select {
			case passiveSem <- struct{}{}:
			case <-ctx.Done():
				passiveErr = ctx.Err()
				return
			}
			defer func() { <-passiveSem }()
			lookupCtx, cancel := context.WithTimeout(ctx, options.PassiveTimeout)
			defer cancel()
			passiveHosts, passiveErr = a.lookupSubdomains(lookupCtx, root, nil, "")
		}()
		if options.Brute && a.bruteSubdomains != nil {
			bruteDone.Add(1)
			go func() {
				defer bruteDone.Done()
				lookupCtx, cancel := context.WithTimeout(ctx, options.RootTimeout)
				defer cancel()
				bruteHosts, bruteErr = a.bruteSubdomains(lookupCtx, root, inventory.BruteOptions{Wordlist: options.Wordlist, Workers: options.BruteWorkers, MaxWords: options.BruteWords})
			}()
		}
		passiveDone.Wait()
		bruteDone.Wait()
		outcomes[i].hosts = inventory.Merge(passiveHosts, bruteHosts)
		outcomes[i].err = errors.Join(passiveErr, bruteErr)
		// Gaps mean the whole request budget expired, not that one provider or
		// one phase was slow while other sources still returned hosts.
		outcomes[i].timedOut = ctx.Err() != nil
	}
	if options.RootsConcurrency == 1 {
		for i, root := range roots {
			if ctx.Err() != nil {
				break
			}
			lookupRoot(i, root)
		}
	} else {
		sem := make(chan struct{}, options.RootsConcurrency)
		var wg sync.WaitGroup
		for i, root := range roots {
			wg.Add(1)
			go func(i int, root string) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()
				lookupRoot(i, root)
			}(i, root)
		}
		wg.Wait()
	}

	rows := map[string]inventoryRow{}
	unqueried := 0
	for i, root := range roots {
		outcome := outcomes[i]
		status := "Queried"
		switch {
		case !outcome.started:
			status = "Not queried"
			unqueried++
		case outcome.timedOut:
			status = "Queried with gaps"
		case outcome.err != nil && len(outcome.hosts) == 0:
			status = "Queried with gaps"
		}
		result.Roots[i].Status = status
		// Only surface provider noise when it actually cost coverage; a partial
		// provider failure that still returned hosts is not an excuse.
		if status == "Queried with gaps" && outcome.err != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("%s: %s", root, outcome.err))
		}
		for _, host := range outcome.hosts {
			for _, ruleIndex := range rulesByRoot[root] {
				rule := policy.Include[ruleIndex]
				u := inventoryTarget(rule, host.Name)
				onlyRule := scope.Policy{Include: []scope.Rule{rule}}
				if ok, _ := onlyRule.Allows(u); !ok {
					continue
				}
				if len(exclusions.Include) > 0 {
					if excluded, _ := exclusions.Allows(u); excluded {
						continue
					}
				}
				row, seen := rows[u]
				if !seen {
					row = inventoryRow{Target: u, Rule: includes[ruleIndex], Status: "eligible"}
					if rules := exactByHost[host.Name]; len(rules) > 0 {
						if included, _ := (scope.Policy{Include: rules}).Allows(u); included {
							row.Status = "already included"
						}
					}
				}
				row.Sources = append(row.Sources, host.Sources...)
				rows[u] = row
			}
		}
	}
	if unqueried > 0 {
		result.Warnings = append(result.Warnings, "Lookup timed out before all wildcard roots could be queried.")
	}
	for _, row := range rows {
		slices.Sort(row.Sources)
		row.Sources = slices.Compact(row.Sources)
		result.Rows = append(result.Rows, row)
	}
	slices.SortFunc(result.Rows, func(left, right inventoryRow) int {
		if (left.Status == "eligible") != (right.Status == "eligible") {
			if left.Status == "eligible" {
				return -1
			}
			return 1
		}
		return strings.Compare(left.Target, right.Target)
	})
	return result, nil
}

func inventoryTarget(rule scope.Rule, hostname string) string {
	scheme, authority := rule.Scheme, hostname
	if scheme == "" {
		scheme = "https"
	}
	if rule.Port != "" && !(scheme == "https" && rule.Port == "443" || scheme == "http" && rule.Port == "80") {
		authority = net.JoinHostPort(hostname, rule.Port)
	}
	return (&url.URL{Scheme: scheme, Host: authority, Path: rule.Path}).String()
}
