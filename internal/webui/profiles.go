package webui

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"anubis/internal/scan"
	"anubis/internal/scope"
)

type Profile struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Target           string   `json:"target"`
	Includes         []string `json:"includes,omitempty"`
	Excludes         []string `json:"excludes,omitempty"`
	Seeds            []string `json:"seeds,omitempty"`
	Headers          []string `json:"headers,omitempty"`
	Threads          int      `json:"threads"`
	Rate             int      `json:"rate"`
	MaxPages         int      `json:"max_pages"`
	Depth            int      `json:"depth"`
	MaxRequests      int      `json:"max_requests"`
	DurationSeconds  int      `json:"duration_seconds"`
	Robots           bool     `json:"robots"`
	Sitemap          bool     `json:"sitemap"`
	APICatalog       bool     `json:"api_catalog"`
	ContentDiscovery bool     `json:"content_discovery"`
	AllowPrivate     bool     `json:"allow_private"`
	ExternalTools    bool     `json:"external_tools"`
	BrowserCrawl     bool     `json:"browser_crawl"`
	CreatedAt        string   `json:"created_at"`
}

func defaultProfile() Profile {
	return Profile{Threads: 2, Rate: 5, MaxPages: 100, Depth: 3,
		MaxRequests: 1000, DurationSeconds: 1800, Robots: true, Sitemap: true}
}

func (p Profile) validate() error {
	if len(strings.TrimSpace(p.Name)) < 2 || len(p.Name) > 80 || strings.ContainsAny(p.Name, "\r\n\x00") {
		return errors.New("name must contain 2–80 plain characters")
	}
	includes := p.Includes
	if len(includes) == 0 && p.Target != "" {
		includes = []string{p.Target}
	}
	policy, err := scope.New(includes, p.Excludes)
	if err != nil {
		return fmt.Errorf("scope: %w", err)
	}
	targets := concreteTargets(includes)
	if len(targets) == 0 {
		return errors.New("add at least one exact domain or URL; wildcard rules filter scope but are not expanded automatically")
	}
	activePolicy, err := scope.New(targets, p.Excludes)
	if err != nil {
		return fmt.Errorf("active scope: %w", err)
	}
	exclusions := scope.Policy{Include: policy.Exclude}
	for _, target := range targets {
		if excluded, _ := exclusions.Allows(target); excluded {
			return errors.New("an exact target is excluded by its own scope")
		}
	}
	if len(p.Excludes) > 200 || len(p.Seeds) > 200 || len(p.Headers) > 200 {
		return errors.New("at most 200 exclusions, seeds and headers are allowed")
	}
	for _, seed := range p.Seeds {
		if ok, _ := activePolicy.Allows(seed); !ok {
			return errors.New("every seed must be inside an exact active target scope")
		}
	}
	if _, err := scan.ParseHeaders(p.Headers); err != nil {
		return fmt.Errorf("headers: %w", err)
	}
	// Threads and Rate follow the native engine's own bounds (1..128 threads,
	// 1..1000 requests/second) so the UI no longer applies a stricter cap than
	// the scanner. Max pages, crawl depth and max requests treat 0 as
	// "unlimited", matching the CLI flags which already accept 0 for those.
	if p.Threads < 1 || p.Threads > 512 || p.Rate < 1 || p.Rate > 5000 ||
		p.MaxPages < 0 || p.MaxPages > 1_000_000 || p.Depth < 0 || p.Depth > 1000 ||
		p.MaxRequests < 0 || p.MaxRequests > 100_000_000 ||
		p.DurationSeconds < 0 || p.DurationSeconds > 86400 {
		return errors.New("scanner limits are outside the supported range (0 means unlimited for pages, depth, requests and duration)")
	}
	if p.BrowserCrawl && p.MaxRequests != 0 && p.MaxRequests < 40 {
		return errors.New("browser crawl requires at least 40 requests or an unlimited request cap")
	}
	return nil
}

func concreteTargets(includes []string) []string {
	var targets []string
	for _, raw := range includes {
		rule, err := scope.Parse(raw)
		if err != nil || rule.Wildcard || rule.Pattern {
			continue
		}
		if !strings.Contains(raw, "://") {
			raw = "https://" + raw
		}
		if u, err := url.Parse(raw); err == nil && u != nil && u.Hostname() != "" {
			targets = append(targets, raw)
		}
	}
	return targets
}

type profileStore struct {
	path string
	mu   sync.Mutex
}

func (s *profileStore) list() ([]Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read()
}

func (s *profileStore) read() ([]Profile, error) {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return []Profile{}, nil
	}
	if err != nil {
		return nil, err
	}
	var profiles []Profile
	if err := json.Unmarshal(b, &profiles); err != nil {
		return nil, err
	}
	return profiles, nil
}

func (s *profileStore) save(profiles []Profile) error {
	return writePrivateJSON(s.path, ".profiles-", profiles)
}

func (s *profileStore) upsert(p Profile) (Profile, error) {
	if err := p.validate(); err != nil {
		return Profile{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.read()
	if err != nil {
		return Profile{}, err
	}
	if p.ID == "" {
		var raw [12]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return Profile{}, err
		}
		p.ID = hex.EncodeToString(raw[:])
		p.CreatedAt = time.Now().UTC().Format(time.RFC3339)
		all = append(all, p)
	} else {
		found := false
		for i := range all {
			if all[i].ID == p.ID {
				p.CreatedAt = all[i].CreatedAt
				all[i] = p
				found = true
				break
			}
		}
		if !found {
			return Profile{}, os.ErrNotExist
		}
	}
	return p, s.save(all)
}

func (s *profileStore) get(id string) (Profile, error) {
	all, err := s.list()
	if err != nil {
		return Profile{}, err
	}
	for _, p := range all {
		if p.ID == id {
			return p, nil
		}
	}
	return Profile{}, os.ErrNotExist
}

func (s *profileStore) delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.read()
	if err != nil {
		return err
	}
	for i := range all {
		if all[i].ID == id {
			return s.save(append(all[:i], all[i+1:]...))
		}
	}
	return os.ErrNotExist
}

func profileFromForm(values url.Values, old Profile) (Profile, error) {
	p := old
	p.Name = strings.TrimSpace(values.Get("name"))
	if values.Has("in_scope") {
		p.setIncludes(splitLines(values.Get("in_scope")))
	} else {
		p.Target = strings.TrimSpace(values.Get("target"))
		p.Includes = []string{p.Target}
	}
	if values.Has("out_of_scope") {
		p.Excludes = splitLines(values.Get("out_of_scope"))
	} else {
		p.Excludes = splitLines(values.Get("excludes"))
	}
	p.Seeds = splitLines(values.Get("seeds"))
	for _, field := range []struct {
		name           string
		dest           *int
		allowUnlimited bool
	}{{"threads", &p.Threads, false}, {"rate", &p.Rate, false}, {"max_pages", &p.MaxPages, true},
		{"depth", &p.Depth, true}, {"max_requests", &p.MaxRequests, true}, {"duration_seconds", &p.DurationSeconds, true}} {
		if field.allowUnlimited && values.Has(field.name+"_unlimited") {
			*field.dest = 0
			continue
		}
		n, err := strconv.Atoi(values.Get(field.name))
		if err != nil {
			return p, fmt.Errorf("%s must be a number", field.name)
		}
		*field.dest = n
	}
	p.Robots = true
	p.Sitemap = true
	p.APICatalog = values.Has("api_catalog")
	p.ContentDiscovery = values.Has("content_discovery")
	p.AllowPrivate = values.Has("allow_private")
	p.ExternalTools = values.Has("external_tools")
	p.BrowserCrawl = values.Has("browser_crawl")
	if values.Has("clear_headers") {
		p.Headers = nil
	} else if entered := splitLines(values.Get("headers")); len(entered) > 0 {
		p.Headers = entered
	}
	return p, p.validate()
}

func (p *Profile) setIncludes(includes []string) {
	p.Includes = includes
	p.Target = ""
	if targets := concreteTargets(includes); len(targets) > 0 {
		p.Target = targets[0]
	}
}

func splitLines(raw string) []string {
	var result []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			result = append(result, line)
		}
	}
	return result
}
