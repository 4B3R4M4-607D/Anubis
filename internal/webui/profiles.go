package webui

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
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
	return Profile{Threads: 1, Rate: 1, MaxPages: 30, Depth: 2,
		MaxRequests: 120, DurationSeconds: 180, Robots: true, Sitemap: true}
}

func (p Profile) validate() error {
	if len(strings.TrimSpace(p.Name)) < 2 || len(p.Name) > 80 || strings.ContainsAny(p.Name, "\r\n\x00") {
		return errors.New("name must contain 2–80 plain characters")
	}
	u, err := url.Parse(p.Target)
	if err != nil || u == nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return errors.New("target must be an exact HTTP(S) origin or path without credentials or query")
	}
	policy, err := scope.New([]string{p.Target}, p.Excludes)
	if err != nil {
		return fmt.Errorf("scope: %w", err)
	}
	if ok, _ := policy.Allows(p.Target); !ok {
		return errors.New("target is excluded by its own scope")
	}
	if len(p.Excludes) > 20 || len(p.Seeds) > 20 || len(p.Headers) > 20 {
		return errors.New("at most 20 exclusions, seeds and headers are allowed")
	}
	for _, seed := range p.Seeds {
		if ok, _ := policy.Allows(seed); !ok {
			return errors.New("every seed must be inside the target scope")
		}
	}
	if _, err := scan.ParseHeaders(p.Headers); err != nil {
		return fmt.Errorf("headers: %w", err)
	}
	if p.Threads < 1 || p.Threads > 16 || p.Rate < 1 || p.Rate > 100 ||
		p.MaxPages < 1 || p.MaxPages > 1000 || p.Depth < 1 || p.Depth > 10 ||
		p.MaxRequests < 10 || p.MaxRequests > 10000 ||
		p.DurationSeconds < 30 || p.DurationSeconds > 3600 {
		return errors.New("scanner limits are outside the UI's bounded range")
	}
	if p.BrowserCrawl && p.MaxRequests < 40 {
		return errors.New("browser crawl requires at least 40 requests")
	}
	return nil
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
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".profiles-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err = tmp.Chmod(0600); err == nil {
		err = json.NewEncoder(tmp).Encode(profiles)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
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
	p.Target = strings.TrimSpace(values.Get("target"))
	p.Excludes = splitLines(values.Get("excludes"))
	p.Seeds = splitLines(values.Get("seeds"))
	for _, field := range []struct {
		name string
		dest *int
	}{{"threads", &p.Threads}, {"rate", &p.Rate}, {"max_pages", &p.MaxPages},
		{"depth", &p.Depth}, {"max_requests", &p.MaxRequests}, {"duration_seconds", &p.DurationSeconds}} {
		n, err := strconv.Atoi(values.Get(field.name))
		if err != nil {
			return p, fmt.Errorf("%s must be a number", field.name)
		}
		*field.dest = n
	}
	p.Robots = values.Has("robots")
	p.Sitemap = values.Has("sitemap")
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
