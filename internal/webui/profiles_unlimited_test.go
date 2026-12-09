package webui

import (
	"net/url"
	"testing"
)

func unlimitedForm() url.Values {
	return url.Values{
		"name":                   {"Unlimited localhost"},
		"target":                 {"http://127.0.0.1:8080"},
		"threads":                {"32"},
		"rate":                   {"200"},
		"max_pages":              {"0"},
		"max_pages_unlimited":    {"on"},
		"depth":                  {"0"},
		"depth_unlimited":        {"on"},
		"max_requests":           {"0"},
		"max_requests_unlimited": {"on"},
		"duration_seconds":       {"1800"},
	}
}

func TestProfileFormUnlimitedCheckboxesClearCaps(t *testing.T) {
	v := unlimitedForm()
	v.Set("duration_seconds_unlimited", "on")
	p, err := profileFromForm(v, defaultProfile())
	if err != nil {
		t.Fatal(err)
	}
	if p.Threads != 32 || p.Rate != 200 {
		t.Fatalf("timing not applied: %+v", p)
	}
	if p.MaxPages != 0 || p.Depth != 0 || p.MaxRequests != 0 || p.DurationSeconds != 0 {
		t.Fatalf("unlimited checkboxes did not submit 0: %+v", p)
	}
}

func TestProfileAcceptsEngineUpperBounds(t *testing.T) {
	p := defaultProfile()
	p.Name, p.Target = "Bounds", "https://example.test"
	p.Threads, p.Rate = 512, 5000
	p.MaxPages, p.Depth, p.MaxRequests = 1_000_000, 1000, 100_000_000
	p.DurationSeconds = 86400
	if err := p.validate(); err != nil {
		t.Fatalf("engine upper bounds rejected: %v", err)
	}
}

func TestProfileRejectsBeyondEngineBounds(t *testing.T) {
	for name, mutate := range map[string]func(*Profile){
		"threads":  func(p *Profile) { p.Threads = 513 },
		"rate":     func(p *Profile) { p.Rate = 5001 },
		"pages":    func(p *Profile) { p.MaxPages = 1_000_001 },
		"depth":    func(p *Profile) { p.Depth = 1001 },
		"requests": func(p *Profile) { p.MaxRequests = 100_000_001 },
		"duration": func(p *Profile) { p.DurationSeconds = 86401 },
	} {
		p := defaultProfile()
		p.Name, p.Target = "Bounds", "https://example.test"
		mutate(&p)
		if err := p.validate(); err == nil {
			t.Fatalf("%s outside the engine range was accepted: %+v", name, p)
		}
	}
}

func TestBrowserCrawlAcceptsUnlimitedRequests(t *testing.T) {
	p := defaultProfile()
	p.Name, p.Target, p.BrowserCrawl, p.MaxRequests = "Crawl", "https://example.test", true, 0
	if err := p.validate(); err != nil {
		t.Fatalf("unlimited requests with browser crawl rejected: %v", err)
	}
	p.MaxRequests = 39
	if err := p.validate(); err == nil {
		t.Fatal("browser crawl with 39 bounded requests was accepted")
	}
}
