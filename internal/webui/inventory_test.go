package webui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"

	"anubis/internal/inventory"
	"anubis/internal/scan"
)

func TestScopeInventoryPreviewsAndRespectsProjectScope(t *testing.T) {
	a := testApp(t)
	calls := []string{}
	a.lookupSubdomains = func(_ context.Context, root string, exclude []string, source string) ([]inventory.Host, error) {
		calls = append(calls, root)
		if root != "example.com" || len(exclude) != 0 || source != "" {
			t.Fatalf("unexpected lookup: %q %v %q", root, exclude, source)
		}
		return []inventory.Host{
			{Name: "api-prod.example.com", Sources: []string{"certspotter"}},
			{Name: "api-old.example.com", Sources: []string{"certspotter", "crtsh"}},
			{Name: "api-blocked.example.com", Sources: []string{"crtsh"}},
			{Name: "portal.example.com", Sources: []string{"crtsh"}},
		}, errors.New("crtsh: provider unavailable")
	}

	page := appRequest(a, http.MethodGet, "/projects/new", nil)
	if page.Code != http.StatusOK || (!strings.Contains(page.Body.String(), "Add responding to In scope") || strings.Contains(page.Body.String(), "inventory-provider")) {
		t.Fatal("new project is missing inventory controls")
	}
	form := url.Values{
		"in_scope":     {"https://api-*.example.com:8443/v1\nhttps://api-old.example.com:8443/v1"},
		"out_of_scope": {"https://api-blocked.example.com:8443/v1"},
		"source":       {"certspotter"},
	}
	w := appRequest(a, http.MethodPost, "/api/scope/inventory", form)
	if w.Code != http.StatusForbidden || len(calls) != 0 {
		t.Fatalf("lookup bypassed CSRF: status=%d calls=%v", w.Code, calls)
	}
	form.Set("csrf", a.csrf)
	w = appRequest(a, http.MethodPost, "/api/scope/inventory", form)
	if w.Code != http.StatusOK {
		t.Fatalf("inventory status=%d response=%s", w.Code, w.Body)
	}
	var preview inventoryPreview
	if err := json.Unmarshal(w.Body.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	want := []inventoryRow{
		{Target: "https://api-prod.example.com:8443/v1", Sources: []string{"certspotter"}, Rule: "https://api-*.example.com:8443/v1", Status: "eligible"},
		{Target: "https://api-old.example.com:8443/v1", Sources: []string{"certspotter", "crtsh"}, Rule: "https://api-*.example.com:8443/v1", Status: "already included"},
	}
	if !reflect.DeepEqual(preview.Rows, want) || len(preview.Warnings) != 0 || len(calls) != 1 || len(preview.Roots) != 1 || preview.Roots[0].Status != "Queried" {
		t.Fatalf("rows=%+v warnings=%v calls=%v roots=%+v", preview.Rows, preview.Warnings, calls, preview.Roots)
	}
	if projects, err := a.profiles.list(); err != nil || len(projects) != 0 {
		t.Fatalf("preview saved a project: %v, %v", projects, err)
	}
	if scans, err := a.db.ListScans(context.Background()); err != nil || len(scans) != 0 {
		t.Fatalf("preview started a scan: %v, %v", scans, err)
	}

	form.Set("in_scope", "*.co.uk")
	w = appRequest(a, http.MethodPost, "/api/scope/inventory", form)
	if w.Code != http.StatusBadRequest || len(calls) != 1 {
		t.Fatalf("public suffix was sent to a provider: status=%d calls=%v", w.Code, calls)
	}
}

func TestInventoryReportsUnqueriedRootsAfterDeadline(t *testing.T) {
	a := testApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	a.lookupSubdomains = func(_ context.Context, root string, _ []string, _ string) ([]inventory.Host, error) {
		calls++
		cancel()
		return []inventory.Host{{Name: "api." + root}}, context.DeadlineExceeded
	}
	result, err := a.previewInventoryWithOptions(ctx, []string{"*.example.com", "*.example.net", "api.example.org"}, nil, inventoryPreviewOptions{RootsConcurrency: 1})
	want := []inventoryRoot{{Name: "example.com", Status: "Queried with gaps"}, {Name: "example.net", Status: "Not queried"}}
	if err != nil || calls != 1 || !reflect.DeepEqual(result.Roots, want) || len(result.Rows) != 1 {
		t.Fatalf("unexpected coverage: %+v, calls=%d, error=%v", result, calls, err)
	}
}

func TestReviewImportedInventoryChecksScopeWithoutDiscovery(t *testing.T) {
	a := testApp(t)
	a.lookupSubdomains = nil
	a.probeInventory = nil
	form := url.Values{
		"in_scope":     {"https://*.example.com/api"},
		"out_of_scope": {"https://api.example.com/api/private"},
		"urls": {strings.Join([]string{
			"https://api.example.com/api/v1",
			"https://api.example.com/api/v1",
			"https://api.example.com/api/private",
			"https://api.example.com/api2",
			"https://user:private-fixture@api.example.com/api",
		}, "\n")},
	}
	path := "/api/scope/review-import"
	if got := appRequest(a, http.MethodPost, path, form); got.Code != http.StatusForbidden {
		t.Fatalf("review without CSRF returned %d", got.Code)
	}
	form.Set("csrf", a.csrf)
	w := appRequest(a, http.MethodPost, path, form)
	var got importedInventory
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK {
		t.Fatalf("review returned %d: %v", w.Code, err)
	}
	if !reflect.DeepEqual(got.Matches, []string{"https://api.example.com/api/v1"}) || got.Outside != 2 || got.Invalid != 1 || got.Duplicates != 1 {
		t.Fatalf("unexpected review: %+v", got)
	}
	if strings.Contains(w.Body.String(), "private-fixture") {
		t.Fatal("invalid URL credentials leaked into response")
	}
}

func TestCheckScopeInventoryRequiresSelectionAndRechecksExclusions(t *testing.T) {
	a := testApp(t)
	var mu sync.Mutex
	called := map[string]int{}
	a.probeInventory = func(_ context.Context, target string, opts scan.WebInventoryOptions) ([]scan.WebInventoryPage, error) {
		mu.Lock()
		called[target]++
		mu.Unlock()
		if opts.AllowPrivate || opts.Title || opts.MaxPages != 0 || !opts.UseGET {
			t.Errorf("check must contain a single public GET: %+v", opts)
		}
		if strings.Contains(target, "timeout") {
			return nil, context.DeadlineExceeded
		}
		return []scan.WebInventoryPage{{URL: target, StatusCode: 403}}, nil
	}

	form := url.Values{
		"in_scope":     {"https://*.example.com/v1"},
		"out_of_scope": {"https://blocked.example.com/v1"},
		"target": {
			"https://up.example.com/v1", "https://timeout.example.com/v1",
			"https://blocked.example.com/v1", "https://external.invalid/v1",
			"https://up.example.com/v1", "https://up.example.com/other",
		},
	}
	const path = "/api/scope/inventory/check"
	if w := appRequest(a, http.MethodPost, path, form); w.Code != http.StatusForbidden {
		t.Fatalf("check without CSRF got %d", w.Code)
	}
	form.Set("csrf", a.csrf)
	w := appRequest(a, http.MethodPost, path, form)
	if w.Code != http.StatusOK {
		t.Fatalf("check status=%d body=%s", w.Code, w.Body)
	}
	var output struct{ Results []inventoryCheck }
	if err := json.Unmarshal(w.Body.Bytes(), &output); err != nil {
		t.Fatal(err)
	}
	want := []inventoryCheck{
		{Target: "https://up.example.com/v1", Status: "responding", StatusCode: 403},
		{Target: "https://timeout.example.com/v1", Status: "no_response"},
		{Target: "https://blocked.example.com/v1", Status: "blocked"},
		{Target: "https://external.invalid/v1", Status: "blocked"},
		{Target: "https://up.example.com/other", Status: "blocked"},
	}
	if !reflect.DeepEqual(output.Results, want) || len(called) != 2 || called[want[0].Target] != 1 || called[want[1].Target] != 1 {
		t.Fatalf("results=%+v called=%v", output.Results, called)
	}
	form.Del("target")
	if w := appRequest(a, http.MethodPost, path, form); w.Code != http.StatusBadRequest {
		t.Fatalf("empty selection got %d", w.Code)
	}
	if scans, err := a.db.ListScans(context.Background()); err != nil || len(scans) != 0 {
		t.Fatalf("HTTP check started a scan: %v, %v", scans, err)
	}
}

func TestLargeInventorySelectionCanBeCheckedAndSaved(t *testing.T) {
	a := testApp(t)
	hostnames := make([]inventory.Host, 205)
	targets := make([]string, len(hostnames))
	for i := range hostnames {
		hostname := fmt.Sprintf("host-%03d.example.com", i)
		hostnames[i] = inventory.Host{Name: hostname, Sources: []string{"fixture"}}
		targets[i] = "https://" + hostname
	}
	a.lookupSubdomains = func(context.Context, string, []string, string) ([]inventory.Host, error) {
		return hostnames, nil
	}
	a.probeInventory = func(_ context.Context, target string, _ scan.WebInventoryOptions) ([]scan.WebInventoryPage, error) {
		return []scan.WebInventoryPage{{URL: target, StatusCode: http.StatusOK}}, nil
	}
	form := url.Values{"csrf": {a.csrf}, "in_scope": {"*.example.com"}}
	w := appRequest(a, http.MethodPost, "/api/scope/inventory", form)
	var preview inventoryPreview
	if err := json.Unmarshal(w.Body.Bytes(), &preview); w.Code != http.StatusOK || err != nil || len(preview.Rows) != len(targets) {
		t.Fatalf("preview: status=%d rows=%d err=%v", w.Code, len(preview.Rows), err)
	}
	form["target"] = targets
	w = appRequest(a, http.MethodPost, "/api/scope/inventory/check", form)
	var checked struct{ Results []inventoryCheck }
	if err := json.Unmarshal(w.Body.Bytes(), &checked); w.Code != http.StatusOK || err != nil || len(checked.Results) != len(targets) {
		t.Fatalf("check: status=%d results=%d err=%v", w.Code, len(checked.Results), err)
	}
	for _, result := range checked.Results {
		if result.Status != "responding" {
			t.Fatalf("fixture did not report a response: %+v", result)
		}
	}
	project := profileForm(a.csrf)
	project.Set("in_scope", "*.example.com\n"+strings.Join(targets, "\n"))
	if w := appRequest(a, http.MethodPost, "/projects", project); w.Code != http.StatusSeeOther {
		t.Fatalf("save: status=%d", w.Code)
	}
	profiles, err := a.profiles.list()
	if err != nil || len(profiles) != 1 || len(profiles[0].Includes) != len(targets)+1 {
		t.Fatalf("saved profiles=%d err=%v", len(profiles), err)
	}
	p := profiles[0]
	path := "/project/" + p.ID + "/discovery"
	page := appRequest(a, http.MethodGet, path, nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Remove selected") ||
		strings.Contains(page.Body.String(), `name="threads"`) {
		t.Fatalf("discovery page status=%d", page.Code)
	}
	values := url.Values{"csrf": {a.csrf}, "in_scope": {"*.example.com\n" + strings.Join(targets[:204], "\n")}}
	if w := appRequest(a, http.MethodPost, path, values); w.Code != http.StatusSeeOther {
		t.Fatalf("save discovery: status=%d", w.Code)
	}
	updated, err := a.profiles.get(p.ID)
	if err != nil || len(updated.Includes) != 205 || updated.Threads != p.Threads || updated.Name != p.Name ||
		!reflect.DeepEqual(updated.Headers, p.Headers) {
		t.Fatalf("updated discovery scope unexpectedly changed project settings: %+v, %v", updated, err)
	}
}

func TestDiscoveryScopeCanSaveFormLargerThanTwoMiB(t *testing.T) {
	a := testApp(t)
	p := defaultProfile()
	p.Name, p.Target = "Large project", "https://example.test"
	p, err := a.profiles.upsert(p)
	if err != nil {
		t.Fatal(err)
	}
	var rules strings.Builder
	const targets = 8_500
	path := strings.Repeat("x", 250)
	for i := range targets {
		fmt.Fprintf(&rules, "https://example.test/%s/%d\n", path, i)
	}
	if rules.Len() <= 2<<20 {
		t.Fatal("test scope must exceed the former form limit")
	}
	form := url.Values{"csrf": {a.csrf}, "in_scope": {rules.String()}}
	w := appRequest(a, http.MethodPost, "/project/"+p.ID+"/discovery", form)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("scope save returned %d", w.Code)
	}
	saved, err := a.profiles.get(p.ID)
	if err != nil || len(saved.Includes) != targets {
		t.Fatalf("saved %d of %d targets: %v", len(saved.Includes), targets, err)
	}
}

func TestInventoryDNSBruteMergesWordlistHosts(t *testing.T) {
	a := testApp(t)
	a.lookupSubdomains = func(_ context.Context, root string, _ []string, _ string) ([]inventory.Host, error) {
		return []inventory.Host{{Name: "api." + root, Sources: []string{"crtsh"}}}, errors.New("crtsh: provider returned HTTP 502")
	}
	bruteCalls := 0
	a.bruteSubdomains = func(_ context.Context, domain string, opts inventory.BruteOptions) ([]inventory.Host, error) {
		bruteCalls++
		if domain != "example.com" || opts.Workers != inventoryBruteWorkers || opts.Wordlist != "/tmp/words.txt" {
			t.Fatalf("unexpected brute call: %q %+v", domain, opts)
		}
		return []inventory.Host{{Name: "www.example.com", Sources: []string{inventory.BruteSource}}}, nil
	}
	form := url.Values{
		"csrf":      {a.csrf},
		"in_scope":  {"*.example.com"},
		"dns_brute": {"1"},
		"wordlist":  {"/tmp/words.txt"},
	}
	w := appRequest(a, http.MethodPost, "/api/scope/inventory", form)
	var preview inventoryPreview
	if err := json.Unmarshal(w.Body.Bytes(), &preview); w.Code != http.StatusOK || err != nil {
		t.Fatalf("brute preview: status=%d err=%v body=%s", w.Code, err, w.Body)
	}
	if bruteCalls != 1 || len(preview.Rows) != 2 {
		t.Fatalf("bruteCalls=%d rows=%+v", bruteCalls, preview.Rows)
	}
	want := []inventoryRow{
		{Target: "https://api.example.com", Sources: []string{"crtsh"}, Rule: "*.example.com", Status: "eligible"},
		{Target: "https://www.example.com", Sources: []string{inventory.BruteSource}, Rule: "*.example.com", Status: "eligible"},
	}
	if !reflect.DeepEqual(preview.Rows, want) {
		t.Fatalf("rows=%+v", preview.Rows)
	}
	// Passive providers failed but the wordlist still produced coverage, so the
	// root is queried rather than reported as a gap.
	if len(preview.Roots) != 1 || preview.Roots[0].Status != "Queried" || len(preview.Warnings) != 0 {
		t.Fatalf("roots=%+v warnings=%v", preview.Roots, preview.Warnings)
	}

	a.bruteSubdomains = func(context.Context, string, inventory.BruteOptions) ([]inventory.Host, error) {
		t.Fatal("brute ran without the checkbox")
		return nil, nil
	}
	form.Del("dns_brute")
	form.Del("wordlist")
	w = appRequest(a, http.MethodPost, "/api/scope/inventory", form)
	if w.Code != http.StatusOK {
		t.Fatalf("passive preview: %d %s", w.Code, w.Body)
	}
}
