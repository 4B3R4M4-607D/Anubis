package adapters

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"anubis/internal/model"
	"anubis/internal/redact"
	"anubis/internal/runner"
	"anubis/internal/scope"
	"anubis/internal/toolchain"
)

type NetworkOptions struct {
	TemplateDir            string
	Manager                toolchain.Manager
	Proxy, CAFile, Scratch string
	Threads, Rate          int
	Policy                 scope.Policy
	Scrub                  func(string) string
}

func (o NetworkOptions) clean(s string) string {
	if o.Scrub != nil {
		return o.Scrub(s)
	}
	return redact.Text(s)
}

func (o NetworkOptions) execute(ctx context.Context, name string, args []string) (runner.Result, string, error) {
	lock, binary, err := o.Manager.Snapshot(name)
	if err != nil {
		return runner.Result{}, "", err
	}
	dir, err := os.MkdirTemp(o.Scratch, ".tool-"+name+"-")
	if err != nil {
		return runner.Result{}, "", err
	}
	defer os.RemoveAll(dir)
	for _, d := range []string{"config", "cache", "data"} {
		if err = os.Mkdir(filepath.Join(dir, d), 0700); err != nil {
			return runner.Result{}, "", err
		}
	}
	env := []string{"HOME=" + dir, "XDG_CONFIG_HOME=" + filepath.Join(dir, "config"), "XDG_CACHE_HOME=" + filepath.Join(dir, "cache"), "XDG_DATA_HOME=" + filepath.Join(dir, "data"), "HTTP_PROXY=" + o.Proxy, "HTTPS_PROXY=" + o.Proxy, "http_proxy=" + o.Proxy, "https_proxy=" + o.Proxy, "NO_PROXY=", "SSL_CERT_FILE=" + o.CAFile, "REQUESTS_CA_BUNDLE=" + o.CAFile}
	r, err := runner.Run(ctx, runner.Request{Binary: binary, Args: args, Dir: dir, Env: env, Timeout: 3 * time.Minute, OutputLimit: 8 << 20})
	if auditErr := audit(o.Scratch, name, lock.Version, binary, args, r, o.Scrub); auditErr != nil {
		return r, lock.Version, fmt.Errorf("cannot persist tool execution log: %w", auditErr)
	}
	if r.Truncated {
		return r, lock.Version, fmt.Errorf("%s OUTPUT_TRUNCATED", name)
	}
	if err != nil {
		return r, lock.Version, fmt.Errorf("%s %s %s exit=%d: %s\nstderr: %s", name, lock.Version, r.Category, r.ExitCode, o.clean(err.Error()), o.clean(r.Stderr))
	}
	return r, lock.Version, nil
}

func (o NetworkOptions) Katana(ctx context.Context, seeds []string) ([]string, error) {
	urls := []string{}
	for _, seed := range seeds {
		if ok, _ := o.Policy.Allows(seed); !ok {
			continue
		}
		r, _, err := o.execute(ctx, "katana", []string{"-u", seed, "-d", "2", "-ct", "30s", "-c", strconv.Itoa(o.Threads), "-rl", strconv.Itoa(o.Rate), "-proxy", o.Proxy, "-duc", "-jsonl", "-silent", "-nc", "-dr", "-omit-raw", "-omit-body"})
		if err != nil {
			return urls, err
		}
		s := bufio.NewScanner(strings.NewReader(r.Stdout))
		s.Buffer(make([]byte, 4096), 2<<20)
		for s.Scan() {
			var row struct {
				Request struct {
					Endpoint string `json:"endpoint"`
				} `json:"request"`
			}
			if err = json.Unmarshal(s.Bytes(), &row); err != nil {
				return urls, fmt.Errorf("katana OUTPUT_SCHEMA_MISMATCH: %w", err)
			}
			if row.Request.Endpoint != "" {
				if ok, _ := o.Policy.Allows(row.Request.Endpoint); ok {
					urls = append(urls, row.Request.Endpoint)
				}
			}
			if len(urls) >= 1000 {
				return urls, fmt.Errorf("Katana endpoint budget reached")
			}
		}
		if err = s.Err(); err != nil {
			return urls, err
		}
	}
	return urls, nil
}

func (o NetworkOptions) Nuclei(ctx context.Context, targets []string) ([]model.Finding, error) {
	dir, err := os.MkdirTemp(o.Scratch, ".nuclei-input-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	list := filepath.Join(dir, "targets.txt")
	if err = os.WriteFile(list, []byte(strings.Join(targets, "\n")), 0600); err != nil {
		return nil, err
	}
	templates := filepath.Join(dir, "git-head.yaml")
	if err = os.WriteFile(templates, []byte(gitHeadTemplate), 0600); err != nil {
		return nil, err
	}
	if o.TemplateDir != "" {
		templates = o.TemplateDir
	}
	r, version, err := o.execute(ctx, "nuclei", []string{"-l", list, "-t", templates, "-pt", "http", "-etags", "dos,fuzz,bruteforce,intrusive", "-ni", "-duc", "-jsonl", "-silent", "-nc", "-omit-raw", "-proxy", o.Proxy, "-pi", "-c", strconv.Itoa(o.Threads), "-rl", strconv.Itoa(o.Rate), "-timeout", "10", "-retries", "0"})
	if err != nil {
		return nil, err
	}
	return parseNuclei(r.Stdout, version, o.Policy)
}

func parseNuclei(data, version string, p scope.Policy) ([]model.Finding, error) {
	result := []model.Finding{}
	s := bufio.NewScanner(strings.NewReader(data))
	s.Buffer(make([]byte, 4096), 2<<20)
	for s.Scan() {
		var row struct {
			Template string `json:"template-id"`
			URL      string `json:"matched-at"`
			Info     struct {
				Name     string `json:"name"`
				Severity string `json:"severity"`
			} `json:"info"`
		}
		if err := json.Unmarshal(s.Bytes(), &row); err != nil {
			return result, fmt.Errorf("nuclei OUTPUT_SCHEMA_MISMATCH: %w", err)
		}
		if row.Template == "" || row.URL == "" {
			return result, fmt.Errorf("nuclei finding missing template-id/matched-at")
		}
		if ok, _ := p.Allows(row.URL); !ok {
			continue
		}
		sum := sha256.Sum256([]byte(row.Template + row.URL))
		result = append(result, model.Finding{ID: hex.EncodeToString(sum[:16]), Status: "potential", Severity: row.Info.Severity, Title: row.Info.Name, URL: redact.URL(row.URL), Tool: "nuclei/" + version, Evidence: "Template " + row.Template + " matched. Tool output requires independent verification before promotion.", PoC: "curl --globoff --max-time 20 -i -- " + redact.Shell(redact.URL(row.URL))})
	}
	return result, s.Err()
}

func (o NetworkOptions) Dalfox(ctx context.Context, targets []string) ([]model.Finding, error) {
	result := []model.Finding{}
	for _, target := range targets {
		if !strings.Contains(target, "?") {
			continue
		}
		if ok, _ := o.Policy.Allows(target); !ok {
			continue
		}
		r, version, err := o.execute(ctx, "dalfox", []string{"url", target, "--format", "jsonl", "--silence", "--no-color", "--proxy", o.Proxy, "--worker", strconv.Itoa(o.Threads), "--delay", strconv.Itoa(max(1, 1000/o.Rate)), "--skip-headless", "--skip-mining-all", "--skip-bav", "--timeout", "10"})
		// Dalfox v3 uses exit 1 for findings; v2 uses exit 0.
		if err != nil && r.ExitCode != 1 {
			return result, err
		}
		parsed, e := parseDalfox(r.Stdout, version, target)
		if e != nil {
			return result, e
		}
		if err != nil && len(parsed) == 0 {
			return result, fmt.Errorf("Dalfox exited 1 without structured findings: %w", err)
		}
		result = append(result, parsed...)
	}
	return result, nil
}

func parseDalfox(data, version, target string) ([]model.Finding, error) {
	result := []model.Finding{}
	s := bufio.NewScanner(strings.NewReader(data))
	s.Buffer(make([]byte, 4096), 2<<20)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		var row struct {
			Type    string `json:"type"`
			POC     string `json:"poc"`
			Param   string `json:"param"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return result, fmt.Errorf("dalfox OUTPUT_SCHEMA_MISMATCH: %w", err)
		}
		if row.Type == "" {
			return result, fmt.Errorf("dalfox finding missing type")
		}
		sum := sha256.Sum256([]byte(target + row.Param + row.Type))
		result = append(result, model.Finding{ID: hex.EncodeToString(sum[:16]), Status: "potential", Severity: "medium", Title: "Dalfox XSS candidate", URL: redact.URL(target), Parameter: row.Param, Tool: "dalfox/" + version, Evidence: redact.Text("Dalfox type " + row.Type + ": " + row.Message + ". Tool classification is not independent verification. PoC hint: " + row.POC), PoC: "curl --globoff --max-time 20 -i -- " + redact.Shell(redact.URL(target))})
	}
	return result, s.Err()
}

const gitHeadTemplate = `id: anubis-git-head
info:
  name: Git HEAD exposure candidate
  author: anubis
  severity: medium
http:
  - method: GET
    path:
      - "{{RootURL}}/.git/HEAD"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: regex
        regex:
          - '^ref: refs/heads/'
`
