package adapters

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"anubis/internal/model"
	"anubis/internal/runner"
	"anubis/internal/scope"
	"anubis/internal/toolchain"
)

// Exercise the real runner, managed import, execution audit and adapter together.
// Fixtures emit one usable record, one off-scope record and an incomplete tail,
// then fail. No network or installed scanner is used.
func TestDiscoveryRetainsRecordsFromFailedSubprocess(t *testing.T) {
	for _, name := range []string{"katana", "subfinder", "nuclei"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			binary := filepath.Join(dir, "fixture")
			output := "printf '%s\\n' 'a.lab.example' 'outside.invalid'\nprintf '%s' 'b.lab.example'\n"
			if name == "katana" {
				output = "printf '%s\\n' '{\"request\":{\"endpoint\":\"https://a.lab.example/found\"}}' '{\"request\":{\"endpoint\":\"https://outside.invalid/\"}}'\nprintf '%s' '{\"request\":'\n"
			}
			if name == "nuclei" {
				output = "printf '%s\\n' '{\"template-id\":\"fixture\",\"matched-at\":\"https://a.lab.example/found\",\"info\":{\"name\":\"Fixture match\",\"severity\":\"low\"}}' '{\"template-id\":\"fixture\",\"matched-at\":\"https://outside.invalid/\"}'\nprintf '%s' '{\"template-id\":'\n"
			}
			script := "#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then echo v1.0.0; exit 0; fi\n" + output + "echo fixture-failure >&2\nexit 7\n"
			if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			manager := toolchain.Manager{Dir: filepath.Join(dir, "tools")}
			if _, err := manager.Import(context.Background(), name, binary); err != nil {
				t.Fatal(err)
			}
			policy, err := scope.New([]string{"*.lab.example"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			o := NetworkOptions{Manager: manager, Policy: policy, Scratch: dir, TemplateDir: dir, Rate: 1, Threads: 1}
			var urls []string
			if name == "katana" {
				urls, err = o.Katana(context.Background(), []string{"https://lab.example/"})
			} else if name == "nuclei" {
				var findings []model.Finding
				findings, err = o.Nuclei(context.Background(), []string{"https://lab.example/"}, nil)
				for _, finding := range findings {
					if finding.Status != "potential" || finding.Title != "Fixture match" || finding.Tool == "" || finding.PoC == "" {
						t.Fatalf("recovered match lost its verdict/provenance: %+v", finding)
					}
					urls = append(urls, finding.URL)
				}
			} else {
				urls, err = o.Subfinder(context.Background(), "lab.example")
			}
			want := 1
			if name == "subfinder" {
				want = 2
			}
			if err == nil || !strings.Contains(err.Error(), "exit=7") || !strings.Contains(err.Error(), "fixture-failure") || len(urls) != want {
				t.Fatalf("urls=%v err=%v", urls, err)
			}
			for _, raw := range urls {
				if !strings.Contains(raw, "a.lab.example") {
					t.Fatalf("bad recovered URL: %s", raw)
				}
			}
			logs, err := filepath.Glob(filepath.Join(dir, name+"-execution-*.json"))
			if err != nil || len(logs) != 1 {
				t.Fatalf("audit logs=%v err=%v", logs, err)
			}
			data, err := os.ReadFile(logs[0])
			if err != nil {
				t.Fatal(err)
			}
			var audit struct{ Result runner.Result }
			if err := json.Unmarshal(data, &audit); err != nil {
				t.Fatal(err)
			}
			if audit.Result.ExitCode != 7 || !strings.Contains(audit.Result.Stderr, "fixture-failure") {
				t.Fatalf("audit lost subprocess diagnostics: %+v", audit.Result)
			}
		})
	}
}
