package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A workflow nonce is a live credential for the duration of the run. It must not
// survive into CLI output, the persisted JSON/Markdown evidence or SQLite, and a
// failed assertion must stop the sequence instead of reporting success.
func TestWorkflowNonceNeverPersistedAndSequenceStops(t *testing.T) {
	const nonce = "nonce-artifact-canary-4c81e2a9"
	calls := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/form":
			_, _ = w.Write([]byte(`<html><body><form method="post" action="/submit">` +
				`<input type="hidden" name="csrf" value="` + nonce + `">` +
				`<input name="q" value="x"></form></body></html>`))
		case "/submit":
			// The assertion in the workflow expects "accepted", so this step fails.
			_, _ = w.Write([]byte(`<html><body>denied</body></html>`))
		case "/after":
			_, _ = w.Write([]byte(`<html><body>after</body></html>`))
		default:
			_, _ = w.Write([]byte(`<html><body>home</body></html>`))
		}
	}))
	defer srv.Close()

	workflow := []map[string]any{
		{"name": "nonce", "steps": []map[string]any{
			{"request": map[string]any{"url": srv.URL + "/form", "method": "GET"}, "expected_status": 200,
				"extract": map[string]string{"csrf": "input:csrf"}},
			{"request": map[string]any{"url": srv.URL + "/submit?u={{csrf}}", "method": "POST",
				"headers": map[string][]string{"Content-Type": {"application/x-www-form-urlencoded"}},
				"body":    "csrf={{csrf}}"}, "expected_status": 200, "contains": "accepted"},
			{"request": map[string]any{"url": srv.URL + "/after", "method": "GET"}, "expected_status": 200},
		}},
	}
	raw, err := json.Marshal(workflow)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "workflow.json")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}

	home := t.TempDir()
	var out, stderr bytes.Buffer
	args := []string{"--home", home, "scan", "--builtin-only", "--no-update", "--allow-private",
		"--rate", "1000", "--max-pages", "2", "--max-requests", "40",
		"--workflow-file", path, srv.URL + "/"}
	if err := Run(context.Background(), args, &out, &stderr); err != nil {
		t.Fatalf("%v %s", err, stderr.String())
	}

	if strings.Contains(out.String()+stderr.String(), nonce) {
		t.Fatal("nonce leaked to CLI output")
	}
	jsonSeen, workflowSeen := false, false
	err = filepath.WalkDir(home, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte(nonce)) {
			t.Errorf("nonce persisted to %s", p)
		}
		if filepath.Base(p) == "result.json" {
			jsonSeen = true
			var result struct {
				Workflow []struct {
					Outcome string `json:"outcome"`
				} `json:"workflow_steps"`
			}
			if json.Unmarshal(b, &result) != nil {
				return nil
			}
			workflowSeen = len(result.Workflow) == 2 && result.Workflow[0].Outcome == "passed" && result.Workflow[1].Outcome == "failed"
		}
		return nil
	})
	if err != nil || !jsonSeen || !workflowSeen {
		t.Fatalf("result artifacts missing or workflow record wrong: %v json=%v workflow=%v", err, jsonSeen, workflowSeen)
	}
	for _, call := range calls {
		if strings.HasSuffix(call, "/after") {
			t.Fatal("sequence continued after the failed assertion")
		}
	}
}
