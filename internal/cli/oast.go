package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"anubis/internal/config"
	"anubis/internal/runner"
	"anubis/internal/toolchain"
)

// This is a callback collector; it never injects a payload into a target itself.
func oastCommand(ctx context.Context, args []string, paths config.Paths, out, errOut io.Writer) error {
	if len(args) == 0 || args[0] != "listen" {
		return fmt.Errorf("usage: oast listen --server HOST [--duration 2m]")
	}
	fs := flag.NewFlagSet("oast listen", flag.ContinueOnError)
	fs.SetOutput(errOut)
	server := fs.String("server", "", "explicit Interactsh provider hostname")
	duration := fs.Duration("duration", 2*time.Minute, "outbound polling duration")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *server == "" || strings.ContainsAny(*server, "/ ,\r\n\t") || fs.NArg() != 0 || *duration < time.Second || *duration > time.Hour {
		return fmt.Errorf("provide one provider hostname and duration 1s..1h")
	}
	_, binary, err := (toolchain.Manager{Dir: paths.Tools}).Snapshot("interactsh-client")
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp(paths.Artifacts, "oast-")
	if err != nil {
		return err
	}
	payloads := filepath.Join(dir, "payloads.txt")
	raw := filepath.Join(dir, ".events-private.jsonl")
	defer os.Remove(raw)
	fmt.Fprintf(out, "OAST provider: %s\nPayload file (created after registration): %s\nPoll session: %s\n", *server, payloads, dir)
	// Isolate provider configuration/cloud credentials from the user's global home.
	r, runErr := runner.Run(ctx, runner.Request{Binary: binary, Args: []string{"-s", *server, "-auth=false", "-nf", "-duc", "-n", "1", "-json", "-pi", "3", "-sf", filepath.Join(dir, "session.json"), "-ps", "-psf", payloads, "-o", raw}, Dir: dir, Env: []string{"HOME=" + dir, "XDG_CONFIG_HOME=" + dir}, Timeout: *duration, OutputLimit: 1 << 20})
	if _, err := os.Stat(payloads); err != nil {
		return fmt.Errorf("OAST registration failed or provider unavailable (execution %s); no callback conclusion", r.Category)
	}
	data, _ := os.ReadFile(raw)
	events := []map[string]any{}
	for _, line := range strings.Split(string(data), "\n") {
		var value map[string]any
		if json.Unmarshal([]byte(line), &value) != nil {
			continue
		}
		summary := map[string]any{}
		for _, key := range []string{"protocol", "unique-id", "timestamp"} {
			if v, ok := value[key]; ok {
				summary[key] = v
			}
		}
		if len(summary) > 0 {
			events = append(events, summary)
		}
	}
	summary, _ := json.MarshalIndent(events, "", "  ")
	if err = os.WriteFile(filepath.Join(dir, "events-summary.json"), summary, 0600); err != nil {
		return err
	}
	fmt.Fprintf(out, "Callbacks collected: %d. Callback presence alone does not establish SSRF/XSS impact.\n", len(events))
	if runErr != nil && r.Category != "TIMEOUT" && r.Category != "CANCELLED" {
		return fmt.Errorf("OAST client failed: %s", r.Category)
	}
	return nil
}
