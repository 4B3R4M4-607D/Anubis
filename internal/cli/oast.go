package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	started := time.Now().UTC()
	r, runErr := runner.Run(ctx, runner.Request{Binary: binary, Args: []string{"-s", *server, "-auth=false", "-nf", "-duc", "-n", "1", "-json", "-pi", "3", "-sf", filepath.Join(dir, "session.json"), "-ps", "-psf", payloads, "-o", raw}, Dir: dir, Env: []string{"HOME=" + dir, "XDG_CONFIG_HOME=" + dir}, Timeout: *duration, OutputLimit: 1 << 20})
	if _, err := os.Stat(payloads); err != nil {
		return fmt.Errorf("OAST registration failed or provider unavailable (execution %s); no callback conclusion", r.Category)
	}
	payloadData, payloadFileBytes, payloadFileTruncated, err := readOASTPayloadFile(payloads)
	if err != nil {
		return fmt.Errorf("read generated OAST payload file: %w", err)
	}
	finished := time.Now().UTC()
	info, statErr := os.Stat(raw)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("stat private OAST event stream: %w", statErr)
	}
	eventFileBytes := int64(0)
	if info != nil {
		eventFileBytes = info.Size()
	}
	var data []byte
	if info != nil {
		file, openErr := os.Open(raw)
		if openErr != nil {
			return fmt.Errorf("read private OAST event stream: %w", openErr)
		}
		var readErr error
		data, readErr = io.ReadAll(io.LimitReader(file, oastEventFileLimit+1))
		closeErr := file.Close()
		if readErr != nil {
			return fmt.Errorf("read private OAST event stream: %w", readErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close private OAST event stream: %w", closeErr)
		}
	}
	truncated := len(data) > oastEventFileLimit
	if truncated {
		data = data[:oastEventFileLimit]
	}
	events := summarizeInteractshEvents(data)
	events, payloadCount, matchedPayloadEvents, payloadLinesLimited := correlateInteractshPayloads(events, payloadData)
	status := "completed"
	if runErr != nil {
		switch r.Category {
		case "TIMEOUT":
			status = "timed_out"
		case "CANCELLED":
			status = "cancelled"
		default:
			status = "failed"
		}
	}
	summary := struct {
		SchemaVersion          int                      `json:"schema_version"`
		Provider               string                   `json:"provider"`
		Status                 string                   `json:"status"`
		Started                time.Time                `json:"started"`
		Finished               time.Time                `json:"finished"`
		DurationNS             int64                    `json:"duration_ns"`
		ClientExitCategory     string                   `json:"client_exit_category,omitempty"`
		EventFileBytes         int64                    `json:"event_file_bytes"`
		EventFileTruncated     bool                     `json:"event_file_truncated"`
		PayloadFileBytes       int64                    `json:"payload_file_bytes"`
		PayloadFileTruncated   bool                     `json:"payload_file_truncated"`
		PayloadLineLimitHit    bool                     `json:"payload_line_limit_hit"`
		GeneratedPayloadCount  int                      `json:"generated_payload_count"`
		MatchedPayloadEvents   int                      `json:"matched_payload_events"`
		ProcessOutputTruncated bool                     `json:"process_output_truncated"`
		Events                 []InteractshEventSummary `json:"events"`
		Correlation            string                   `json:"correlation"`
	}{SchemaVersion: 2, Provider: *server, Status: status, Started: started, Finished: finished,
		DurationNS: int64(finished.Sub(started)), ClientExitCategory: r.Category,
		EventFileBytes: eventFileBytes, EventFileTruncated: truncated,
		PayloadFileBytes: payloadFileBytes, PayloadFileTruncated: payloadFileTruncated,
		PayloadLineLimitHit: payloadLinesLimited,
		GeneratedPayloadCount: payloadCount, MatchedPayloadEvents: matchedPayloadEvents,
		ProcessOutputTruncated: r.Truncated, Events: events,
		Correlation: "exact event full-id match to the locally generated payload file only; no scan/request correlation or vulnerability verdict"}
	encoded, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, "events-summary.json"), encoded, 0600); err != nil {
		return err
	}
	fmt.Fprintf(out, "Callbacks collected: %d; matched generated payloads: %d. Callback presence alone does not establish SSRF/XSS impact.\n", len(events), matchedPayloadEvents)
	if truncated {
		fmt.Fprintf(errOut, "OAST event summary is partial: event stream exceeded %d bytes.\n", oastEventFileLimit)
	}
	if payloadFileTruncated || payloadLinesLimited {
		fmt.Fprintf(errOut, "OAST payload correlation is partial: payload file exceeded %d bytes or contained an overlong line.\n", oastPayloadFileLimit)
	}
	if runErr != nil && r.Category != "TIMEOUT" && r.Category != "CANCELLED" {
		return fmt.Errorf("OAST client failed: %s", r.Category)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return nil
}

func readOASTPayloadFile(path string) ([]byte, int64, bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, 0, false, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, info.Size(), false, err
	}
	data, readErr := io.ReadAll(io.LimitReader(file, oastPayloadFileLimit+1))
	closeErr := file.Close()
	if readErr != nil {
		return nil, info.Size(), false, readErr
	}
	if closeErr != nil {
		return nil, info.Size(), false, closeErr
	}
	truncated := len(data) > oastPayloadFileLimit
	if truncated {
		data = data[:oastPayloadFileLimit]
		if lastLine := bytes.LastIndexByte(data, '\n'); lastLine >= 0 {
			data = data[:lastLine+1]
		} else {
			data = nil
		}
	}
	return data, info.Size(), truncated, nil
}
