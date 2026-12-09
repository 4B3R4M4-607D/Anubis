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
	"anubis/internal/model"
	"anubis/internal/oast"
	"anubis/internal/runner"
	"anubis/internal/toolchain"
)

// This is a callback collector; it never injects a payload into a target itself.
func oastCommand(ctx context.Context, args []string, paths config.Paths, out, errOut io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: anubis oast listen|serve|correlate ...")
	}
	switch args[0] {
	case "listen":
		return oastListenCommand(ctx, args[1:], paths, out, errOut)
	case "serve":
		return oastServeCommand(ctx, args[1:], paths, out, errOut)
	case "correlate":
		return oastCorrelateCommand(args[1:], out, errOut)
	}
	return fmt.Errorf("usage: anubis oast listen|serve|correlate ...")
}

// oastServeCommand runs Anubis's own loopback callback collector. It records only
// bounded metadata and never decides a verdict; use `oast correlate` for that.
func oastServeCommand(ctx context.Context, args []string, paths config.Paths, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("oast serve", flag.ContinueOnError)
	fs.SetOutput(errOut)
	listen := fs.String("listen", "127.0.0.1:0", "loopback listen address for callbacks")
	duration := fs.Duration("duration", 2*time.Minute, "collection duration")
	output := fs.String("out", "", "private hit-summary file (default: artifacts/oast-<timestamp>/hits.json)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *duration < time.Second || *duration > time.Hour {
		return fmt.Errorf("oast serve takes only flags and duration 1s..1h")
	}
	if err := os.MkdirAll(paths.Artifacts, 0700); err != nil {
		return err
	}
	target := *output
	if target == "" {
		target = filepath.Join(paths.Artifacts, "oast-"+time.Now().UTC().Format("20060102T150405"), "hits.json")
	}
	collector, err := oast.NewCollector(*listen, target)
	if err != nil {
		return err
	}
	defer collector.Close()
	fmt.Fprintf(out, "OAST collector: %s\nHit summary: %s\nOnly bounded callback metadata is stored (method, path prefix, query keys, peer).\n", collector.Base(), target)
	runCtx, cancel := context.WithTimeout(ctx, *duration)
	defer cancel()
	if err = collector.Serve(runCtx); err != nil {
		return err
	}
	hits := collector.Snapshot()
	fmt.Fprintf(out, "Callbacks collected: %d%s\n", len(hits.Hits), map[bool]string{true: " (hit limit reached)", false: ""}[hits.Truncated])
	fmt.Fprintln(out, "Collection is separate from verdicts; run `anubis oast correlate` with the scan registry to interpret these callbacks.")
	return nil
}

// oastCorrelateCommand maps collected callbacks to the scan requests that carried
// each token and writes lead-only findings.
func oastCorrelateCommand(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("oast correlate", flag.ContinueOnError)
	fs.SetOutput(errOut)
	registryPath := fs.String("registry", "", "private registry written by a scan (oast-registry.json)")
	hitsPath := fs.String("hits", "", "collector hit summary")
	jsonOut := fs.String("out", "", "optional path for the findings JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *registryPath == "" || *hitsPath == "" {
		return fmt.Errorf("usage: anubis oast correlate --registry FILE --hits FILE [--out FILE]")
	}
	registry, err := oast.LoadRegistry(*registryPath)
	if err != nil {
		return err
	}
	hits, err := oast.LoadHits(*hitsPath)
	if err != nil {
		return err
	}
	correlation := oast.Correlate(registry, hits, time.Now().UTC())
	type finding struct {
		Title            string    `json:"title"`
		Status           string    `json:"status"`
		Severity         string    `json:"severity"`
		SeverityBasis    string    `json:"severity_basis,omitempty"`
		Confidence       string    `json:"confidence,omitempty"`
		NeedsManualCheck bool      `json:"needs_manual_check"`
		RequestID        string    `json:"request_id"`
		Parameter        string    `json:"parameter"`
		URL              string    `json:"url"`
		Method           string    `json:"method"`
		HitCount         int       `json:"hit_count"`
		First            time.Time `json:"first"`
		Last             time.Time `json:"last"`
		Methods          []string  `json:"methods,omitempty"`
	}
	findings := []finding{}
	rating := model.RateFinding(model.Finding{Status: "potential", Severity: "medium"})
	for _, match := range correlation.Matched {
		findings = append(findings, finding{Title: "Target-originated OAST callback", Status: rating.Status, Severity: rating.Severity,
			SeverityBasis: rating.SeverityBasis, Confidence: rating.Confidence, NeedsManualCheck: rating.NeedsManualCheck,
			RequestID: match.Token.RequestID, Parameter: match.Token.Parameter, URL: match.Token.URL, Method: match.Token.Method,
			HitCount: match.HitCount, First: match.First, Last: match.Last, Methods: match.Methods})
	}
	payload := struct {
		SchemaVersion int       `json:"schema_version"`
		ScanID        string    `json:"scan_id"`
		Provider      string    `json:"callback"`
		Matched       int       `json:"matched_tokens"`
		ExpiredTokens int       `json:"expired_tokens"`
		UnknownHits   int       `json:"unknown_hits"`
		ExpiredHits   int       `json:"expired_hits"`
		DuplicateHits int       `json:"duplicate_hits"`
		OutsideWindow int       `json:"outside_window_hits"`
		Truncated     bool      `json:"truncated"`
		Note          string    `json:"note"`
		Findings      []finding `json:"findings"`
	}{SchemaVersion: 1, ScanID: registry.ScanID, Provider: registry.Callback, Matched: len(findings),
		ExpiredTokens: correlation.ExpiredTokens, UnknownHits: correlation.UnknownHits, ExpiredHits: correlation.ExpiredHits,
		DuplicateHits: correlation.DuplicateHits, OutsideWindow: correlation.OutsideWindow, Truncated: correlation.Truncated,
		Note: oast.CorrelationNote, Findings: findings}
	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	if *jsonOut != "" {
		if err = os.WriteFile(*jsonOut, append(encoded, '\n'), 0600); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "OAST correlation: %d matched token(s) from %d collected hit(s); %d unknown, %d expired, %d duplicate, %d outside window%s\n",
		payload.Matched, len(hits.Hits), correlation.UnknownHits, correlation.ExpiredHits, correlation.DuplicateHits, correlation.OutsideWindow,
		map[bool]string{true: " (hit limit reached)", false: ""}[correlation.Truncated])
	for _, item := range findings {
		fmt.Fprintf(out, "  %s %s parameter=%s hits=%d methods=%v | %s %s | Confidence: %s",
			item.RequestID, item.Method, item.Parameter, item.HitCount, item.Methods, item.Severity, item.Status, item.Confidence)
		if item.NeedsManualCheck {
			fmt.Fprint(out, " | Needs manual check")
		}
		fmt.Fprintln(out)
	}
	fmt.Fprintln(out, oast.CorrelationNote)
	return nil
}

func oastListenCommand(ctx context.Context, args []string, paths config.Paths, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("oast listen", flag.ContinueOnError)
	fs.SetOutput(errOut)
	server := fs.String("server", "", "explicit Interactsh provider hostname")
	duration := fs.Duration("duration", 2*time.Minute, "outbound polling duration")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *server == "" || strings.ContainsAny(*server, "/ ,\r\n	") || fs.NArg() != 0 || *duration < time.Second || *duration > time.Hour {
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
		PayloadLineLimitHit:   payloadLinesLimited,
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
