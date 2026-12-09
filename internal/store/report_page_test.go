package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"anubis/internal/model"
)

func reportFixture(t testing.TB, n int) (*Store, string) {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	id := "report-fixture"
	ctx := context.Background()
	if err = s.CreateScan(ctx, id, nil); err != nil {
		t.Fatal(err)
	}
	r := model.Result{ID: id, Status: "partial", FrontierVersion: 1, FrontierLimited: true, AssetAttemptTelemetry: true, Requests: 37, Duration: 123456789}
	for i := 0; i < n; i++ {
		severity := "low"
		if i == n-1 {
			severity = "critical"
		}
		r.Findings = append(r.Findings, model.Finding{ID: fmt.Sprintf("f%06d", i), Title: fmt.Sprintf("Finding %06d", i), Status: "potential", Severity: severity, Evidence: strings.Repeat("✓", 1024)})
	}
	if err = s.SaveResult(ctx, r); err != nil {
		t.Fatal(err)
	}
	return s, id
}

func TestLargeResultPagesAndStreamedSnapshot(t *testing.T) {
	s, id := reportFixture(t, 205)
	ctx := context.Background()
	issues := make([]model.Issue, 101)
	for i := range issues {
		issues[i] = model.Issue{Stage: "gateway", Reason: "Fixture error"}
	}
	issues = append(issues, model.Issue{Stage: "budget", Reason: "Crawl request budget reached"})
	encodedIssues, err := json.Marshal(issues)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE scan_results SET result_json = json_set(result_json, '$.issues', json(?)) WHERE scan_id=?`, string(encodedIssues), id); err != nil {
		t.Fatal(err)
	}
	if err := s.AddFindingReview(ctx, "key", FindingReview{ScanID: id, FindingID: "f000204", Decision: "accepted_risk", Note: "sample <note>"}); err != nil {
		t.Fatal(err)
	}
	first, err := s.ResultPage(ctx, id, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Large || first.Findings != 205 || len(first.Result.Findings) != 100 || first.Result.Findings[0].ID != "f000204" || first.Pending != 204 || !first.Result.FrontierLimited || !first.Result.AssetAttemptTelemetry || first.Result.Duration != 123456789 {
		t.Fatalf("bad large page: %+v", first)
	}
	if first.Issues != len(issues) || len(first.Result.Issues) != 100 || first.Result.Issues[0].Stage != "budget" {
		t.Fatal("budget reason outside the first report page")
	}
	third, err := s.ResultPage(ctx, id, 3, false)
	if err != nil || len(third.Result.Findings) != 5 {
		t.Fatalf("third page: %d %v", len(third.Result.Findings), err)
	}
	pending, err := s.ResultPage(ctx, id, 1, true)
	if err != nil || pending.Selected != 204 || pending.Result.Findings[0].ID != "f000000" {
		t.Fatalf("pending page: %v", err)
	}
	var b bytes.Buffer
	if err = s.WriteReviewedJSON(ctx, id, &b); err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Result  model.Result    `json:"result"`
		Reviews []FindingReview `json:"reviews_newest_first"`
	}
	if err = json.Unmarshal(b.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	full, err := s.Result(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(full, decoded.Result) || len(decoded.Reviews) != 1 {
		t.Fatal("streamed JSON changed result or lost review")
	}
	b.Reset()
	if err = s.WriteReviewedMarkdown(ctx, id, &b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "sample <note>") || strings.Count(b.String(), "### Finding ") != 205 {
		t.Fatal("markdown incomplete")
	}
	if err = s.WriteReviewedJSON(ctx, id, failingWriter{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("writer failure lost", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = s.ResultPage(cancelled, id, 1, false); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled read succeeded", err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestStreamRetainsNestedObjectsArraysAndEmptyValues(t *testing.T) {
	s, id := reportFixture(t, 0)
	raw := `{"id":"report-fixture","status":"partial","nested":{"escaped":"a\\b\n✓","empty":{},"items":[null,true,false,[],[1,2],{"a":3.5}]},"integer":9007199254740993,"findings":null}`
	if _, err := s.db.Exec(`UPDATE scan_results SET result_json=? WHERE scan_id=?`, raw, id); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := s.WriteReviewedJSON(context.Background(), id, &out); err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(out.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	decode := func(raw []byte) any {
		t.Helper()
		var value any
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		if err := d.Decode(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	if !reflect.DeepEqual(decode([]byte(raw)), decode(envelope.Result)) {
		t.Fatal("nested JSON changed")
	}
}

func TestBoundedHistoryKeepsCurrentDecision(t *testing.T) {
	s, id := reportFixture(t, 1)
	ctx := context.Background()
	for i := 0; i < 25; i++ {
		if err := s.AddFindingReview(ctx, "key", FindingReview{ScanID: id, FindingID: "f000000", Decision: "accepted_risk"}); err != nil {
			t.Fatal(err)
		}
	}
	h, err := s.FindingReviews(ctx, []string{"key"})
	if err != nil || len(h["key"]) != 20 {
		t.Fatal("history limit", err)
	}
	latest, err := s.LatestReviews(ctx, id, []string{"f000000"})
	if err != nil || latest["f000000"] != "accepted_risk" {
		t.Fatal("latest review lost", err)
	}
	all, err := s.ScanReviews(ctx, id)
	if err != nil || len(all) != 25 {
		t.Fatal("persisted history truncated", err)
	}
}

func BenchmarkReportRead(b *testing.B) {
	s, id := reportFixture(b, 2000)
	ctx := context.Background()
	b.Run("FullResult", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := s.Result(ctx, id); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("OnePage", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := s.ResultPage(ctx, id, 1, false); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("StreamJSON", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if err := s.WriteReviewedJSON(ctx, id, io.Discard); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestReviewedExportDoesNotHoldMainConnection(t *testing.T) {
	s, id := reportFixture(t, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() { done <- s.WriteReviewedJSON(ctx, id, &blockedExportWriter{entered: entered, release: release}) }()
	defer func() {
		close(release)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	writeCtx, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	if err := s.AddFindingReview(writeCtx, "key", FindingReview{ScanID: id, FindingID: "f000000", Decision: "accepted_risk"}); err != nil {
		t.Fatal(err)
	}
}

type blockedExportWriter struct {
	entered, release chan struct{}
	started          bool
}

func (w *blockedExportWriter) Write(p []byte) (int, error) {
	if !w.started {
		w.started = true
		close(w.entered)
		<-w.release
	}
	return len(p), nil
}

func TestLegacyLargeReportUsesRatedSeverityBeforePagination(t *testing.T) {
	s, id := reportFixture(t, 205)
	if _, err := s.db.Exec(`UPDATE scan_results SET result_json=json_set(result_json,'$.findings[204].severity','low','$.findings[204].cvss',json_object('score',9.8)) WHERE scan_id=?`, id); err != nil {
		t.Fatal(err)
	}
	p, err := s.ResultPage(context.Background(), id, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if p.Result.Findings[0].ID != "f000204" || p.Result.Findings[0].Severity != "critical" {
		t.Fatal("CVSS rating must determine priority before pagination")
	}
}
