package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"anubis/internal/store"
)

func TestProgressReportsAndRedactsCrawlURL(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "progress.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.CreateScan(context.Background(), "progress", nil); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	p := newScanProgress(db, "progress", &output, time.Now(), 0)
	p.Page("https://example.test/path?api_key=super-secret&view=main")
	if strings.Contains(output.String(), "super-secret") || !strings.Contains(output.String(), "api_key=REDACTED") {
		t.Fatalf("crawl progress did not redact URL secret: %s", output.String())
	}
	scan, err := db.Scan(context.Background(), "progress")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(scan.Progress.Message, "super-secret") || !strings.Contains(scan.Progress.Message, "api_key=REDACTED") {
		t.Fatalf("persisted progress did not redact URL secret: %+v", scan.Progress)
	}
}
