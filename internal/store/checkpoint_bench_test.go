package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"anubis/internal/model"
)

func benchmarkSnapshot(b *testing.B, save func(context.Context, model.Result) error) {
	ctx := context.Background()
	r := model.Result{ID: "bench", Status: "running"}
	for i := 0; i < 1000; i++ {
		r.Endpoints = append(r.Endpoints, model.Endpoint{URL: fmt.Sprintf("https://example.test/page/%d", i), Source: "crawl"})
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := save(ctx, r); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSaveResultThousandEndpoints(b *testing.B) {
	s, err := Open(filepath.Join(b.TempDir(), "bench.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	if err := s.CreateScan(context.Background(), "bench", nil); err != nil {
		b.Fatal(err)
	}
	benchmarkSnapshot(b, s.SaveResult)
}

func BenchmarkSaveCheckpointThousandEndpoints(b *testing.B) {
	s, err := Open(filepath.Join(b.TempDir(), "bench.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	if err := s.CreateScan(context.Background(), "bench", nil); err != nil {
		b.Fatal(err)
	}
	benchmarkSnapshot(b, s.SaveCheckpoint)
}
