package scan

import (
	"fmt"
	"math/rand"
	"testing"
)

func TestFairQueueRotatesOriginsAcrossSingleRequestBatches(t *testing.T) {
	q := []page{{url: "http://lab.example:38102/a"}, {url: "http://lab.example:38102/b"}, {url: "http://lab.example:38107/a"}}
	first, remaining, last := takeFairBatch(q, 1, "")
	if len(first) != 1 || first[0].url != "http://lab.example:38102/a" {
		t.Fatal(first)
	}
	second, remaining, last := takeFairBatch(remaining, 1, last)
	if second[0].url != "http://lab.example:38107/a" {
		t.Fatal("second origin starved", second)
	}
	final, remaining, _ := takeFairBatch(remaining, 1, last)
	if final[0].url != "http://lab.example:38102/b" || len(remaining) != 0 {
		t.Fatal("FIFO order or work lost")
	}
}

func TestPersistentSingleOriginBatchPreservesFIFOAndCursor(t *testing.T) {
	q := []page{{url: "https://example.test/a"}, {url: "https://example.test/b"}, {url: "https://example.test/c"}}
	frontier := newCrawlFrontier()
	for _, p := range q {
		frontier.push(p)
	}
	first, last := frontier.take(2, "")
	remaining := frontier.snapshot()
	if len(first) != 2 || first[0].url != q[0].url || first[1].url != q[1].url || len(remaining) != 1 || remaining[0].url != q[2].url || last != origin(q[0].url) {
		t.Fatalf("single-origin prefix changed crawl order: first=%+v remaining=%+v last=%q", first, remaining, last)
	}
	final, _ := frontier.take(2, last)
	remaining = frontier.snapshot()
	if len(final) != 1 || len(remaining) != 0 || final[0].url != q[2].url {
		t.Fatalf("single-origin work lost: final=%+v remaining=%+v", final, remaining)
	}
}

func TestPersistentBatchRetainsFairnessAfterSecondOriginAppears(t *testing.T) {
	q := []page{{url: "https://one.example/a"}, {url: "https://one.example/b"}, {url: "https://two.example/a"}}
	frontier := newCrawlFrontier()
	for _, p := range q {
		frontier.push(p)
	}
	first, last := frontier.take(1, "")
	if len(first) != 1 || first[0].url != q[0].url {
		t.Fatalf("unexpected first origin: %+v", first)
	}
	second, _ := frontier.take(1, last)
	if len(second) != 1 || second[0].url != q[2].url {
		t.Fatalf("second origin starved: %+v", second)
	}
}

func TestPersistentFrontierMatchesFairBatchAcrossPushAndTake(t *testing.T) {
	rng := rand.New(rand.NewSource(17))
	frontier := newCrawlFrontier()
	queue := []page{}
	last := ""
	for step := 0; step < 1000; step++ {
		for j := 0; j < rng.Intn(4); j++ {
			p := page{url: fmt.Sprintf("https://host%d.example.test/%d/%d", rng.Intn(4), step, j)}
			frontier.push(p)
			queue = append(queue, p)
		}
		if len(queue) == 0 {
			continue
		}
		n := 1 + rng.Intn(4)
		want, remaining, wantLast := takeFairBatch(queue, n, last)
		got, gotLast := frontier.take(n, last)
		if len(want) != len(got) || gotLast != wantLast {
			t.Fatalf("step %d: batch size/cursor mismatch: want=%+v last=%q got=%+v last=%q", step, want, wantLast, got, gotLast)
		}
		for i := range want {
			if want[i].url != got[i].url {
				t.Fatalf("step %d item %d: want %s, got %s", step, i, want[i].url, got[i].url)
			}
		}
		queue = remaining
		last = gotLast
		if snapshot := frontier.snapshot(); len(snapshot) != len(queue) {
			t.Fatalf("step %d: pending count mismatch: want=%d got=%d", step, len(queue), len(snapshot))
		} else {
			for i := range queue {
				if queue[i].url != snapshot[i].url {
					t.Fatalf("step %d pending %d: want %s, got %s", step, i, queue[i].url, snapshot[i].url)
				}
			}
		}
	}
}

func TestPersistentFrontierCompactsWithoutDroppingPendingPages(t *testing.T) {
	frontier := newCrawlFrontier()
	for i := 0; i < 100000; i++ {
		frontier.push(page{url: fmt.Sprintf("https://example.test/%d", i)})
	}
	taken, last := frontier.take(60000, "")
	if len(taken) != 60000 {
		t.Fatalf("took %d pages", len(taken))
	}
	pending := frontier.snapshot()
	if len(pending) != 40000 || len(frontier.entries) != 40000 {
		t.Fatalf("compaction lost pending pages: count=%d entries=%d", len(pending), len(frontier.entries))
	}
	if pending[0].url != "https://example.test/60000" {
		t.Fatalf("compaction changed first pending page: %+v", pending[0])
	}
	next, _ := frontier.take(1, last)
	if len(next) != 1 || next[0].url != pending[0].url {
		t.Fatalf("compaction changed FIFO order: %+v", next)
	}
}

func BenchmarkTakeFairBatchTenThousandPages(b *testing.B) {
	queue := make([]page, 10000)
	for i := range queue {
		queue[i].url = fmt.Sprintf("https://example.test/%d", i)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _ = takeFairBatch(queue, 4, "")
	}
}

func BenchmarkPersistentFrontierSingleOriginTenThousandPages(b *testing.B) {
	queue := make([]page, 10000)
	for i := range queue {
		queue[i].url = fmt.Sprintf("https://example.test/%d", i)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		frontier := newCrawlFrontier()
		for _, p := range queue {
			frontier.push(p)
		}
		b.StartTimer()
		_, _ = frontier.take(4, "")
	}
}

func BenchmarkPersistentFrontierMixedTenThousandPages(b *testing.B) {
	queue := make([]page, 10000)
	for i := range queue {
		queue[i].url = fmt.Sprintf("https://host%d.example.test/%d", i%4, i)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		frontier := newCrawlFrontier()
		for _, p := range queue {
			frontier.push(p)
		}
		b.StartTimer()
		_, _ = frontier.take(4, "")
	}
}
