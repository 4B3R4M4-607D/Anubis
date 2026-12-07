package scan

import (
	"fmt"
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

func TestSingleOriginBatchPreservesFIFOAndCursor(t *testing.T) {
	q := []page{{url: "https://example.test/a"}, {url: "https://example.test/b"}, {url: "https://example.test/c"}}
	first, remaining, last := takeCrawlBatch(q, 2, "", true)
	if len(first) != 2 || first[0].url != q[0].url || first[1].url != q[1].url || len(remaining) != 1 || remaining[0].url != q[2].url || last != origin(q[0].url) {
		t.Fatalf("single-origin prefix changed crawl order: first=%+v remaining=%+v last=%q", first, remaining, last)
	}
	final, remaining, _ := takeCrawlBatch(remaining, 2, last, true)
	if len(final) != 1 || len(remaining) != 0 || final[0].url != q[2].url {
		t.Fatalf("single-origin work lost: final=%+v remaining=%+v", final, remaining)
	}
}

func TestCrawlBatchRetainsFairnessAfterSecondOriginAppears(t *testing.T) {
	q := []page{{url: "https://one.example/a"}, {url: "https://one.example/b"}, {url: "https://two.example/a"}}
	first, remaining, last := takeCrawlBatch(q, 1, "", false)
	if len(first) != 1 || first[0].url != q[0].url {
		t.Fatalf("unexpected first origin: %+v", first)
	}
	second, _, _ := takeCrawlBatch(remaining, 1, last, false)
	if len(second) != 1 || second[0].url != q[2].url {
		t.Fatalf("second origin starved: %+v", second)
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

func BenchmarkTakeSingleOriginBatchTenThousandPages(b *testing.B) {
	queue := make([]page, 10000)
	for i := range queue {
		queue[i].url = fmt.Sprintf("https://example.test/%d", i)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _ = takeCrawlBatch(queue, 4, "", true)
	}
}
