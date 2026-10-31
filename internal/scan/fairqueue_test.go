package scan

import "testing"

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
