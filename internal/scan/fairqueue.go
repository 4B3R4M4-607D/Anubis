package scan

import "sort"

type frontierEntry struct {
	page  page
	taken bool
}

type originBucket struct {
	indices []int
	head    int
}

// crawlFrontier keeps origin heads across batches. A full FIFO snapshot is built
// only for a durable checkpoint, rather than rebuilding all origin buckets for
// every request batch.
type crawlFrontier struct {
	entries []frontierEntry
	buckets map[string]*originBucket
	order   []string
	count   int
}

func newCrawlFrontier() *crawlFrontier {
	return &crawlFrontier{buckets: make(map[string]*originBucket)}
}

func (f *crawlFrontier) push(p page) {
	key := origin(p.url)
	bucket := f.buckets[key]
	if bucket == nil {
		bucket = &originBucket{}
		f.buckets[key] = bucket
		f.order = append(f.order, key)
	}
	bucket.indices = append(bucket.indices, len(f.entries))
	f.entries = append(f.entries, frontierEntry{page: p})
	f.count++
}

func (f *crawlFrontier) len() int { return f.count }

func (f *crawlFrontier) take(n int, last string) ([]page, string) {
	if n <= 0 || f.count == 0 {
		return nil, last
	}
	// The oldest pending page of an origin can move behind another origin's
	// oldest page as batches are consumed. Match the original queue's order
	// without revisiting every pending URL.
	sort.Slice(f.order, func(i, j int) bool {
		left, right := f.buckets[f.order[i]], f.buckets[f.order[j]]
		return left.indices[left.head] < right.indices[right.head]
	})
	batch := make([]page, 0, min(n, f.count))
	cursor := 0
	for i, key := range f.order {
		if key == last {
			cursor = (i + 1) % len(f.order)
			break
		}
	}
	for len(batch) < n && f.count > 0 {
		key := f.order[cursor]
		bucket := f.buckets[key]
		index := bucket.indices[bucket.head]
		bucket.head++
		f.entries[index].taken = true
		batch = append(batch, f.entries[index].page)
		f.count--
		last = key
		if bucket.head == len(bucket.indices) {
			delete(f.buckets, key)
			f.order = append(f.order[:cursor], f.order[cursor+1:]...)
			if len(f.order) > 0 {
				cursor %= len(f.order)
			}
		} else {
			cursor = (cursor + 1) % len(f.order)
		}
	}
	return batch, last
}

func (f *crawlFrontier) snapshot() []page {
	if f.count == 0 {
		f.entries = nil
		return nil
	}
	queue := make([]page, 0, f.count)
	for _, entry := range f.entries {
		if !entry.taken {
			queue = append(queue, entry.page)
		}
	}
	if len(f.entries) > 65536 && len(f.entries) > 2*f.count {
		fresh := newCrawlFrontier()
		for _, p := range queue {
			fresh.push(p)
		}
		*f = *fresh
	}
	return queue
}

// Keep FIFO order within each origin, but rotate between origins. Scheme and
// port are part of the key so laptop labs and independent services do not merge.
func takeFairBatch(queue []page, n int, last string) ([]page, []page, string) {
	buckets := map[string][]page{}
	order := []string{}
	for _, p := range queue {
		key := origin(p.url)
		if _, ok := buckets[key]; !ok {
			order = append(order, key)
		}
		buckets[key] = append(buckets[key], p)
	}
	if len(order) == 0 {
		return nil, nil, last
	}
	cursor := 0
	for i, key := range order {
		if key == last {
			cursor = (i + 1) % len(order)
			break
		}
	}
	batch := []page{}
	consumed := map[string]int{}
	empty := 0
	for len(batch) < n && empty < len(order) {
		key := order[cursor]
		if len(buckets[key]) > 0 {
			batch = append(batch, buckets[key][0])
			buckets[key] = buckets[key][1:]
			consumed[key]++
			last = key
			empty = 0
		} else {
			empty++
		}
		cursor = (cursor + 1) % len(order)
	}
	remaining := []page{}
	for _, p := range queue {
		key := origin(p.url)
		if consumed[key] > 0 {
			consumed[key]--
			continue
		}
		remaining = append(remaining, p)
	}
	return batch, remaining, last
}
