package scan

// A single-origin frontier is already FIFO. Taking a prefix avoids rebuilding
// buckets for every crawl batch on large single-app scans.
func takeCrawlBatch(queue []page, n int, last string, singleOrigin bool) ([]page, []page, string) {
	if !singleOrigin {
		return takeFairBatch(queue, n, last)
	}
	if n <= 0 || len(queue) == 0 {
		return nil, queue, last
	}
	n = min(n, len(queue))
	return queue[:n], queue[n:], origin(queue[n-1].url)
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
