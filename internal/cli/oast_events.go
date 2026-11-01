package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"time"
)

const oastEventFileLimit = 8 << 20
const oastPayloadFileLimit = 1 << 20

// InteractshEventSummary deliberately excludes raw requests, responses, remote
// addresses and provider secrets. PayloadIndex is only an exact match to the
// locally generated payload file; it does not identify a scan or request.
type InteractshEventSummary struct {
	Protocol     string    `json:"protocol"`
	UniqueID     string    `json:"unique_id"`
	FullID       string    `json:"full_id,omitempty"`
	QType        string    `json:"q_type,omitempty"`
	Timestamp    time.Time `json:"timestamp,omitempty"`
	PayloadIndex int       `json:"payload_index,omitempty"`
}

func summarizeInteractshEvents(data []byte) []InteractshEventSummary {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	seen := map[string]bool{}
	events := []InteractshEventSummary{}
	for scanner.Scan() {
		var raw struct {
			Protocol  string    `json:"protocol"`
			UniqueID  string    `json:"unique-id"`
			FullID    string    `json:"full-id"`
			QType     string    `json:"q-type"`
			Timestamp time.Time `json:"timestamp"`
		}
		if json.Unmarshal(scanner.Bytes(), &raw) != nil {
			continue
		}
		event := InteractshEventSummary{
			Protocol: boundedEventText(raw.Protocol, 32), UniqueID: boundedEventText(raw.UniqueID, 256),
			FullID: boundedEventText(raw.FullID, 512), QType: boundedEventText(raw.QType, 32), Timestamp: raw.Timestamp,
		}
		if event.Protocol == "" || event.UniqueID == "" {
			continue
		}
		key := event.UniqueID + "\x00" + event.Protocol + "\x00" + event.Timestamp.UTC().Format(time.RFC3339Nano)
		if seen[key] {
			continue
		}
		seen[key] = true
		events = append(events, event)
	}
	sort.SliceStable(events, func(i, j int) bool {
		if !events[i].Timestamp.Equal(events[j].Timestamp) {
			return events[i].Timestamp.Before(events[j].Timestamp)
		}
		if events[i].UniqueID != events[j].UniqueID {
			return events[i].UniqueID < events[j].UniqueID
		}
		return events[i].Protocol < events[j].Protocol
	})
	return events
}

func correlateInteractshPayloads(events []InteractshEventSummary, payloadData []byte) ([]InteractshEventSummary, int, int, bool) {
	scanner := bufio.NewScanner(bytes.NewReader(payloadData))
	scanner.Buffer(make([]byte, 1024), 4096)
	payloadIndexes := map[string]int{}
	payloadCount := 0
	for scanner.Scan() {
		host := normalizeOASTHost(scanner.Text())
		if host == "" {
			continue
		}
		payloadCount++
		if _, exists := payloadIndexes[host]; !exists {
			payloadIndexes[host] = payloadCount
		}
	}
	limited := scanner.Err() != nil
	matched := 0
	output := append([]InteractshEventSummary(nil), events...)
	for i := range output {
		host := normalizeOASTHost(output[i].FullID)
		if index, ok := payloadIndexes[host]; ok && host != "" {
			output[i].PayloadIndex = index
			matched++
		}
	}
	return output, payloadCount, matched, limited
}

// normalizeOASTHost accepts either a bare generated hostname or a URL and
// returns its canonical lowercase DNS host. It performs no DNS lookup.
func normalizeOASTHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, "\r\n\x00") {
		return ""
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.User != nil || u.Hostname() == "" {
			return ""
		}
		raw = u.Hostname()
	} else if strings.ContainsAny(raw, "/?#@ \\:") {
		return ""
	}
	raw = strings.TrimSuffix(strings.ToLower(raw), ".")
	if len(raw) == 0 || len(raw) > 253 || !strings.Contains(raw, ".") {
		return ""
	}
	for _, label := range strings.Split(raw, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' {
				return ""
			}
		}
	}
	return raw
}

func boundedEventText(value string, maxLen int) string {
	value = strings.TrimSpace(value)
	if len(value) > maxLen {
		return value[:maxLen]
	}
	return value
}
