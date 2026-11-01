package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

const oastEventFileLimit = 8 << 20

// InteractshEventSummary deliberately excludes raw requests, responses, remote
// addresses and provider secrets. UniqueID is event identity, not scan/request
// correlation; the current listener has no target-injection context.
type InteractshEventSummary struct {
	Protocol  string    `json:"protocol"`
	UniqueID  string    `json:"unique_id"`
	FullID    string    `json:"full_id,omitempty"`
	QType     string    `json:"q_type,omitempty"`
	Timestamp time.Time `json:"timestamp,omitempty"`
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

func boundedEventText(value string, maxLen int) string {
	value = strings.TrimSpace(value)
	if len(value) > maxLen {
		return value[:maxLen]
	}
	return value
}
