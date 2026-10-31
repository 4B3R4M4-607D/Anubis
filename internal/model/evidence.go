package model

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
)

func evidenceHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:16])
}

// IndexEvidence is idempotent and works on sanitized results. Correlation is a
// navigation aid only: no finding is dropped, merged, or upgraded.
func IndexEvidence(r *Result) {
	r.EvidenceVersion = 1
	r.Evidence = nil
	r.Correlations = nil
	groups := map[string]*Correlation{}
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Method == "" {
			if strings.HasPrefix(f.Tool, "nuclei/") {
				f.Method = "UNKNOWN"
			} else {
				f.Method = "GET"
			}
		}
		u, err := url.Parse(f.URL)
		if err != nil {
			continue
		}
		label := f.ContextID
		if label == "" {
			label = "scan"
		}
		context := evidenceHash(r.ID + "|" + label + "|" + u.Scheme + "|" + u.Host)
		f.EvidenceID = evidenceHash(r.ID + "|" + f.ID + "|" + f.Tool)
		family := "observation:" + f.ID
		title := strings.ToLower(f.Title)
		switch {
		case strings.Contains(title, "reflection") || strings.Contains(title, "xss"):
			family = "xss-candidate"
		case strings.Contains(title, "sql injection"):
			family = "sqli-candidate"
		case strings.Contains(title, "external http redirect"):
			family = "http-redirect"
		}
		q := u.Query()
		if f.Parameter != "" {
			if q.Has(f.Parameter) {
				q.Set(f.Parameter, "")
			}
		}
		u.RawQuery = q.Encode()
		u.Fragment = ""
		key := context + "|" + family + "|" + f.Method + "|" + u.String() + "|" + f.Parameter
		f.CorrelationID = evidenceHash(key)
		r.Evidence = append(r.Evidence, EvidenceRecord{ID: f.EvidenceID, FindingID: f.ID, Tool: f.Tool, ContextID: context, Method: f.Method, ScanStartedAt: r.Started})
		group := groups[f.CorrelationID]
		if group == nil {
			group = &Correlation{ID: f.CorrelationID, Family: family, ContextID: context, Note: "Related evidence only; no automatic verdict promotion or independence claim. Timestamp is scan start, not exact request time."}
			groups[f.CorrelationID] = group
		}
		group.EvidenceIDs = append(group.EvidenceIDs, f.EvidenceID)
	}
	keys := []string{}
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		sort.Strings(groups[key].EvidenceIDs)
		r.Correlations = append(r.Correlations, *groups[key])
	}
}
