package webui

import (
	"encoding/json"
	"net/http"

	"anubis/internal/scope"
)

type importedInventory struct {
	Matches    []string `json:"matches"`
	Outside    int      `json:"outside"`
	Invalid    int      `json:"invalid"`
	Duplicates int      `json:"duplicates"`
	Error      string   `json:"error,omitempty"`
}

// This route classifies pasted URLs against the current form only. It performs
// no lookups, makes no HTTP probes, and never modifies projects.
func reviewImportedInventory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	encoder := json.NewEncoder(w)
	policy, err := scope.New(splitLines(r.PostForm.Get("in_scope")), splitLines(r.PostForm.Get("out_of_scope")))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = encoder.Encode(importedInventory{Error: err.Error()})
		return
	}
	result := importedInventory{Matches: []string{}}
	seen := map[string]bool{}
	for _, raw := range splitLines(r.PostForm.Get("urls")) {
		if seen[raw] {
			result.Duplicates++
			continue
		}
		seen[raw] = true
		rule, err := scope.Parse(raw)
		if err != nil || rule.Scheme == "" || rule.Wildcard || rule.Pattern {
			result.Invalid++
			continue
		}
		if allowed, _ := policy.Allows(raw); !allowed {
			result.Outside++
			continue
		}
		result.Matches = append(result.Matches, raw)
	}
	_ = encoder.Encode(result)
}
