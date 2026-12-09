package webui

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"anubis/internal/scan"
	"anubis/internal/scope"
)

type inventoryCheck struct {
	Target     string `json:"target"`
	Status     string `json:"status"`
	StatusCode int    `json:"status_code,omitempty"`
}

func (a *App) checkScopeInventory(w http.ResponseWriter, r *http.Request) {
	includes := splitLines(r.PostForm.Get("in_scope"))
	excludes := splitLines(r.PostForm.Get("out_of_scope"))
	targets := r.PostForm["target"]
	w.Header().Set("Content-Type", "application/json")
	encoder := json.NewEncoder(w)
	badRequest := func(message string) {
		w.WriteHeader(http.StatusBadRequest)
		_ = encoder.Encode(map[string]string{"error": message})
	}
	if len(targets) == 0 {
		badRequest("Select at least one target.")
		return
	}
	policy, err := scope.New(includes, excludes)
	if err != nil {
		badRequest(err.Error())
		return
	}

	results := make([]inventoryCheck, 0, len(targets))
	seen := map[string]bool{}
	for _, target := range targets {
		if seen[target] {
			continue
		}
		seen[target] = true
		check := inventoryCheck{Target: target, Status: "blocked"}
		rule, err := scope.Parse(target)
		if err == nil && rule.Scheme != "" && !rule.Wildcard && !rule.Pattern {
			if allowed, _ := policy.Allows(target); allowed {
				check.Status = "no_response"
			}
		}
		results = append(results, check)
	}

	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	queue := make(chan int, len(results))
	for i, result := range results {
		if result.Status == "no_response" {
			queue <- i
		}
	}
	close(queue)
	for range min(3, len(queue)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range queue {
				if ctx.Err() != nil {
					results[i].Status = "unchecked"
					continue
				}
				probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				pages, err := a.probeInventory(probeCtx, results[i].Target, scan.WebInventoryOptions{Exclude: excludes, UseGET: true})
				cancel()
				if err == nil && len(pages) == 1 && pages[0].StatusCode >= 100 && pages[0].StatusCode <= 599 {
					results[i].Status = "responding"
					results[i].StatusCode = pages[0].StatusCode
				}
			}
		}()
	}
	wg.Wait()
	_ = encoder.Encode(map[string][]inventoryCheck{"results": results})
}
