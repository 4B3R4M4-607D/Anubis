package scan

// Tools execute sequentially in the CLI. A phase receives its share of the
// remaining global tool allowance; unused allowance flows to later phases.
func (e *Engine) SetToolPlan(names []string) {
	e.http.mu.Lock()
	defer e.http.mu.Unlock()
	e.http.toolPlan = append([]string(nil), names...)
	e.http.toolParallel = false
	if len(names) == 0 {
		e.result.ToolRequestLimit = 0
	}
}

// SetConcurrentToolPlan divides remaining external-tool requests evenly up
// front. Unused shares stay unused so a noisy parallel tool cannot starve its peers.
func (e *Engine) SetConcurrentToolPlan(names []string) {
	e.http.mu.Lock()
	defer e.http.mu.Unlock()
	e.http.toolPlan = append([]string(nil), names...)
	e.http.toolParallel = true
	e.http.toolLimits = map[string]int{}
	remaining := max(0, e.http.toolMaxRequests-e.http.stages[stageTool])
	for i, name := range names {
		share := remaining / max(1, len(names)-i)
		e.http.toolLimits[name] = share
		remaining -= share
	}
	if e.result.ToolRequestLimits == nil {
		e.result.ToolRequestLimits = map[string]int{}
	}
	for name, share := range e.http.toolLimits {
		e.result.ToolRequestLimits[name] = share
	}
	if len(names) == 0 {
		e.result.ToolRequestLimit = 0
	}
}
func (e *Engine) SetToolPhase(name string) {
	e.http.mu.Lock()
	defer e.http.mu.Unlock()
	remaining := 1
	for i, n := range e.http.toolPlan {
		if n == name {
			remaining = len(e.http.toolPlan) - i
			break
		}
	}
	allowance := max(0, e.http.toolMaxRequests-e.http.stages[stageTool])
	e.http.activeTool = name
	e.http.phaseRequests = 0
	e.http.toolLimit = allowance / max(1, remaining)
	if e.result.ToolRequestLimits == nil {
		e.result.ToolRequestLimits = map[string]int{}
	}
	e.result.ToolRequestLimits[name] = e.http.toolLimit
}
func (e *Engine) ToolStats() map[string]int {
	e.http.mu.Lock()
	defer e.http.mu.Unlock()
	result := map[string]int{}
	for k, v := range e.http.tools {
		result[k] = v
	}
	return result
}

func (e *Engine) ToolRequestLimits() map[string]int {
	e.http.mu.Lock()
	defer e.http.mu.Unlock()
	result := make(map[string]int, len(e.result.ToolRequestLimits))
	for name, limit := range e.result.ToolRequestLimits {
		result[name] = limit
	}
	return result
}
