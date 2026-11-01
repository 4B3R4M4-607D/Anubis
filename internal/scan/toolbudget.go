package scan

// SetToolPlan is retained for CLI orchestration compatibility. It no longer
// partitions the request pool by stage or tool.
func (e *Engine) SetToolPlan(_ []string) {}

// SetConcurrentToolPlan likewise never assigns per-tool request shares.
func (e *Engine) SetConcurrentToolPlan(_ []string) {}
func (e *Engine) SetToolPhase(name string) {
	e.http.mu.Lock()
	defer e.http.mu.Unlock()
	e.http.activeTool = name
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
