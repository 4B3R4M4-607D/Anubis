package cli

import (
	"context"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	"anubis/internal/redact"
	"anubis/internal/store"
)

type progressSampler func() (requests, retries int, byTool map[string]int)

type scanProgress struct {
	mu          sync.Mutex
	db          *store.Store
	id          string
	out         io.Writer
	started     time.Time
	timeLimit   time.Duration
	lastPersist time.Time
	lastPageLog time.Time
	active      map[string]bool
	sample      progressSampler
	data        store.Progress
}

func newScanProgress(db *store.Store, id string, out io.Writer, started time.Time, timeLimit time.Duration) *scanProgress {
	return &scanProgress{db: db, id: id, out: out, started: started, timeLimit: timeLimit, active: map[string]bool{}, data: store.Progress{ActiveTools: []string{}}}
}

func (p *scanProgress) SetSampler(sample progressSampler) {
	p.mu.Lock()
	p.sample = sample
	p.mu.Unlock()
}

func (p *scanProgress) SetStage(stage, message string) {
	p.mu.Lock()
	p.data.Stage = stage
	p.data.Message = message
	p.printLocked("[%s] %s", stage, message)
	p.persistLocked(true)
	p.mu.Unlock()
}

func (p *scanProgress) StartTool(tool, message string) {
	p.mu.Lock()
	p.active[tool] = true
	p.data.Message = message
	p.refreshActiveLocked()
	p.printLocked("[tool:%s] started — %s", tool, message)
	p.persistLocked(true)
	p.mu.Unlock()
}

func (p *scanProgress) FinishTool(tool, message string) {
	p.mu.Lock()
	delete(p.active, tool)
	p.data.Message = message
	p.refreshActiveLocked()
	p.printLocked("[tool:%s] %s", tool, message)
	p.persistLocked(true)
	p.mu.Unlock()
}

func (p *scanProgress) Page(url string) {
	p.mu.Lock()
	url = redact.URL(url)
	p.data.Pages++
	p.data.Stage = "crawl"
	p.data.Message = url
	p.sampleLocked()
	now := time.Now()
	if p.data.Pages == 1 || p.data.Pages%25 == 0 || now.Sub(p.lastPageLog) >= 5*time.Second {
		p.lastPageLog = now
		p.printLocked("[crawl] pages=%d requests=%d retries=%d %s", p.data.Pages, p.data.Requests, p.data.Retries, url)
	}
	p.persistLocked(false)
	p.mu.Unlock()
}

func (p *scanProgress) SetCounts(requests, retries, pages, endpoints, findings int, byTool map[string]int) {
	p.mu.Lock()
	p.data.Requests = requests
	p.data.Retries = retries
	p.data.Pages = max(p.data.Pages, pages)
	p.data.Endpoints = endpoints
	p.data.Findings = findings
	p.data.RequestsByTool = cloneIntMap(byTool)
	p.persistLocked(true)
	p.mu.Unlock()
}

func (p *scanProgress) StartHeartbeat(ctx context.Context) func() {
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case <-ticker.C:
				p.mu.Lock()
				p.sampleLocked()
				p.refreshTimesLocked()
				active := append([]string(nil), p.data.ActiveTools...)
				p.printLocked("[progress] stage=%s elapsed=%s requests=%d pages=%d endpoints=%d active=%s", p.data.Stage, p.data.Elapsed.Round(time.Second), p.data.Requests, p.data.Pages, p.data.Endpoints, joinTools(active))
				p.persistLocked(true)
				p.mu.Unlock()
			}
		}
	}()
	return func() {
		close(stop)
		<-done
	}
}

func (p *scanProgress) refreshActiveLocked() {
	p.data.ActiveTools = p.data.ActiveTools[:0]
	for tool := range p.active {
		p.data.ActiveTools = append(p.data.ActiveTools, tool)
	}
	sort.Strings(p.data.ActiveTools)
}

func (p *scanProgress) sampleLocked() {
	if p.sample == nil {
		p.refreshTimesLocked()
		return
	}
	req, retries, byTool := p.sample()
	p.data.Requests = req
	p.data.Retries = retries
	p.data.RequestsByTool = cloneIntMap(byTool)
	p.refreshTimesLocked()
}

func (p *scanProgress) refreshTimesLocked() {
	p.data.Elapsed = time.Since(p.started)
	if p.timeLimit > 0 {
		p.data.TimeRemaining = max(time.Duration(0), p.timeLimit-p.data.Elapsed)
	} else {
		p.data.TimeRemaining = 0
	}
}

func (p *scanProgress) persistLocked(force bool) {
	now := time.Now()
	if !force && now.Sub(p.lastPersist) < time.Second {
		return
	}
	p.refreshTimesLocked()
	snapshot := p.data
	snapshot.ActiveTools = append([]string(nil), p.data.ActiveTools...)
	snapshot.RequestsByTool = cloneIntMap(p.data.RequestsByTool)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	err := p.db.UpdateProgress(ctx, p.id, snapshot)
	cancel()
	if err != nil {
		p.printLocked("[progress] could not persist live status: %v", err)
	}
	p.lastPersist = now
}

func (p *scanProgress) printLocked(format string, args ...any) {
	_, _ = fmt.Fprintf(p.out, format+"\n", args...)
}

func cloneIntMap(in map[string]int) map[string]int {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]int, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func joinTools(tools []string) string {
	if len(tools) == 0 {
		return "none"
	}
	result := ""
	for i, tool := range tools {
		if i > 0 {
			result += ","
		}
		result += tool
	}
	return result
}
