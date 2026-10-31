package scan

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"anubis/internal/model"
)

func TestReadOnlyFrontierContinuesWithoutReplayingCompletedRoot(t *testing.T) {
	roots := 0
	snapshots := 0
	transport := roundTrip(func(r *http.Request) (*http.Response, error) {
		body := "ok"
		ct := "text/plain"
		status := 200
		if r.URL.Path == "/" {
			roots++
			ct = "text/html"
			body = `<a href="/a">a</a><a href="/b">b</a>`
		} else if r.URL.Path != "/a" && r.URL.Path != "/b" {
			status = 404
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{ct}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	opts := Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 2, MaxRequests: 30, Transport: transport, Checkpoint: func(r model.Result) error { snapshots++; return nil }}
	first, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	r := first.Run(context.Background())
	if len(r.Frontier) != 2 || snapshots < 2 {
		t.Fatal("frontier not checkpointed", r.Frontier, snapshots)
	}
	opts.MaxPages = 10
	opts.ResumeFrom = r.ID
	opts.ResumeTasks = r.Frontier
	opts.Visited = r.Visited
	second, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	result := second.Run(context.Background())
	if roots != 1 || len(result.Frontier) != 0 || result.ResumeOf != r.ID {
		t.Fatal("resume replayed root or lost lineage", roots, result)
	}
}

func TestRedactedFrontierCannotBeAutomaticallyResumed(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1, MaxPages: 1, MaxRequests: 1})
	if err != nil {
		t.Fatal(err)
	}
	e.captureFrontier([]page{{url: "http://lab.example/private?access_token=resume-canary-value", source: "html", depth: 1}})
	data, _ := json.Marshal(e.result)
	if len(e.result.Frontier) != 1 || e.result.Frontier[0].ResumeAllowed || strings.Contains(string(data), "resume-canary-value") {
		t.Fatal("unsafe resume frontier", string(data))
	}
}
