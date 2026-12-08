package scan

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"anubis/internal/model"
)

func TestParseOpenAPICatalogIsBoundedAndSameOrigin(t *testing.T) {
	document := `{"openapi":"3.0.3","servers":[{"url":"/api/v1"}],"paths":{"/health":{"get":{}},"/users/{id}":{"get":{},"delete":{}},"/submit":{"post":{}},"/logout":{"get":{}}}}`
	operations, recognized, limited := parseOpenAPICatalog("http://lab.example/docs/openapi.json", []byte(document))
	if !recognized || limited || len(operations) != 4 {
		t.Fatalf("catalog result: recognized=%t limited=%t operations=%+v", recognized, limited, operations)
	}
	if operations[0].URL != "http://lab.example/api/v1/health" || operations[0].Method != "GET" {
		t.Fatalf("server/path resolution wrong: %+v", operations[0])
	}
	for _, operation := range operations {
		if strings.Contains(operation.URL, "logout") {
			t.Fatalf("action-like path was accepted: %+v", operation)
		}
		if strings.Contains(operation.URL, "users/{id}") && !operation.Parameterized {
			t.Fatalf("path parameter was marked concrete: %+v", operation)
		}
	}

	external := `{"openapi":"3.0.0","servers":[{"url":"https://outside.invalid/api"}],"paths":{"/safe":{"get":{}}}}`
	operations, recognized, _ = parseOpenAPICatalog("http://lab.example/openapi.json", []byte(external))
	if !recognized || len(operations) != 0 {
		t.Fatalf("cross-origin server was not rejected: recognized=%t operations=%+v", recognized, operations)
	}
	templatedServer := `{"openapi":"3.0.0","servers":[{"url":"/api/{version}"}],"paths":{"/health":{"get":{}}}}`
	operations, recognized, _ = parseOpenAPICatalog("http://lab.example/openapi.json", []byte(templatedServer))
	if !recognized || len(operations) != 1 || !operations[0].Parameterized {
		t.Fatalf("server template was treated as a concrete route: %+v recognized=%t", operations, recognized)
	}
}

func TestParseSwaggerV2BasePathAndCatalogLimits(t *testing.T) {
	operations, recognized, _ := parseOpenAPICatalog("http://lab.example/swagger.json", []byte(`{"swagger":"2.0","basePath":"/v2","paths":{"/ping":{"get":{}}}}`))
	if !recognized || len(operations) != 1 || operations[0].URL != "http://lab.example/v2/ping" {
		t.Fatalf("Swagger 2 basePath not applied: %+v recognized=%t", operations, recognized)
	}
	operations, recognized, _ = parseOpenAPICatalog("http://lab.example/openapi.json", []byte(`{"openapi":"2.0","paths":{"/ping":{"get":{}}}}`))
	if recognized || len(operations) != 0 {
		t.Fatalf("unsupported OpenAPI version recognized: %+v recognized=%t", operations, recognized)
	}

	var paths strings.Builder
	paths.WriteString(`{"openapi":"3.0.0","paths":{`)
	for i := 0; i < maxOpenAPIPaths+1; i++ {
		if i > 0 {
			paths.WriteByte(',')
		}
		fmt.Fprintf(&paths, `"/path-%03d":{"get":{}}`, i)
	}
	paths.WriteString("}}")
	operations, recognized, limited := parseOpenAPICatalog("http://lab.example/openapi.json", []byte(paths.String()))
	if !recognized || !limited || len(operations) != maxOpenAPIPaths {
		t.Fatalf("catalog path cap mismatch: recognized=%t limited=%t count=%d", recognized, limited, len(operations))
	}
}

func TestOpenAPIEmptyServerUsesRootAndSkipsSetupGET(t *testing.T) {
	document := `{"openapi":"3.0.1","servers":[{"url":""}],"paths":{"/users/v1":{"get":{}},"/createdb":{"get":{}}}}`
	operations, recognized, limited := parseOpenAPICatalog("http://lab.example/openapi.json", []byte(document))
	if !recognized || limited || len(operations) != 1 || operations[0].URL != "http://lab.example/users/v1" {
		t.Fatalf("unexpected catalog operations: recognized=%v limited=%v operations=%+v", recognized, limited, operations)
	}
}

func TestCrawlerIndexesOpenAPIWithoutSendingWrites(t *testing.T) {
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"openapi":"3.0.0","servers":[{"url":"/api"}],"paths":{"/health":{"get":{}},"/write":{"post":{}},"/users/{id}":{"get":{}}}}`)
		case "/api/health":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"status":"ok"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	e, err := New(Options{Include: []string{server.URL}, Seeds: []string{server.URL + "/openapi.json"}, Threads: 1, Rate: 1000, MaxPages: 10, MaxDepth: 3, MaxRequests: 30, AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	result := e.Run(context.Background())
	if !containsString(requests, "GET /api/health") || containsString(requests, "POST /api/write") || containsString(requests, "GET /api/users/{id}") {
		t.Fatalf("unexpected API catalog requests: %v", requests)
	}
	var getSurface, postSurface, templatedSurface bool
	for _, surface := range result.Surfaces {
		if surface.Source != "openapi" {
			continue
		}
		getSurface = getSurface || surface.Method == http.MethodGet && strings.Contains(surface.URL, "/users/%7Bid%7D") && strings.Contains(surface.Reason, "path parameters")
		postSurface = postSurface || surface.Method == http.MethodPost && strings.Contains(surface.URL, "/write") && strings.Contains(surface.Reason, "method indexed only")
		templatedSurface = templatedSurface || strings.Contains(surface.URL, "/users/%7Bid%7D")
	}
	if !getSurface || !postSurface || !templatedSurface {
		t.Fatalf("API operations not inventoried safely: %+v", result.Surfaces)
	}
}

func TestOptInAPICatalogDiscoveryProbesOnlyFixedGETPaths(t *testing.T) {
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		if r.URL.Path == "/v3/api-docs" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"openapi":"3.0.0","servers":[{"url":"/api"}],"paths":{"/health":{"get":{}},"/change":{"post":{}}}}`)
			return
		}
		if r.URL.Path == "/api/health" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"status":"ok"}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	e, err := New(Options{Include: []string{server.URL}, APICatalog: true, Threads: 1, Rate: 1000, MaxPages: 10, MaxDepth: 3, MaxRequests: 20, AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	result := e.Run(context.Background())
	for _, path := range []string{"/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs"} {
		if !containsString(requests, "GET "+path) {
			t.Fatalf("fixed API catalog probe %s missing: %v", path, requests)
		}
	}
	if !containsString(requests, "GET /api/health") || containsString(requests, "POST /api/change") {
		t.Fatalf("catalog should crawl concrete GET only: %v", requests)
	}
	if !containsEndpointSource(result.Endpoints, "openapi-catalog") {
		t.Fatalf("recognized API catalog provenance missing: %+v", result.Endpoints)
	}
	for _, surface := range result.Surfaces {
		if surface.Method == http.MethodPost && strings.Contains(surface.URL, "/api/change") && surface.Eligible {
			t.Fatalf("write operation must remain indexed but ineligible: %+v", surface)
		}
	}
}

func containsEndpointSource(endpoints []model.Endpoint, source string) bool {
	for _, endpoint := range endpoints {
		if endpoint.Source == source {
			return true
		}
	}
	return false
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
