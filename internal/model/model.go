package model

import "time"

type Finding struct {
	ID        string `json:"id"`
	Status    string `json:"status"`
	Severity  string `json:"severity"`
	Title     string `json:"title"`
	URL       string `json:"url"`
	Parameter string `json:"parameter,omitempty"`
	Tool      string `json:"tool"`
	Evidence  string `json:"evidence"`
	PoC       string `json:"poc"`
}

type Endpoint struct {
	URL         string `json:"url"`
	StatusCode  int    `json:"status_code"`
	ContentType string `json:"content_type"`
	Source      string `json:"source"`
}

type Issue struct {
	Stage  string `json:"stage"`
	URL    string `json:"url,omitempty"`
	Reason string `json:"reason"`
}

// Surface describes discovered input; Eligible never means tested or vulnerable.
type Surface struct {
	Method   string   `json:"method"`
	URL      string   `json:"url"`
	Source   string   `json:"source"`
	Inputs   []string `json:"inputs,omitempty"`
	Eligible bool     `json:"eligible"`
	Reason   string   `json:"reason,omitempty"`
}

type Result struct {
	ID       string        `json:"id"`
	Status   string        `json:"status"`
	Started  time.Time     `json:"started"`
	Duration time.Duration `json:"duration_ns"`
	Requests int           `json:"requests"`
	Retries  int           `json:"retries"`
	// RequestsByStage splits the request budget into crawl, tool-gateway and
	// built-in verification traffic. Verification traffic is reserved, so a zero
	// verify count means the deterministic checks were never exercised.
	RequestsByStage map[string]int    `json:"requests_by_stage,omitempty"`
	Endpoints       []Endpoint        `json:"endpoints"`
	Surfaces        []Surface         `json:"surfaces,omitempty"`
	Findings        []Finding         `json:"findings"`
	Issues          []Issue           `json:"issues"`
	Toolchain       map[string]string `json:"toolchain"`
	RequestHeaders  []string          `json:"request_headers,omitempty"` // Names only.
	HeaderOrigins   []string          `json:"header_origins,omitempty"`
}
