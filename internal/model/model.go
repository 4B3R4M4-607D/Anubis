package model

import "time"

type Finding struct {
	RequiredHeaders  []string    `json:"required_headers,omitempty"` // Names only; operator supplies values for reproduction.
	ContextID        string      `json:"context_id,omitempty"`
	Method           string      `json:"method,omitempty"`
	EvidenceID       string      `json:"evidence_id,omitempty"`
	CorrelationID    string      `json:"correlation_id,omitempty"`
	ID               string      `json:"id"`
	Status           string      `json:"status"`
	Severity         string      `json:"severity"`
	SeverityBasis    string      `json:"severity_basis,omitempty"`
	Confidence       string      `json:"confidence,omitempty"`
	NeedsManualCheck bool        `json:"needs_manual_check"`
	CVSS             *CVSSRating `json:"cvss,omitempty"`
	Title            string      `json:"title"`
	URL              string      `json:"url"`
	Parameter        string      `json:"parameter,omitempty"`
	Tool             string      `json:"tool"`
	Evidence         string      `json:"evidence"`
	PoC              string      `json:"poc"`
}

type Endpoint struct {
	Cached      bool   `json:"cached,omitempty"`
	Method      string `json:"method,omitempty"`
	ContextID   string `json:"context_id,omitempty"`
	URL         string `json:"url"`
	StatusCode  int    `json:"status_code"`
	ContentType string `json:"content_type"`
	Source      string `json:"source"`
}

type Issue struct {
	Count  int    `json:"count,omitempty"`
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
	ExecutionStatus    string              `json:"execution_status,omitempty"`
	CoverageStatus     string              `json:"coverage_status,omitempty"`
	EvidenceVersion    int                 `json:"evidence_version,omitempty"`
	CrawlCursor        string              `json:"crawl_origin_cursor,omitempty"`
	FrontierLimited    bool                `json:"frontier_limited,omitempty"`
	DiscoveryCacheHits int                 `json:"discovery_cache_hits,omitempty"`
	FrontierVersion    int                 `json:"frontier_version,omitempty"`
	ResumeOf           string              `json:"resume_of,omitempty"`
	RequestLimit       int                 `json:"request_limit,omitempty"`
	RequestLimitSet    bool                `json:"request_limit_set,omitempty"`
	Frontier           []PendingRequest    `json:"frontier,omitempty"`
	Visited            []string            `json:"visited_get_urls,omitempty"`
	Workflow           []WorkflowRecord    `json:"workflow_steps,omitempty"`
	Evidence           []EvidenceRecord    `json:"evidence_records,omitempty"`
	WordlistRuns       []WordlistRun       `json:"wordlist_runs,omitempty"`
	ToolStages         []ToolStageArtifact `json:"tool_stages,omitempty"`
	ToolRuns           []ToolRun           `json:"tool_runs,omitempty"`
	Correlations       []Correlation       `json:"correlations,omitempty"`
	OAST               *OASTSummary        `json:"oast,omitempty"`
	ID                 string              `json:"id"`
	Status             string              `json:"status"`
	Started            time.Time           `json:"started"`
	Duration           time.Duration       `json:"duration_ns"`
	Requests           int                 `json:"requests"`
	ToolRequestLimit   int                 `json:"tool_request_limit,omitempty"`
	ToolRequestLimits  map[string]int      `json:"tool_request_limits,omitempty"`
	Retries            int                 `json:"retries"`
	// RequestsByStage splits the request budget into crawl, tool-gateway and
	// built-in verification traffic. Verification traffic is reserved, so a zero
	// verify count means the deterministic checks were never exercised.
	AssetAttemptTelemetry   bool                      `json:"asset_attempt_telemetry,omitempty"`
	AssetAttempts           map[string]map[string]int `json:"asset_attempts,omitempty"`
	AssetCoverage           []AssetCoverage           `json:"asset_coverage,omitempty"`
	RequestsByTool          map[string]int            `json:"requests_by_tool,omitempty"`
	RequestsByStage         map[string]int            `json:"requests_by_stage,omitempty"`
	Endpoints               []Endpoint                `json:"endpoints"`
	Surfaces                []Surface                 `json:"surfaces,omitempty"`
	Findings                []Finding                 `json:"findings"`
	Issues                  []Issue                   `json:"issues"`
	Toolchain               map[string]string         `json:"toolchain"`
	TLSCustomCA             bool                      `json:"tls_custom_ca,omitempty"`
	TLSVerificationDisabled bool                      `json:"tls_verification_disabled,omitempty"`
	RequestHeaders          []string                  `json:"request_headers,omitempty"` // Names only.
	HeaderOrigins           []string                  `json:"header_origins,omitempty"`
}

// ToolRun ties one execution to its binary/template provenance and request use.
// It contains no command arguments, payloads, credentials, or raw tool output.
type ToolRun struct {
	Name           string        `json:"name"`
	Status         string        `json:"status"`
	Version        string        `json:"version,omitempty"`
	BinarySHA256   string        `json:"binary_sha256,omitempty"`
	TemplateSHA256 string        `json:"template_sha256,omitempty"`
	Requests       int           `json:"requests"`
	Allowance      int           `json:"allowance,omitempty"`
	Findings       int           `json:"findings"`
	Duration       time.Duration `json:"duration_ns"`
}

// ToolStageArtifact records integrity metadata for one optional external-tool
// stage. Reuse is permitted only when the stage fingerprint and output digest
// both validate against the current scan.
type ToolStageArtifact struct {
	SchemaVersion      int    `json:"schema_version"`
	Name               string `json:"name"`
	Status             string `json:"status"`
	Fingerprint        string `json:"fingerprint,omitempty"`
	OutputSHA256       string `json:"output_sha256,omitempty"`
	InputCount         int    `json:"input_count,omitempty"`
	Reusable           bool   `json:"reusable"`
	Reason             string `json:"reason,omitempty"`
	ReusedFrom         string `json:"reused_from,omitempty"`
	HistoricalRequests int    `json:"historical_requests,omitempty"`
}

// WordlistRun records bounded use of a pinned candidate list, including entries
// filtered out before any HTTP request is made.
type WordlistRun struct {
	ID            string `json:"id"`
	Mode          string `json:"mode,omitempty"`
	SHA256        string `json:"sha256"`
	InputEntries  int    `json:"input_entries"`
	Deduplicated  int    `json:"deduplicated"`
	Filtered      int    `json:"filtered"`
	Selected      int    `json:"selected"`
	Limited       int    `json:"limited"`
	Tried         int    `json:"tried"`
	Untried       int    `json:"untried"`
	Matches       int    `json:"matches"`
	BudgetLimited bool   `json:"budget_limited,omitempty"`
	StopReason    string `json:"stop_reason,omitempty"`
}

type PendingRequest struct {
	URL           string `json:"url"`
	Source        string `json:"source"`
	Depth         int    `json:"depth"`
	ResumeAllowed bool   `json:"resume_allowed"`
}

type WorkflowRecord struct {
	ContextID string `json:"context_id"`
	Workflow  int    `json:"workflow_index"`
	Step      int    `json:"step_index"`
	Method    string `json:"method,omitempty"`
	Status    int    `json:"status,omitempty"`
	Outcome   string `json:"outcome"`
}

// Evidence records refer to the individual finding; grouping never promotes a
// verdict or asserts that tools made independent observations.
type EvidenceRecord struct {
	ID            string    `json:"id"`
	FindingID     string    `json:"finding_id"`
	Tool          string    `json:"tool"`
	ContextID     string    `json:"context_id"`
	Method        string    `json:"method"`
	ScanStartedAt time.Time `json:"scan_started_at"`
}
type Correlation struct {
	ID          string   `json:"id"`
	Family      string   `json:"family"`
	ContextID   string   `json:"context_id"`
	EvidenceIDs []string `json:"evidence_ids"`
	Note        string   `json:"note"`
}

// OASTSummary records out-of-band callback accounting for one scan. A matched
// callback is a lead: reception proves an out-of-band request arrived and never
// establishes data access, protocol support or exploitability.
type OASTSummary struct {
	Callback      string `json:"callback,omitempty"`
	Tokens        int    `json:"tokens"`
	CollectedHits int    `json:"collected_hits"`
	Matched       int    `json:"matched_tokens"`
	ExpiredTokens int    `json:"expired_tokens,omitempty"`
	UnknownHits   int    `json:"unknown_hits,omitempty"`
	ExpiredHits   int    `json:"expired_hits,omitempty"`
	DuplicateHits int    `json:"duplicate_hits,omitempty"`
	OutsideWindow int    `json:"outside_window_hits,omitempty"`
	Truncated     bool   `json:"truncated,omitempty"`
	Status        string `json:"status"`
	Reason        string `json:"reason,omitempty"`
	Note          string `json:"note,omitempty"`
}
