package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"anubis/internal/model"
	"anubis/internal/redact"
	"anubis/internal/wordlists"
	xhtml "golang.org/x/net/html"
)

const jsonProbeFieldLimit = 16
const jsonProbeDepthLimit = 8

func responseMediaType(value string) string {
	mediaType, _, err := mime.ParseMediaType(value)
	if err != nil {
		return ""
	}
	return strings.ToLower(mediaType)
}

func sensitiveJSONField(key, tokenName string) bool {
	return sensitiveInput(key) || tokenName != "" && key == tokenName
}

// replaceJSONField treats key as an RFC 6901 JSON Pointer and replaces only a
// scalar leaf. The caller builds pointers from the explicitly supplied body.
func replaceJSONField(body, key, value string) (string, bool) {
	segments, ok := parseJSONPointer(key)
	if !ok || len(segments) == 0 {
		return "", false
	}
	var doc any
	decoder := json.NewDecoder(strings.NewReader(body))
	decoder.UseNumber()
	if decoder.Decode(&doc) != nil {
		return "", false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return "", false
	}
	updated, ok := replaceJSONPointer(doc, segments, value)
	if !ok {
		return "", false
	}
	out, err := json.Marshal(updated)
	return string(out), err == nil
}

func parseJSONPointer(pointer string) ([]string, bool) {
	if !strings.HasPrefix(pointer, "/") {
		return nil, false
	}
	raw := strings.Split(pointer[1:], "/")
	segments := make([]string, len(raw))
	for i, segment := range raw {
		var decoded strings.Builder
		for j := 0; j < len(segment); j++ {
			if segment[j] != '~' {
				decoded.WriteByte(segment[j])
				continue
			}
			if j+1 >= len(segment) {
				return nil, false
			}
			j++
			switch segment[j] {
			case '0':
				decoded.WriteByte('~')
			case '1':
				decoded.WriteByte('/')
			default:
				return nil, false
			}
		}
		segments[i] = decoded.String()
	}
	return segments, true
}

func replaceJSONPointer(current any, segments []string, value string) (any, bool) {
	if len(segments) == 0 {
		return nil, false
	}
	segment := segments[0]
	if len(segments) == 1 {
		switch node := current.(type) {
		case map[string]any:
			old, ok := node[segment]
			if !ok || !jsonScalar(old) {
				return nil, false
			}
			node[segment] = value
			return node, true
		case []any:
			index, err := strconv.Atoi(segment)
			if err != nil || index < 0 || index >= len(node) || strconv.Itoa(index) != segment || !jsonScalar(node[index]) {
				return nil, false
			}
			node[index] = value
			return node, true
		default:
			return nil, false
		}
	}
	switch node := current.(type) {
	case map[string]any:
		child, ok := node[segment]
		if !ok {
			return nil, false
		}
		updated, ok := replaceJSONPointer(child, segments[1:], value)
		if !ok {
			return nil, false
		}
		node[segment] = updated
		return node, true
	case []any:
		index, err := strconv.Atoi(segment)
		if err != nil || index < 0 || index >= len(node) || strconv.Itoa(index) != segment {
			return nil, false
		}
		updated, ok := replaceJSONPointer(node[index], segments[1:], value)
		if !ok {
			return nil, false
		}
		node[index] = updated
		return node, true
	default:
		return nil, false
	}
}

func jsonScalar(value any) bool {
	switch value.(type) {
	case string, json.Number, bool:
		return true
	default:
		return false
	}
}

// jsonScalarValues enumerates scalar leaves in stable JSON Pointer order. It
// reports valid=false for malformed JSON and limited=true when more leaves or
// nesting exist than this explicit-request probe supports.
func jsonScalarValues(body string) (url.Values, bool, bool) {
	var root any
	decoder := json.NewDecoder(strings.NewReader(body))
	decoder.UseNumber()
	if decoder.Decode(&root) != nil {
		return nil, false, false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, false, false
	}
	values := url.Values{}
	limited := false
	var walk func(any, string, int)
	walk = func(value any, pointer string, depth int) {
		if depth > jsonProbeDepthLimit {
			limited = true
			return
		}
		add := func(segment string, child any) {
			if len(values) >= jsonProbeFieldLimit {
				limited = true
				return
			}
			childPointer := pointer + "/" + strings.ReplaceAll(strings.ReplaceAll(segment, "~", "~0"), "/", "~1")
			if strings.Count(childPointer, "/") > jsonProbeDepthLimit {
				limited = true
				return
			}
			if jsonScalar(child) {
				var text string
				switch v := child.(type) {
				case string:
					text = v
				case json.Number:
					text = v.String()
				case bool:
					text = fmt.Sprint(v)
				}
				values[childPointer] = []string{text}
				return
			}
			if child != nil {
				walk(child, childPointer, depth+1)
			}
		}
		switch node := value.(type) {
		case map[string]any:
			keys := make([]string, 0, len(node))
			for key := range node {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				add(key, node[key])
			}
		case []any:
			for i, child := range node {
				add(strconv.Itoa(i), child)
			}
		}
	}
	walk(root, "", 0)
	return values, true, limited
}

// jsonRequestSecrets collects values from semantically sensitive JSON fields
// independently of the smaller probe cap. Explicit request bodies may contain
// credentials or CSRF tokens that must be scrubbed from generated evidence.
func jsonRequestSecrets(body, tokenField string) []string {
	var root any
	decoder := json.NewDecoder(strings.NewReader(body))
	decoder.UseNumber()
	if decoder.Decode(&root) != nil {
		return nil
	}
	tokenName := tokenField
	if segments, ok := parseJSONPointer(tokenField); ok && len(segments) > 0 {
		tokenName = segments[len(segments)-1]
	}
	header := make(http.Header)
	stack := []any{root}
	for len(stack) > 0 {
		value := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch node := value.(type) {
		case map[string]any:
			for key, child := range node {
				if sensitiveJSONField(key, tokenName) {
					var secret string
					switch v := child.(type) {
					case string:
						secret = v
					case json.Number:
						secret = v.String()
					}
					if secret != "" {
						header.Add("X-Body", secret)
					}
				}
				switch child.(type) {
				case map[string]any, []any:
					stack = append(stack, child)
				}
			}
		case []any:
			for _, child := range node {
				switch child.(type) {
				case map[string]any, []any:
					stack = append(stack, child)
				}
			}
		}
	}
	return headerSecrets(header)
}

// scrubRequestBody redacts sensitive JSON fields structurally so even short
// tokens are hidden without globally replacing common one-character values.
func (e *Engine) scrubRequestBody(body, contentType, tokenField string) string {
	if !strings.HasPrefix(strings.ToLower(contentType), "application/json") {
		return e.Scrub(body)
	}
	var root any
	decoder := json.NewDecoder(strings.NewReader(body))
	decoder.UseNumber()
	if decoder.Decode(&root) != nil {
		return e.Scrub(body)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return e.Scrub(body)
	}
	tokenName := tokenField
	if segments, ok := parseJSONPointer(tokenField); ok && len(segments) > 0 {
		tokenName = segments[len(segments)-1]
	}
	root = redactJSONSecrets(root, tokenName)
	encoded, err := json.Marshal(root)
	if err != nil {
		return e.Scrub(body)
	}
	return e.Scrub(string(encoded))
}

func redactJSONSecrets(value any, tokenName string) any {
	switch node := value.(type) {
	case map[string]any:
		redacted := make(map[string]any, len(node))
		for key, child := range node {
			if sensitiveJSONField(key, tokenName) {
				redacted[key] = "[REDACTED]"
			} else {
				redacted[key] = redactJSONSecrets(child, tokenName)
			}
		}
		return redacted
	case []any:
		redacted := make([]any, len(node))
		for i, child := range node {
			redacted[i] = redactJSONSecrets(child, tokenName)
		}
		return redacted
	default:
		return value
	}
}

func jsonContainsString(body []byte, want string) bool {
	var value any
	if json.Unmarshal(body, &value) != nil {
		return false
	}
	var visit func(any) bool
	visit = func(v any) bool {
		switch x := v.(type) {
		case string:
			return x == want
		case []any:
			for _, item := range x {
				if visit(item) {
					return true
				}
			}
		case map[string]any:
			for _, item := range x {
				if visit(item) {
					return true
				}
			}
		}
		return false
	}
	return visit(value)
}

// RequestSpec is a runtime request. Private request files are operator-owned.
type WordlistCandidateSource interface {
	Candidates(id, contains string, limit int) (selected []string, input, deduplicated, filtered, limited int, digest string, err error)
	ContentPaths(id, contains string, limit int) (selected []string, input, deduplicated, filtered, limited int, digest string, err error)
	ParameterNames(id, contains string, limit int) (selected []string, input, deduplicated, filtered, limited int, digest string, err error)
	ParameterNamesExact(id, name string, limit int) (selected []string, input, deduplicated, filtered, limited int, digest string, err error)
	ParameterValues(id, contains, exact string, limit int) (selected []string, input, deduplicated, filtered, limited int, digest string, err error)
	XSSPayloads(id string, limit int) (selected []string, input, deduplicated, filtered, limited int, digest string, err error)
}

type RequestSpec struct {
	TokenSourceURL      string                  `json:"token_source_url,omitempty"`
	TokenField          string                  `json:"token_field,omitempty"`
	URL                 string                  `json:"url"`
	Method              string                  `json:"method"`
	Headers             http.Header             `json:"headers,omitempty"`
	Body                string                  `json:"body,omitempty"`
	PathTraversal       *PathTraversalSpec      `json:"path_traversal,omitempty"`
	ContentDiscovery    *ContentDiscoverySpec   `json:"content_discovery,omitempty"`
	ParameterDiscovery  *ParameterDiscoverySpec `json:"parameter_discovery,omitempty"`
	ParameterFuzzing    *ParameterFuzzingSpec   `json:"parameter_fuzzing,omitempty"`
	XSSPayloadFuzzing   *XSSPayloadFuzzingSpec  `json:"xss_payload_fuzzing,omitempty"`
	OASTProbe           *OASTProbeSpec          `json:"oast_probe,omitempty"`
	EnumerationProbe    *EnumerationProbeSpec   `json:"enumeration_probe,omitempty"`
	ObjectAccessProbe   *ObjectAccessProbeSpec  `json:"object_access_probe,omitempty"`
	verifyOnlyParameter string
}

// EnumerationProbeSpec compares two explicitly chosen login identities while
// keeping every other JSON field (including the invalid password) identical.
type EnumerationProbeSpec struct {
	IdentityField string `json:"identity_field"`
	AbsentValue   string `json:"absent_value"`
	FailureKey    string `json:"failure_key"`
	FailureValue  string `json:"failure_value"`
	MessageKey    string `json:"message_key"`
}

// ObjectAccessProbeSpec compares a known private object through two explicit
// bearer sessions. The marker is runtime-only and must never enter evidence.
type ObjectAccessProbeSpec struct {
	AlternateHeaders http.Header `json:"alternate_headers"`
	Marker           string      `json:"marker"`
	SessionCheckURL  string      `json:"session_check_url"`
	IdentityPath     string      `json:"identity_path"`
	OwnerIdentity    string      `json:"owner_identity"`
	OtherIdentity    string      `json:"other_identity"`
}

// PathTraversalSpec is an explicit operator-provided canary check. It never
// invents file paths; the expected marker must be unique to a lab/authorized file.
type PathTraversalSpec struct {
	Parameter         string `json:"parameter"`
	Payload           string `json:"payload,omitempty"`
	Wordlist          string `json:"wordlist,omitempty"`
	CandidateContains string `json:"candidate_contains,omitempty"`
	MaxCandidates     int    `json:"max_candidates,omitempty"`
	Marker            string `json:"marker"`
}

// ContentDiscoverySpec selects a small set of plain paths from a pinned list.
// It only performs GETs and treats responses as route observations.
type ContentDiscoverySpec struct {
	Wordlist          string `json:"wordlist"`
	CandidateContains string `json:"candidate_contains"`
	CandidateExact    string `json:"candidate_exact,omitempty"`
	MaxCandidates     int    `json:"max_candidates"`
	Automatic         bool   `json:"automatic,omitempty"`
}

// ParameterDiscoverySpec enables bounded, explicit GET parameter-name discovery.
type ParameterDiscoverySpec struct {
	Wordlist          string `json:"wordlist"`
	CandidateContains string `json:"candidate_contains"`
	CandidateExact    string `json:"candidate_exact,omitempty"`
	CandidateValue    string `json:"candidate_value,omitempty"`
	MaxCandidates     int    `json:"max_candidates"`
}

// ParameterFuzzingSpec selects bounded, single-character GET values for one
// explicitly named query parameter. Stable differences are leads only.
type ParameterFuzzingSpec struct {
	Parameter         string `json:"parameter"`
	Wordlist          string `json:"wordlist"`
	Verifier          string `json:"verifier,omitempty"`
	CandidateContains string `json:"candidate_contains,omitempty"`
	CandidateExact    string `json:"candidate_exact,omitempty"`
	MaxCandidates     int    `json:"max_candidates"`
}

// XSSPayloadFuzzing submits one reviewed, alert-only corpus candidate to one
// explicit scalar GET parameter. Stable raw reflection only queues Dalfox.
type XSSPayloadFuzzingSpec struct {
	Parameter     string `json:"parameter"`
	Wordlist      string `json:"wordlist"`
	Verifier      string `json:"verifier"`
	MaxCandidates int    `json:"max_candidates"`
}

var contentDiscoveryTimestamp = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})\b`)
var contentDiscoveryVerboseTimestamp = regexp.MustCompile(`\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{2} \d{2}:\d{2}:\d{2} (?:UTC|GMT) \d{4}\b`)
var parameterFuzzNamePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.\[\]-]{0,127}$`)
var sessionIdentityPathPattern = regexp.MustCompile(`^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+){0,4}$`)
var tokenInputValuePattern = regexp.MustCompile(`(?i)(\svalue\s*=\s*)("[^"]*"|'[^']*'|[^\s>]+)`)

func validateRequest(s RequestSpec) error {
	if s.TokenSourceURL != "" {
		source, err := url.Parse(s.TokenSourceURL)
		if err != nil || origin(s.TokenSourceURL) != origin(s.URL) || !safeRoute(source) || s.TokenField == "" {
			return fmt.Errorf("token source must be same-origin scoped safe URL with an explicit field")
		}
	}
	if s.Method != "GET" && s.Method != "POST" {
		return fmt.Errorf("request method must be GET or POST")
	}
	if len(s.Body) > 1<<20 {
		return fmt.Errorf("request body exceeds 1 MiB")
	}
	u, err := url.Parse(s.URL)
	if err != nil || !safeRoute(u) {
		return fmt.Errorf("request route is blocked")
	}
	lines := []string{}
	for k, vs := range s.Headers {
		for _, v := range vs {
			lines = append(lines, k+":"+v)
		}
	}
	if _, err := ParseHeaders(lines); err != nil {
		return err
	}
	if s.Method == "GET" && s.Body != "" {
		return fmt.Errorf("GET body unsupported")
	}
	if s.ContentDiscovery != nil {
		p := s.ContentDiscovery
		filterCount := 0
		for _, filter := range []string{p.CandidateContains, p.CandidateExact} {
			if filter != "" {
				filterCount++
				if len(filter) > 1024 || strings.ContainsAny(filter, "\r\n\x00") {
					return fmt.Errorf("content discovery filter is invalid")
				}
			}
		}
		if s.Method != "GET" || s.PathTraversal != nil || s.ParameterDiscovery != nil || s.ParameterFuzzing != nil || s.XSSPayloadFuzzing != nil || s.Body != "" || u.RawQuery != "" || u.Fragment != "" || !strings.HasSuffix(u.Path, "/") || p.Wordlist == "" || filterCount > 1 || filterCount == 0 && !p.Automatic || p.MaxCandidates < 1 || p.MaxCandidates > 25 {
			return fmt.Errorf("content discovery requires a queryless GET directory URL, pinned wordlist, exact/substring filter (unless automatic), and max_candidates 1..25")
		}
	}
	if s.ParameterDiscovery != nil {
		p := s.ParameterDiscovery
		filterCount := 0
		for _, filter := range []string{p.CandidateContains, p.CandidateExact} {
			if filter != "" {
				filterCount++
				if len(filter) > 1024 || strings.ContainsAny(filter, "\r\n\x00") {
					return fmt.Errorf("parameter discovery filter is invalid")
				}
			}
		}
		if p.CandidateValue != "" {
			if len(p.CandidateValue) > 256 {
				return fmt.Errorf("parameter discovery candidate_value must be 1..64 plain characters")
			}
			for _, r := range p.CandidateValue {
				if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("._-", r)) {
					return fmt.Errorf("parameter discovery candidate_value must be 1..64 plain characters")
				}
			}
		}
		if s.Method != "GET" || s.PathTraversal != nil || s.ContentDiscovery != nil || s.ParameterFuzzing != nil || s.XSSPayloadFuzzing != nil || s.Body != "" || u.Fragment != "" || p.Wordlist != "web-parameter-names" || filterCount != 1 || p.MaxCandidates < 1 || p.MaxCandidates > 25 {
			return fmt.Errorf("parameter discovery requires an explicit GET URL, pinned web-parameter-names list, exactly one substring or exact-name filter and max_candidates 1..25")
		}
		if _, err := url.ParseQuery(u.RawQuery); err != nil {
			return fmt.Errorf("parameter discovery URL has invalid control query: %w", err)
		}
	}
	if s.ParameterFuzzing != nil {
		p := s.ParameterFuzzing
		filters := 0
		for _, filter := range []string{p.CandidateContains, p.CandidateExact} {
			if filter != "" {
				filters++
				if len(filter) != 1 || filter[0] < 0x21 || filter[0] > 0x7e {
					return fmt.Errorf("parameter fuzzing selector must be one printable ASCII character")
				}
			}
		}
		if s.Method != http.MethodGet || s.Body != "" || s.PathTraversal != nil || s.ContentDiscovery != nil || s.ParameterDiscovery != nil || s.XSSPayloadFuzzing != nil || !parameterFuzzNamePattern.MatchString(p.Parameter) || sensitiveInput(p.Parameter) || p.Wordlist != "parameter-special-chars" || p.Verifier != "" && p.Verifier != "dalfox" && p.Verifier != "builtin-sqli" && p.Verifier != "none" || filters > 1 || p.MaxCandidates < 1 || p.MaxCandidates > 25 {
			return fmt.Errorf("parameter fuzzing requires an explicit GET query parameter, pinned parameter-special-chars list and max_candidates 1..25")
		}
		values, parseErr := url.ParseQuery(u.RawQuery)
		if parseErr != nil || len(values[p.Parameter]) != 1 {
			return fmt.Errorf("parameter fuzzing requires exactly one scalar value for the selected query parameter")
		}
	}
	if p := s.XSSPayloadFuzzing; p != nil {
		values, parseErr := url.ParseQuery(u.RawQuery)
		if s.Method != http.MethodGet || s.Body != "" || s.PathTraversal != nil || s.ContentDiscovery != nil || s.ParameterDiscovery != nil || s.ParameterFuzzing != nil || !parameterFuzzNamePattern.MatchString(p.Parameter) || sensitiveInput(p.Parameter) || p.Wordlist != "xss-polyglot-ultimate" || p.Verifier != "dalfox" || p.MaxCandidates != 1 || parseErr != nil || len(values[p.Parameter]) != 1 {
			return fmt.Errorf("XSS payload fuzzing requires one explicit scalar GET parameter, reviewed xss-polyglot-ultimate list, Dalfox verifier and max_candidates 1")
		}
	}
	if err := validateOASTProbe(s); err != nil {
		return err
	}
	if p := s.PathTraversal; p != nil {
		if s.ContentDiscovery != nil || s.ParameterDiscovery != nil || s.ParameterFuzzing != nil || s.XSSPayloadFuzzing != nil {
			return fmt.Errorf("request may enable only one wordlist-driven check at a time")
		}
		if p.Parameter == "" || sensitiveInput(p.Parameter) || len(p.Marker) < 8 || len(p.Marker) > 1024 || strings.ContainsAny(p.Marker, "\r\n") {
			return fmt.Errorf("path traversal check requires a parameter and unique 8-256 byte marker")
		}
		if p.Wordlist == "" {
			if p.Payload == "" || len(p.Payload) > 65536 || p.CandidateContains != "" || p.MaxCandidates != 0 {
				return fmt.Errorf("explicit path traversal payload must be bounded and cannot include wordlist options")
			}
		} else if p.Payload != "" || p.CandidateContains == "" || len(p.CandidateContains) > 1024 || p.MaxCandidates < 1 || p.MaxCandidates > 1000 || strings.ContainsAny(p.CandidateContains, "\r\n\x00") {
			return fmt.Errorf("wordlist path traversal requires candidate_contains and max_candidates 1..25, without a manual payload")
		}
	}
	if p := s.EnumerationProbe; p != nil {
		parts := strings.FieldsFunc(strings.ToLower(u.Path), func(r rune) bool { return r == '/' || r == '-' || r == '_' })
		loginRoute := false
		if len(parts) > 0 {
			switch parts[len(parts)-1] {
			case "login", "signin", "authenticate":
				loginRoute = true
			}
		}
		segments, validPointer := parseJSONPointer(p.IdentityField)
		if s.Method != http.MethodPost || !loginRoute || !strings.HasPrefix(strings.ToLower(s.Headers.Get("Content-Type")), "application/json") ||
			s.TokenSourceURL != "" || s.PathTraversal != nil || s.ContentDiscovery != nil || s.ParameterDiscovery != nil ||
			s.ParameterFuzzing != nil || s.XSSPayloadFuzzing != nil || s.OASTProbe != nil ||
			!validPointer || len(segments) != 1 || sensitiveInput(segments[0]) || len(p.AbsentValue) < 8 || len(p.AbsentValue) > 256 ||
			!parameterFuzzNamePattern.MatchString(p.FailureKey) || !parameterFuzzNamePattern.MatchString(p.MessageKey) ||
			p.FailureKey == p.MessageKey || p.FailureValue == "" || len(p.FailureValue) > 256 {
			return fmt.Errorf("enumeration probe requires an explicit JSON POST login route, top-level identity field, distinct failure/message keys, and bounded absent identity")
		}
		var body map[string]any
		if json.Unmarshal([]byte(s.Body), &body) != nil {
			return fmt.Errorf("enumeration probe requires a JSON object body")
		}
		original, ok := body[segments[0]].(string)
		if !ok || original == "" || original == p.AbsentValue || len(original) > 512 {
			return fmt.Errorf("enumeration probe identity must be a distinct nonempty string")
		}
		if _, ok := replaceJSONField(s.Body, p.IdentityField, p.AbsentValue); !ok {
			return fmt.Errorf("enumeration probe identity cannot be replaced")
		}
	}
	if p := s.ObjectAccessProbe; p != nil {
		checkURL, checkErr := url.Parse(p.SessionCheckURL)
		if s.Method != http.MethodGet || s.Body != "" || s.EnumerationProbe != nil || s.OASTProbe != nil ||
			s.PathTraversal != nil || s.ContentDiscovery != nil || s.ParameterDiscovery != nil ||
			s.ParameterFuzzing != nil || s.XSSPayloadFuzzing != nil || s.TokenSourceURL != "" ||
			len(p.Marker) < 12 || len(p.Marker) > 512 || strings.ContainsAny(p.Marker, "\r\n\x00") ||
			checkErr != nil || origin(p.SessionCheckURL) != origin(s.URL) || !safeRoute(checkURL) ||
			!sessionIdentityPathPattern.MatchString(p.IdentityPath) || p.OwnerIdentity == "" ||
			p.OtherIdentity == "" || p.OwnerIdentity == p.OtherIdentity ||
			len(p.OwnerIdentity) > 512 || len(p.OtherIdentity) > 512 {
			return fmt.Errorf("object access probe requires a bounded, explicit GET and private marker")
		}
		lines := []string{}
		for k, vs := range p.AlternateHeaders {
			for _, v := range vs {
				lines = append(lines, k+":"+v)
			}
		}
		alternate, err := ParseHeaders(lines)
		if err != nil {
			return fmt.Errorf("object access alternate headers: %w", err)
		}
		ownerAuth, alternateAuth := s.Headers.Get("Authorization"), alternate.Get("Authorization")
		if ownerAuth == "" || alternateAuth == "" || ownerAuth == alternateAuth ||
			s.Headers.Get("Cookie") != "" || alternate.Get("Cookie") != "" ||
			!strings.HasPrefix(ownerAuth, "Bearer ") || !strings.HasPrefix(alternateAuth, "Bearer ") ||
			len(s.Headers.Values("Authorization")) != 1 || len(alternate.Values("Authorization")) != 1 ||
			!sameHeadersExceptAuthorization(s.Headers, alternate) {
			return fmt.Errorf("object access probe requires two distinct bearer sessions with otherwise identical headers")
		}
	}
	return nil
}

func sameHeadersExceptAuthorization(a, b http.Header) bool {
	if len(a) != len(b) {
		return false
	}
	for name, values := range a {
		if strings.EqualFold(name, "Authorization") {
			continue
		}
		other := b.Values(name)
		if len(values) != len(other) {
			return false
		}
		for i, value := range values {
			if value != other[i] {
				return false
			}
		}
	}
	return true
}

func setRequestValue(spec RequestSpec, key, value string) (RequestSpec, bool) {
	if spec.Method == "GET" {
		u, err := url.Parse(spec.URL)
		if err != nil {
			return spec, false
		}
		q := u.Query()
		if !q.Has(key) {
			return spec, false
		}
		q.Set(key, value)
		u.RawQuery = q.Encode()
		spec.URL = u.String()
		return spec, true
	}
	ct := strings.ToLower(spec.Headers.Get("Content-Type"))
	if strings.HasPrefix(ct, "application/json") {
		body, ok := replaceJSONField(spec.Body, key, value)
		spec.Body = body
		return spec, ok
	}
	if strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		q, err := url.ParseQuery(spec.Body)
		if err != nil || !q.Has(key) {
			return spec, false
		}
		q.Set(key, value)
		spec.Body = q.Encode()
		return spec, true
	}
	return spec, false
}

type wordlistTraversalJob struct {
	contextID  string
	spec       RequestSpec
	baseline   response
	candidates []string
	index      int
	coverage   int
}

func (e *Engine) verifyPathTraversal(ctx context.Context, contextID string, spec RequestSpec, baseline response) {
	p := spec.PathTraversal
	if p == nil {
		return
	}
	if p.Wordlist != "" {
		e.queueWordlistTraversal(contextID, spec, baseline)
		return
	}
	e.verifyPathTraversalCandidate(ctx, contextID, spec, baseline, p.Payload, -1)
}

func (e *Engine) discoverContentPaths(ctx context.Context, contextID string, spec RequestSpec) {
	p := spec.ContentDiscovery
	if p == nil {
		return
	}
	var source WordlistCandidateSource = e.options.WordlistSource
	if source == nil {
		source = wordlists.Manager{Dir: e.options.WordlistsDir}
	}
	var selected []string
	var input, deduplicated, filtered, limited int
	var digest string
	var err error
	if p.CandidateExact != "" {
		if exactSource, ok := source.(interface {
			ContentPathsExact(string, string, int) ([]string, int, int, int, int, string, error)
		}); ok {
			selected, input, deduplicated, filtered, limited, digest, err = exactSource.ContentPathsExact(p.Wordlist, p.CandidateExact, p.MaxCandidates)
		} else {
			err = fmt.Errorf("wordlist source does not support exact path selection")
		}
	} else {
		selected, input, deduplicated, filtered, limited, digest, err = source.ContentPaths(p.Wordlist, p.CandidateContains, p.MaxCandidates)
	}
	safe := make([]string, 0, len(selected))
	seen := map[string]bool{}
	for _, candidate := range selected {
		normalized, ok := wordlists.NormalizeContentPath(candidate)
		matches := strings.Contains(normalized, p.CandidateContains)
		if p.CandidateExact != "" {
			matches = normalized == p.CandidateExact
		}
		if !ok || !matches {
			filtered++
			continue
		}
		if seen[normalized] {
			deduplicated++
			continue
		}
		seen[normalized] = true
		safe = append(safe, normalized)
	}
	selected = safe
	run := model.WordlistRun{ID: p.Wordlist, Mode: "content-discovery", SHA256: digest, InputEntries: input, Deduplicated: deduplicated, Filtered: filtered, Selected: len(selected), Limited: limited}
	index := len(e.result.WordlistRuns)
	e.result.WordlistRuns = append(e.result.WordlistRuns, run)
	if err != nil {
		e.result.WordlistRuns[index].StopReason = "wordlist-unavailable-or-invalid"
		e.issue("coverage", spec.URL, "pinned content discovery wordlist unavailable or invalid")
		return
	}
	if len(selected) == 0 {
		e.result.WordlistRuns[index].StopReason = "candidate-filter-empty"
		e.issue("coverage", spec.URL, "pinned content discovery wordlist has no safe candidates matching the explicit filter")
		return
	}
	if limited > 0 {
		e.result.WordlistRuns[index].StopReason = "candidate-limit-reached"
	} else {
		e.result.WordlistRuns[index].StopReason = "candidate-list-exhausted"
	}
	base, _ := url.Parse(spec.URL) // validateRequest already parsed this URL.
	controlURLs := []string{
		contentPathURL(base, ".anubis-missing-"+e.ID()+"-a"),
		contentPathURL(base, ".anubis-missing-"+e.ID()+"-b"),
	}
	controlSignatures := make([]string, 0, len(controlURLs))
	controlResponses := make([]response, 0, len(controlURLs))
	for _, raw := range controlURLs {
		control, requestErr := e.http.request(ctx, RequestSpec{URL: raw, Method: http.MethodGet, Headers: spec.Headers}, stageCrawl)
		if requestErr != nil {
			e.fetchIssue("content-discovery", spec.URL, requestErr)
			e.stopContentDiscovery(index, len(selected), requestErr)
			return
		}
		if control.Truncated {
			e.result.WordlistRuns[index].StopReason = "not-found-control-truncated"
			e.result.WordlistRuns[index].Untried = len(selected)
			e.issue("coverage", spec.URL, "content discovery stopped because the not-found control response was truncated")
			return
		}
		controlSignatures = append(controlSignatures, contentResponseSignature(control, raw))
		controlResponses = append(controlResponses, control)
	}
	if controlSignatures[0] != controlSignatures[1] {
		e.result.WordlistRuns[index].StopReason = "unstable-not-found-control"
		e.result.WordlistRuns[index].Untried = len(selected)
		firstHash := sha256.Sum256([]byte(controlSignatures[0]))
		secondHash := sha256.Sum256([]byte(controlSignatures[1]))
		e.issue("coverage", spec.URL, fmt.Sprintf("content discovery stopped because not-found controls were unstable (possible soft-404 or dynamic response; status=%d/%d content_type=%q/%q signature_sha256=%x/%x)", controlResponses[0].Status, controlResponses[1].Status, controlResponses[0].Header.Get("Content-Type"), controlResponses[1].Header.Get("Content-Type"), firstHash[:6], secondHash[:6]))
		return
	}
	for _, candidate := range selected {
		if ctx.Err() != nil {
			e.stopContentDiscovery(index, len(selected), ctx.Err())
			return
		}
		raw := contentPathURL(base, candidate)
		response, requestErr := e.http.request(ctx, RequestSpec{URL: raw, Method: http.MethodGet, Headers: spec.Headers}, stageCrawl)
		if errors.Is(requestErr, errReservedBudget) || errors.Is(requestErr, errBudgetExhausted) || errors.Is(requestErr, context.Canceled) || errors.Is(requestErr, context.DeadlineExceeded) {
			e.fetchIssue("content-discovery", raw, requestErr)
			e.stopContentDiscovery(index, len(selected), requestErr)
			return
		}
		e.result.WordlistRuns[index].Tried++
		if requestErr != nil {
			e.fetchIssue("content-discovery", raw, requestErr)
			e.stopContentDiscovery(index, len(selected), requestErr)
			return
		}
		if response.Truncated {
			e.result.WordlistRuns[index].StopReason = "candidate-response-truncated"
			e.result.WordlistRuns[index].Untried = len(selected) - e.result.WordlistRuns[index].Tried
			e.issue("coverage", raw, "content discovery candidate response was truncated")
			return
		}
		if response.Status == http.StatusNotFound || contentResponseSignature(response, raw) == controlSignatures[0] {
			e.issue("coverage", spec.URL, fmt.Sprintf("content discovery candidate had no route difference (status=%d content_type=%q)", response.Status, response.Header.Get("Content-Type")))
			continue
		}
		e.result.WordlistRuns[index].Matches++
		e.result.Endpoints = append(e.result.Endpoints, model.Endpoint{Method: http.MethodGet, ContextID: contextID, URL: redact.URL(raw), StatusCode: response.Status, ContentType: response.Header.Get("Content-Type"), Source: "wordlist:" + p.Wordlist})
	}
	finalRun := &e.result.WordlistRuns[index]
	finalRun.Untried = len(selected) - finalRun.Tried
	if finalRun.Matches > 0 {
		finalRun.StopReason = "candidate-paths-differ-from-not-found-control"
		e.issue("discovery", spec.URL, fmt.Sprintf("%d candidate paths differ from the not-found control; inspect status and content manually", finalRun.Matches))
	} else if finalRun.Limited > 0 {
		finalRun.StopReason = "candidate-limit-reached-no-path-difference"
	} else {
		finalRun.StopReason = "candidate-list-exhausted-no-path-difference"
	}
}

func (e *Engine) discoverParameterNames(ctx context.Context, contextID string, spec RequestSpec, baseline response) {
	p := spec.ParameterDiscovery
	if p == nil {
		return
	}
	var source WordlistCandidateSource = e.options.WordlistSource
	if source == nil {
		source = wordlists.Manager{Dir: e.options.WordlistsDir}
	}
	filter := p.CandidateContains
	selector := source.ParameterNames
	if p.CandidateExact != "" {
		filter = p.CandidateExact
		selector = source.ParameterNamesExact
	}
	selected, input, deduplicated, filtered, limited, digest, err := selector(p.Wordlist, filter, p.MaxCandidates)
	safe := make([]string, 0, len(selected))
	seen := map[string]bool{}
	baseURL, _ := url.Parse(spec.URL) // validateRequest parsed this URL.
	baseQuery := baseURL.Query()
	controlCollisions := 0
	for _, name := range selected {
		normalized, ok := wordlists.NormalizeParameterName(name)
		matches := strings.Contains(normalized, p.CandidateContains)
		if p.CandidateExact != "" {
			matches = normalized == p.CandidateExact
		}
		if !ok || !matches {
			filtered++
			continue
		}
		if baseQuery.Has(normalized) {
			filtered++ // Do not replace an operator-supplied control value.
			controlCollisions++
			continue
		}
		if seen[normalized] {
			deduplicated++
			continue
		}
		seen[normalized] = true
		safe = append(safe, normalized)
	}
	selected = safe
	run := model.WordlistRun{ID: p.Wordlist, Mode: "parameter-discovery", SHA256: digest, InputEntries: input, Deduplicated: deduplicated, Filtered: filtered, Selected: len(selected), Limited: limited}
	index := len(e.result.WordlistRuns)
	e.result.WordlistRuns = append(e.result.WordlistRuns, run)
	if err != nil {
		e.result.WordlistRuns[index].StopReason = "wordlist-unavailable-or-invalid"
		e.issue("coverage", spec.URL, "pinned parameter-name wordlist unavailable or invalid")
		return
	}
	if len(selected) == 0 {
		e.result.WordlistRuns[index].StopReason = "candidate-filter-empty"
		if controlCollisions > 0 {
			e.result.WordlistRuns[index].StopReason = "candidate-names-collide-with-control-query"
			e.issue("coverage", spec.URL, "all selected parameter names are already present in the operator-supplied control query; no candidates sent")
		} else {
			e.issue("coverage", spec.URL, "pinned parameter-name wordlist has no safe candidates matched by the explicit filter")
		}
		return
	}
	if limited > 0 {
		e.result.WordlistRuns[index].StopReason = "candidate-limit-reached"
	} else {
		e.result.WordlistRuns[index].StopReason = "candidate-list-exhausted"
	}
	control, requestErr := e.http.request(ctx, spec, stageCrawl)
	if requestErr != nil {
		e.fetchIssue("parameter-discovery-control", spec.URL, requestErr)
		e.stopContentDiscovery(index, len(selected), requestErr)
		return
	}
	if baseline.Truncated || control.Truncated || parameterResponseSignature(baseline, spec.URL, "", "", spec.TokenField) != parameterResponseSignature(control, spec.URL, "", "", spec.TokenField) {
		e.result.WordlistRuns[index].StopReason = "unstable-baseline-control"
		e.result.WordlistRuns[index].Untried = len(selected)
		e.issue("coverage", spec.URL, "parameter discovery stopped because the baseline response was unstable or truncated")
		return
	}
	marker := p.CandidateValue
	normalizeMarker := true
	if marker == "" {
		marker = "anubis" + e.ID()
	} else {
		normalizeMarker = false
	}
	var verifiedSpecs []RequestSpec
	for _, name := range selected {
		if ctx.Err() != nil {
			e.stopContentDiscovery(index, len(selected), ctx.Err())
			return
		}
		u, _ := url.Parse(spec.URL)
		query := u.Query()
		query.Set(name, marker)
		u.RawQuery = query.Encode()
		probe := spec
		probe.URL = u.String()
		first, firstErr := e.http.request(ctx, probe, stageCrawl)
		if firstErr != nil {
			if !errors.Is(firstErr, errReservedBudget) && !errors.Is(firstErr, errBudgetExhausted) && !errors.Is(firstErr, context.Canceled) && !errors.Is(firstErr, context.DeadlineExceeded) {
				e.result.WordlistRuns[index].Tried++ // transport outcome is ambiguous; the request may have reached the app.
			}
			e.fetchIssue("parameter-discovery", probe.URL, firstErr)
			e.stopContentDiscovery(index, len(selected), firstErr)
			return
		}
		e.result.WordlistRuns[index].Tried++
		second, secondErr := e.http.request(ctx, probe, stageCrawl)
		if secondErr != nil {
			e.fetchIssue("parameter-discovery-confirm", probe.URL, secondErr)
			e.stopContentDiscovery(index, len(selected), secondErr)
			return
		}
		if first.Truncated || second.Truncated {
			e.result.WordlistRuns[index].StopReason = "candidate-response-truncated"
			e.result.WordlistRuns[index].Untried = len(selected) - e.result.WordlistRuns[index].Tried
			e.issue("coverage", probe.URL, "parameter candidate response was truncated")
			return
		}
		signatureMarker := marker
		if !normalizeMarker {
			signatureMarker = ""
		}
		firstSig := parameterResponseSignature(first, probe.URL, name, signatureMarker, spec.TokenField)
		secondSig := parameterResponseSignature(second, probe.URL, name, signatureMarker, spec.TokenField)
		if first.Status == http.StatusNotFound || first.Status == http.StatusUnauthorized || first.Status == http.StatusForbidden || firstSig != secondSig {
			continue
		}
		baseSig := parameterResponseSignature(control, spec.URL, "", "", spec.TokenField)
		if firstSig == baseSig {
			continue
		}
		e.result.WordlistRuns[index].Matches++
		observationURL := *u
		observationQuery := observationURL.Query()
		observationQuery.Set(name, "[ANUBIS_VALUE]")
		observationURL.RawQuery = observationQuery.Encode()
		e.result.Endpoints = append(e.result.Endpoints, model.Endpoint{Method: http.MethodGet, ContextID: contextID, URL: redact.URL(observationURL.String()), StatusCode: first.Status, ContentType: first.Header.Get("Content-Type"), Source: "wordlist:" + p.Wordlist})
		probe.ParameterDiscovery = nil
		probe.ContentDiscovery = nil
		probe.verifyOnlyParameter = name
		verifiedSpecs = append(verifiedSpecs, probe)
	}
	finalRun := &e.result.WordlistRuns[index]
	finalRun.Untried = len(selected) - finalRun.Tried
	if finalRun.Matches > 0 {
		finalRun.StopReason = "candidate-parameters-differ-from-baseline"
		e.issue("discovery", spec.URL, fmt.Sprintf("%d parameter candidates changed stable responses; built-in checks were queued, review manually", finalRun.Matches))
	} else if finalRun.Limited > 0 {
		finalRun.StopReason = "candidate-limit-reached-no-parameter-difference"
	} else {
		finalRun.StopReason = "candidate-list-exhausted-no-parameter-difference"
	}
	for _, verified := range verifiedSpecs {
		e.runRequestSpecs(ctx, []RequestSpec{verified})
	}
}

func (e *Engine) fuzzParameterValues(ctx context.Context, contextID string, spec RequestSpec, baseline response) {
	p := spec.ParameterFuzzing
	if p == nil {
		return
	}
	source := e.options.WordlistSource
	if source == nil {
		source = wordlists.Manager{Dir: e.options.WordlistsDir}
	}
	selected, input, deduplicated, filtered, limited, digest, err := source.ParameterValues(p.Wordlist, p.CandidateContains, p.CandidateExact, p.MaxCandidates)
	safe := make([]string, 0, len(selected))
	seen := map[string]bool{}
	for _, value := range selected {
		if len(value) != 1 || value[0] < 0x21 || value[0] > 0x7e || p.CandidateContains != "" && !strings.Contains(value, p.CandidateContains) || p.CandidateExact != "" && value != p.CandidateExact {
			filtered++
			continue
		}
		if seen[value] {
			deduplicated++
			continue
		}
		seen[value] = true
		safe = append(safe, value)
	}
	selected = safe
	run := model.WordlistRun{ID: p.Wordlist, Mode: "parameter-value-fuzzing", SHA256: digest, InputEntries: input, Deduplicated: deduplicated, Filtered: filtered, Selected: len(selected), Limited: limited}
	index := len(e.result.WordlistRuns)
	e.result.WordlistRuns = append(e.result.WordlistRuns, run)
	if err != nil {
		e.result.WordlistRuns[index].StopReason = "wordlist-unavailable-or-invalid"
		e.issue("coverage", spec.URL, "pinned parameter-value fuzz list unavailable or invalid")
		return
	}
	if len(selected) == 0 {
		e.result.WordlistRuns[index].StopReason = "candidate-filter-empty"
		e.issue("coverage", spec.URL, "pinned parameter-value list has no candidates selected by the explicit filter")
		return
	}
	baseURL, _ := url.Parse(spec.URL)
	baseValues := baseURL.Query()
	baseValue := baseValues.Get(p.Parameter)
	baseControl, requestErr := e.http.request(ctx, spec, stageCrawl)
	if requestErr != nil {
		e.fetchIssue("parameter-fuzz-control", spec.URL, requestErr)
		e.stopContentDiscovery(index, len(selected), requestErr)
		return
	}
	baseSig := parameterValueResponseSignature(baseline, spec.URL, p.Parameter, baseValue, spec.TokenField)
	controlSig := parameterValueResponseSignature(baseControl, spec.URL, p.Parameter, baseValue, spec.TokenField)
	if baseline.Truncated || baseControl.Truncated || baseSig != controlSig {
		e.result.WordlistRuns[index].StopReason = "unstable-baseline-control"
		e.result.WordlistRuns[index].Untried = len(selected)
		e.issue("coverage", spec.URL, "parameter fuzzing stopped because the repeated baseline was unstable or truncated")
		return
	}
	if limited > 0 {
		e.result.WordlistRuns[index].StopReason = "candidate-limit-reached"
	} else {
		e.result.WordlistRuns[index].StopReason = "candidate-list-exhausted"
	}
	verificationQueued := false
	for _, candidate := range selected {
		if ctx.Err() != nil {
			e.stopContentDiscovery(index, len(selected), ctx.Err())
			return
		}
		probe, supported := setRequestValue(spec, p.Parameter, candidate)
		if !supported {
			e.issue("request", spec.URL, "parameter fuzzing could not replace the selected scalar query parameter")
			e.result.WordlistRuns[index].StopReason = "parameter-unsupported"
			e.result.WordlistRuns[index].Untried = len(selected) - e.result.WordlistRuns[index].Tried
			return
		}
		probe.ParameterFuzzing = nil
		first, firstErr := e.http.request(ctx, probe, stageCrawl)
		if firstErr != nil {
			if !errors.Is(firstErr, errReservedBudget) && !errors.Is(firstErr, errBudgetExhausted) && !errors.Is(firstErr, context.Canceled) && !errors.Is(firstErr, context.DeadlineExceeded) {
				e.result.WordlistRuns[index].Tried++
			}
			e.fetchIssue("parameter-value-fuzz", spec.URL, firstErr)
			e.stopContentDiscovery(index, len(selected), firstErr)
			return
		}
		e.result.WordlistRuns[index].Tried++
		if first.Truncated {
			e.result.WordlistRuns[index].StopReason = "candidate-response-truncated"
			e.result.WordlistRuns[index].Untried = len(selected) - e.result.WordlistRuns[index].Tried
			e.issue("coverage", spec.URL, "parameter fuzz candidate response was truncated")
			return
		}
		if first.Status == http.StatusNotFound || first.Status == http.StatusUnauthorized || first.Status == http.StatusForbidden || first.Status >= 500 {
			continue
		}
		firstSig := parameterValueResponseSignature(first, probe.URL, p.Parameter, candidate, spec.TokenField)
		if firstSig == baseSig {
			continue
		}
		second, secondErr := e.http.request(ctx, probe, stageCrawl)
		if secondErr != nil {
			e.fetchIssue("parameter-value-fuzz-confirm", spec.URL, secondErr)
			e.stopContentDiscovery(index, len(selected), secondErr)
			return
		}
		if second.Truncated {
			e.result.WordlistRuns[index].StopReason = "candidate-response-truncated"
			e.result.WordlistRuns[index].Untried = len(selected) - e.result.WordlistRuns[index].Tried
			e.issue("coverage", spec.URL, "parameter fuzz confirmation response was truncated")
			return
		}
		secondSig := parameterValueResponseSignature(second, probe.URL, p.Parameter, candidate, spec.TokenField)
		if secondSig != firstSig || second.Status != first.Status {
			continue
		}
		e.result.WordlistRuns[index].Matches++
		if p.Verifier == "dalfox" && strings.Contains(strings.ToLower(first.Header.Get("Content-Type")), "html") {
			alreadyQueued := false
			for _, queued := range e.dalfoxCandidates {
				if queued.URL == spec.URL && queued.Parameter == p.Parameter {
					alreadyQueued = true
					break
				}
			}
			if allowed, _ := e.policy.Allows(spec.URL); !alreadyQueued && allowed {
				e.dalfoxCandidates = append(e.dalfoxCandidates, DalfoxCandidate{
					URL: spec.URL, Parameter: p.Parameter,
					TokenSourceURL: spec.TokenSourceURL, TokenField: spec.TokenField,
				})
			}
		}
		observationURL := *baseURL
		q := observationURL.Query()
		q.Set(p.Parameter, "[ANUBIS_VALUE]")
		observationURL.RawQuery = q.Encode()
		e.result.Endpoints = append(e.result.Endpoints, model.Endpoint{Method: http.MethodGet, ContextID: contextID, URL: redact.URL(observationURL.String()), StatusCode: first.Status, ContentType: first.Header.Get("Content-Type"), Source: "wordlist:" + p.Wordlist})
		// The corpus supplies only a candidate. By default, the existing SQLi
		// verifier uses its own controlled probes; an explicit Dalfox selection
		// avoids running an unrelated SQLi verifier for an XSS-focused lesson.
		if !verificationQueued && (p.Verifier == "" || p.Verifier == "builtin-sqli") {
			e.sqlInjection(ctx, sqlTarget{ContextID: contextID, Method: http.MethodGet, URL: spec.URL, Headers: spec.Headers.Clone(), TokenSource: spec.TokenSourceURL, TokenField: spec.TokenField, Values: baseValues, Key: p.Parameter, Baseline: baseline, BaselineKnown: true})
			verificationQueued = true
		}
	}
	finalRun := &e.result.WordlistRuns[index]
	finalRun.Untried = len(selected) - finalRun.Tried
	if finalRun.Matches > 0 {
		finalRun.StopReason = "candidate-values-differ-from-baseline"
		reason := fmt.Sprintf("%d parameter-value candidates caused stable response differences", finalRun.Matches)
		switch p.Verifier {
		case "none":
			reason += "; no deterministic verifier was selected"
		case "dalfox":
			reason += "; HTML leads were queued for Dalfox if the selected route remains eligible"
		default:
			reason += "; the selected parameter was sent to the built-in SQLi verifier"
		}
		e.issue("discovery", spec.URL, reason)
	} else if finalRun.Limited > 0 {
		finalRun.StopReason = "candidate-limit-reached-no-parameter-difference"
	} else {
		finalRun.StopReason = "candidate-list-exhausted-no-parameter-difference"
	}
}

func (e *Engine) fuzzXSSPayload(ctx context.Context, contextID string, spec RequestSpec, baseline response) {
	p := spec.XSSPayloadFuzzing
	if p == nil {
		return
	}
	source := e.options.WordlistSource
	if source == nil {
		source = wordlists.Manager{Dir: e.options.WordlistsDir}
	}
	selected, input, deduplicated, filtered, limited, digest, err := source.XSSPayloads(p.Wordlist, p.MaxCandidates)
	run := model.WordlistRun{ID: p.Wordlist, Mode: "xss-payload-fuzzing", SHA256: digest, InputEntries: input, Deduplicated: deduplicated, Filtered: filtered, Selected: len(selected), Limited: limited}
	index := len(e.result.WordlistRuns)
	e.result.WordlistRuns = append(e.result.WordlistRuns, run)
	if err != nil || len(selected) != 1 {
		e.result.WordlistRuns[index].StopReason = "wordlist-unavailable-or-invalid"
		e.issue("coverage", spec.URL, "reviewed XSS candidate list unavailable or invalid")
		return
	}
	baseControl, requestErr := e.http.request(ctx, spec, stageCrawl)
	if requestErr != nil {
		e.fetchIssue("xss-payload-control", spec.URL, requestErr)
		e.stopContentDiscovery(index, len(selected), requestErr)
		return
	}
	baseSig := contentResponseSignature(baseline, spec.URL)
	controlSig := contentResponseSignature(baseControl, spec.URL)
	if spec.TokenField != "" {
		baseline.Body = normalizeHTMLToken(baseline.Body, spec.TokenField)
		baseControl.Body = normalizeHTMLToken(baseControl.Body, spec.TokenField)
		baseSig = contentResponseSignature(baseline, spec.URL)
		controlSig = contentResponseSignature(baseControl, spec.URL)
	}
	if baseline.Truncated || baseControl.Truncated || baseline.Status != baseControl.Status || baseSig != controlSig {
		e.result.WordlistRuns[index].StopReason = "unstable-baseline-control"
		e.result.WordlistRuns[index].Untried = 1
		e.issue("coverage", spec.URL, "XSS payload check stopped because the repeated baseline was unstable or truncated")
		return
	}
	candidate := selected[0]
	if strings.Contains(string(baseline.Body), candidate) || strings.Contains(string(baseControl.Body), candidate) {
		e.result.WordlistRuns[index].StopReason = "candidate-present-in-baseline"
		e.result.WordlistRuns[index].Untried = 1
		return
	}
	probe, supported := setRequestValue(spec, p.Parameter, candidate)
	if !supported {
		e.result.WordlistRuns[index].StopReason = "parameter-unsupported"
		e.result.WordlistRuns[index].Untried = 1
		return
	}
	probe.XSSPayloadFuzzing = nil
	first, firstErr := e.http.request(ctx, probe, stageCrawl)
	if firstErr != nil {
		e.fetchIssue("xss-payload-candidate", spec.URL, firstErr)
		e.stopContentDiscovery(index, 1, firstErr)
		return
	}
	e.result.WordlistRuns[index].Tried = 1
	if first.Truncated || first.Status < 200 || first.Status >= 300 || !strings.Contains(strings.ToLower(first.Header.Get("Content-Type")), "html") || !bytes.Contains(first.Body, []byte(candidate)) {
		e.result.WordlistRuns[index].Untried = 0
		e.result.WordlistRuns[index].StopReason = "no-stable-raw-html-reflection"
		return
	}
	second, secondErr := e.http.request(ctx, probe, stageCrawl)
	if secondErr != nil {
		e.fetchIssue("xss-payload-confirm", spec.URL, secondErr)
		e.stopContentDiscovery(index, 1, secondErr)
		return
	}
	if second.Truncated || second.Status != first.Status || !strings.Contains(string(second.Body), candidate) {
		e.result.WordlistRuns[index].StopReason = "unstable-candidate-reflection"
		return
	}
	firstNorm, secondNorm := first, second
	if spec.TokenField != "" {
		firstNorm.Body = normalizeHTMLToken(firstNorm.Body, spec.TokenField)
		secondNorm.Body = normalizeHTMLToken(secondNorm.Body, spec.TokenField)
	}
	firstSig := contentResponseSignature(firstNorm, probe.URL)
	secondSig := contentResponseSignature(secondNorm, probe.URL)
	for _, variant := range []string{candidate, url.QueryEscape(candidate), html.EscapeString(candidate)} {
		if variant != "" {
			firstSig = strings.ReplaceAll(firstSig, variant, "<ANUBIS_XSS_CANDIDATE>")
			secondSig = strings.ReplaceAll(secondSig, variant, "<ANUBIS_XSS_CANDIDATE>")
		}
	}
	if firstSig != secondSig {
		e.result.WordlistRuns[index].StopReason = "unstable-candidate-reflection"
		return
	}
	e.result.WordlistRuns[index].Matches = 1
	e.result.WordlistRuns[index].Untried = 0
	e.result.WordlistRuns[index].StopReason = "stable-raw-html-reflection-dalfox-queued"
	u, _ := url.Parse(spec.URL)
	query := u.Query()
	query.Set(p.Parameter, "[ANUBIS_VALUE]")
	u.RawQuery = query.Encode()
	e.result.Endpoints = append(e.result.Endpoints, model.Endpoint{Method: http.MethodGet, ContextID: contextID, URL: redact.URL(u.String()), StatusCode: first.Status, ContentType: first.Header.Get("Content-Type"), Source: "wordlist:" + p.Wordlist})
	alreadyQueued := false
	for _, queued := range e.dalfoxCandidates {
		if queued.URL == spec.URL && queued.Parameter == p.Parameter {
			alreadyQueued = true
			break
		}
	}
	if allowed, _ := e.policy.Allows(spec.URL); allowed && !alreadyQueued {
		e.dalfoxCandidates = append(e.dalfoxCandidates, DalfoxCandidate{URL: spec.URL, Parameter: p.Parameter, TokenSourceURL: spec.TokenSourceURL, TokenField: spec.TokenField})
	}
	e.issue("discovery", spec.URL, "one pinned SecLists XSS candidate produced stable raw HTML reflection; queued for Dalfox verification, not a finding")
}

func parameterValueResponseSignature(r response, requestURL, parameter, value, tokenField string) string {
	if tokenField != "" {
		r.Body = normalizeHTMLToken(r.Body, tokenField)
	}
	signature := contentResponseSignature(r, requestURL)
	variants := []string{url.QueryEscape(value), html.EscapeString(value)}
	// Raw markup delimiters are structural; replacing every `<` in an HTML
	// document would erase its tag syntax and manufacture a response difference.
	// Their encoded representation is enough to normalize safely reflected input.
	if len(value) > 0 && !strings.ContainsRune(`<>/&\"'=`, rune(value[0])) {
		variants = append(variants, value)
	}
	sort.Slice(variants, func(i, j int) bool { return len(variants[i]) > len(variants[j]) })
	for _, variant := range variants {
		if variant != "" {
			signature = strings.ReplaceAll(signature, variant, "<ANUBIS_VALUE>")
		}
	}
	return strings.ReplaceAll(signature, parameter, "<ANUBIS_PARAMETER>")
}

func normalizeHTMLToken(body []byte, field string) []byte {
	z := xhtml.NewTokenizer(bytes.NewReader(body))
	var normalized bytes.Buffer
	for {
		tokenType := z.Next()
		if tokenType == xhtml.ErrorToken {
			if z.Err() == io.EOF {
				return normalized.Bytes()
			}
			return body
		}
		raw := append([]byte(nil), z.Raw()...)
		if tokenType == xhtml.StartTagToken || tokenType == xhtml.SelfClosingTagToken {
			name, hasAttr := z.TagName()
			if string(name) == "input" {
				for hasAttr {
					key, value, more := z.TagAttr()
					if string(key) == "name" && html.UnescapeString(string(value)) == field {
						raw = tokenInputValuePattern.ReplaceAll(raw, []byte(`${1}"ANUBISTOKEN"`))
						break
					}
					hasAttr = more
				}
			}
		}
		normalized.Write(raw)
	}
}

func parameterResponseSignature(r response, requestURL, name, marker, tokenField string) string {
	if tokenField != "" {
		r.Body = normalizeHTMLToken(r.Body, tokenField)
	}
	signature := contentResponseSignature(r, requestURL)
	for _, value := range []string{marker, url.QueryEscape(marker), name, url.QueryEscape(name)} {
		if value != "" {
			signature = strings.ReplaceAll(signature, value, "<ANUBIS_PARAM>")
		}
	}
	return signature
}

func contentPathURL(base *url.URL, candidate string) string {
	u := *base
	u.Path = strings.TrimSuffix(base.Path, "/") + "/" + candidate
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func contentResponseSignature(response response, requestURL string) string {
	u, _ := url.Parse(requestURL)
	variants := []string{u.EscapedPath(), u.Path, path.Base(u.Path), html.EscapeString(u.Path), url.QueryEscape(u.Path)}
	sort.Slice(variants, func(i, j int) bool { return len(variants[i]) > len(variants[j]) })
	body := string(response.Body)
	body = contentDiscoveryTimestamp.ReplaceAllString(body, "<ANUBIS_TIME>")
	body = contentDiscoveryVerboseTimestamp.ReplaceAllString(body, "<ANUBIS_TIME>")
	for _, variant := range variants {
		if variant != "" {
			body = strings.ReplaceAll(body, variant, "<ANUBIS_PATH>")
		}
	}
	location := response.Header.Get("Location")
	for _, variant := range variants {
		if variant != "" {
			location = strings.ReplaceAll(location, variant, "<ANUBIS_PATH>")
		}
	}
	return fmt.Sprintf("%d\x00%s\x00%s\x00%s", response.Status, response.Header.Get("Content-Type"), location, body)
}

func (e *Engine) stopContentDiscovery(index, selected int, err error) {
	run := &e.result.WordlistRuns[index]
	run.Untried = selected - run.Tried
	switch {
	case errors.Is(err, errReservedBudget):
		run.BudgetLimited = true
		run.StopReason = "request-budget-reserved"
	case errors.Is(err, errBudgetExhausted):
		run.BudgetLimited = true
		run.StopReason = "request-budget-exhausted"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		run.StopReason = "scan-cancelled"
	default:
		run.StopReason = "request-failed"
	}
}

func (e *Engine) queueWordlistTraversal(contextID string, spec RequestSpec, baseline response) {
	p := spec.PathTraversal
	var source WordlistCandidateSource = e.options.WordlistSource
	if source == nil {
		source = wordlists.Manager{Dir: e.options.WordlistsDir}
	}
	selected, inputCount, deduplicated, filtered, limited, digest, err := source.Candidates(p.Wordlist, p.CandidateContains, p.MaxCandidates)
	run := model.WordlistRun{ID: p.Wordlist, Mode: "path-traversal", SHA256: digest, InputEntries: inputCount, Deduplicated: deduplicated, Filtered: filtered, Selected: len(selected), Limited: limited}
	if err != nil {
		run.StopReason = "wordlist-unavailable-or-invalid"
		e.result.WordlistRuns = append(e.result.WordlistRuns, run)
		e.issue("coverage", spec.URL, "pinned path traversal wordlist unavailable or invalid")
		return
	}
	coverage := len(e.result.WordlistRuns)
	e.result.WordlistRuns = append(e.result.WordlistRuns, run)
	if len(selected) == 0 {
		e.result.WordlistRuns[coverage].StopReason = "candidate-filter-empty"
		e.issue("coverage", spec.URL, "pinned path traversal wordlist has no candidates matching the explicit filter")
		return
	}
	if limited > 0 {
		e.result.WordlistRuns[coverage].StopReason = "candidate-limit-reached"
	} else {
		e.result.WordlistRuns[coverage].StopReason = "candidate-list-exhausted"
	}
	e.pendingWordlists = append(e.pendingWordlists, &wordlistTraversalJob{contextID: contextID, spec: spec, baseline: baseline, candidates: selected, coverage: coverage})
}

// runPendingWordlists takes one candidate per job per round so one request-file
// entry cannot consume the verifier allowance before later entries are considered.
func (e *Engine) runPendingWordlists(ctx context.Context) {
	jobs := e.pendingWordlists
	e.pendingWordlists = nil
	for len(jobs) > 0 {
		next := make([]*wordlistTraversalJob, 0, len(jobs))
		for _, job := range jobs {
			run := &e.result.WordlistRuns[job.coverage]
			if ctx.Err() != nil {
				run.StopReason = "scan-cancelled"
				run.Untried = run.Selected - run.Tried
				continue
			}
			candidate := job.candidates[job.index]
			if e.verifyPathTraversalCandidate(ctx, job.contextID, job.spec, job.baseline, candidate, job.coverage) {
				job.index++
				if job.index < len(job.candidates) {
					next = append(next, job)
					continue
				}
			}
			run.Untried = run.Selected - run.Tried
			if run.Matches == 0 && (run.StopReason == "candidate-limit-reached" || run.StopReason == "candidate-list-exhausted") {
				if run.Limited > 0 {
					run.StopReason = "candidate-limit-reached"
				} else {
					run.StopReason = "candidate-list-exhausted"
				}
			}
		}
		jobs = next
	}
}

// verifyPathTraversalCandidate returns true when another candidate may be tried.
func (e *Engine) verifyPathTraversalCandidate(ctx context.Context, contextID string, spec RequestSpec, baseline response, candidate string, coverage int) bool {
	p := spec.PathTraversal
	probe, ok := setRequestValue(spec, p.Parameter, candidate)
	if !ok {
		e.issue("request", spec.URL, "path traversal parameter is not a supported scalar field")
		if coverage >= 0 {
			e.result.WordlistRuns[coverage].StopReason = "parameter-unsupported"
		}
		return false
	}
	probe.PathTraversal = nil
	first, err := e.http.request(ctx, probe, stageVerify)
	if coverage >= 0 && !errors.Is(err, errBudgetExhausted) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		e.result.WordlistRuns[coverage].Tried++
	}
	if err != nil {
		e.fetchIssue("path-traversal", spec.URL, err)
		if coverage >= 0 {
			e.setWordlistStop(coverage, err)
		}
		return false
	}
	if !strings.Contains(string(first.Body), p.Marker) || strings.Contains(string(baseline.Body), p.Marker) {
		return true
	}
	second, err := e.http.request(ctx, probe, stageVerify)
	if err != nil {
		e.fetchIssue("path-traversal", spec.URL, err)
		if coverage >= 0 {
			e.setWordlistStop(coverage, err)
		}
		return false
	}
	if second.Status != first.Status || !strings.Contains(string(second.Body), p.Marker) {
		return true
	}
	if coverage >= 0 {
		e.result.WordlistRuns[coverage].Matches++
		e.result.WordlistRuns[coverage].StopReason = "marker-reproduced"
	}
	e.addContext(contextID, "potential", "medium", "Path traversal canary retrieved", redact.URL(probe.URL), p.Parameter, "Operator-provided marker was absent from baseline and appeared in two identical scoped requests. Confirm file sensitivity and impact manually.")
	for i := range e.result.Findings {
		f := &e.result.Findings[i]
		if f.ContextID == contextID && f.Title == "Path traversal canary retrieved" {
			f.Method = probe.Method
			f.PoC = "curl --globoff --max-time 20 -i -- " + redact.Shell(redact.URL(probe.URL))
			if probe.Method == "POST" {
				f.PoC = "curl --globoff --max-time 20 -i -X POST -H " + redact.Shell("Content-Type: "+probe.Headers.Get("Content-Type")) + " --data-raw " + redact.Shell(e.scrubRequestBody(probe.Body, probe.Headers.Get("Content-Type"), probe.TokenField)) + " -- " + redact.Shell(redact.URL(probe.URL))
			}
		}
	}
	return false
}

func (e *Engine) setWordlistStop(index int, err error) {
	run := &e.result.WordlistRuns[index]
	run.BudgetLimited = errors.Is(err, errBudgetExhausted)
	run.StopReason = "request-failed"
	if run.BudgetLimited {
		run.StopReason = "request-budget-exhausted"
	} else if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		run.StopReason = "scan-cancelled"
	}
}

func (e *Engine) runRequests(ctx context.Context) { e.runRequestSpecs(ctx, e.options.Requests) }
func (e *Engine) runRequestSpecs(ctx context.Context, specs []RequestSpec) {
	for _, spec := range specs {
		e.requestSequence++
		contextID := fmt.Sprintf("request:%d", e.requestSequence)
		if err := validateRequest(spec); err != nil {
			e.issue("request", spec.URL, err.Error())
			continue
		}
		injected, oastToken, oastErr := e.prepareOASTProbe(contextID, spec)
		if oastErr != nil {
			e.issue("oast", spec.URL, oastErr.Error())
			continue
		}
		spec = injected
		r, err := e.http.request(ctx, spec, stageVerify)
		if err != nil {
			e.fetchIssue("request", spec.URL, err)
			continue
		}
		if oastToken != nil {
			e.registerOASTToken(*oastToken)
			// The injected callback value is not a fuzzable input: the request that
			// carried it is the whole test. Callback correlation is a later stage.
			e.result.Endpoints = append(e.result.Endpoints, model.Endpoint{Method: spec.Method, ContextID: contextID, URL: redact.URL(oastToken.URL), StatusCode: r.Status, ContentType: r.Header.Get("Content-Type"), Source: "oast-probe"})
			continue
		}
		e.result.Endpoints = append(e.result.Endpoints, model.Endpoint{Method: spec.Method, ContextID: contextID, URL: redact.URL(spec.URL), StatusCode: r.Status, ContentType: r.Header.Get("Content-Type"), Source: "request-file"})
		if spec.EnumerationProbe != nil {
			e.verifyLoginEnumeration(ctx, contextID, spec, r)
			continue // Login bodies must not enter generic parameter injection probes.
		}
		if spec.ObjectAccessProbe != nil {
			e.verifyObjectAccess(ctx, contextID, spec, r)
			continue // Private object probes use only the reviewed session pair.
		}
		if r.Status == 401 || r.Status == 403 {
			e.issue("access", spec.URL, "explicit request denied")
			continue
		}
		e.verifyPathTraversal(ctx, contextID, spec, r)
		e.discoverContentPaths(ctx, contextID, spec)
		e.discoverParameterNames(ctx, contextID, spec, r)
		if spec.XSSPayloadFuzzing != nil {
			e.fuzzXSSPayload(ctx, contextID, spec, r)
			continue // A stable corpus reflection is only a lead for the selected verifier.
		}
		if spec.ParameterFuzzing != nil {
			e.fuzzParameterValues(ctx, contextID, spec, r)
			continue // Candidate changes are leads; only the selected deterministic verifier runs.
		}
		if spec.ParameterDiscovery != nil {
			continue // Only the selected discovered parameter is sent to built-in checks below.
		}
		jsonBody := spec.Method == "POST" && strings.HasPrefix(strings.ToLower(spec.Headers.Get("Content-Type")), "application/json")
		if spec.Method == "POST" && !strings.HasPrefix(strings.ToLower(spec.Headers.Get("Content-Type")), "application/x-www-form-urlencoded") && !jsonBody {
			continue
		}
		values, err := url.ParseQuery(spec.Body)
		if jsonBody {
			var validJSON, limited bool
			values, validJSON, limited = jsonScalarValues(spec.Body)
			if !validJSON {
				e.issue("request", spec.URL, "invalid JSON body")
				continue
			}
			if limited {
				e.issue("coverage", spec.URL, fmt.Sprintf("JSON scalar input limit reached (%d fields, depth %d); remaining request-body fields were not probed", jsonProbeFieldLimit, jsonProbeDepthLimit))
			}
		}
		if spec.Method == "GET" {
			u, _ := url.Parse(spec.URL)
			values = u.Query()
		}
		if err != nil {
			e.issue("request", spec.URL, "invalid form encoding")
			continue
		}
		keys := []string{}
		for key := range values {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if spec.verifyOnlyParameter != "" && key != spec.verifyOnlyParameter {
				continue
			}
			if sensitiveInput(key) || key == spec.TokenField {
				continue
			}
			if spec.PathTraversal != nil && key == spec.PathTraversal.Parameter {
				continue // This input was already consumed by its explicit verifier.
			}
			probe := url.Values{}
			for k, vs := range values {
				probe[k] = append([]string(nil), vs...)
			}
			marker := "anubis" + e.ID() + "<b>probe</b>"
			test := spec
			if jsonBody {
				var ok bool
				test.Body, ok = replaceJSONField(spec.Body, key, marker)
				if !ok {
					continue
				}
			} else {
				probe.Set(key, marker)
				test.Body = probe.Encode()
			}
			if spec.Method == "GET" {
				u, _ := url.Parse(spec.URL)
				u.RawQuery = probe.Encode()
				test.URL = u.String()
				test.Body = ""
			}
			response, err := e.http.request(ctx, test, stageVerify)
			if err != nil {
				e.fetchIssue("parameter", spec.URL, err)
				break
			}
			// SQL comparison uses the unmodified form values so the request under
			// test stays the one the application actually served.
			headers := http.Header{}
			for k, vs := range spec.Headers {
				headers[k] = append([]string(nil), vs...)
			}
			if spec.PathTraversal == nil || key != spec.PathTraversal.Parameter {
				target := sqlTarget{ContextID: contextID, Method: spec.Method, URL: spec.URL, Headers: headers, TokenSource: spec.TokenSourceURL, TokenField: spec.TokenField, Values: values, Key: key, Baseline: r, BaselineKnown: true}
				if jsonBody {
					target.JSONBody = spec.Body
				}
				e.sqlInjection(ctx, target)
			}
			reflected := strings.Contains(string(response.Body), marker) || jsonBody && jsonContainsString(response.Body, marker)
			baselineHas := strings.Contains(string(r.Body), marker) || jsonBody && jsonContainsString(r.Body, marker)
			if response.Status != 200 || !reflected || baselineHas {
				continue
			}
			before := len(e.result.Findings)
			responseType := responseMediaType(response.Header.Get("Content-Type"))
			status, severity := "observation", "info"
			title := "Request input reflected by a non-HTML response"
			evidence := "Unique request marker was reflected by a non-HTML response; this confirms an input echo only and does not establish injection or execution."
			if responseType == "application/json" || strings.HasSuffix(responseType, "+json") {
				title = "JSON request input reflection"
				evidence = "Unique request marker was reflected as JSON data; this confirms an API input echo only, not HTML interpretation, injection or exploitability."
			} else if responseType == "text/html" || responseType == "application/xhtml+xml" {
				status, severity = "potential", "medium"
				title = "Unescaped POST HTML input reflection"
				evidence = "Unique request-body marker reflected in an HTML response; context, execution and exploitability require operator verification."
				if spec.Method == "GET" {
					title = "Unescaped HTML input reflection"
				}
			}
			e.addContext(contextID, status, severity, title, test.URL, key, evidence)
			if len(e.result.Findings) == before {
				continue
			}
			f := &e.result.Findings[len(e.result.Findings)-1]
			f.Method = spec.Method
			if spec.Method == "GET" {
				f.PoC = e.CurlPoC(test.URL)
				continue
			}
			base, _, _ := strings.Cut(e.CurlPoC(spec.URL), " -- ")
			for name, vs := range spec.Headers {
				if strings.EqualFold(name, "Content-Type") {
					continue
				}
				for range vs {
					base += " -H " + redact.Shell(name+": [REDACTED]")
				}
			}
			contentType := spec.Headers.Get("Content-Type")
			if contentType == "" {
				contentType = "application/x-www-form-urlencoded"
			}
			f.PoC = base + " --request POST -H " + redact.Shell("Content-Type: "+contentType) + " --data-raw " + redact.Shell(e.scrubRequestBody(test.Body, contentType, spec.TokenField)) + " -- " + redact.Shell(e.Scrub(redact.URL(spec.URL)))
		}
	}
	e.runPendingWordlists(ctx)
}
