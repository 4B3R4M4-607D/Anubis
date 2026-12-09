package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGatewayExplicitPostPreservesBody(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example"}, PostForms: []string{"http://lab.example/search"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 10, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || string(b) != "q=fixture" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Fatal("POST changed")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.registerPostFormSchemas([]discoveredForm{{URL: "http://lab.example/search", Method: http.MethodPost, Body: "q="}})
	req := httptest.NewRequest("POST", "http://lab.example/search", strings.NewReader("q=fixture"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	(&Gateway{engine: e}).ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	denied := httptest.NewRecorder()
	(&Gateway{engine: e}).ServeHTTP(denied, httptest.NewRequest("POST", "http://lab.example/other", nil))
	if denied.Code != 403 {
		t.Fatal("POST allowlist escaped")
	}
}

func TestPostTransportFailureIsNotRetried(t *testing.T) {
	calls := 0
	e, err := New(Options{Include: []string{"http://lab.example/search"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 20, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		return nil, fmt.Errorf("ambiguous upstream failure")
	})})
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.http.request(context.Background(), RequestSpec{URL: "http://lab.example/search", Method: "POST", Body: "q=probe"}, stageVerify)
	if err == nil || calls != 1 {
		t.Fatal("POST retried", calls, err)
	}
}

func TestPostRequestReflectionAndPoC(t *testing.T) {
	posts := 0
	e, err := New(Options{Include: []string{"http://lab.example/search"}, Headers: http.Header{"Authorization": []string{"Bearer private-token-canary"}}, Requests: []RequestSpec{{URL: "http://lab.example/search", Method: "POST", Headers: http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}}, Body: "q=hello"}}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 10, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		body := "<p>ok</p>"
		if r.Method == "POST" {
			posts++
			b, _ := io.ReadAll(r.Body)
			q, _ := url.ParseQuery(string(b))
			body = "<p>" + q.Get("q") + "</p>"
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	found := false
	for _, f := range r.Findings {
		if f.Title == "Unescaped POST HTML input reflection" {
			found = true
			if !strings.Contains(f.PoC, "--request POST") || !strings.Contains(f.PoC, "--data-raw") || strings.Contains(f.PoC, "private-token-canary") {
				t.Fatal("invalid POST PoC", f.PoC)
			}
		}
	}
	if !found || posts < 2 {
		t.Fatal("POST reflection not tested", posts)
	}
}

func TestExplicitPostRequestSuppressesDuplicateAuthorizedFormReplay(t *testing.T) {
	formPosts := 0
	endpoint := "http://lab.example/search"
	e, err := New(Options{Include: []string{endpoint}, PostForms: []string{endpoint}, Requests: []RequestSpec{{URL: endpoint, Method: "POST", Headers: http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}}, Body: "q=baseline&submit=yes"}}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 20, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		body := `<form action="/search" method="POST"><input name="q"><button name="submit" value="yes">Search</button></form>`
		if r.Method == "POST" {
			b, _ := io.ReadAll(r.Body)
			values, _ := url.ParseQuery(string(b))
			if values.Get("submit") == "yes" && values.Get("q") == "" {
				formPosts++
			}
			body = "<p>" + values.Get("q") + "</p>"
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	result := e.Run(context.Background())
	if formPosts != 0 {
		t.Fatalf("explicit POST was duplicated by form discovery: %d automatic form replays", formPosts)
	}
	reflections := 0
	for _, finding := range result.Findings {
		if finding.Title == "Unescaped POST HTML input reflection" {
			reflections++
		}
	}
	if reflections != 1 {
		t.Fatalf("expected one context's POST reflection candidate, got %d", reflections)
	}
}

func TestExplicitPostFormCoverageRequiresAllFields(t *testing.T) {
	form := discoveredForm{URL: "http://lab.example/search", Method: "POST", Body: "q=&submit=yes"}
	if hasExplicitPostRequest([]RequestSpec{{URL: form.URL, Method: "POST", Headers: http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}}, Body: "q=baseline"}}, form) {
		t.Fatal("incomplete explicit POST incorrectly suppressed form coverage")
	}
	if !hasExplicitPostRequest([]RequestSpec{{URL: form.URL, Method: "POST", Headers: http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}}, Body: "q=baseline&submit=yes"}}, form) {
		t.Fatal("complete explicit POST did not suppress exact duplicate form replay")
	}
}

func TestMultipleFormsWithSameAuthorizedActionRequireExplicitRequest(t *testing.T) {
	posts := 0
	page := "http://lab.example/page"
	action := "http://lab.example/submit"
	body := `<form action="/submit" method="POST"><input name="q"><button name="form" value="submit">Search</button></form>` +
		`<form action="/submit" method="POST"><select name="security_level"><option value="2">high</option></select><button name="form_security_level" value="submit">Set</button></form>`
	e, err := New(Options{Include: []string{page}, PostForms: []string{action}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 10, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == "POST" {
			posts++
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	result := e.Run(context.Background())
	if posts != 0 {
		t.Fatalf("ambiguous same-action forms were automatically submitted %d times", posts)
	}
	foundGap := false
	for _, issue := range result.Issues {
		if strings.Contains(issue.Reason, "multiple POST forms share authorized action") {
			foundGap = true
		}
	}
	if !foundGap {
		t.Fatal("ambiguous POST forms did not produce an operator-action coverage issue")
	}
}

func TestSuccessfulExplicitPostExplainsSeed405(t *testing.T) {
	const endpoint = "http://lab.example/api/login"
	e, err := New(Options{Include: []string{endpoint}, Requests: []RequestSpec{{URL: endpoint, Method: http.MethodPost, Headers: http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}}, Body: "username=training-user&password=dummy"}}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 20, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		status, body := http.StatusOK, `{"ok":true}`
		if r.Method == http.MethodGet {
			status, body = http.StatusMethodNotAllowed, ""
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	for _, issue := range r.Issues {
		if issue.Stage == "coverage" && strings.Contains(issue.Reason, "seed URL returned HTTP 405") {
			t.Fatal("successful explicit POST should explain the GET 405", issue)
		}
	}
	if len(r.Endpoints) < 2 || r.Endpoints[0].Method != http.MethodPost || r.Endpoints[0].StatusCode != http.StatusOK {
		t.Fatalf("explicit POST evidence missing: %+v", r.Endpoints)
	}
}

func TestDisclosureMalformedControls(t *testing.T) {
	for _, s := range []string{`{"mappings":null,"sources":123}`, `{"version":3,"mappings":"","sources":123}`, `{"version":2,"mappings":"","sources":[]}`} {
		if sourceMapSignature([]byte(s)) {
			t.Fatal("malformed map accepted")
		}
	}
	if gitConfigSignature([]byte(`<html>[core] repositoryformatversion=0</html>`)) {
		t.Fatal("HTML config decoy accepted")
	}
}

func TestSourceMapExtractsOnlyBoundedInlineJavaScript(t *testing.T) {
	doc := map[string]any{
		"version":        3,
		"mappings":       "AAAA",
		"sources":        []string{"webpack://private/src/app.js", "vendor.css", "missing.js", "typed.ts"},
		"sourcesContent": []any{"location.hash; element.innerHTML = value", "body{}", nil, "const typed: string = 'x'"},
	}
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	sources, limited := sourceMapJavaScriptSources(body)
	if limited || len(sources) != 1 || sources[0].Index != 0 || sources[0].Content != "location.hash; element.innerHTML = value" {
		t.Fatalf("unexpected embedded JS extraction: sources=%+v limited=%t", sources, limited)
	}
	key := sourceMapInputURL("http://lab.example/assets/app.js.map", sources[0].Index, sources[0].Path)
	if strings.Contains(key, "private") || !strings.Contains(key, "#anubis-source-0-") {
		t.Fatalf("source path leaked or source identity missing: %q", key)
	}

	large := map[string]any{"version": 3, "mappings": "AAAA", "sources": []string{}, "sourcesContent": []any{}}
	for i := 0; i < sourceMapEmbeddedSourceLimit+1; i++ {
		large["sources"] = append(large["sources"].([]string), fmt.Sprintf("src/%d.js", i))
		large["sourcesContent"] = append(large["sourcesContent"].([]any), "x()")
	}
	largeBody, err := json.Marshal(large)
	if err != nil {
		t.Fatal(err)
	}
	bounded, limited := sourceMapJavaScriptSources(largeBody)
	if !limited || len(bounded) != sourceMapEmbeddedSourceLimit {
		t.Fatalf("source-count cap was not enforced: sources=%d limited=%t", len(bounded), limited)
	}
}

func TestSourceMapSemgrepInputsRequireVerifiedMapAndNeverFetchMapPaths(t *testing.T) {
	doc := map[string]any{
		"version": 3, "mappings": "AAAA",
		"sources":        []string{"webpack://app/src/main.js"},
		"sourcesContent": []any{"location.hash; element.innerHTML = value"},
	}
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	requests := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests[r.URL.Path]++
		if r.URL.Path == "/assets/app.js.map" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	e, err := New(Options{Include: []string{server.URL}, AllowPrivate: true, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 1, MaxRequests: 10})
	if err != nil {
		t.Fatal(err)
	}
	jsURL := server.URL + "/assets/app.js"
	e.JavaScript[jsURL] = []byte("console.log('bundle')")
	e.jsBytes = len(e.JavaScript[jsURL])
	e.sourceMaps(context.Background())
	if requests["/assets/app.js.map"] != 2 {
		t.Fatalf("verified map was not fetched twice: %v", requests)
	}
	if len(requests) != 2 {
		t.Fatalf("expected one map, one control path, then repeat; got %v", requests)
	}
	if len(e.JavaScript) != 2 {
		t.Fatalf("verified sourcesContent was not added to SAST inputs: %v", e.JavaScript)
	}
	for key, content := range e.JavaScript {
		if strings.Contains(key, "#anubis-source-0-") {
			if strings.Contains(key, "webpack") || strings.Contains(key, "src/main.js") {
				t.Fatalf("source path leaked into SAST identity: %q", key)
			}
			if string(content) != "location.hash; element.innerHTML = value" {
				t.Fatalf("wrong extracted JS content for %q", key)
			}
			return
		}
	}
	t.Fatal("embedded source identity was not added")
}

func TestJSONScalarProbeAndResponseReflection(t *testing.T) {
	body, ok := replaceJSONField(`{"query":"safe","limit":10,"nested":{"x":1},"items":[1]}`, "/query", `anubis<b>probe</b>`)
	if !ok || !jsonContainsString([]byte(`{"data":{"echo":"anubis<b>probe</b>"}}`), `anubis<b>probe</b>`) {
		t.Fatal("JSON scalar probing/reflection failed", body)
	}
	if _, ok := replaceJSONField(`{"nested":{"x":1}}`, "/nested", "probe"); ok {
		t.Fatal("object field must not be replaced as a scalar")
	}
	if jsonContainsString([]byte(`{"echo":"different"}`), "probe") {
		t.Fatal("JSON non-match was reported as reflection")
	}
}

func TestJSONPointerNestedScalarsAndBounds(t *testing.T) {
	const body = `{"profile":{"name":"alice","csrf":"secret"},"items":[{"quantity":2},true,null],"a/b":{"~key":false},"large":9007199254740993123}`
	values, valid, limited := jsonScalarValues(body)
	if !valid || limited {
		t.Fatalf("unexpected JSON parse/limit: valid=%v limited=%v", valid, limited)
	}
	want := []string{"/a~1b/~0key", "/items/0/quantity", "/items/1", "/large", "/profile/csrf", "/profile/name"}
	got := make([]string, 0, len(values))
	for key := range values {
		got = append(got, key)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("JSON scalar paths = %v, want %v", got, want)
	}
	updated, ok := replaceJSONField(body, "/items/0/quantity", "anubis")
	if !ok || !strings.Contains(updated, `"quantity":"anubis"`) || !strings.Contains(updated, `"large":9007199254740993123`) {
		t.Fatalf("nested replacement changed shape or sibling numeric precision: %s", updated)
	}
	updated, ok = replaceJSONField(body, "/a~1b/~0key", "marker")
	if !ok || !strings.Contains(updated, `"~key":"marker"`) {
		t.Fatalf("RFC 6901 escape replacement failed: %s", updated)
	}
	if _, ok = replaceJSONField(body, "/items/01/quantity", "marker"); ok {
		t.Fatal("non-canonical array index accepted")
	}
	if _, ok = replaceJSONField(body, "/profile/name~2", "marker"); ok {
		t.Fatal("invalid JSON Pointer escape accepted")
	}

	fields := make([]string, jsonProbeFieldLimit+1)
	for i := range fields {
		fields[i] = `"f` + strconv.Itoa(i) + `":` + strconv.Itoa(i)
	}
	bounded, valid, limited := jsonScalarValues("{" + strings.Join(fields, ",") + "}")
	if !valid || !limited || len(bounded) != jsonProbeFieldLimit {
		t.Fatalf("field cap not enforced: count=%d valid=%v limited=%v", len(bounded), valid, limited)
	}
	deep := `{"a":{"b":{"c":{"d":{"e":{"f":{"g":{"h":{"i":1}}}}}}}}}`
	_, valid, limited = jsonScalarValues(deep)
	if !valid || !limited {
		t.Fatalf("depth cap not reported: valid=%v limited=%v", valid, limited)
	}
	deepSecretBody := strings.Repeat(`{"nested":`, 40) + `{"apiKey":"deep-secret-canary"}` + strings.Repeat("}", 40)
	secrets := strings.Join(jsonRequestSecrets(deepSecretBody, ""), " ")
	if !strings.Contains(secrets, "deep-secret-canary") {
		t.Fatal("deep sensitive JSON value was not registered for redaction")
	}
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1, MaxPages: 1, MaxRequests: 1})
	if err != nil {
		t.Fatal(err)
	}
	shortTokenBody := e.scrubRequestBody(`{"meta":{"nonce":"x"},"query":"keep"}`, "application/json", "/meta/nonce")
	if strings.Contains(shortTokenBody, `"nonce":"x"`) || !strings.Contains(shortTokenBody, `"nonce":"[REDACTED]"`) || !strings.Contains(shortTokenBody, `"query":"keep"`) {
		t.Fatalf("short custom token was not structurally redacted: %s", shortTokenBody)
	}
}

func TestJSONProbeLimitIsReportedAsCoverage(t *testing.T) {
	fields := make([]string, jsonProbeFieldLimit+1)
	for i := range fields {
		fields[i] = `"field` + strconv.Itoa(i) + `":` + strconv.Itoa(i)
	}
	requests := 0
	e, err := New(Options{
		Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000,
		MaxPages: 1, MaxRequests: 1,
		Requests: []RequestSpec{{URL: "http://lab.example/api", Method: "POST", Headers: http.Header{"Content-Type": []string{"application/json"}}, Body: "{" + strings.Join(fields, ",") + "}"}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			requests++
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	e.runRequestSpecs(context.Background(), e.options.Requests)
	if requests != 1 {
		t.Fatalf("request budget not enforced: sent %d requests", requests)
	}
	for _, issue := range e.result.Issues {
		if issue.Stage == "coverage" && strings.Contains(issue.Reason, "JSON scalar input limit reached") {
			return
		}
	}
	t.Fatalf("JSON probe cap was not reported: %+v", e.result.Issues)
}

func TestJSONRequestSpecReflectionKeepsJSONBody(t *testing.T) {
	const marker = "<b>probe</b>"
	var observed int
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 10, Requests: []RequestSpec{{URL: "http://lab.example/api", Method: "POST", Headers: http.Header{"Content-Type": []string{"application/json"}}, Body: `{"query":"original","count":2}`}}, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		countValue := fmt.Sprint(req["count"])
		if r.Header.Get("Content-Type") != "application/json" || !(req["count"] == float64(2) || req["count"] == marker || strings.HasPrefix(countValue, "anubis") || countValue == "2'" || countValue == "20") {
			t.Fatalf("JSON request shape changed: ct=%q body=%s", r.Header.Get("Content-Type"), b)
		}
		if req["query"] == "original" {
			observed++
		} else if strings.Contains(req["query"].(string), marker) {
			observed++
		}
		resp, _ := json.Marshal(map[string]any{"data": map[string]any{"echo": req["query"]}})
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(string(resp)))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.runRequestSpecs(context.Background(), e.options.Requests)
	if observed < 2 {
		t.Fatalf("expected baseline and JSON scalar probe, got %d", observed)
	}
	found := false
	for _, f := range e.result.Findings {
		if f.Title == "JSON request input reflection" && f.Status == "observation" && f.Severity == "info" && f.Method == "POST" && strings.Contains(f.PoC, "application/json") && strings.Contains(f.Evidence, "not HTML interpretation") {
			found = true
		}
	}
	if !found {
		t.Fatalf("JSON echo observation/PoC missing: %+v", e.result.Findings)
	}
	for _, f := range e.result.Findings {
		if f.Title == "JSON request input reflection" && f.Status == "potential" {
			t.Fatalf("JSON data echo must not be promoted to a vulnerability candidate: %+v", f)
		}
	}
}

func TestResponseMediaTypeNormalizesParametersAndStructuredJSON(t *testing.T) {
	for input, want := range map[string]string{
		"application/json; charset=utf-8": "application/json",
		"Application/Problem+JSON":        "application/problem+json",
		"text/html; charset=UTF-8":        "text/html",
		"text/plain":                      "text/plain",
		"":                                "",
		"not a media type":                "",
	} {
		if got := responseMediaType(input); got != want {
			t.Errorf("responseMediaType(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestJSONRequestReflectedIntoHTMLRemainsPotential(t *testing.T) {
	endpoint := "http://lab.example/api/search"
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 20, Requests: []RequestSpec{{URL: endpoint, Method: http.MethodPost, Headers: http.Header{"Content-Type": []string{"application/json"}}, Body: `{"query":"baseline"}`}}, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(r.Body)
		var input map[string]any
		if err := json.Unmarshal(body, &input); err != nil {
			t.Fatalf("decode request JSON: %v", err)
		}
		response := "<html><body>baseline</body></html>"
		if query, _ := input["query"].(string); strings.Contains(query, "anubis") {
			response = "<html><body>" + query + "</body></html>"
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/html; charset=utf-8"}}, Body: io.NopCloser(strings.NewReader(response))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.runRequestSpecs(context.Background(), e.options.Requests)
	found := false
	for _, finding := range e.result.Findings {
		if finding.Title == "Unescaped POST HTML input reflection" && finding.Status == "potential" {
			found = true
		}
		if finding.Title == "JSON request input reflection" && finding.Status == "observation" {
			t.Fatalf("HTML response was misclassified as a JSON echo: %+v", finding)
		}
	}
	if !found {
		t.Fatalf("JSON input reflected in HTML should remain a potential lead: %+v", e.result.Findings)
	}
}

func TestJSONRequestSpecProbesNestedScalarsButSkipsSensitiveLeaves(t *testing.T) {
	const endpoint = "http://lab.example/api/search"
	seenPointers := map[string]bool{}
	e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 40, Requests: []RequestSpec{{URL: endpoint, Method: "POST", Headers: http.Header{"Content-Type": []string{"application/json"}}, Body: `{"profile":{"name":"alice","csrfToken":"x"},"items":[{"quantity":2}]}`}}, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("JSON request method/content type changed: %s %q", r.Method, r.Header.Get("Content-Type"))
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		profile := body["profile"].(map[string]any)
		items := body["items"].([]any)
		quantity := items[0].(map[string]any)["quantity"]
		if profile["csrfToken"] != "x" {
			t.Fatalf("sensitive JSON sibling was changed: %+v", profile)
		}
		if profile["name"] != "alice" {
			seenPointers["/profile/name"] = true
		}
		if quantity != float64(2) {
			seenPointers["/items/0/quantity"] = true
		}
		response, _ := json.Marshal(map[string]any{"echo": []any{profile["name"], quantity}})
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(string(response)))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.runRequestSpecs(context.Background(), e.options.Requests)
	if !seenPointers["/profile/name"] || !seenPointers["/items/0/quantity"] {
		t.Fatalf("nested JSON scalar paths were not independently probed: %v", seenPointers)
	}
	found := map[string]bool{}
	for _, finding := range e.result.Findings {
		if finding.Title == "JSON request input reflection" && finding.Status == "observation" {
			if strings.Contains(finding.PoC, `"csrfToken":"x"`) || !strings.Contains(finding.PoC, `"csrfToken":"[REDACTED]"`) {
				t.Fatalf("sensitive JSON sibling not structurally redacted in PoC: %s", finding.PoC)
			}
			found[finding.Parameter] = true
		} else if finding.Title == "JSON request input reflection" && finding.Status == "potential" {
			t.Fatalf("JSON data echo was promoted to potential: %+v", finding)
		}
	}
	if !found["/profile/name"] || !found["/items/0/quantity"] || found["/profile/csrfToken"] {
		t.Fatalf("unexpected nested JSON reflection candidates: %+v", e.result.Findings)
	}
}

func TestJSONRequestSpecErrorSQLiWorksWithUnlimitedRequestBudget(t *testing.T) {
	calls := 0
	endpoint := "http://lab.example/api/search"
	e, err := New(Options{Include: []string{"http://lab.example"}, Requests: []RequestSpec{{URL: endpoint, Method: "POST", Headers: http.Header{"Content-Type": []string{"application/json"}}, Body: `{"username":"alice","limit":5}`}}, Threads: 1, Rate: 1000, MaxPages: 1, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("JSON SQLi replay changed method or content type: %s %q", r.Method, r.Header.Get("Content-Type"))
		}
		body, _ := io.ReadAll(r.Body)
		var input map[string]any
		if json.Unmarshal(body, &input) != nil {
			t.Fatalf("JSON sibling field lost: %s", body)
		}
		if input["username"] != "alice" && input["limit"] != float64(5) {
			t.Fatalf("probing username changed sibling JSON field: %s", body)
		}
		if strings.Contains(fmt.Sprint(input["username"]), "'") {
			return &http.Response{StatusCode: 500, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader("You have an error in your SQL syntax"))}, nil
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(strings.Repeat("<p>stable baseline content</p>", 12)))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	e.runRequestSpecs(context.Background(), e.options.Requests)
	if calls != 9 { // baseline plus two fields, each with reflection and bounded SQLi controls.
		t.Fatalf("unexpected bounded request count: %d", calls)
	}
	for _, finding := range e.result.Findings {
		if finding.Title == "Error-based SQL injection" {
			if finding.Status != "verified" || finding.Method != "POST" || !strings.Contains(finding.PoC, "Content-Type: application/json") || !strings.Contains(finding.PoC, `"limit":5`) {
				t.Fatalf("JSON SQLi evidence/PoC is incomplete: %+v", finding)
			}
			return
		}
	}
	t.Fatalf("JSON error-based SQLi not reproduced: %+v", e.result.Findings)
}

func TestExplicitPathTraversalCanaryRequiresBaselineAndRepeat(t *testing.T) {
	calls := 0
	const marker = "lab-file-canary-72b5"
	e, err := New(Options{Include: []string{"http://lab.example/read"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 20, Requests: []RequestSpec{{URL: "http://lab.example/read?filename=public.txt", Method: "GET", PathTraversal: &PathTraversalSpec{Parameter: "filename", Payload: "../../fixture/canary.txt", Marker: marker}}}, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		body := "ordinary response"
		if r.URL.Query().Get("filename") == "../../fixture/canary.txt" {
			body = "read: " + marker
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/plain"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	found := false
	for _, f := range r.Findings {
		if f.Title == "Path traversal canary retrieved" {
			found = f.Status == "potential" && !strings.Contains(f.Evidence, marker)
		}
	}
	if !found || calls < 3 {
		t.Fatalf("expected baseline + repeated canary evidence: calls=%d findings=%+v", calls, r.Findings)
	}
}

func TestPathTraversalWordlistRequestRequiresExplicitBoundedSelector(t *testing.T) {
	valid := RequestSpec{URL: "http://lab.example/read?filename=public", Method: "GET", PathTraversal: &PathTraversalSpec{Parameter: "filename", Wordlist: "lfi-path-test", CandidateContains: "etc/passwd", MaxCandidates: 12, Marker: "root:x:0:0"}}
	if err := validateRequest(valid); err != nil {
		t.Fatalf("valid explicit wordlist request rejected: %v", err)
	}
	cases := []PathTraversalSpec{
		{Parameter: "filename", Wordlist: "lfi-path-test", Marker: "root:x:0:0", MaxCandidates: 12},
		{Parameter: "filename", Wordlist: "lfi-path-test", CandidateContains: "etc/passwd", Marker: "root:x:0:0", MaxCandidates: 1001},
		{Parameter: "filename", Wordlist: "lfi-path-test", CandidateContains: "etc/passwd", Marker: "root:x:0:0", MaxCandidates: 2, Payload: "../etc/passwd"},
	}
	for _, p := range cases {
		if err := validateRequest(RequestSpec{URL: valid.URL, Method: valid.Method, PathTraversal: &p}); err == nil {
			t.Fatalf("invalid selector was accepted: %+v", p)
		}
	}
}

type fixtureWordlist struct {
	candidates []string
	byFilter   map[string][]string
}

func (f fixtureWordlist) Candidates(id, contains string, limit int) ([]string, int, int, int, int, string, error) {
	values := f.candidates
	if f.byFilter != nil {
		values = f.byFilter[contains]
	}
	selected := append([]string(nil), values...)
	return selected, len(selected), 0, 0, 0, "fixture-sha256", nil
}

func (f fixtureWordlist) ContentPaths(id, contains string, limit int) ([]string, int, int, int, int, string, error) {
	return f.Candidates(id, contains, limit)
}

func (f fixtureWordlist) ParameterNames(id, contains string, limit int) ([]string, int, int, int, int, string, error) {
	return f.Candidates(id, contains, limit)
}

func (f fixtureWordlist) ParameterNamesExact(id, name string, limit int) ([]string, int, int, int, int, string, error) {
	return f.Candidates(id, name, limit)
}

func (f fixtureWordlist) ParameterValues(id, contains, exact string, limit int) ([]string, int, int, int, int, string, error) {
	values := f.candidates
	if f.byFilter != nil {
		selector := contains
		if exact != "" {
			selector = exact
		}
		values = f.byFilter[selector]
	}
	selected := append([]string(nil), values...)
	if len(selected) > limit {
		selected = selected[:limit]
	}
	return selected, len(values), 0, 0, max(0, len(values)-len(selected)), "fixture-sha256", nil
}

func (f fixtureWordlist) XSSPayloads(id string, limit int) ([]string, int, int, int, int, string, error) {
	values := append([]string(nil), f.candidates...)
	if len(values) > limit {
		values = values[:limit]
	}
	return values, len(f.candidates), 0, 0, max(0, len(f.candidates)-len(values)), "fixture-sha256", nil
}

func TestContentDiscoveryValidationRequiresBoundedQuerylessGETDirectory(t *testing.T) {
	valid := RequestSpec{URL: "http://lab.example/", Method: "GET", ContentDiscovery: &ContentDiscoverySpec{Wordlist: "web-content-common", CandidateContains: "admin", MaxCandidates: 5}}
	if err := validateRequest(valid); err != nil {
		t.Fatalf("valid content discovery rejected: %v", err)
	}
	exact := RequestSpec{URL: "http://lab.example/", Method: "GET", ContentDiscovery: &ContentDiscoverySpec{Wordlist: "web-content-common", CandidateExact: "files", MaxCandidates: 1}}
	if err := validateRequest(exact); err != nil {
		t.Fatalf("valid exact content discovery rejected: %v", err)
	}
	automatic := RequestSpec{URL: "http://lab.example/", Method: "GET", ContentDiscovery: &ContentDiscoverySpec{Wordlist: "web-content-common", MaxCandidates: 5, Automatic: true}}
	if err := validateRequest(automatic); err != nil {
		t.Fatalf("bounded automatic discovery rejected: %v", err)
	}
	cases := []RequestSpec{
		{URL: "http://lab.example/?q=x", Method: "GET", ContentDiscovery: valid.ContentDiscovery},
		{URL: "http://lab.example/", Method: "POST", ContentDiscovery: valid.ContentDiscovery},
		{URL: "http://lab.example", Method: "GET", ContentDiscovery: valid.ContentDiscovery},
		{URL: "http://lab.example/", Method: "GET", ContentDiscovery: &ContentDiscoverySpec{Wordlist: "web-content-common", CandidateContains: "", MaxCandidates: 5}},
		{URL: "http://lab.example/", Method: "GET", ContentDiscovery: &ContentDiscoverySpec{Wordlist: "web-content-common", CandidateContains: "admin", MaxCandidates: 26}},
		{URL: "http://lab.example/", Method: "GET", ContentDiscovery: &ContentDiscoverySpec{Wordlist: "web-content-common", CandidateContains: "files", CandidateExact: "files", MaxCandidates: 1}},
	}
	for _, spec := range cases {
		if err := validateRequest(spec); err == nil {
			t.Fatalf("invalid content discovery accepted: %+v", spec)
		}
	}
}

func TestAutomaticContentDiscoveryOverlapsMainCrawl(t *testing.T) {
	rootStarted := make(chan struct{})
	candidateSeen := make(chan struct{})
	var rootOnce, candidateOnce sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			rootOnce.Do(func() { close(rootStarted) })
			select {
			case <-candidateSeen:
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<a href="/linked">linked</a>`))
			case <-time.After(2 * time.Second):
				http.Error(w, "timed out waiting for concurrent content probe", http.StatusGatewayTimeout)
			}
		case strings.Contains(r.URL.Path, ".anubis-missing-"):
			<-rootStarted
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("not found"))
		case r.URL.Path == "/hidden":
			select {
			case <-rootStarted:
				candidateOnce.Do(func() { close(candidateSeen) })
			default:
				t.Error("automatic directory candidate ran before crawl started")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("hidden endpoint"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	e, err := New(Options{Include: []string{server.URL}, AllowPrivate: true, Threads: 4, Rate: 1000, MaxPages: 3, MaxDepth: 1, MaxRequests: 40,
		WordlistSource: fixtureWordlist{candidates: []string{"hidden"}},
		Requests:       []RequestSpec{{URL: server.URL + "/", Method: http.MethodGet, ContentDiscovery: &ContentDiscoverySpec{Wordlist: "web-content-common", MaxCandidates: 1, Automatic: true}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	result := e.Run(context.Background())
	if len(result.WordlistRuns) != 1 || result.WordlistRuns[0].Tried != 1 || result.WordlistRuns[0].Matches != 1 {
		t.Fatalf("automatic content scan accounting = %+v", result.WordlistRuns)
	}
	foundHidden := false
	for _, endpoint := range result.Endpoints {
		foundHidden = foundHidden || strings.Contains(endpoint.URL, "/hidden")
	}
	if !foundHidden {
		t.Fatalf("hidden path was not merged into crawler results: %+v", result.Endpoints)
	}
}

func TestParameterFuzzingRequiresExplicitBoundedGETParameter(t *testing.T) {
	valid := RequestSpec{URL: "http://lab.example/search?q=baseline", Method: http.MethodGet, ParameterFuzzing: &ParameterFuzzingSpec{Parameter: "q", Wordlist: "parameter-special-chars", CandidateExact: "'", MaxCandidates: 1}}
	if err := validateRequest(valid); err != nil {
		t.Fatal(err)
	}
	cases := []RequestSpec{
		{URL: valid.URL, Method: http.MethodPost, ParameterFuzzing: valid.ParameterFuzzing},
		{URL: valid.URL, Method: http.MethodGet, ParameterFuzzing: &ParameterFuzzingSpec{Parameter: "password", Wordlist: "parameter-special-chars", MaxCandidates: 1}},
		{URL: valid.URL, Method: http.MethodGet, ParameterFuzzing: &ParameterFuzzingSpec{Parameter: "--worker", Wordlist: "parameter-special-chars", Verifier: "dalfox", MaxCandidates: 1}},
		{URL: valid.URL, Method: http.MethodGet, ParameterFuzzing: &ParameterFuzzingSpec{Parameter: "q", Wordlist: "other-list", MaxCandidates: 1}},
		{URL: "http://lab.example/search?q=one&q=two", Method: http.MethodGet, ParameterFuzzing: valid.ParameterFuzzing},
		{URL: valid.URL, Method: http.MethodGet, ParameterFuzzing: &ParameterFuzzingSpec{Parameter: "q", Wordlist: "parameter-special-chars", CandidateContains: "'", CandidateExact: "'", MaxCandidates: 1}},
		{URL: valid.URL, Method: http.MethodGet, ParameterFuzzing: &ParameterFuzzingSpec{Parameter: "q", Wordlist: "parameter-special-chars", MaxCandidates: 26}},
	}
	for _, spec := range cases {
		if err := validateRequest(spec); err == nil {
			t.Fatalf("unsafe parameter fuzz spec accepted: %+v", spec.ParameterFuzzing)
		}
	}
	tokenAwareDalfox := RequestSpec{URL: valid.URL, Method: http.MethodGet,
		TokenSourceURL: "http://lab.example/token", TokenField: "csrf",
		ParameterFuzzing: &ParameterFuzzingSpec{Parameter: "q", Wordlist: "parameter-special-chars", Verifier: "dalfox", MaxCandidates: 1}}
	if err := validateRequest(tokenAwareDalfox); err != nil {
		t.Fatalf("valid token-aware Dalfox candidate rejected: %v", err)
	}
}

func TestXSSPayloadFuzzingRequiresOneBoundedGETParameterAndDalfox(t *testing.T) {
	valid := RequestSpec{URL: "http://lab.example/search?q=baseline", Method: http.MethodGet,
		XSSPayloadFuzzing: &XSSPayloadFuzzingSpec{Parameter: "q", Wordlist: "xss-polyglot-ultimate", Verifier: "dalfox", MaxCandidates: 1}}
	if err := validateRequest(valid); err != nil {
		t.Fatalf("valid XSS candidate spec rejected: %v", err)
	}
	cases := []RequestSpec{
		{URL: "http://lab.example/search?q=one&q=two", Method: http.MethodGet, XSSPayloadFuzzing: valid.XSSPayloadFuzzing},
		{URL: valid.URL, Method: http.MethodPost, XSSPayloadFuzzing: valid.XSSPayloadFuzzing},
		{URL: valid.URL, Method: http.MethodGet, XSSPayloadFuzzing: &XSSPayloadFuzzingSpec{Parameter: "password", Wordlist: "xss-polyglot-ultimate", Verifier: "dalfox", MaxCandidates: 1}},
		{URL: valid.URL, Method: http.MethodGet, XSSPayloadFuzzing: &XSSPayloadFuzzingSpec{Parameter: "q", Wordlist: "other", Verifier: "dalfox", MaxCandidates: 1}},
		{URL: valid.URL, Method: http.MethodGet, XSSPayloadFuzzing: &XSSPayloadFuzzingSpec{Parameter: "q", Wordlist: "xss-polyglot-ultimate", Verifier: "none", MaxCandidates: 1}},
		{URL: valid.URL, Method: http.MethodGet, XSSPayloadFuzzing: &XSSPayloadFuzzingSpec{Parameter: "q", Wordlist: "xss-polyglot-ultimate", Verifier: "dalfox", MaxCandidates: 2}},
	}
	for _, spec := range cases {
		if err := validateRequest(spec); err == nil {
			t.Fatalf("invalid XSS candidate spec accepted: %+v", spec.XSSPayloadFuzzing)
		}
	}
}

func TestSecListsXSSRawReflectionQueuesOnlyDalfoxLead(t *testing.T) {
	const candidate = `jaVasCript:/*-/*\` + "`" + `/*\` + "`" + `/*'/*"/**/(/* */oNcliCk=alert() )//%0D%0A%0d%0a//</stYle/</titLe/</teXtarEa/</scRipt/--!>\x3csVg/<sVg/oNloAd=alert()//>\x3e`
	for _, escaped := range []bool{false, true} {
		t.Run(fmt.Sprintf("escaped_%v", escaped), func(t *testing.T) {
			requests := 0
			candidateRequests := 0
			e, err := New(Options{Include: []string{"http://lab.example/search"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 20,
				WordlistSource: fixtureWordlist{candidates: []string{candidate}},
				Requests: []RequestSpec{{URL: "http://lab.example/search?q=baseline", Method: http.MethodGet,
					XSSPayloadFuzzing: &XSSPayloadFuzzingSpec{Parameter: "q", Wordlist: "xss-polyglot-ultimate", Verifier: "dalfox", MaxCandidates: 1}}},
				Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					requests++
					body := "<html><p>safe</p></html>"
					if q := r.URL.Query().Get("q"); q == candidate {
						candidateRequests++
						if escaped {
							body = "<html><p>" + html.EscapeString(q) + "</p></html>"
						} else {
							body = "<html><p>" + q + "</p></html>"
						}
					}
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/html; charset=utf-8"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
				})})
			if err != nil {
				t.Fatal(err)
			}
			r := e.Run(context.Background())
			serialized, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(serialized), candidate) {
				t.Fatal("raw SecLists payload was persisted in result JSON")
			}
			if len(r.WordlistRuns) != 1 || r.WordlistRuns[0].Tried != 1 {
				t.Fatalf("XSS corpus run missing accounting: %+v", r.WordlistRuns)
			}
			queued := e.DalfoxCandidates()
			if escaped {
				if r.WordlistRuns[0].Matches != 0 || len(queued) != 0 {
					t.Fatalf("escaped response became XSS lead: run=%+v queued=%+v", r.WordlistRuns[0], queued)
				}
			} else {
				if r.WordlistRuns[0].Matches != 1 || len(queued) != 1 || queued[0].Parameter != "q" || queued[0].URL != "http://lab.example/search?q=baseline" {
					t.Fatalf("stable raw reflection did not queue exact Dalfox lead: run=%+v queued=%+v", r.WordlistRuns[0], queued)
				}
				if candidateRequests != 2 {
					t.Fatalf("raw reflection was not repeated for stability: %d requests", candidateRequests)
				}
			}
			for _, finding := range r.Findings {
				if finding.Status == "potential" || finding.Status == "verified" {
					t.Fatalf("corpus match became a vulnerability finding before Dalfox: %+v", finding)
				}
			}
			if requests == 0 {
				t.Fatal("expected local fixture requests")
			}
		})
	}
}

func TestTokenAwareParameterFuzzingPositiveAndEscapedNegative(t *testing.T) {
	for _, escaped := range []bool{false, true} {
		t.Run(fmt.Sprintf("escaped_%v", escaped), func(t *testing.T) {
			tokenNumber := 0
			currentToken := ""
			e, err := New(Options{Include: []string{"http://lab.example"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 40,
				WordlistSource: fixtureWordlist{candidates: []string{"<"}},
				Requests: []RequestSpec{{URL: "http://lab.example/search?q=baseline", Method: http.MethodGet,
					TokenSourceURL: "http://lab.example/token", TokenField: "csrf",
					ParameterFuzzing: &ParameterFuzzingSpec{Parameter: "q", Wordlist: "parameter-special-chars", CandidateExact: "<", Verifier: "none", MaxCandidates: 1}}},
				Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					body := "ok"
					if r.URL.Path == "/token" {
						tokenNumber++
						currentToken = fmt.Sprintf("csrf-secret-%d", tokenNumber)
						body = `<input name="csrf" value="` + currentToken + `">`
					} else if r.URL.Path == "/search" {
						if currentToken == "" || r.URL.Query().Get("csrf") != currentToken {
							return &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader("stale token"))}, nil
						}
						value := r.URL.Query().Get("q")
						if escaped {
							value = html.EscapeString(value)
						}
						body = `<html><input name="csrf" value="` + currentToken + `"><p>` + value + `</p></html>`
					}
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/html; charset=utf-8"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
				})})
			if err != nil {
				t.Fatal(err)
			}
			r := e.Run(context.Background())
			minimumTokens := 3 // seed request, explicit baseline and repeated control
			if !escaped {
				minimumTokens = 4 // raw reflection lead gets a repeated confirmation
			}
			if tokenNumber < minimumTokens {
				t.Fatalf("fresh nonce was not fetched for each required request (min %d): %d issues=%+v", minimumTokens, tokenNumber, r.Issues)
			}
			if len(r.WordlistRuns) != 1 || r.WordlistRuns[0].Tried != 1 {
				t.Fatalf("token-aware candidate accounting wrong: %+v", r.WordlistRuns)
			}
			if escaped && r.WordlistRuns[0].Matches != 0 {
				t.Fatalf("escaped patched response yielded a lead: %+v", r.WordlistRuns[0])
			}
			if !escaped && r.WordlistRuns[0].Matches != 1 {
				t.Fatalf("raw reflection positive did not yield a lead: %+v", r.WordlistRuns[0])
			}
			encoded, _ := json.Marshal(r)
			if strings.Contains(string(encoded), "csrf-secret-") || strings.Contains(e.Scrub(currentToken), "csrf-secret-") {
				t.Fatal("rotating CSRF token leaked through result or scrubber")
			}
		})
	}
}

func TestNormalizeHTMLTokenHandlesDVWASingleQuotedInput(t *testing.T) {
	one := []byte(`<html><input type='hidden' name='user_token' value='token-one' /><p>Hello</p></html>`)
	two := []byte(`<html><input type='hidden' name='user_token' value='token-two' /><p>Hello</p></html>`)
	if gotOne, gotTwo := string(normalizeHTMLToken(one, "user_token")), string(normalizeHTMLToken(two, "user_token")); gotOne != gotTwo {
		t.Fatalf("fresh token value was not normalized without changing markup: %q != %q", gotOne, gotTwo)
	}
}

func TestParameterResponseSignatureNormalizesFreshCSRFToken(t *testing.T) {
	makeResponse := func(token string) response {
		return response{Status: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: []byte("<html><input type='hidden' name='user_token' value='" + token + "' /><p>Stable</p></html>")}
	}
	first := parameterResponseSignature(makeResponse("first-token"), "http://lab.example/x?Submit=Submit", "", "", "user_token")
	second := parameterResponseSignature(makeResponse("second-token"), "http://lab.example/x?Submit=Submit", "", "", "user_token")
	if first != second {
		t.Fatalf("fresh CSRF tokens made the parameter baseline unstable: %q != %q", first, second)
	}
	changed := response{Status: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: []byte("<html><input type='hidden' name='user_token' value='third-token' /><p>Changed</p></html>")}
	if first == parameterResponseSignature(changed, "http://lab.example/x?Submit=Submit", "", "", "user_token") {
		t.Fatal("token normalization hid a real response change")
	}
}

func TestContentResponseSignatureNormalizesDynamic404PathAndTimestamp(t *testing.T) {
	firstURL := "http://lab.example/WebWolf/.anubis-missing-scan-a"
	secondURL := "http://lab.example/WebWolf/.anubis-missing-scan-b"
	first := response{Status: http.StatusNotFound, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: []byte(`{"timestamp":"2026-11-01T11:48:58.451Z","status":404,"error":"Not Found","path":"/WebWolf/.anubis-missing-scan-a"}`)}
	second := response{Status: http.StatusNotFound, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: []byte(`{"timestamp":"2026-11-01T11:48:58.456Z","status":404,"error":"Not Found","path":"/WebWolf/.anubis-missing-scan-b"}`)}
	if a, b := contentResponseSignature(first, firstURL), contentResponseSignature(second, secondURL); a != b {
		t.Fatalf("same-shaped dynamic 404 controls were not normalized:\n%s\n%s", a, b)
	}
}

func TestContentResponseSignatureNormalizesSpringHTML404Timestamp(t *testing.T) {
	firstURL := "http://lab.example/VulnerableApp/.anubis-missing-a"
	secondURL := "http://lab.example/VulnerableApp/.anubis-missing-b"
	makeResponse := func(timestamp, suffix string) response {
		return response{Status: http.StatusNotFound, Header: http.Header{"Content-Type": []string{"text/html;charset=UTF-8"}}, Body: []byte("<html><div id='created'>" + timestamp + "</div><p>" + suffix + "</p></html>")}
	}
	a := contentResponseSignature(makeResponse("Mon Dec 07 18:14:37 UTC 2026", "/VulnerableApp/.anubis-missing-a"), firstURL)
	b := contentResponseSignature(makeResponse("Mon Dec 07 18:14:38 UTC 2026", "/VulnerableApp/.anubis-missing-b"), secondURL)
	if a != b {
		t.Fatalf("dynamic Spring 404 controls differ: %q != %q", a, b)
	}
	changed := contentResponseSignature(makeResponse("Mon Dec 07 18:14:38 UTC 2026", "different route content"), secondURL)
	if a == changed {
		t.Fatal("timestamp normalization hid a substantive body change")
	}
}

func TestParameterFuzzingRecordsStableLeadButNotFinding(t *testing.T) {
	var values []string
	e, err := New(Options{Include: []string{"http://lab.example/search"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 40,
		WordlistSource: fixtureWordlist{candidates: []string{"!"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/search?q=baseline", Method: http.MethodGet, ParameterFuzzing: &ParameterFuzzingSpec{Parameter: "q", Wordlist: "parameter-special-chars", CandidateExact: "!", MaxCandidates: 1}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			value := r.URL.Query().Get("q")
			values = append(values, value)
			body := "ordinary"
			if value == "!" {
				body = "stable alternate response"
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/plain"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	if len(r.WordlistRuns) != 1 || r.WordlistRuns[0].Tried != 1 || r.WordlistRuns[0].Matches != 1 {
		t.Fatalf("stable lead not accounted: %+v", r.WordlistRuns)
	}
	if len(r.Findings) != 0 {
		t.Fatalf("candidate response difference promoted without verifier: %+v", r.Findings)
	}
	if len(values) < 4 { // seed, repeated control, candidate, confirmation
		t.Fatalf("candidate did not receive a repeat control/confirmation: %v", values)
	}
}

func TestParameterFuzzingPatchedControlHasNoLead(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example/search"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 40,
		WordlistSource: fixtureWordlist{candidates: []string{"!", "'"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/search?q=baseline", Method: http.MethodGet, ParameterFuzzing: &ParameterFuzzingSpec{Parameter: "q", Wordlist: "parameter-special-chars", Verifier: "dalfox", MaxCandidates: 2}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/html; charset=utf-8"}}, Body: io.NopCloser(strings.NewReader("<html><p>constant safe response</p></html>"))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	if len(r.WordlistRuns) != 1 || r.WordlistRuns[0].Matches != 0 || r.WordlistRuns[0].Tried != 2 || r.WordlistRuns[0].Untried != 0 {
		t.Fatalf("patched-control accounting incorrect: %+v", r.WordlistRuns)
	}
	for _, issue := range r.Issues {
		if issue.Stage == "discovery" {
			t.Fatalf("patched control produced a lead: %+v", issue)
		}
	}
	if queued := e.DalfoxCandidates(); len(queued) != 0 {
		t.Fatalf("patched HTML control queued for Dalfox: %v", queued)
	}
}

func TestParameterFuzzingCanQueueStableHTMLLeadForDalfox(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example/search"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 40,
		WordlistSource: fixtureWordlist{candidates: []string{"!"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/search?q=baseline", Method: http.MethodGet, ParameterFuzzing: &ParameterFuzzingSpec{Parameter: "q", Wordlist: "parameter-special-chars", CandidateExact: "!", Verifier: "dalfox", MaxCandidates: 1}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			body := "<html><p>ordinary</p></html>"
			if r.URL.Query().Get("q") == "!" {
				body = "<html><p>changed</p></html>"
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/html; charset=utf-8"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	queued := e.DalfoxCandidates()
	if len(queued) != 1 || queued[0].URL != "http://lab.example/search?q=baseline" || queued[0].Parameter != "q" {
		t.Fatalf("stable HTML lead not queued for Dalfox: %v; result=%+v", queued, r.WordlistRuns)
	}
	for _, finding := range r.Findings {
		if finding.Status == "verified" || finding.Status == "potential" {
			t.Fatalf("lead was incorrectly promoted before Dalfox ran: %+v", finding)
		}
	}
}

func TestParameterFuzzingDoesNotQueueNonHTMLForDalfox(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example/search"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 40,
		WordlistSource: fixtureWordlist{candidates: []string{"!"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/search?q=baseline", Method: http.MethodGet, ParameterFuzzing: &ParameterFuzzingSpec{Parameter: "q", Wordlist: "parameter-special-chars", CandidateExact: "!", Verifier: "dalfox", MaxCandidates: 1}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			body := "ordinary"
			if r.URL.Query().Get("q") == "!" {
				body = "changed"
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	e.Run(context.Background())
	if queued := e.DalfoxCandidates(); len(queued) != 0 {
		t.Fatalf("non-HTML lead queued for Dalfox: %v", queued)
	}
}

func TestParameterFuzzingEscapedHTMLPatchedControlHasNoLead(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example/search"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 40,
		WordlistSource: fixtureWordlist{candidates: []string{"<"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/search?q=baseline", Method: http.MethodGet, ParameterFuzzing: &ParameterFuzzingSpec{Parameter: "q", Wordlist: "parameter-special-chars", CandidateExact: "<", Verifier: "dalfox", MaxCandidates: 1}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			body := "<html><p>" + html.EscapeString(r.URL.Query().Get("q")) + "</p></html>"
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/html; charset=utf-8"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	if len(r.WordlistRuns) != 1 || r.WordlistRuns[0].Matches != 0 || r.WordlistRuns[0].Tried != 1 {
		t.Fatalf("escaped patched response produced a lead: %+v", r.WordlistRuns)
	}
	if queued := e.DalfoxCandidates(); len(queued) != 0 {
		t.Fatalf("escaped patched response queued for Dalfox: %v", queued)
	}
}

func TestContentDiscoveryReportsOnlyPathsDifferentFromStableSoft404(t *testing.T) {
	var requests []string
	e, err := New(Options{Include: []string{"http://lab.example/"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 40,
		WordlistSource: fixtureWordlist{candidates: []string{"admin.php", "../admin.php", "admin.php"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/", Method: "GET", ContentDiscovery: &ContentDiscoverySpec{Wordlist: "web-content-common", CandidateContains: "admin", MaxCandidates: 5}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			requests = append(requests, r.URL.Path)
			status, body := http.StatusNotFound, "<h1>Not found "+r.URL.Path+"</h1>"
			if r.URL.Path == "/" {
				status, body = http.StatusOK, "<h1>Home</h1>"
			} else if r.URL.Path == "/admin.php" {
				status, body = http.StatusOK, "<h1>Admin portal</h1>"
			}
			return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	if len(r.WordlistRuns) != 1 {
		t.Fatalf("content discovery accounting missing: %+v", r.WordlistRuns)
	}
	w := r.WordlistRuns[0]
	if w.Mode != "content-discovery" || w.Selected != 1 || w.Filtered != 1 || w.Deduplicated != 1 || w.Tried != 1 || w.Untried != 0 || w.Matches != 1 || w.StopReason != "candidate-paths-differ-from-not-found-control" {
		t.Fatalf("unexpected content discovery accounting: %+v", w)
	}
	found, maliciousSent := false, false
	for _, endpoint := range r.Endpoints {
		if endpoint.Source == "wordlist:web-content-common" && endpoint.URL == "http://lab.example/admin.php" && endpoint.StatusCode == http.StatusOK {
			found = true
		}
	}
	for _, requestPath := range requests {
		if strings.Contains(requestPath, "..") {
			maliciousSent = true
		}
	}
	if !found || maliciousSent {
		t.Fatalf("content discovery path result mismatch: found=%t maliciousSent=%t endpoints=%+v requests=%q", found, maliciousSent, r.Endpoints, requests)
	}
	for _, finding := range r.Findings {
		if finding.Title == "Content path discovered" {
			t.Fatalf("route discovery was promoted to a vulnerability: %+v", finding)
		}
	}
}

func TestContentDiscoverySuppressesStableSoft404(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example/"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 30,
		WordlistSource: fixtureWordlist{candidates: []string{"login.php"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/", Method: "GET", ContentDiscovery: &ContentDiscoverySpec{Wordlist: "web-content-common", CandidateContains: "login.php", MaxCandidates: 5}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			body := "<html><h1>Not found " + r.URL.Path + "</h1></html>"
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	if len(r.WordlistRuns) != 1 || r.WordlistRuns[0].Matches != 0 || r.WordlistRuns[0].StopReason != "candidate-list-exhausted-no-path-difference" {
		t.Fatalf("stable soft-404 was not suppressed: %+v", r.WordlistRuns)
	}
	for _, endpoint := range r.Endpoints {
		if endpoint.Source == "wordlist:web-content-common" {
			t.Fatalf("soft-404 candidate appeared as a discovered endpoint: %+v", endpoint)
		}
	}
}

func TestContentDiscoverySpringTimestampSoft404StillFindsRealRoute(t *testing.T) {
	sequence := 0
	e, err := New(Options{Include: []string{"http://lab.example/VulnerableApp/"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 30,
		WordlistSource: fixtureWordlist{candidates: []string{"admin", "health"}},
		Requests: []RequestSpec{{URL: "http://lab.example/VulnerableApp/", Method: http.MethodGet,
			ContentDiscovery: &ContentDiscoverySpec{Wordlist: "web-content-common", CandidateContains: "", MaxCandidates: 2, Automatic: true}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			sequence++
			body := fmt.Sprintf("<html><p>Mon Dec 07 18:14:%02d UTC 2026</p><p>%s</p></html>", sequence, r.URL.Path)
			if r.URL.Path == "/VulnerableApp/health" {
				body = "<html><p>Healthy service</p></html>"
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	if len(r.WordlistRuns) != 1 || r.WordlistRuns[0].Tried != 2 || r.WordlistRuns[0].Matches != 1 {
		t.Fatalf("dynamic soft-404 should be suppressed while real route remains visible: %+v issues=%+v", r.WordlistRuns, r.Issues)
	}
	for _, endpoint := range r.Endpoints {
		if endpoint.Source == "wordlist:web-content-common" && endpoint.URL != "http://lab.example/VulnerableApp/health" {
			t.Fatalf("soft-404 became a route lead: %+v", endpoint)
		}
	}
}

func TestContentDiscoveryNormalizesTimestampSoft404AndIgnores404Candidates(t *testing.T) {
	var sequence int
	var candidateRequests []int
	e, err := New(Options{Include: []string{"http://lab.example/"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 30,
		WordlistSource: fixtureWordlist{candidates: []string{"admin.php", "admin-service"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/", Method: "GET", ContentDiscovery: &ContentDiscoverySpec{Wordlist: "web-content-common", CandidateContains: "admin", MaxCandidates: 2}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			sequence++
			if r.URL.Path == "/admin.php" || r.URL.Path == "/admin-service" {
				candidateRequests = append(candidateRequests, sequence)
				body := fmt.Sprintf(`{"timestamp":"2026-11-01T04:42:%02d.123+00:00","status":404,"error":"Not Found","path":%q}`, sequence, r.URL.Path)
				return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
			}
			body := fmt.Sprintf(`{"timestamp":"2026-11-01T04:42:%02d.123+00:00","status":404,"error":"Not Found","path":%q}`, sequence, r.URL.Path)
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	if len(candidateRequests) != 2 || len(r.WordlistRuns) != 1 || r.WordlistRuns[0].Matches != 0 || r.WordlistRuns[0].StopReason != "candidate-list-exhausted-no-path-difference" {
		t.Fatalf("dynamic soft-404 or 404 candidates were reported: candidateRequests=%v runs=%+v endpoints=%+v", candidateRequests, r.WordlistRuns, r.Endpoints)
	}
	for _, endpoint := range r.Endpoints {
		if endpoint.Source == "wordlist:web-content-common" {
			t.Fatalf("404 candidate became an endpoint lead: %+v", endpoint)
		}
	}
}

func TestContentDiscoveryStopsOnUnstableNotFoundControls(t *testing.T) {
	sequence, candidateRequests := 0, 0
	e, err := New(Options{Include: []string{"http://lab.example/"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 30,
		WordlistSource: fixtureWordlist{candidates: []string{"admin.php"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/", Method: "GET", ContentDiscovery: &ContentDiscoverySpec{Wordlist: "web-content-common", CandidateContains: "admin", MaxCandidates: 5}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			body := "<h1>Not found</h1>"
			if r.URL.Path == "/" {
				body = "<h1>Home</h1>"
			} else if r.URL.Path == "/admin.php" {
				candidateRequests++
				body = "<h1>Admin</h1>"
			} else {
				sequence++
				body = fmt.Sprintf("<h1>Not found %d</h1>", sequence)
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	if candidateRequests != 0 || len(r.WordlistRuns) != 1 || r.WordlistRuns[0].StopReason != "unstable-not-found-control" || r.WordlistRuns[0].Tried != 0 || r.WordlistRuns[0].Untried != 1 {
		t.Fatalf("unstable soft-404 controls did not fail closed: requests=%d runs=%+v issues=%+v", candidateRequests, r.WordlistRuns, r.Issues)
	}
}

func TestContentDiscoveryBudgetStopReportsUntriedCandidate(t *testing.T) {
	candidateRequests := 0
	e, err := New(Options{Include: []string{"http://lab.example/"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 3,
		WordlistSource: fixtureWordlist{candidates: []string{"admin.php"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/", Method: "GET", ContentDiscovery: &ContentDiscoverySpec{Wordlist: "web-content-common", CandidateContains: "admin", MaxCandidates: 1}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/admin.php" {
				candidateRequests++
			}
			return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader("not found " + r.URL.Path))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	if candidateRequests != 0 || len(r.WordlistRuns) != 1 {
		t.Fatalf("candidate escaped exhausted request budget: requests=%d runs=%+v", candidateRequests, r.WordlistRuns)
	}
	w := r.WordlistRuns[0]
	if !w.BudgetLimited || w.Tried != 0 || w.Untried != 1 || w.StopReason != "request-budget-exhausted" {
		t.Fatalf("content discovery budget coverage misreported: %+v", w)
	}
}

func TestParameterDiscoveryValidationIsExplicitAndQuerylessGET(t *testing.T) {
	valid := &ParameterDiscoverySpec{Wordlist: "web-parameter-names", CandidateContains: "search", MaxCandidates: 5}
	if err := validateRequest(RequestSpec{URL: "http://lab.example/", Method: "GET", ParameterDiscovery: valid}); err != nil {
		t.Fatalf("valid parameter discovery rejected: %v", err)
	}
	if err := validateRequest(RequestSpec{URL: "http://lab.example/?Submit=Submit", Method: "GET", ParameterDiscovery: valid}); err != nil {
		t.Fatalf("operator-supplied GET control query rejected: %v", err)
	}
	withValue := *valid
	withValue.CandidateValue = "1"
	if err := validateRequest(RequestSpec{URL: "http://lab.example/", Method: "GET", ParameterDiscovery: &withValue}); err != nil {
		t.Fatalf("plain operator-supplied candidate value rejected: %v", err)
	}
	for _, spec := range []RequestSpec{
		{URL: "http://lab.example/?bad=%", Method: "GET", ParameterDiscovery: valid},
		{URL: "http://lab.example/#fragment", Method: "GET", ParameterDiscovery: valid},
		{URL: "http://lab.example/", Method: "POST", ParameterDiscovery: valid},
		{URL: "http://lab.example/", Method: "GET", ParameterDiscovery: &ParameterDiscoverySpec{Wordlist: "other", CandidateContains: "search", MaxCandidates: 5}},
		{URL: "http://lab.example/", Method: "GET", ParameterDiscovery: &ParameterDiscoverySpec{Wordlist: "web-parameter-names", CandidateContains: "", MaxCandidates: 5}},
		{URL: "http://lab.example/", Method: "GET", ParameterDiscovery: &ParameterDiscoverySpec{Wordlist: "web-parameter-names", CandidateContains: "search", CandidateExact: "search", MaxCandidates: 5}},
		{URL: "http://lab.example/", Method: "GET", ParameterDiscovery: &ParameterDiscoverySpec{Wordlist: "web-parameter-names", CandidateExact: "id", CandidateValue: "' OR 1=1", MaxCandidates: 1}},
		{URL: "http://lab.example/", Method: "GET", ParameterDiscovery: &ParameterDiscoverySpec{Wordlist: "web-parameter-names", CandidateContains: "search", MaxCandidates: 26}},
	} {
		if err := validateRequest(spec); err == nil {
			t.Fatalf("invalid parameter discovery accepted: %+v", spec)
		}
	}
}

func TestParameterDiscoveryUsesStableGETCandidatesThenQueuesBuiltInChecks(t *testing.T) {
	var candidateRequests, downstreamVerifierRequests int
	controlQueryChanged := false
	var changedQueries []string
	candidateMarker := ""
	transport := roundTrip(func(r *http.Request) (*http.Response, error) {
		if (r.URL.Query().Has("search") || r.URL.Query().Has("mode")) && r.URL.Query().Get("mode") != "static" {
			controlQueryChanged = true
			changedQueries = append(changedQueries, r.URL.String())
		}
		body := "home"
		if value := r.URL.Query().Get("search"); value != "" {
			if strings.HasPrefix(value, "anubis") {
				if candidateMarker == "" {
					candidateMarker = value
				}
				if value == candidateMarker {
					candidateRequests++
				} else {
					downstreamVerifierRequests++
				}
				body = "results for " + value
			} else {
				downstreamVerifierRequests++
				body = "results for " + value
			}
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	e, err := New(Options{Include: []string{"http://lab.example/"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 100,
		WordlistSource: fixtureWordlist{candidates: []string{"search", "delete", "password"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/?mode=static", Method: "GET", ParameterDiscovery: &ParameterDiscoverySpec{Wordlist: "web-parameter-names", CandidateContains: "search", MaxCandidates: 5}}},
		Transport:      transport})
	if err != nil {
		t.Fatal(err)
	}
	e.runRequestSpecs(context.Background(), e.options.Requests)
	r := e.result
	if len(r.WordlistRuns) != 1 {
		t.Fatalf("parameter discovery accounting missing: %+v", r.WordlistRuns)
	}
	w := r.WordlistRuns[0]
	if w.Mode != "parameter-discovery" || w.Selected != 1 || w.Tried != 1 || w.Untried != 0 || w.Matches != 1 || w.StopReason != "candidate-parameters-differ-from-baseline" {
		t.Fatalf("unexpected parameter discovery accounting: %+v", w)
	}
	if candidateRequests != 3 { // two stability requests plus the baseline for the verifier.
		t.Fatalf("candidate should be repeated once then sent to the verifier; got %d requests", candidateRequests)
	}
	if downstreamVerifierRequests == 0 {
		t.Fatal("differing parameter candidate was not queued for built-in verification")
	}
	if controlQueryChanged {
		t.Fatalf("operator-supplied control query was dropped or modified during discovery/verifier requests: %q", changedQueries)
	}
	found := false
	for _, endpoint := range r.Endpoints {
		if endpoint.Source == "wordlist:web-parameter-names" && strings.Contains(endpoint.URL, "search=") {
			found = true
		}
	}
	if !found {
		t.Fatalf("parameter lead endpoint missing: %+v", r.Endpoints)
	}
}

func TestParameterDiscoveryDropsUnstableCandidateResponse(t *testing.T) {
	var count, candidateRequests int
	e, err := New(Options{Include: []string{"http://lab.example/"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 40,
		WordlistSource: fixtureWordlist{candidates: []string{"search"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/", Method: "GET", ParameterDiscovery: &ParameterDiscoverySpec{Wordlist: "web-parameter-names", CandidateContains: "search", MaxCandidates: 1}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			body := "home"
			if r.URL.Query().Get("search") != "" {
				candidateRequests++
				count++
				body = fmt.Sprintf("dynamic result %d", count)
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	if candidateRequests != 2 || len(r.WordlistRuns) != 1 || r.WordlistRuns[0].Matches != 0 {
		t.Fatalf("unstable candidate response was accepted: requests=%d runs=%+v", candidateRequests, r.WordlistRuns)
	}
}

func TestParameterDiscoveryDoesNotReplaceOperatorControlValue(t *testing.T) {
	var candidateRequests int
	e, err := New(Options{Include: []string{"http://lab.example/"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 20,
		WordlistSource: fixtureWordlist{candidates: []string{"search"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/?search=operator-value", Method: "GET", ParameterDiscovery: &ParameterDiscoverySpec{Wordlist: "web-parameter-names", CandidateExact: "search", MaxCandidates: 1}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Query().Get("search") != "operator-value" {
				candidateRequests++
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader("stable response"))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	e.runRequestSpecs(context.Background(), e.options.Requests)
	if candidateRequests != 0 || len(e.result.WordlistRuns) != 1 {
		t.Fatalf("operator control was replaced by parameter candidate: requests=%d runs=%+v", candidateRequests, e.result.WordlistRuns)
	}
	run := e.result.WordlistRuns[0]
	if run.Selected != 0 || run.Filtered != 1 || run.StopReason != "candidate-names-collide-with-control-query" {
		t.Fatalf("control-query collision was misreported: %+v", run)
	}
}

func TestParameterDiscoveryFailsClosedOnUnstableBaseline(t *testing.T) {
	var sequence, candidateRequests int
	e, err := New(Options{Include: []string{"http://lab.example/"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 20,
		WordlistSource: fixtureWordlist{candidates: []string{"search"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/", Method: "GET", ParameterDiscovery: &ParameterDiscoverySpec{Wordlist: "web-parameter-names", CandidateContains: "search", MaxCandidates: 1}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			body := "home"
			if r.URL.RawQuery != "" {
				candidateRequests++
			}
			sequence++
			body += fmt.Sprint(sequence)
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	e.runRequestSpecs(context.Background(), e.options.Requests)
	if candidateRequests != 0 || len(e.result.WordlistRuns) != 1 || e.result.WordlistRuns[0].StopReason != "unstable-baseline-control" || e.result.WordlistRuns[0].Untried != 1 {
		t.Fatalf("unstable baseline did not fail closed: requests=%d runs=%+v", candidateRequests, e.result.WordlistRuns)
	}
}

func TestParameterDiscoveryBudgetAfterFirstAttemptAccountsTriedAndUntried(t *testing.T) {
	var candidateRequests int
	e, err := New(Options{Include: []string{"http://lab.example/"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxDepth: 0, MaxRequests: 3,
		WordlistSource: fixtureWordlist{candidates: []string{"search-one", "search-two"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/", Method: "GET", ParameterDiscovery: &ParameterDiscoverySpec{Wordlist: "web-parameter-names", CandidateContains: "search", MaxCandidates: 2}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.RawQuery != "" {
				candidateRequests++
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader("stable response"))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	e.runRequestSpecs(context.Background(), e.options.Requests)
	if candidateRequests != 1 || len(e.result.WordlistRuns) != 1 {
		t.Fatalf("budget did not stop during first candidate: requests=%d runs=%+v", candidateRequests, e.result.WordlistRuns)
	}
	got := e.result.WordlistRuns[0]
	if got.Tried != 1 || got.Untried != 1 || !got.BudgetLimited || got.StopReason != "request-budget-exhausted" {
		t.Fatalf("budget coverage misaccounted: %+v", got)
	}
}

func TestWordlistTraversalConfirmsMarkerAndStopsInOrder(t *testing.T) {
	const marker = "fixture-root-marker"
	var sent []string
	e, err := New(Options{Include: []string{"http://lab.example/"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 30,
		WordlistSource: fixtureWordlist{candidates: []string{"../../candidate-one", "../../candidate-two", "../../etc/passwd", "../../candidate-four"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/read?filename=public.txt", Method: "GET", PathTraversal: &PathTraversalSpec{Parameter: "filename", Wordlist: "lfi-path-test", CandidateContains: "passwd", MaxCandidates: 4, Marker: marker}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			body := "ordinary"
			if r.URL.Path == "/read" {
				candidate := r.URL.Query().Get("filename")
				if candidate != "public.txt" {
					sent = append(sent, candidate)
				}
				if candidate == "../../etc/passwd" {
					body = marker
				}
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/plain"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	if len(sent) != 4 || sent[0] != "../../candidate-one" || sent[1] != "../../candidate-two" || sent[2] != "../../etc/passwd" || sent[3] != "../../etc/passwd" {
		t.Fatalf("unexpected deterministic request order/repeat: %q", sent)
	}
	if len(r.WordlistRuns) != 1 {
		t.Fatalf("wordlist accounting missing: %+v", r.WordlistRuns)
	}
	w := r.WordlistRuns[0]
	if w.SHA256 != "fixture-sha256" || w.Selected != 4 || w.Tried != 3 || w.Untried != 1 || w.Matches != 1 || w.StopReason != "marker-reproduced" {
		t.Fatalf("unexpected successful coverage: %+v", w)
	}
	found := false
	for _, f := range r.Findings {
		if f.Title == "Path traversal canary retrieved" {
			found = f.Status == "potential" && !strings.Contains(f.Evidence, marker)
		}
	}
	if !found {
		t.Fatalf("canary finding missing or disclosed marker: %+v", r.Findings)
	}
}

func TestWordlistTraversalReportsBudgetStopAndUntriedCandidates(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example/"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 4,
		WordlistSource: fixtureWordlist{candidates: []string{"../../one", "../../two", "../../three", "../../four"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/read?filename=public.txt", Method: "GET", PathTraversal: &PathTraversalSpec{Parameter: "filename", Wordlist: "lfi-path-test", CandidateContains: "etc", MaxCandidates: 4, Marker: "fixture-marker"}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ordinary"))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	if len(r.WordlistRuns) != 1 {
		t.Fatalf("wordlist accounting missing: %+v", r.WordlistRuns)
	}
	w := r.WordlistRuns[0]
	if w.Tried < 1 || w.Tried+w.Untried != w.Selected || !w.BudgetLimited || w.StopReason != "request-budget-exhausted" {
		t.Fatalf("budget stop accounting incorrect: %+v issues=%+v", w, r.Issues)
	}
}

func TestWordlistTraversalPatchedControlProducesNoFinding(t *testing.T) {
	e, err := New(Options{Include: []string{"http://lab.example/"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 30,
		WordlistSource: fixtureWordlist{candidates: []string{"../../candidate-one", "../../candidate-two"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/read?filename=public.txt", Method: "GET", PathTraversal: &PathTraversalSpec{Parameter: "filename", Wordlist: "lfi-path-test", CandidateContains: "passwd", MaxCandidates: 2, Marker: "fixture-file-marker"}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("patched response"))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	for _, f := range r.Findings {
		if f.Title == "Path traversal canary retrieved" {
			t.Fatalf("patched control produced a finding: %+v", f)
		}
	}
	if len(r.WordlistRuns) != 1 {
		t.Fatalf("wordlist accounting missing: %+v", r.WordlistRuns)
	}
	w := r.WordlistRuns[0]
	if w.Matches != 0 || w.Tried != 2 || w.Untried != 0 || w.StopReason != "candidate-list-exhausted" {
		t.Fatalf("patched-control accounting incorrect: %+v", w)
	}
}

func TestWordlistTraversalCancellationReportsUntriedCandidate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	candidateCalls := 0
	e, err := New(Options{Include: []string{"http://lab.example/"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 30,
		WordlistSource: fixtureWordlist{candidates: []string{"../../one", "../../two"}},
		Requests:       []RequestSpec{{URL: "http://lab.example/read?filename=public.txt", Method: "GET", PathTraversal: &PathTraversalSpec{Parameter: "filename", Wordlist: "lfi-path-test", CandidateContains: "etc", MaxCandidates: 2, Marker: "fixture-marker"}}},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/read" && r.URL.Query().Get("filename") != "public.txt" {
				candidateCalls++
				cancel() // Cancel immediately after the first candidate request is served.
			}
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ordinary"))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(ctx)
	if r.Status != "cancelled" {
		t.Fatalf("expected cancelled scan, got %s", r.Status)
	}
	if len(r.WordlistRuns) != 1 {
		t.Fatalf("wordlist accounting missing: %+v", r.WordlistRuns)
	}
	w := r.WordlistRuns[0]
	if candidateCalls != 1 || w.Tried != 1 || w.Untried != 1 || w.BudgetLimited || w.StopReason != "scan-cancelled" {
		t.Fatalf("cancellation accounting incorrect: calls=%d run=%+v", candidateCalls, w)
	}
}

func TestWordlistTraversalSchedulesMultipleEntriesRoundRobin(t *testing.T) {
	var sent []string
	e, err := New(Options{Include: []string{"http://lab.example/"}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 30,
		WordlistSource: fixtureWordlist{byFilter: map[string][]string{"alpha": {"alpha-one", "alpha-two"}, "bravo": {"bravo-one", "bravo-two"}}},
		Requests: []RequestSpec{
			{URL: "http://lab.example/read?filename=public-alpha", Method: "GET", PathTraversal: &PathTraversalSpec{Parameter: "filename", Wordlist: "lfi-path-test", CandidateContains: "alpha", MaxCandidates: 2, Marker: "fixture-marker-alpha"}},
			{URL: "http://lab.example/read?filename=public-bravo", Method: "GET", PathTraversal: &PathTraversalSpec{Parameter: "filename", Wordlist: "lfi-path-test", CandidateContains: "bravo", MaxCandidates: 2, Marker: "fixture-marker-bravo"}},
		},
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/read" {
				candidate := r.URL.Query().Get("filename")
				if strings.HasPrefix(candidate, "alpha-") || strings.HasPrefix(candidate, "bravo-") {
					sent = append(sent, candidate)
				}
			}
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ordinary"))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	r := e.Run(context.Background())
	want := []string{"alpha-one", "bravo-one", "alpha-two", "bravo-two"}
	if strings.Join(sent, ",") != strings.Join(want, ",") {
		t.Fatalf("wordlist jobs were not fair round-robin: got %q want %q", sent, want)
	}
	if len(r.WordlistRuns) != 2 {
		t.Fatalf("expected two list records, got %+v", r.WordlistRuns)
	}
	for _, run := range r.WordlistRuns {
		if run.Tried != 2 || run.Untried != 0 || run.StopReason != "candidate-list-exhausted" {
			t.Fatalf("unexpected fair-run accounting: %+v", run)
		}
	}
}
