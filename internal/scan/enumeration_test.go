package scan

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func loginEnumerationSpec() RequestSpec {
	return RequestSpec{URL: "http://lab.example/users/v1/login", Method: http.MethodPost,
		Headers: http.Header{"Content-Type": []string{"application/json"}},
		Body:    `{"username":"known-user","password":"invalid-private-password"}`,
		EnumerationProbe: &EnumerationProbeSpec{IdentityField: "/username", AbsentValue: "absent-user-9876",
			FailureKey: "status", FailureValue: "fail", MessageKey: "message"}}
}

func TestLoginEnumerationRequiresStableFailureDifferential(t *testing.T) {
	for _, tc := range []struct {
		name, known, absent string
		want                bool
	}{
		{"enumeration", "Password is incorrect", "Username does not exist", true},
		{"patched", "Username or password incorrect", "Username or password incorrect", false},
		{"echo-only", "Unknown known-user", "Unknown absent-user-9876", false},
		{"unstable", "Password is incorrect", "Username does not exist", false},
		{"successful-login", `{"status":"success","message":"welcome","auth_token":"secret"}`, "Username does not exist", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			spec := loginEnumerationSpec()
			e, err := New(Options{Include: []string{"http://lab.example"}, Requests: []RequestSpec{spec},
				Threads: 1, Rate: 1000, MaxRequests: 10, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					calls++
					body, _ := io.ReadAll(r.Body)
					var input map[string]string
					_ = json.Unmarshal(body, &input)
					message := tc.known
					if input["username"] == "absent-user-9876" {
						message = tc.absent
					}
					if tc.name == "unstable" && calls == 3 {
						message = "Transient auth backend error"
					}
					if tc.name == "successful-login" && input["username"] == "known-user" {
						return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(message))}, nil
					}
					encoded, _ := json.Marshal(map[string]string{"status": "fail", "message": message})
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(string(encoded)))}, nil
				})})
			if err != nil {
				t.Fatal(err)
			}
			e.runRequests(context.Background())
			if (len(e.result.Findings) == 1) != tc.want {
				t.Fatalf("findings=%+v issues=%+v", e.result.Findings, e.result.Issues)
			}
			if tc.want && (calls != 4 || e.result.Findings[0].Status != "potential") {
				t.Fatalf("verifier requests=%d findings=%+v", calls, e.result.Findings)
			}
			serialized, _ := json.Marshal(e.result)
			if strings.Contains(string(serialized), "invalid-private-password") || strings.Contains(string(serialized), tc.known) || strings.Contains(string(serialized), tc.absent) {
				t.Fatal("comparison data leaked into result")
			}
		})
	}
}

func TestLoginEnumerationRejectsUnreviewedRoutes(t *testing.T) {
	spec := loginEnumerationSpec()
	spec.URL = "http://lab.example/users/v1/register"
	if err := validateRequest(spec); err == nil {
		t.Fatal("registration endpoint accepted as login probe")
	}
	spec = loginEnumerationSpec()
	spec.EnumerationProbe.IdentityField = "/password"
	if err := validateRequest(spec); err == nil {
		t.Fatal("password field accepted as identity")
	}
}
