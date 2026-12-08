package scan

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func objectAccessSpec() RequestSpec {
	return RequestSpec{URL: "http://lab.example/books/v1/private", Method: http.MethodGet,
		Headers: http.Header{"Authorization": []string{"Bearer owner-secret"}},
		ObjectAccessProbe: &ObjectAccessProbeSpec{
			AlternateHeaders: http.Header{"Authorization": []string{"Bearer other-secret"}},
			Marker:           "private-marker-9f27", SessionCheckURL: "http://lab.example/me",
			IdentityPath: "data.username", OwnerIdentity: "owner", OtherIdentity: "other"}}
}

func TestObjectAccessPairRequiresTwoValidSessionsAndRepeat(t *testing.T) {
	for _, tc := range []struct {
		name       string
		otherReads bool
		otherValid bool
	}{
		{"vulnerable", true, true},
		{"protected", false, true},
		{"invalid-session", true, false},
		{"flaky", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := objectAccessSpec()
			objectCalls := 0
			e, err := New(Options{Include: []string{"http://lab.example"}, Requests: []RequestSpec{spec},
				Threads: 1, Rate: 1000, MaxRequests: 12, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					owner := r.Header.Get("Authorization") == "Bearer owner-secret"
					status, body := 200, ""
					if r.URL.Path == "/me" {
						if !owner && !tc.otherValid {
							status, body = 401, `{"status":"fail"}`
						} else if owner {
							body = `{"data":{"username":"owner"}}`
						} else {
							body = `{"data":{"username":"other"}}`
						}
					} else if owner || tc.otherReads {
						objectCalls++
						body = `{"secret":"private-marker-9f27"}`
						if tc.name == "flaky" && objectCalls == 4 {
							body = `{"secret":"gone"}`
						}
					} else {
						status, body = 404, `{"status":"fail"}`
					}
					return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
				})})
			if err != nil {
				t.Fatal(err)
			}
			e.runRequests(context.Background())
			want := tc.name == "vulnerable"
			if (len(e.result.Findings) == 1) != want {
				t.Fatalf("findings=%+v issues=%+v", e.result.Findings, e.result.Issues)
			}
			if want && e.result.Findings[0].Status != "potential" {
				t.Fatal(e.result.Findings)
			}
			serialized, _ := json.Marshal(e.result)
			for _, secret := range []string{"private-marker-9f27", "owner-secret", "other-secret"} {
				if strings.Contains(string(serialized), secret) {
					t.Fatalf("secret leaked: %s", secret)
				}
			}
		})
	}
}

func TestObjectAccessRejectsGlobalCredentialOverride(t *testing.T) {
	_, err := New(Options{Include: []string{"http://lab.example"}, Requests: []RequestSpec{objectAccessSpec()},
		Headers: http.Header{"Authorization": []string{"Bearer global"}}, Threads: 1, Rate: 10})
	if err == nil {
		t.Fatal("global credential would override the session pair")
	}
}
