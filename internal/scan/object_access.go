package scan

import (
	"context"
	"net/http"
	"strings"
)

func privateObjectResponse(r response, marker string) bool {
	return !r.Truncated && r.Status == http.StatusOK &&
		responseMediaType(r.Header.Get("Content-Type")) == "application/json" &&
		strings.Contains(string(r.Body), marker)
}

func (e *Engine) verifyObjectAccess(ctx context.Context, contextID string, spec RequestSpec, baseline response) {
	p := spec.ObjectAccessProbe
	if p == nil {
		return
	}
	if !privateObjectResponse(baseline, p.Marker) {
		e.issue("coverage", spec.URL, "object access owner baseline did not contain the declared private marker")
		return
	}
	ownerCheck := RequestSpec{URL: p.SessionCheckURL, Method: http.MethodGet, Headers: spec.Headers.Clone()}
	otherCheck := RequestSpec{URL: p.SessionCheckURL, Method: http.MethodGet, Headers: p.AlternateHeaders.Clone()}
	for _, check := range []struct {
		spec     RequestSpec
		expected string
	}{{ownerCheck, p.OwnerIdentity}, {otherCheck, p.OtherIdentity}} {
		r, err := e.http.request(ctx, check.spec, stageVerify)
		if err != nil {
			e.fetchIssue("object-access", p.SessionCheckURL, err)
			return
		}
		if r.Truncated || r.Status != http.StatusOK || responseMediaType(r.Header.Get("Content-Type")) != "application/json" {
			e.issue("coverage", p.SessionCheckURL, "object access session identity preflight did not return JSON HTTP 200")
			return
		}
		identity, err := extractWorkflowValue(r.Body, "json:"+p.IdentityPath)
		if err != nil || identity != check.expected {
			e.issue("coverage", p.SessionCheckURL, "object access session identity preflight did not match the declared user")
			return
		}
	}
	other := RequestSpec{URL: spec.URL, Method: http.MethodGet, Headers: p.AlternateHeaders.Clone()}
	firstOther, err := e.http.request(ctx, other, stageVerify)
	if err != nil {
		e.fetchIssue("object-access", spec.URL, err)
		return
	}
	if !privateObjectResponse(firstOther, p.Marker) {
		return
	}
	secondOwner, err := e.http.request(ctx, spec, stageVerify)
	if err != nil {
		e.fetchIssue("object-access", spec.URL, err)
		return
	}
	secondOther, err := e.http.request(ctx, other, stageVerify)
	if err != nil {
		e.fetchIssue("object-access", spec.URL, err)
		return
	}
	if !privateObjectResponse(secondOwner, p.Marker) || !privateObjectResponse(secondOther, p.Marker) {
		return
	}
	e.addContext(contextID, "potential", "medium", "API object accessible across distinct sessions", spec.URL, "",
		"Two distinct authenticated identities were confirmed by a scoped session preflight. Both sessions repeatedly received the operator-declared private object marker. Ownership and impact require manual review; credentials and marker are withheld.")
}
