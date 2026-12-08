package scan

import (
	"context"
	"encoding/json"
	"strings"
)

// loginFailureMessage accepts only an explicit JSON failure marker. This keeps
// a successful login, a WAF page or an HTML error out of the comparison.
func loginFailureMessage(r response, failureKey, failureValue, messageKey string) (string, bool) {
	if r.Truncated || r.Status < 200 || r.Status >= 300 || responseMediaType(r.Header.Get("Content-Type")) != "application/json" {
		return "", false
	}
	var body map[string]any
	if json.Unmarshal(r.Body, &body) != nil || body[failureKey] != failureValue {
		return "", false
	}
	message, ok := body[messageKey].(string)
	if !ok || len(message) == 0 || len(message) > 512 || body["auth_token"] != nil || body["access_token"] != nil {
		return "", false
	}
	return message, true
}

func (e *Engine) verifyLoginEnumeration(ctx context.Context, contextID string, spec RequestSpec, baseline response) {
	p := spec.EnumerationProbe
	if p == nil {
		return
	}
	var body map[string]any
	if json.Unmarshal([]byte(spec.Body), &body) != nil {
		return // validateRequest already checked this.
	}
	segments, _ := parseJSONPointer(p.IdentityField)
	known := body[segments[0]].(string)
	control := spec
	var ok bool
	control.Body, ok = replaceJSONField(spec.Body, p.IdentityField, p.AbsentValue)
	if !ok {
		return
	}
	knownMessage, ok := loginFailureMessage(baseline, p.FailureKey, p.FailureValue, p.MessageKey)
	if !ok {
		e.issue("coverage", spec.URL, "login enumeration baseline did not return the declared JSON failure response")
		return
	}
	firstControl, err := e.http.request(ctx, control, stageVerify)
	if err != nil {
		e.fetchIssue("enumeration", spec.URL, err)
		return
	}
	secondKnown, err := e.http.request(ctx, spec, stageVerify)
	if err != nil {
		e.fetchIssue("enumeration", spec.URL, err)
		return
	}
	secondControl, err := e.http.request(ctx, control, stageVerify)
	if err != nil {
		e.fetchIssue("enumeration", spec.URL, err)
		return
	}
	controlMessage, controlOK := loginFailureMessage(firstControl, p.FailureKey, p.FailureValue, p.MessageKey)
	knownRepeat, knownOK := loginFailureMessage(secondKnown, p.FailureKey, p.FailureValue, p.MessageKey)
	controlRepeat, controlRepeatOK := loginFailureMessage(secondControl, p.FailureKey, p.FailureValue, p.MessageKey)
	if !controlOK || !knownOK || !controlRepeatOK || baseline.Status != firstControl.Status ||
		baseline.Status != secondKnown.Status || baseline.Status != secondControl.Status {
		e.issue("coverage", spec.URL, "login enumeration comparison did not maintain equivalent failure responses")
		return
	}
	// A service that merely echoes each submitted name has not disclosed which
	// account exists. Normalize both identities before comparing messages.
	normalize := func(message string) string {
		message = strings.ReplaceAll(message, known, "[identity]")
		return strings.ReplaceAll(message, p.AbsentValue, "[identity]")
	}
	knownMessage, knownRepeat = normalize(knownMessage), normalize(knownRepeat)
	controlMessage, controlRepeat = normalize(controlMessage), normalize(controlRepeat)
	if knownMessage != knownRepeat || controlMessage != controlRepeat || knownMessage == controlMessage {
		return
	}
	e.addContext(contextID, "potential", "low", "API login identity enumeration", spec.URL, p.IdentityField,
		"Two declared invalid login identities produced distinct, repeatable JSON failure messages with the same HTTP status. Account existence and exploitability require operator review; response text and credentials are withheld.")
}
