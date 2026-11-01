package redact

import (
	"strings"
	"testing"
)

func TestCredentialsAndShellQuoting(t *testing.T) {
	input := "Authorization: Bearer sensitiveABC\nCookie: session=abcXYZ; other=abc123\npassword='pwXYZ'\napi_key=keyXYZ"
	output := Text(input)
	for _, secret := range []string{"sensitiveABC", "abcXYZ", "abc123", "pwXYZ", "keyXYZ"} {
		if strings.Contains(output, secret) {
			t.Fatal("credential leak", output)
		}
	}
	if u := URL("https://user:pass@example.com/?token=abc123&q=hello"); strings.Contains(u, "abc123") || strings.Contains(u, "user:pass") {
		t.Fatal(u)
	}
	if Shell("a'b") != "'a'\"'\"'b'" {
		t.Fatal("invalid POSIX quoting")
	}
}

func TestRedactsJWTAuthAndCredentialValues(t *testing.T) {
	for _, value := range []string{"jwt=jwtABC", "auth=authABC", "bearer=bearerABC", "credential=credentialABC", "API_SECRET=secretABC", "x-api-key=apiKeyABC", `"secret":` + "\n" + `"multilineABC"`} {
		got := Text(value)
		if strings.Contains(got, "jwtABC") || strings.Contains(got, "authABC") || strings.Contains(got, "bearerABC") || strings.Contains(got, "credentialABC") || strings.Contains(got, "secretABC") || strings.Contains(got, "apiKeyABC") {
			t.Errorf("Text leaked a secret in %q: %q", value, got)
		}
	}
	if got := Text("A credential appears in public JavaScript."); got != "A credential appears in public JavaScript." {
		t.Errorf("prose was mistaken for an assignment: %q", got)
	}
	got := URL("https://example.com/?auth=authABC&jwt=jwtABC&credential=credentialABC")
	for _, secret := range []string{"authABC", "jwtABC", "credentialABC"} {
		if strings.Contains(got, secret) {
			t.Errorf("URL leaked %q: %s", secret, got)
		}
	}
}
