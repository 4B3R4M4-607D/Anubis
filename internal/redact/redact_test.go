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
