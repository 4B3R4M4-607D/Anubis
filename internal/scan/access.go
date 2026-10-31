package scan

import (
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

var loginIntent = regexp.MustCompile(`(?i)\b(log[ -]?in|sign[ -]?in|authenticate)\b`)
var registrationIntent = regexp.MustCompile(`(?i)\b(register|sign[ -]?up|create account)\b`)

// A login-form signal is coverage evidence, not a declaration that a session is
// invalid. Public landing pages can intentionally include a login form too.
func hasLoginForm(n *html.Node, base string) bool {
	if strings.ToUpper(strings.TrimSpace(attr(n, "method"))) != "POST" {
		return false
	}
	action, err := resolve(base, attr(n, "action"))
	if err != nil {
		return false
	}
	u, err := url.Parse(action)
	if err != nil {
		return false
	}
	path := strings.ToLower(u.Path)
	for _, part := range strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '-' || r == '_' || r == '.' }) {
		if part == "register" || part == "signup" {
			return false
		}
	}
	passwords, identity := 0, false
	labels := []string{}
	walk(n, func(input *html.Node) {
		if input.Type != html.ElementNode || hasAttr(input, "disabled") {
			return
		}
		typ := strings.ToLower(attr(input, "type"))
		if input.Data == "input" {
			if typ == "password" {
				passwords++
			}
			switch strings.ToLower(attr(input, "name")) {
			case "username", "user", "login", "email", "user_email", "useremail", "email_address", "identifier":
				if typ != "hidden" && typ != "submit" && typ != "button" {
					identity = true
				}
			}
			if typ == "submit" {
				labels = append(labels, attr(input, "value"))
			}
		}
		if input.Data == "button" && (typ == "" || typ == "submit") {
			var text strings.Builder
			walk(input, func(child *html.Node) {
				if child.Type == html.TextNode {
					text.WriteString(child.Data)
					text.WriteByte(' ')
				}
			})
			labels = append(labels, text.String())
		}
	})
	intent := strings.Join(labels, " ")
	if passwords != 1 || !identity || registrationIntent.MatchString(intent) {
		return false
	}
	return loginIntent.MatchString(intent) || loginIntent.MatchString(strings.ReplaceAll(path, "/", " "))
}

// bWAPP's uninitialized DB returned status 200 with this plain-text prefix.
// Restrict the signal to concrete connection failures, not quoted documentation,
// arbitrary JSON fields or a bare word such as "error" on a normal page.
func databaseErrorPage(body []byte) bool {
	text := strings.ToLower(strings.TrimSpace(string(body[:min(len(body), 512)])))
	if !strings.HasPrefix(text, "connection failed:") {
		return false
	}
	for _, signature := range []string{"unknown database", "access denied for user", "connection refused", "no such file or directory"} {
		if strings.Contains(text, signature) {
			return true
		}
	}
	return false
}
