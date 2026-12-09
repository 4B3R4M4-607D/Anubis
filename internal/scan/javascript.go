package scan

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// This is bounded literal discovery, not a JS interpreter or data-flow proof.
// No dynamic expressions, template substitutions or arbitrary variable resolution.
type jsToken struct {
	value   string
	literal bool
}
type jsReference struct{ Value, Method, Kind string }

func jsTokens(source string) ([]jsToken, bool) {
	tokens := []jsToken{}
	for i := 0; i < len(source); {
		if len(tokens) >= 1000000 {
			return tokens, true
		}
		c := source[i]
		if c == ' ' || c == '\r' || c == '\n' || c == '\t' {
			i++
			continue
		}
		if c == '/' && i+1 < len(source) && source[i+1] == '/' {
			i += 2
			for i < len(source) && source[i] != '\n' {
				i++
			}
			continue
		}
		if c == '/' && i+1 < len(source) && source[i+1] == '*' {
			i += 2
			for i+1 < len(source) && source[i:i+2] != "*/" {
				i++
			}
			i = min(len(source), i+2)
			continue
		}
		// Skip regex literals in expression-start contexts, including their flags.
		if c == '/' && len(tokens) > 0 && !tokens[len(tokens)-1].literal && (strings.Contains("=(:,[!;{", tokens[len(tokens)-1].value) || tokens[len(tokens)-1].value == "return") {
			i++
			inClass := false
			for i < len(source) {
				if source[i] == '\\' {
					i += 2
					continue
				}
				if source[i] == '[' {
					inClass = true
				}
				if source[i] == ']' {
					inClass = false
				}
				if source[i] == '/' && !inClass {
					i++
					break
				}
				i++
			}
			for i < len(source) && source[i] >= 'a' && source[i] <= 'z' {
				i++
			}
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			quote := c
			i++
			var b strings.Builder
			valid := true
			closed := false
			for i < len(source) {
				ch := source[i]
				i++
				if ch == quote {
					closed = true
					break
				}
				if quote == '`' && ch == '$' && i < len(source) && source[i] == '{' {
					valid = false
				}
				if ch != '\\' {
					b.WriteByte(ch)
					continue
				}
				if i >= len(source) {
					valid = false
					break
				}
				escaped := source[i]
				i++
				switch escaped {
				case '\\', '\'', '"', '/', '`':
					b.WriteByte(escaped)
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				case '\n':
				case 'u', 'x':
					digits := 4
					if escaped == 'x' {
						digits = 2
					}
					if i+digits > len(source) {
						valid = false
						continue
					}
					value, e := strconv.ParseUint(source[i:i+digits], 16, 32)
					if e != nil || value > utf8.MaxRune || value >= 0xd800 && value <= 0xdfff {
						valid = false
					} else {
						b.WriteRune(rune(value))
					}
					i += digits
				default:
					valid = false
				}
			}
			tokens = append(tokens, jsToken{value: b.String(), literal: valid && closed})
			continue
		}
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '$' {
			start := i
			i++
			for i < len(source) {
				ch := source[i]
				if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '$') {
					break
				}
				i++
			}
			tokens = append(tokens, jsToken{value: source[start:i]})
			continue
		}
		tokens = append(tokens, jsToken{value: string(c)})
		i++
	}
	return tokens, false
}

func discoverJS(source string) []jsReference {
	refs, _ := discoverJSWithCoverage(source)
	return refs
}

func discoverJSWithCoverage(source string) ([]jsReference, bool) {
	t, limited := jsTokens(source)
	result := []jsReference{}
	seen := map[string]bool{}
	add := func(value, method, kind string) {
		if value == "" || len(value) > 8192 || len(result) >= 5000 {
			return
		}
		key := method + "|" + kind + "|" + value
		if !seen[key] {
			seen[key] = true
			result = append(result, jsReference{value, method, kind})
		}
	}
	for i := 0; i < len(t); i++ {
		if t[i].literal {
			continue
		}
		v := t[i].value
		if (v == "import" || v == "from" || v == "require") && i+1 < len(t) {
			j := i + 1
			if t[j].value == "(" {
				j++
			}
			if j < len(t) && t[j].literal && (strings.HasPrefix(t[j].value, ".") || strings.HasPrefix(t[j].value, "/") || strings.HasPrefix(t[j].value, "http")) {
				add(t[j].value, "GET", "js-module")
			}
		}
		if i+2 >= len(t) || t[i+1].value != "(" {
			continue
		}
		if v == "fetch" && t[i+2].literal {
			// A literal URL must end before options, not be concatenated/dynamically composed.
			if i+3 >= len(t) || (t[i+3].value != ")" && t[i+3].value != ",") {
				continue
			}
			method := "GET"
			unknownOptions := t[i+3].value == "," && (i+4 >= len(t) || t[i+4].value != "{")
			spread := false
			closed := false
			depth := 1
			for j := i + 3; j < len(t) && j < i+100; j++ {
				if t[j].value == "(" {
					depth++
				}
				if t[j].value == ")" {
					depth--
					if depth == 0 {
						closed = true
						break
					}
				}
				if j+2 < len(t) && t[j].value == "." && t[j+1].value == "." && t[j+2].value == "." {
					spread = true
				}
				if t[j].value == "method" && j+2 < len(t) && t[j+1].value == ":" {
					if t[j+2].literal {
						method = strings.ToUpper(t[j+2].value)
					} else {
						method = "UNKNOWN"
					}
				}
			}
			if unknownOptions || spread || !closed {
				method = "UNKNOWN"
			}
			add(t[i+2].value, method, "js-fetch")
		}
		if i >= 2 && t[i-1].value == "." && (t[i-2].value == "axios" || t[i-2].value == "http") && t[i+2].literal && (i+3 < len(t) && (t[i+3].value == ")" || t[i+3].value == ",")) {
			method := strings.ToUpper(v)
			switch method {
			case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD":
				add(t[i+2].value, method, "js-http-client")
			}
		}
		if v == "open" && i > 0 && t[i-1].value == "." && i+5 < len(t) && t[i+2].literal && t[i+3].value == "," && t[i+4].literal && (t[i+5].value == ")" || t[i+5].value == ",") {
			add(t[i+4].value, strings.ToUpper(t[i+2].value), "js-open-candidate")
		}
	}
	return result, limited
}
