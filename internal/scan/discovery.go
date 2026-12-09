package scan

import (
	"net/url"
	"sort"
	"strings"

	"anubis/internal/model"
	"anubis/internal/redact"

	"golang.org/x/net/html"
)

type discoveredLink struct{ URL, Kind string }
type discoveredForm struct {
	URL, Method string
	Body        string
	Inputs      []string
	Sensitive   bool
}
type document struct {
	Base      string
	Links     []discoveredLink
	Forms     []discoveredForm
	Scripts   []string
	Limited   bool
	LoginForm bool
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}
func hasAttr(n *html.Node, key string) bool {
	for _, a := range n.Attr {
		if a.Key == key {
			return true
		}
	}
	return false
}

func walk(n *html.Node, visit func(*html.Node)) {
	visit(n)
	for child := n.FirstChild; child != nil; child = child.NextSibling {
		walk(child, visit)
	}
}

func discoverHTML(base string, body []byte) document {
	d := document{Base: base}
	root, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		return d
	}
	baseFound := false
	walk(root, func(n *html.Node) {
		if !baseFound && n.Type == html.ElementNode && n.Data == "base" && attr(n, "href") != "" {
			if raw, e := resolve(base, attr(n, "href")); e == nil {
				d.Base = raw
				baseFound = true
			}
		}
	})
	addLink := func(raw, kind string) {
		if len(d.Links) >= 20000 {
			d.Limited = true
			return
		}
		if u, e := resolve(d.Base, raw); e == nil {
			d.Links = append(d.Links, discoveredLink{u, kind})
		}
	}
	walk(root, func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		switch n.Data {
		case "a":
			if hasAttr(n, "href") {
				addLink(attr(n, "href"), "html")
			}
		case "iframe":
			if hasAttr(n, "src") {
				addLink(attr(n, "src"), "iframe")
			}
		case "script":
			if hasAttr(n, "src") {
				addLink(attr(n, "src"), "script")
			} else if len(d.Scripts) < 200 {
				typ := strings.ToLower(attr(n, "type"))
				if typ == "" || typ == "module" || typ == "text/javascript" || typ == "application/javascript" {
					var script strings.Builder
					for child := n.FirstChild; child != nil; child = child.NextSibling {
						if child.Type == html.TextNode {
							script.WriteString(child.Data)
						}
					}
					d.Scripts = append(d.Scripts, script.String())
				}
			}
		case "link":
			if strings.Contains(strings.ToLower(attr(n, "rel")), "modulepreload") {
				addLink(attr(n, "href"), "module")
			}
		case "form":
			d.LoginForm = d.LoginForm || hasLoginForm(n, d.Base)
			if len(d.Forms) >= 500 {
				d.Limited = true
				return
			}
			method := strings.ToUpper(strings.TrimSpace(attr(n, "method")))
			if method == "" {
				method = "GET"
			}
			action := base
			if attr(n, "action") != "" {
				if raw, e := resolve(d.Base, attr(n, "action")); e == nil {
					action = raw
				}
			}
			u, e := url.Parse(action)
			if e != nil {
				return
			}
			q := url.Values{}
			names := map[string]bool{}
			sensitive := false
			count := 0
			walk(n, func(input *html.Node) {
				if input.Type != html.ElementNode || hasAttr(input, "disabled") {
					return
				}
				if input.Data != "input" && input.Data != "textarea" && input.Data != "select" && input.Data != "button" {
					return
				}
				name := attr(input, "name")
				if name == "" {
					return
				}
				count++
				if count > 500 {
					d.Limited = true
					return
				}
				typ := strings.ToLower(attr(input, "type"))
				if input.Data == "button" {
					// A named <button> is a successful control only when it submits
					// the form. Its default type is submit, unlike an <input>.
					if typ == "" || typ == "submit" {
						value := attr(input, "value")
						if len(value) > 1024 || sensitiveInput(name) {
							value = ""
						}
						names[name] = true
						q.Add(name, value)
					}
					return
				}
				if typ == "password" || sensitiveInput(name) {
					sensitive = true
				}
				if typ == "submit" || typ == "image" {
					// A browser submits the clicked submit control. Forms that gate
					// their handler on isset($_GET['Submit']) never execute otherwise,
					// so omitting it silently skips the actual endpoint.
					if name != "" {
						value := attr(input, "value")
						if value == "" {
							value = "Submit"
						}
						if len(value) > 1024 || sensitiveInput(name) {
							value = "Submit"
						}
						names[name] = true
						q.Add(name, value)
					}
					return
				}
				if typ == "reset" || typ == "button" || typ == "file" {
					return
				}
				if (typ == "checkbox" || typ == "radio") && !hasAttr(input, "checked") {
					return
				}
				names[name] = true
				value := attr(input, "value")
				if input.Data == "textarea" && input.FirstChild != nil {
					value = input.FirstChild.Data
				}
				if input.Data == "select" {
					first := ""
					selected := ""
					hasSelected := false
					walk(input, func(o *html.Node) {
						if o.Type == html.ElementNode && o.Data == "option" && !hasAttr(o, "disabled") {
							v := attr(o, "value")
							if v == "" && !hasAttr(o, "value") && o.FirstChild != nil {
								v = o.FirstChild.Data
							}
							if first == "" {
								first = v
							}
							if hasAttr(o, "selected") {
								selected = v
								hasSelected = true
							}
						}
					})
					value = first
					if hasSelected {
						value = selected
					}
				}
				if value == "" {
					value = "anubis"
				}
				if len(value) > 1024 {
					value = "anubis"
				}
				if typ == "password" || sensitiveInput(name) {
					value = "REDACTED"
				}
				q.Add(name, value)
			})
			inputs := []string{}
			for name := range names {
				inputs = append(inputs, name)
			}
			sort.Strings(inputs)
			// GET form submission replaces the action query with successful controls.
			if method == "GET" {
				u.RawQuery = q.Encode()
			}
			d.Forms = append(d.Forms, discoveredForm{URL: u.String(), Method: method, Inputs: inputs, Sensitive: sensitive, Body: q.Encode()})
		}
	})
	return d
}

func sensitiveInput(name string) bool {
	l := strings.ToLower(name)
	for _, part := range []string{"password", "passwd", "token", "secret", "csrf", "session", "api_key", "apikey", "authorization"} {
		if strings.Contains(l, part) {
			return true
		}
	}
	return false
}

func (e *Engine) surface(method, raw, source string, inputs []string, reason string, explicitlyScheduled bool) bool {
	if len(e.result.Surfaces) >= 50000 {
		if !e.surfaceLimited {
			e.issue("coverage", "", "input surface limit reached")
			e.surfaceLimited = true
		}
		return false
	}
	key := method + "|" + raw + "|" + source + "|" + strings.Join(inputs, "|")
	if e.seenSurfaces[key] {
		return false
	}
	e.seenSurfaces[key] = true
	if reason == "" && method != "GET" && !explicitlyScheduled {
		reason = "method not scheduled by GET-only profile"
	}
	if reason == "" {
		if ok, why := e.policy.Allows(raw); !ok {
			reason = why
		}
	}
	if reason == "" {
		u, err := url.Parse(raw)
		if err != nil || !safeRoute(u) {
			reason = "route with potential side effects"
		}
	}
	e.result.Surfaces = append(e.result.Surfaces, model.Surface{Method: method, URL: redact.URL(raw), Source: source, Inputs: inputs, Eligible: reason == "", Reason: reason})
	if reason != "" {
		e.issue("coverage", raw, source+": "+reason)
	}
	return reason == ""
}

func (e *Engine) scriptBase(script, base string) {
	if e.scriptBases[script] == nil {
		e.scriptBases[script] = map[string]bool{}
	}
	if len(e.scriptBases[script]) < 64 {
		e.scriptBases[script][base] = true
	}
}

func (e *Engine) scriptReferences(source, body string, bases []string, depth int, push func(string, string, int)) {
	refs, limited := discoverJSWithCoverage(body)
	if limited {
		e.issue("coverage", source, "JavaScript literal discovery stopped after 1000000 tokens")
	}
	for _, ref := range refs {
		contexts := bases
		if ref.Kind == "js-module" {
			contexts = []string{source}
		} else if len(contexts) == 0 {
			if strings.HasPrefix(ref.Value, "/") || strings.HasPrefix(ref.Value, "http://") || strings.HasPrefix(ref.Value, "https://") {
				contexts = []string{source}
			} else {
				e.surface(ref.Method, source, ref.Kind, nil, "relative request URL has unknown document base", false)
				continue
			}
		}
		for _, base := range contexts {
			raw, err := resolve(base, ref.Value)
			if err != nil {
				continue
			}
			if ref.Kind == "js-module" {
				for _, docBase := range bases {
					e.scriptBase(raw, docBase)
				}
			}
			reason := ""
			if !e.depthAllowed(depth) {
				reason = "crawl depth reached"
			}
			if e.surface(ref.Method, raw, ref.Kind, nil, reason, false) {
				push(raw, ref.Kind, depth+1)
			}
		}
	}
}
