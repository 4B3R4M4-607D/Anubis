// Package lab provides synthetic vulnerable and patched web applications.
package lab

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"

	"anubis/internal/model"
	"anubis/internal/scan"
)

func Handler(patched bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Anubis-Lab", "synthetic")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if patched {
			w.Header().Set("Content-Security-Policy", "default-src 'self'")
		}
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<a href="/search?q=hello">Search</a><a href="/redirect?next=/">Redirect</a><a href="/patched?q=hello">Patched</a><script src="/app.js"></script><a href="https://oos.example.invalid/">Outside</a><a href="/excluded">Excluded</a>`)
		case "/search":
			w.Header().Set("Content-Type", "text/html")
			value := r.URL.Query().Get("q")
			if patched {
				value = html.EscapeString(value)
			}
			fmt.Fprint(w, "<html><body>Search: "+value+"</body></html>")
		case "/patched":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>Search: "+html.EscapeString(r.URL.Query().Get("q"))+"</body></html>")
		case "/redirect":
			next := r.URL.Query().Get("next")
			if patched && (strings.Contains(next, ":") || strings.HasPrefix(next, "//")) {
				http.Error(w, "external URL rejected", 400)
				return
			}
			w.Header().Set("Location", next)
			w.WriteHeader(302)
		case "/.git/HEAD":
			if patched {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "ref: refs/heads/main\n")
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			if patched {
				fmt.Fprint(w, `document.body.textContent=location.hash`)
			} else {
				fmt.Fprint(w, `document.body.innerHTML=location.hash`)
			}
		case "/excluded":
			http.Error(w, "must never be fetched", 500)
		default:
			http.NotFound(w, r)
		}
	})
}

// InMemoryTransport exercises real HTTP request/response semantics without sockets.
type InMemoryTransport struct{ Handler http.Handler }

func (t InMemoryTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "lab.example" {
		return nil, fmt.Errorf("unexpected lab egress: %s", r.URL.Host)
	}
	w := httptest.NewRecorder()
	t.Handler.ServeHTTP(w, r)
	response := w.Result()
	response.Request = r
	return response, nil
}

func Run(ctx context.Context, patched bool) (model.Result, error) {
	e, err := scan.New(scan.Options{Include: []string{"http://lab.example"}, Exclude: []string{"http://lab.example/excluded"}, Threads: 2, Rate: 1000, MaxPages: 30, MaxDepth: 3, MaxRequests: 150, Transport: InMemoryTransport{Handler(patched)}})
	if err != nil {
		return model.Result{}, err
	}
	return e.Run(ctx), nil
}
