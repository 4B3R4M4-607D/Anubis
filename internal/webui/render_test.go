package webui

import (
	"errors"
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRenderTemplateDiscardsPartialResponse(t *testing.T) {
	tmpl := template.Must(template.New("page").Funcs(template.FuncMap{
		"fail": func() (string, error) { return "", errors.New("private-error-value") },
	}).Parse(`partial-evidence{{fail}}`))
	w := httptest.NewRecorder()
	renderTemplate(w, http.StatusOK, tmpl, "page", nil)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500", w.Code)
	}
	for _, secret := range []string{"partial-evidence", "private-error-value"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatalf("failed render exposed %q", secret)
		}
	}
}

func TestRenderTemplatePreservesStatusAndEscaping(t *testing.T) {
	tmpl := template.Must(template.New("page").Parse(`<p>{{.}}</p>`))
	w := httptest.NewRecorder()
	renderTemplate(w, http.StatusBadRequest, tmpl, "page", "<script>fixture</script>")
	if w.Code != http.StatusBadRequest || w.Header().Get("Content-Type") != "text/html; charset=utf-8" || w.Body.String() != "<p>&lt;script&gt;fixture&lt;/script&gt;</p>" {
		t.Fatalf("unexpected response: %d %v %s", w.Code, w.Header(), w.Body.String())
	}
}
