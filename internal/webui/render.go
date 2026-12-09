package webui

import (
	"html/template"
	"log"
	"net/http"
)

// Render before committing headers so template failures cannot return partial
// evidence or a successful HTTP status. Log only the static template name.
func renderTemplate(w http.ResponseWriter, status int, templates *template.Template, name string, data any) {
	var body spillBuffer
	defer body.Close()
	if err := templates.ExecuteTemplate(&body, name, data); err != nil {
		log.Printf("webui: template %q failed to render", name)
		http.Error(w, "page unavailable; retry or check the server log", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if _, err := body.WriteTo(w); err != nil {
		log.Printf("webui: template %q response could not be delivered", name)
	}
}
