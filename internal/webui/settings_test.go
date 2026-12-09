package webui

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"anubis/internal/config"
)

func TestFullPowerAppliesAndPersistsLocalCPU(t *testing.T) {
	original := runtime.GOMAXPROCS(0)
	t.Cleanup(func() { runtime.GOMAXPROCS(original) })
	base := testApp(t)
	ctx := config.WithCPUCapacity(context.Background(), config.CPUCapacity{Standard: 1, Full: 3})
	open := func() *App {
		t.Helper()
		app, err := NewApp(ctx, base.db, base.home, base.exe)
		if err != nil {
			t.Fatal(err)
		}
		return app
	}
	app := open()
	if actual := runtime.GOMAXPROCS(0); actual != 1 || app.settings.view().FullPower {
		t.Fatalf("default workers=%d, settings=%+v", actual, app.settings.view())
	}
	w := appRequest(app, http.MethodGet, "/settings", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Anubis Full Power") {
		t.Fatalf("settings page returned %d", w.Code)
	}
	form := url.Values{"full_power": {"1"}}
	w = appRequest(app, http.MethodPost, "/settings", form)
	if w.Code != http.StatusForbidden || runtime.GOMAXPROCS(0) != 1 {
		t.Fatalf("missing CSRF allowed mutation: status=%d workers=%d", w.Code, runtime.GOMAXPROCS(0))
	}
	form.Set("csrf", app.csrf)
	w = appRequest(app, http.MethodPost, "/settings", form)
	if w.Code != http.StatusSeeOther || runtime.GOMAXPROCS(0) != 3 {
		t.Fatalf("full mode: status=%d workers=%d", w.Code, runtime.GOMAXPROCS(0))
	}
	info, err := os.Stat(filepath.Join(app.home, "ui", "settings.json"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("settings file mode: %v, %v", info, err)
	}
	runtime.GOMAXPROCS(1)
	app = open()
	if actual := runtime.GOMAXPROCS(0); actual != 3 || !app.settings.view().FullPower {
		t.Fatalf("reopened workers=%d, settings=%+v", actual, app.settings.view())
	}
	form = url.Values{"csrf": {app.csrf}}
	w = appRequest(app, http.MethodPost, "/settings", form)
	if w.Code != http.StatusSeeOther || runtime.GOMAXPROCS(0) != 1 {
		t.Fatalf("standard mode: status=%d workers=%d", w.Code, runtime.GOMAXPROCS(0))
	}
}
