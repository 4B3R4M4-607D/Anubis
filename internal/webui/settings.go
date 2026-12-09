package webui

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"anubis/internal/config"
)

type localSettings struct {
	FullPower bool `json:"full_power"`
}

type localSettingsStore struct {
	mu       sync.Mutex
	path     string
	capacity config.CPUCapacity
	value    localSettings
}

type localSettingsView struct {
	FullPower bool
	Workers   int
	Available int
}

func (s *localSettingsStore) load() error {
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.apply()
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &s.value); err != nil {
		return err
	}
	s.apply()
	return nil
}

func (s *localSettingsStore) apply() {
	workers := s.capacity.Standard
	if s.value.FullPower {
		workers = s.capacity.Full
	}
	// GOMAXPROCS is local to this process. Child scans configure their own runtime.
	runtime.GOMAXPROCS(workers)
}

func (s *localSettingsStore) view() localSettingsView {
	s.mu.Lock()
	defer s.mu.Unlock()
	return localSettingsView{
		FullPower: s.value.FullPower, Workers: runtime.GOMAXPROCS(0), Available: s.capacity.Full,
	}
}

func (s *localSettingsStore) save(value localSettings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := writePrivateJSON(s.path, ".settings-", value); err != nil {
		return err
	}
	s.value = value
	s.apply()
	return nil
}

func (a *App) settingsPage(w http.ResponseWriter, r *http.Request, nonce string) {
	a.render(w, r, http.StatusOK, viewData{View: "settings", Title: "Settings", Nonce: nonce, Settings: a.settings.view()})
}

func (a *App) saveSettings(w http.ResponseWriter, r *http.Request, nonce string) {
	input := r.PostForm["full_power"]
	if len(input) > 1 || len(input) == 1 && input[0] != "1" {
		http.Error(w, "invalid Full Power setting", http.StatusBadRequest)
		return
	}
	if err := a.settings.save(localSettings{FullPower: len(input) == 1}); err != nil {
		a.render(w, r, http.StatusInternalServerError, viewData{View: "settings", Title: "Settings", Nonce: nonce,
			Settings: a.settings.view(), Error: "Could not save settings."})
		return
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

func writePrivateJSON(path, tempPrefix string, data any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, tempPrefix)
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err = tmp.Chmod(0600); err == nil {
		err = json.NewEncoder(tmp).Encode(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
