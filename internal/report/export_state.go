package report

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"anubis/internal/model"
)

type ExportStatus struct {
	State   string    `json:"state"`
	Updated time.Time `json:"updated_at"`
}

func Export(dir string, result model.Result) (err error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := writeExportStatus(dir, "pending"); err != nil {
		return err
	}
	defer func() {
		state := "ready"
		if err != nil {
			state = "failed"
		}
		err = errors.Join(err, writeExportStatus(dir, state))
	}()
	return exportResult(dir, result)
}

func writeExportStatus(dir, state string) error {
	f, err := os.CreateTemp(dir, ".export-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(ExportStatus{State: state, Updated: time.Now().UTC()})
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), filepath.Join(dir, "export-status.json")); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(parent.Sync(), parent.Close())
}

// Legacy reports without a manifest are assessed from the complete file set.
func ExportState(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, "export-status.json"))
	if err == nil {
		var status ExportStatus
		if json.Unmarshal(data, &status) != nil {
			return "incomplete"
		}
		if status.State == "failed" || status.State == "pending" {
			return status.State
		}
		if status.State != "ready" {
			return "incomplete"
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "unavailable"
	}
	for _, name := range []string{"result.json", "observations.md", "potential-findings.md", "verified-findings.md"} {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() {
			return "incomplete"
		}
	}
	return "ready"
}
