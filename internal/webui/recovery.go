package webui

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"anubis/internal/store"
)

func workspaceLock(home string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(home, "scan.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, store.ErrActiveScan
		}
		return nil, err
	}
	return f, nil
}

func syncDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// The renamed directory is the deletion journal. The database transaction
// decides whether startup restores its original name or finishes removal.
func (a *App) recoverWorkspace(ctx context.Context) error {
	lock, err := workspaceLock(a.home)
	if errors.Is(err, store.ErrActiveScan) {
		return nil
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := a.db.RecoverInterrupted(ctx); err != nil {
		return err
	}
	dir := filepath.Join(a.home, "artifacts")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := strings.TrimPrefix(entry.Name(), ".deleting-")
		id, suffix, ok := strings.Cut(name, "-")
		_, suffixErr := hex.DecodeString(suffix)
		if name == entry.Name() || !ok || !validID(id) || len(suffix) != 16 || suffixErr != nil || !entry.IsDir() {
			continue
		}
		staged := filepath.Join(dir, entry.Name())
		_, err := a.db.Scan(ctx, id)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if err := os.RemoveAll(staged); err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			original := filepath.Join(dir, id)
			if _, err := os.Lstat(original); !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("artifact recovery conflict for scan %s", id)
			}
			if err := os.Rename(staged, original); err != nil {
				return err
			}
		}
	}
	return syncDirectory(dir)
}
