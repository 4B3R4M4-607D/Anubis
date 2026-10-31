package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func scanLock(root string) (func(), error) {
	f, e := os.OpenFile(filepath.Join(root, "scan.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, fmt.Errorf("another scan is active for this data directory")
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
}
