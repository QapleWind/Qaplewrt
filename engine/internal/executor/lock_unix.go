//go:build linux || darwin

package executor

import (
	"os"
	"path/filepath"
	"syscall"
)

func lock(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, "coordinator.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, invalid("%w: %v", ErrBusy, err)
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
}
