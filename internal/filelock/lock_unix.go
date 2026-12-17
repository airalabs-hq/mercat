//go:build !windows

package filelock

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// WithLock acquires an exclusive advisory cross-process file lock on lockPath while running fn.
func WithLock(lockPath string, fn func() error) error {
	if lockPath == "" {
		return fn()
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
	defer func() {
		for {
			if uerr := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); !errors.Is(uerr, syscall.EINTR) {
				break
			}
		}
	}()
	return fn()
}
