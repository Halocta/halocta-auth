//go:build unix

package spool

import (
	"os"
	"path/filepath"
	"syscall"
)

// lockQueue takes the queue's exclusive lock, held until the returned file
// is closed — which a crash does too, so a dead writer never leaves the
// queue locked.
func lockQueue(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, filePerm)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
