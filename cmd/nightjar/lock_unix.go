//go:build !windows

package main

import (
	"os"
	"syscall"
)

// tryLockFile takes a non-blocking exclusive flock on f. It returns
// EWOULDBLOCK when the lock is already held by another process.
func tryLockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

// unlockFile releases the flock previously taken by tryLockFile.
func unlockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
