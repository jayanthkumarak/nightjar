//go:build windows

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// tryLockFile takes a non-blocking exclusive lock on the first byte of
// f via LockFileEx. When the lock is already held it returns
// windows.ERROR_LOCK_VIOLATION, the Windows equivalent of the Unix
// EWOULDBLOCK path.
func tryLockFile(f *os.File) error {
	err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
	if err != nil {
		if err == windows.ERROR_LOCK_VIOLATION {
			return windows.ERROR_LOCK_VIOLATION
		}
		return err
	}
	return nil
}

// unlockFile releases the lock previously taken by tryLockFile.
func unlockFile(f *os.File) error {
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &windows.Overlapped{})
}
