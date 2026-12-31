//go:build !windows

package hunt

import (
	"os"
	"syscall"
)

// fileID returns the stable identity of path/fi used for rotation and
// truncation detection. On Unix this is the exact inode number from
// Stat_t (identity is the exact Dev/Ino pair within a filesystem); the
// path argument is ignored.
func fileID(path string, fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		return st.Ino
	}
	return 0
}
