//go:build windows

package hunt

import (
	"hash/fnv"
	"os"
	"strconv"
)

// fileID returns the stable identity of path/fi used for rotation and
// truncation detection. Windows has no inode number, so this is an
// approximation: an FNV-1a hash over path + size + modification time.
// It detects rotation/replacement when any of those change; same-file
// rewrite detection remains tail-hash based (see Poll). Unix identity
// is exact Dev/Ino.
func fileID(path string, fi os.FileInfo) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(path))
	_, _ = h.Write([]byte(strconv.FormatInt(fi.Size(), 10)))
	_, _ = h.Write([]byte(strconv.FormatInt(fi.ModTime().UnixNano(), 10)))
	return h.Sum64()
}
