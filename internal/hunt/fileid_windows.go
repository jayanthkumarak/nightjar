//go:build windows

package hunt

import (
	"encoding/binary"
	"hash/fnv"
	"os"
	"strconv"

	"golang.org/x/sys/windows"
)

// fileID returns the stable identity of path used for rotation and
// truncation detection. Windows has no inode number in os.FileInfo, so
// this reads the NTFS file index via GetFileInformationByHandle
// (volume serial + file index), which is stable across in-place
// rewrites of the same file and changes on replace/rotation — the
// same contract Unix Dev/Ino provides. If the handle query fails it
// falls back to an FNV-1a hash over path + size + modification time
// (rotation approximation; rewrite detection remains tail-hash based).
func fileID(path string, fi os.FileInfo) uint64 {
	if id, ok := windowsFileIndex(path); ok {
		return id
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(path))
	_, _ = h.Write([]byte(strconv.FormatInt(fi.Size(), 10)))
	_, _ = h.Write([]byte(strconv.FormatInt(fi.ModTime().UnixNano(), 10)))
	return h.Sum64()
}

func windowsFileIndex(path string) (uint64, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		return 0, false
	}
	h := fnv.New64a()
	var buf [12]byte
	binary.LittleEndian.PutUint32(buf[0:4], info.VolumeSerialNumber)
	binary.LittleEndian.PutUint32(buf[4:8], info.FileIndexHigh)
	binary.LittleEndian.PutUint32(buf[8:12], info.FileIndexLow)
	_, _ = h.Write(buf[:])
	return h.Sum64(), true
}
