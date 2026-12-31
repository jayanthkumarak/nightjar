//go:build !windows

package hunt

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestFileIDMatchesStatIno(t *testing.T) {
	dir := t.TempDir()

	path := filepath.Join(dir, "records.ndjson")
	if err := os.WriteFile(path, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		t.Skip("os.Stat does not expose a *syscall.Stat_t on this platform")
	}
	got := fileID(path, fi)
	if got == 0 {
		t.Fatalf("fileID(%q) = 0, want non-zero inode", path)
	}
	if got != st.Ino {
		t.Fatalf("fileID(%q) = %d, want stat ino %d", path, got, st.Ino)
	}

	path2 := filepath.Join(dir, "records2.ndjson")
	if err := os.WriteFile(path2, []byte("y\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi2, err := os.Stat(path2)
	if err != nil {
		t.Fatal(err)
	}
	st2, ok := fi2.Sys().(*syscall.Stat_t)
	if !ok || st2 == nil {
		t.Skip("os.Stat does not expose a *syscall.Stat_t on this platform")
	}
	got2 := fileID(path2, fi2)
	if got2 == 0 {
		t.Fatalf("fileID(%q) = 0, want non-zero inode", path2)
	}
	if got2 != st2.Ino {
		t.Fatalf("fileID(%q) = %d, want stat ino %d", path2, got2, st2.Ino)
	}
	if st2.Ino != st.Ino && got2 == got {
		t.Fatalf("different inodes %d and %d gave same ID %d", st.Ino, st2.Ino, got)
	}
}
