package gleaner

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func writeAll(t *testing.T, w interface{ Write([]byte) (int, error) }, chunks ...[]byte) {
	t.Helper()
	for _, chunk := range chunks {
		n, err := w.Write(chunk)
		if err != nil {
			t.Fatalf("Write(%d bytes): %v", len(chunk), err)
		}
		if n != len(chunk) {
			t.Fatalf("Write(%d bytes) consumed %d bytes", len(chunk), n)
		}
	}
}

func dirEntries(t *testing.T, dir string) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestOutputCaptureSmallOutputStaysInline(t *testing.T) {
	dir := t.TempDir()
	c := newOutputCapture(dir)
	writeAll(t, c, []byte("case one\n"), []byte("case two\n"))

	inline, path, err := c.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if path != "" {
		t.Fatalf("Finish outputPath = %q, want inline-only result", path)
	}
	if want := "case one\ncase two\n"; inline != want {
		t.Fatalf("Finish inline = %q, want %q", inline, want)
	}
	if entries := dirEntries(t, dir); len(entries) != 0 {
		t.Fatalf("small output allocated %d file(s) in spill dir, want none", len(entries))
	}
	// Finish is idempotent and Write afterwards fails rather than losing data.
	if inline2, path2, err2 := c.Finish(); inline2 != inline || path2 != path || err2 != nil {
		t.Fatalf("second Finish = (%q, %q, %v), want first result again", inline2, path2, err2)
	}
	if _, err := c.Write([]byte("late")); err == nil {
		t.Fatal("Write after Finish succeeded, want error")
	}
}

func TestOutputCaptureExactThresholdStaysInline(t *testing.T) {
	dir := t.TempDir()
	c := newOutputCapture(dir)
	first := bytes.Repeat([]byte("a"), outputCaptureLimit/2)
	second := bytes.Repeat([]byte("b"), outputCaptureLimit-len(first))
	writeAll(t, c, first, second)

	inline, path, err := c.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if path != "" {
		t.Fatalf("exact-threshold output spilled to %q, want inline", path)
	}
	want := append(append([]byte{}, first...), second...)
	if inline != string(want) {
		t.Fatalf("Finish inline len = %d, want %d exact bytes", len(inline), len(want))
	}
	if entries := dirEntries(t, dir); len(entries) != 0 {
		t.Fatalf("exact-threshold output allocated %d file(s), want none", len(entries))
	}
}

func TestOutputCaptureSpillsLosslesslyAcrossWrites(t *testing.T) {
	dir := t.TempDir()
	c := newOutputCapture(dir)
	chunks := [][]byte{
		bytes.Repeat([]byte("a"), 600*1024),
		bytes.Repeat([]byte("b"), 600*1024), // crosses 1 MiB mid-stream
		[]byte("tail"),
	}
	writeAll(t, c, chunks...)

	inline, path, err := c.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if inline != "" {
		t.Fatalf("Finish inline len = %d, want spilled result only", len(inline))
	}
	if path == "" {
		t.Fatal("Finish outputPath = \"\", want retained spill file")
	}
	if filepath.Dir(path) != dir {
		t.Fatalf("spill file %q is not under caller dir %q", path, dir)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("spill file perm = %04o, want 0600", perm)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Join(chunks, nil)
	if !bytes.Equal(got, want) {
		t.Fatalf("spilled file len = %d, want %d lossless bytes", len(got), len(want))
	}
}

func TestOutputCaptureSingleOversizeWriteSpills(t *testing.T) {
	dir := t.TempDir()
	c := newOutputCapture(dir)
	chunk := bytes.Repeat([]byte("z"), outputCaptureLimit+1)
	writeAll(t, c, chunk)

	inline, path, err := c.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if inline != "" || path == "" {
		t.Fatalf("Finish = (inline len %d, path %q), want spill only", len(inline), path)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, chunk) {
		t.Fatalf("spilled file len = %d, want %d", len(got), len(chunk))
	}
}

func TestOutputCaptureSpillWithoutDirFails(t *testing.T) {
	c := newOutputCapture("")
	if _, err := c.Write(bytes.Repeat([]byte("a"), outputCaptureLimit+1)); err == nil {
		t.Fatal("oversize Write without spill dir succeeded, want error (never truncate silently)")
	}
	if inline, path, err := c.Finish(); err == nil || inline != "" || path != "" {
		t.Fatalf("Finish = (%q, %q, %v), want error with no usable output", inline, path, err)
	}
}

func TestDiagnosticCaptureSmallAndExactLimit(t *testing.T) {
	c := newDiagnosticCapture()
	writeAll(t, c, []byte("starting\n"), []byte("warning: synthetic\n"))
	if got, want := c.String(), "starting\nwarning: synthetic\n"; got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}

	exact := newDiagnosticCapture()
	writeAll(t, exact, bytes.Repeat([]byte("x"), diagnosticCaptureLimit))
	got := exact.String()
	if len(got) != diagnosticCaptureLimit {
		t.Fatalf("exact-limit String() len = %d, want %d", len(got), diagnosticCaptureLimit)
	}
	if strings.Contains(got, diagnosticsTruncatedMarker) {
		t.Fatal("exact-limit diagnostics incorrectly marked truncated")
	}
}

func TestDiagnosticCaptureTruncatesWithMarker(t *testing.T) {
	c := newDiagnosticCapture()
	writeAll(t, c,
		bytes.Repeat([]byte("x"), diagnosticCaptureLimit),
		[]byte("overflow-tail"),
		bytes.Repeat([]byte("y"), 1024),
	)
	got := c.String()
	if len(got) > diagnosticCaptureLimit {
		t.Fatalf("String() len = %d, want <= %d", len(got), diagnosticCaptureLimit)
	}
	if !strings.HasSuffix(got, diagnosticsTruncatedMarker) {
		t.Fatalf("String() does not end with %q marker", diagnosticsTruncatedMarker)
	}
	if !strings.HasPrefix(got, strings.Repeat("x", 1024)) {
		t.Fatal("String() lost the beginning of the diagnostics")
	}
	if strings.Contains(got, "overflow-tail") {
		t.Fatal("String() contains diagnostics past the cap")
	}
}
