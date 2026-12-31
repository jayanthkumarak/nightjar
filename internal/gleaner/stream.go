package gleaner

import (
	"errors"
	"fmt"
	"os"
)

// outputCaptureLimit is the largest stdout payload kept inline, in bytes.
// Output larger than this spills to a retained file instead of growing
// memory without bound; it is never silently truncated.
const outputCaptureLimit = 1 << 20

// diagnosticCaptureLimit bounds the total length of diagnostic text returned
// by diagnosticCapture.String, including the truncation marker.
const diagnosticCaptureLimit = 64 << 10

const diagnosticsTruncatedMarker = "[diagnostics truncated]"

var errOutputCaptureFinished = errors.New("gleaner: write to finished output capture")

// outputCapture collects a subprocess's stdout. Small output (through
// outputCaptureLimit bytes inclusive) is kept in memory with no file
// allocation. Larger output lazily spills every byte to a newly created
// 0600 file under dir, the caller's private per-run directory; the caller
// owns that directory and its cleanup. Finish returns either the inline
// output or the path of the complete retained file, never both and never a
// truncated prefix.
type outputCapture struct {
	dir string

	buf  []byte
	file *os.File
	path string
	err  error // sticky spill/write error

	finished bool
	inline   string
	outPath  string
	finErr   error
}

func newOutputCapture(dir string) *outputCapture {
	return &outputCapture{dir: dir}
}

func (c *outputCapture) Write(p []byte) (int, error) {
	if c.finished {
		return 0, errOutputCaptureFinished
	}
	if c.err != nil {
		return 0, c.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if c.file != nil {
		n, err := c.file.Write(p)
		if err != nil {
			c.err = err
		}
		return n, err
	}
	if len(c.buf)+len(p) <= outputCaptureLimit {
		c.buf = append(c.buf, p...)
		return len(p), nil
	}
	return c.spill(p)
}

// spill creates the retained output file and writes all buffered bytes
// followed by p. On failure the partial file is closed and removed and the
// error is sticky, so Finish can never report incomplete output as usable.
func (c *outputCapture) spill(p []byte) (int, error) {
	if c.dir == "" {
		c.err = fmt.Errorf("gleaner: output exceeds %d bytes with no spill directory configured", outputCaptureLimit)
		return 0, c.err
	}
	f, err := os.CreateTemp(c.dir, "gleaner-output-*.txt")
	if err != nil {
		c.err = err
		return 0, err
	}
	// os.CreateTemp already uses 0600; chmod makes the private-permissions
	// guarantee explicit rather than relying on that implementation detail.
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		os.Remove(f.Name())
		c.err = err
		return 0, err
	}
	if _, err := f.Write(c.buf); err != nil {
		f.Close()
		os.Remove(f.Name())
		c.err = err
		return 0, err
	}
	c.file = f
	c.path = f.Name()
	c.buf = nil
	n, err := f.Write(p)
	if err != nil {
		c.err = err
	}
	return n, err
}

// Finish closes any spill file and returns the complete output either
// inline (outputPath == "") or as a retained file path (inline == "").
// It is idempotent: later calls return the first call's result.
func (c *outputCapture) Finish() (inline, outputPath string, err error) {
	if c.finished {
		return c.inline, c.outPath, c.finErr
	}
	c.finished = true
	if c.err != nil {
		if c.file != nil {
			c.file.Close()
			c.file = nil
		}
		c.finErr = c.err
		return "", "", c.finErr
	}
	if c.file != nil {
		path := c.path
		if err := c.file.Close(); err != nil {
			c.file = nil
			c.finErr = err
			return "", "", err
		}
		c.file = nil
		c.outPath = path
		return "", path, nil
	}
	c.inline = string(c.buf)
	c.buf = nil
	return c.inline, "", nil
}

// diagnosticCapture collects a subprocess's stderr diagnostics up to
// diagnosticCaptureLimit bytes. Excess input is discarded (Write still
// reports it consumed, so a subprocess copy cannot fail on diagnostics)
// and String appends diagnosticsTruncatedMarker within the same bound.
type diagnosticCapture struct {
	buf       []byte
	truncated bool
}

func newDiagnosticCapture() *diagnosticCapture {
	return &diagnosticCapture{}
}

// Write reports the caller's full slice as consumed even when part was
// discarded past the cap, so a subprocess copy cannot fail on diagnostics.
func (c *diagnosticCapture) Write(p []byte) (int, error) {
	n := len(p)
	if len(c.buf) < diagnosticCaptureLimit {
		keep := diagnosticCaptureLimit - len(c.buf)
		if len(p) > keep {
			p = p[:keep]
			c.truncated = true
		}
		c.buf = append(c.buf, p...)
	} else if len(p) > 0 {
		c.truncated = true
	}
	return n, nil
}

func (c *diagnosticCapture) String() string {
	if c == nil {
		return ""
	}
	s := string(c.buf)
	if !c.truncated {
		return s
	}
	keep := diagnosticCaptureLimit - len(diagnosticsTruncatedMarker)
	if len(s) > keep {
		s = s[:keep]
	}
	return s + diagnosticsTruncatedMarker
}
