package purple

import (
	"embed"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// embeddedFS holds byte-identical copies of the repo-root testdata/numbat
// dev fixtures so a standalone binary can run the corpus benchmark outside
// a checkout. Keep these copies in sync with testdata/numbat: when a
// checkout copy is present it always wins (see loadLabels/corpusFiles).
//
//go:embed testdata/numbat
var embeddedFS embed.FS

// loadLabels returns labels.yaml from the checkout at repoRoot when present,
// otherwise from the embedded fixtures. When neither source has it, the
// original checkout read error is returned so callers keep the same message.
func loadLabels(repoRoot string) ([]byte, error) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, "testdata", "numbat", "labels.yaml"))
	if err == nil {
		return raw, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	embedded, embErr := fs.ReadFile(embeddedFS, "testdata/numbat/labels.yaml")
	if embErr != nil {
		return nil, err
	}
	return embedded, nil
}

// corpusFiles returns the */*.ndjson corpus paths under repoRoot's checkout
// fixtures when present (exactly as a filepath.Glob there), otherwise it
// materializes the embedded fixtures into a temp dir and globs there. The
// returned cleanup removes the temp dir (a no-op in checkout mode) and must
// be called when the caller is done with the paths.
func corpusFiles(repoRoot string) ([]string, func(), error) {
	noop := func() {}
	if _, err := os.Stat(filepath.Join(repoRoot, "testdata", "numbat", "labels.yaml")); err == nil {
		files, err := filepath.Glob(filepath.Join(repoRoot, "testdata", "numbat", "*", "*.ndjson"))
		return files, noop, err
	}
	root, cleanup, err := materializeEmbeddedFixtures()
	if err != nil {
		return nil, noop, err
	}
	files, err := filepath.Glob(filepath.Join(root, "testdata", "numbat", "*", "*.ndjson"))
	if err != nil {
		cleanup()
		return nil, noop, err
	}
	return files, cleanup, nil
}

// materializeEmbeddedFixtures writes the embedded numbat fixtures into a
// fresh temp dir mirroring the repo layout (testdata/numbat/...) so existing
// path-based loaders work unchanged. The caller must invoke the returned
// cleanup to remove the temp dir.
func materializeEmbeddedFixtures() (string, func(), error) {
	dir, err := os.MkdirTemp("", "nightjar-purple-fixtures-*")
	if err != nil {
		return "", func() {}, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	err = fs.WalkDir(embeddedFS, "testdata/numbat", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target := filepath.Join(dir, filepath.FromSlash(path))
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := fs.ReadFile(embeddedFS, path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		cleanup()
		return "", func() {}, err
	}
	return dir, cleanup, nil
}
