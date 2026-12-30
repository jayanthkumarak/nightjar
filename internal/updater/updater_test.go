package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/store"
)

func buildTestTarGz(t *testing.T, entries map[string]string, symlinks map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range entries {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header: %v", err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatalf("write tar body: %v", err)
		}
	}
	for name, linkTarget := range symlinks {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o755,
			Typeflag: tar.TypeSymlink,
			Linkname: linkTarget,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar symlink header: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func makeFakeExecutableScript(versionLine string, exitCode int) string {
	return fmt.Sprintf("#!/bin/sh\necho %q\nexit %d\n", versionLine, exitCode)
}

func writeFakeBinary(t *testing.T, dir, name, versionLine string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(makeFakeExecutableScript(versionLine, 0)), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	return p
}

func TestNumbatVerifiedUpdateWithTamperRebaseline(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stubs require POSIX /bin/sh")
	}
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	installDir := t.TempDir()
	writeFakeBinary(t, installDir, "numbat", "numbat 0.2.9")

	// Set up a watched agent hook file + TamperMonitor to verify authorized
	// hook refresh re-baselines without raising a false tamper alert.
	hookFile := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(hookFile, []byte(`{"hooks":"v0.2.9"}`), 0o600); err != nil {
		t.Fatalf("write hook: %v", err)
	}
	tamperMon, err := hunt.NewTamperMonitor([]string{hookFile})
	if err != nil {
		t.Fatalf("new tamper monitor: %v", err)
	}

	assetName := fmt.Sprintf("numbat_0.3.0_%s_%s.tar.gz", runtime.GOOS, runtime.GOARCH)
	archiveBytes, archiveSHA := buildTestTarGz(t, map[string]string{
		"numbat": makeFakeExecutableScript("numbat 0.3.0", 0),
	}, nil)
	checksumsText := fmt.Sprintf("%s  %s\n", archiveSHA, assetName)
	gleanerSHA := "d8acdce8ea480ce3066ddd59e9630e3c44960227"

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/perplexityai/numbat/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName:     "v0.3.0",
				HTMLURL:     "https://github.com/perplexityai/numbat/releases/tag/v0.3.0",
				PublishedAt: time.Now().UTC(),
				Assets: []githubAsset{
					{Name: assetName, Digest: "sha256:" + archiveSHA, BrowserDownloadURL: srv.URL + "/dl/" + assetName},
					{Name: "checksums.txt", BrowserDownloadURL: srv.URL + "/dl/checksums.txt"},
				},
			})
		case "/dl/" + assetName:
			_, _ = w.Write(archiveBytes)
		case "/dl/checksums.txt":
			_, _ = w.Write([]byte(checksumsText))
		case "/repos/perplexityai/gleaner/releases/latest":
			w.WriteHeader(http.StatusNotFound)
		case "/repos/perplexityai/gleaner/commits/main":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha":      gleanerSHA,
				"html_url": "https://github.com/perplexityai/gleaner/commit/" + gleanerSHA,
				"commit": map[string]any{
					"message":   "Add new agent transcript parser",
					"committer": map[string]any{"date": time.Now().UTC()},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	mgr := NewManager(Policy{
		Mode:                   ModeCheck,
		InstallDir:             installDir,
		APIBaseURL:             srv.URL,
		AllowInsecureLocalhost: true,
		Store:                  st,
		OnHooksRefreshed:       tamperMon.Rebaseline,
		HookRefresher: func(ctx context.Context, numbatBin string) (string, error) {
			if err := os.WriteFile(hookFile, []byte(`{"hooks":"v0.3.0"}`), 0o600); err != nil {
				return "", err
			}
			return "updated 1 agent hook", nil
		},
	})

	// 1. Check detects Numbat v0.2.9 -> v0.3.0 and Gleaner not installed.
	rep, err := mgr.Check(ctx)
	if err != nil {
		t.Fatalf("check failed: %v", err)
	}
	if rep.UpdatesAvailable != 2 {
		t.Fatalf("expected 2 updates available, got %d", rep.UpdatesAvailable)
	}
	if rep.Tools[0].InstalledVersion != "v0.2.9" || rep.Tools[0].LatestVersion != "v0.3.0" {
		t.Fatalf("unexpected numbat status: %+v", rep.Tools[0])
	}

	// 2. Apply Numbat with RefreshHooks=true.
	summary, err := mgr.Apply(ctx, ApplyOptions{Tool: ToolNumbat, RefreshHooks: true})
	if err != nil {
		t.Fatalf("apply numbat failed: %v", err)
	}
	if len(summary.Results) != 1 || summary.Results[0].Status != "updated" {
		t.Fatalf("expected updated result, got %+v", summary.Results)
	}
	if !summary.Results[0].HooksRefreshed {
		t.Fatalf("expected HooksRefreshed=true")
	}
	if summary.Results[0].VerifiedSHA256 != archiveSHA {
		t.Fatalf("verified sha mismatch: got %s, want %s", summary.Results[0].VerifiedSHA256, archiveSHA)
	}
	// Backup .prev must exist.
	if _, err := os.Stat(filepath.Join(installDir, "numbat.prev")); err != nil {
		t.Fatalf("expected backup numbat.prev: %v", err)
	}
	// TamperMonitor must report ZERO tamper events because Rebaseline ran.
	tamperEvs, err := tamperMon.Check(ctx, st)
	if err != nil {
		t.Fatalf("tamper check failed: %v", err)
	}
	if len(tamperEvs) != 0 {
		t.Fatalf("expected 0 false-positive tamper events after authorized hook refresh, got %d", len(tamperEvs))
	}
	// Post-apply report shows numbat up_to_date.
	if summary.Report.Tools[0].Status != "up_to_date" || summary.Report.Tools[0].InstalledVersion != "v0.3.0" {
		t.Fatalf("expected numbat up_to_date v0.3.0, got %+v", summary.Report.Tools[0])
	}
	// SQLite audit ledger recorded the update.
	hist, err := st.ListToolUpdates(ctx, ToolNumbat, 5)
	if err != nil || len(hist) != 1 || hist[0].Status != "updated" || hist[0].SHA256 != archiveSHA {
		t.Fatalf("unexpected audit history: %+v (err=%v)", hist, err)
	}
}

func TestUpdaterFailClosedOnTamperedChecksumAndTraversal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stubs require POSIX /bin/sh")
	}
	ctx := context.Background()
	st, _ := store.OpenSQLite(":memory:")
	defer st.Close()

	installDir := t.TempDir()
	origBin := writeFakeBinary(t, installDir, "numbat", "numbat 0.2.9")
	origContent, _ := os.ReadFile(origBin)

	assetName := fmt.Sprintf("numbat_0.3.0_%s_%s.tar.gz", runtime.GOOS, runtime.GOARCH)
	goodArchive, _ := buildTestTarGz(t, map[string]string{
		"numbat": makeFakeExecutableScript("numbat 0.3.0", 0),
	}, nil)
	badSHA := strings.Repeat("a", 64)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/perplexityai/numbat/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v0.3.0",
				Assets: []githubAsset{
					{Name: assetName, Digest: "sha256:" + badSHA, BrowserDownloadURL: srv.URL + "/dl/" + assetName},
					{Name: "checksums.txt", BrowserDownloadURL: srv.URL + "/dl/checksums.txt"},
				},
			})
		case "/dl/" + assetName:
			_, _ = w.Write(goodArchive)
		case "/dl/checksums.txt":
			_, _ = w.Write([]byte(fmt.Sprintf("%s  %s\n", badSHA, assetName)))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	mgr := NewManager(Policy{
		InstallDir:             installDir,
		APIBaseURL:             srv.URL,
		AllowInsecureLocalhost: true,
		Store:                  st,
	})

	summary, err := mgr.Apply(ctx, ApplyOptions{Tool: ToolNumbat})
	if err == nil || len(summary.Results) != 1 || summary.Results[0].Status != "failed" {
		t.Fatalf("expected checksum failure, got summary=%+v err=%v", summary, err)
	}
	if !strings.Contains(summary.Results[0].Message, "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %q", summary.Results[0].Message)
	}
	// Original binary must remain completely untouched.
	afterContent, _ := os.ReadFile(origBin)
	if !bytes.Equal(origContent, afterContent) {
		t.Fatalf("original binary was mutated despite checksum failure")
	}

	// Verify archive path traversal & symlink rejection directly.
	travArchive, _ := buildTestTarGz(t, map[string]string{"../../numbat": "evil"}, nil)
	travPath := filepath.Join(t.TempDir(), "trav.tar.gz")
	_ = os.WriteFile(travPath, travArchive, 0o600)
	if err := extractBinaryFromTarGz(travPath, "numbat", filepath.Join(t.TempDir(), "out"), 1<<20); err == nil {
		t.Fatalf("expected path traversal rejection")
	}

	symArchive, _ := buildTestTarGz(t, nil, map[string]string{"numbat": "/etc/passwd"})
	symPath := filepath.Join(t.TempDir(), "sym.tar.gz")
	_ = os.WriteFile(symPath, symArchive, 0o600)
	if err := extractBinaryFromTarGz(symPath, "numbat", filepath.Join(t.TempDir(), "out2"), 1<<20); err == nil {
		t.Fatalf("expected symlink rejection")
	}
}

func TestUpdaterRejectsDisallowedHostAndBrokenSmokeTest(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stubs require POSIX /bin/sh")
	}
	ctx := context.Background()

	// 1. Validate URL host allowlist strictly rejects evil hosts and plain HTTP.
	prodMgr := NewManager(Policy{})
	if err := prodMgr.validateURL("https://evil.example.com/numbat.tar.gz"); err == nil {
		t.Fatalf("expected non-allowlisted host rejection")
	}
	if err := prodMgr.validateURL("http://github.com/perplexityai/numbat"); err == nil {
		t.Fatalf("expected plain HTTP rejection")
	}
	if err := prodMgr.validateURL("https://objects.githubusercontent.com/release-asset"); err != nil {
		t.Fatalf("expected official GitHub asset host allowed, got %v", err)
	}

	// 2. Broken binary failing `--version` must abort before replacing live binary.
	installDir := t.TempDir()
	origBin := writeFakeBinary(t, installDir, "numbat", "numbat 0.2.9")
	assetName := fmt.Sprintf("numbat_0.3.0_%s_%s.tar.gz", runtime.GOOS, runtime.GOARCH)
	brokenArchive, brokenSHA := buildTestTarGz(t, map[string]string{
		"numbat": makeFakeExecutableScript("segfault", 1),
	}, nil)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/perplexityai/numbat/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v0.3.0",
				Assets: []githubAsset{
					{Name: assetName, Digest: "sha256:" + brokenSHA, BrowserDownloadURL: srv.URL + "/dl/" + assetName},
					{Name: "checksums.txt", BrowserDownloadURL: srv.URL + "/dl/checksums.txt"},
				},
			})
		case "/dl/" + assetName:
			_, _ = w.Write(brokenArchive)
		case "/dl/checksums.txt":
			_, _ = w.Write([]byte(fmt.Sprintf("%s  %s\n", brokenSHA, assetName)))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	mgr := NewManager(Policy{
		InstallDir:             installDir,
		APIBaseURL:             srv.URL,
		AllowInsecureLocalhost: true,
	})
	summary, err := mgr.Apply(ctx, ApplyOptions{Tool: ToolNumbat})
	if err == nil || summary.Results[0].Status != "failed" {
		t.Fatalf("expected smoke test failure, got %+v (err=%v)", summary, err)
	}
	out, vErr := runVersionCheck(ctx, origBin)
	if vErr != nil || !strings.Contains(out, "0.2.9") {
		t.Fatalf("expected original binary 0.2.9 intact, got %q (err=%v)", out, vErr)
	}
}

func TestGleanerPinnedCargoCommitAndAutoLoop(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stubs require POSIX /bin/sh")
	}
	ctx := context.Background()
	st, _ := store.OpenSQLite(":memory:")
	defer st.Close()

	rootDir := t.TempDir()
	binDir := filepath.Join(rootDir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	gleanerSHA := "d8acdce8ea480ce3066ddd59e9630e3c44960227"

	assetName := fmt.Sprintf("numbat_0.3.0_%s_%s.tar.gz", runtime.GOOS, runtime.GOARCH)
	numbatArchive, numbatSHA := buildTestTarGz(t, map[string]string{
		"numbat": makeFakeExecutableScript("numbat 0.3.0", 0),
	}, nil)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/perplexityai/numbat/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v0.3.0",
				Assets: []githubAsset{
					{Name: assetName, Digest: "sha256:" + numbatSHA, BrowserDownloadURL: srv.URL + "/dl/" + assetName},
					{Name: "checksums.txt", BrowserDownloadURL: srv.URL + "/dl/checksums.txt"},
				},
			})
		case "/dl/" + assetName:
			_, _ = w.Write(numbatArchive)
		case "/dl/checksums.txt":
			_, _ = w.Write([]byte(fmt.Sprintf("%s  %s\n", numbatSHA, assetName)))
		case "/repos/perplexityai/gleaner/releases/latest":
			w.WriteHeader(http.StatusNotFound)
		case "/repos/perplexityai/gleaner/commits/main":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha":      gleanerSHA,
				"html_url": "https://github.com/perplexityai/gleaner/commit/" + gleanerSHA,
				"commit": map[string]any{
					"message":   "Support Cursor & Codex transcript logs",
					"committer": map[string]any{"date": time.Now().UTC()},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var cargoCalls atomic.Int32
	mgr := NewManager(Policy{
		Mode:                   ModeAuto,
		Interval:               25 * time.Millisecond,
		InstallDir:             binDir,
		APIBaseURL:             srv.URL,
		AllowInsecureLocalhost: true,
		Store:                  st,
		CargoRunner: func(ctx context.Context, rev, installRoot string) (string, error) {
			if rev != gleanerSHA {
				return "", fmt.Errorf("unexpected rev %q", rev)
			}
			cargoCalls.Add(1)
			dest := filepath.Join(installRoot, "bin", "gleaner")
			if err := os.WriteFile(dest, []byte(makeFakeExecutableScript("gleaner 0.1.0", 0)), 0o755); err != nil {
				return "", err
			}
			return "installed gleaner", nil
		},
	})

	loopCtx, cancel := context.WithCancel(ctx)
	doneCh := make(chan Report, 4)
	mgr.StartLoop(loopCtx, func(rep Report) {
		select {
		case doneCh <- rep:
		default:
		}
	})

	select {
	case rep := <-doneCh:
		cancel()
		if rep.UpdatesAvailable != 0 {
			t.Fatalf("expected auto loop to bring both tools up_to_date, got UpdatesAvailable=%d tools=%+v", rep.UpdatesAvailable, rep.Tools)
		}
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatalf("timed out waiting for auto-update loop")
	}

	if cargoCalls.Load() != 1 {
		t.Fatalf("expected 1 pinned cargo install call, got %d", cargoCalls.Load())
	}
	// Verify sidecar rev file was written for Gleaner.
	rawRev, err := os.ReadFile(filepath.Join(binDir, ".gleaner.rev"))
	if err != nil || strings.TrimSpace(string(rawRev)) != gleanerSHA {
		t.Fatalf("expected .gleaner.rev=%s, got %q (err=%v)", gleanerSHA, string(rawRev), err)
	}
}

func TestCargoInstallCommandIsolatedFromCWD(t *testing.T) {
	t.Setenv("CARGO_HOME", "/evil")
	t.Setenv("RUSTC_WRAPPER", "/evil-wrap")
	t.Setenv("RUSTC_WORKSPACE_WRAPPER", "/evil-wrap2")
	t.Setenv("CARGO_BUILD_RUSTC_WRAPPER", "/evil2")
	t.Setenv("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", "/evil3")
	t.Setenv("RUSTFLAGS", "--cfg evil")
	t.Setenv("PATH", "/usr/bin")

	workDir := t.TempDir()
	cargoHome := filepath.Join(workDir, "cargo-home")
	installRoot := filepath.Join(workDir, "install")
	sha := "d8acdce8ea480ce3066ddd59e9630e3c44960227"
	cmd := newCargoInstallCommand(context.Background(), "/usr/local/bin/cargo", "https://github.com/perplexityai/gleaner", sha, installRoot, workDir, cargoHome)

	if cmd.Dir != workDir {
		t.Fatalf("expected cmd.Dir=%q, got %q", workDir, cmd.Dir)
	}
	joined := strings.Join(cmd.Args, " ")
	if !strings.Contains(joined, "--config") || !strings.Contains(joined, `build.rustc-wrapper=""`) || !strings.Contains(joined, `build.rustc-workspace-wrapper=""`) {
		t.Fatalf("expected --config rustc-wrapper overrides in args, got %q", joined)
	}
	for _, want := range []string{"install", "--locked", "--force", "--git", "https://github.com/perplexityai/gleaner", "--rev", sha, "--root", installRoot, "gleaner"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected arg %q in %q", want, joined)
		}
	}

	env := make(map[string]string)
	for _, entry := range cmd.Env {
		key, value, _ := strings.Cut(entry, "=")
		env[key] = value
		if strings.HasPrefix(key, "CARGO_") {
			switch key {
			case "CARGO_HOME", "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER":
			default:
				t.Fatalf("unexpected CARGO_ env entry %q", entry)
			}
		}
		if key == "RUSTFLAGS" {
			t.Fatalf("RUSTFLAGS must be scrubbed, got %q", entry)
		}
	}
	if got := env["CARGO_HOME"]; got != cargoHome {
		t.Fatalf("expected CARGO_HOME=%q, got %q", cargoHome, got)
	}
	for _, key := range []string{"RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"} {
		value, ok := env[key]
		if !ok || value != "" {
			t.Fatalf("expected %s= (empty), got %q (present=%v)", key, value, ok)
		}
	}
	if got := env["PATH"]; got != "/usr/bin" {
		t.Fatalf("expected PATH preserved as /usr/bin, got %q", got)
	}
}

func TestResolveTrustedCargoRejectsCWDShim(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stubs require POSIX /bin/sh")
	}
	repoDir := t.TempDir()
	shim := filepath.Join(repoDir, "cargo")
	if err := os.WriteFile(shim, []byte("#!/bin/sh\necho shim cargo\n"), 0o755); err != nil {
		t.Fatalf("write cargo shim: %v", err)
	}
	t.Chdir(repoDir)
	t.Setenv("PATH", repoDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	if _, err := resolveTrustedCargo(); err == nil {
		t.Fatal("expected resolveTrustedCargo to reject CWD-local cargo shim, got nil error")
	} else if !strings.Contains(err.Error(), "untrusted cargo path") {
		t.Fatalf("expected untrusted cargo path error, got %v", err)
	}

	// Pure boundary checks for the inside-CWD predicate.
	if !isPathInsideDir(filepath.Join(repoDir, "cargo"), repoDir) {
		t.Fatal("expected cargo inside repo dir to be inside")
	}
	if isPathInsideDir(filepath.Join(repoDir+"-evil", "cargo"), repoDir) {
		t.Fatal("sibling prefix dir must not count as inside")
	}
}

func TestWriteFileBytesDoesNotFollowPlantedSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink planting requires POSIX")
	}
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("victim-original"), 0o644); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	dst := filepath.Join(dir, "dst")
	if err := os.Symlink(victim, dst+".tmp"); err != nil {
		t.Fatalf("plant dst.tmp symlink: %v", err)
	}
	if err := writeFileBytes(dst, []byte("fresh-data"), 0o644); err != nil {
		t.Fatalf("writeFileBytes: %v", err)
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != "victim-original" {
		t.Fatalf("victim must be unchanged, got %q err=%v", got, err)
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "fresh-data" {
		t.Fatalf("dst must have new data, got %q err=%v", got, err)
	}

	// copyFileAtomic must likewise ignore a planted dst+".tmp" symlink.
	victim2 := filepath.Join(dir, "victim2")
	if err := os.WriteFile(victim2, []byte("victim2-original"), 0o644); err != nil {
		t.Fatalf("write victim2: %v", err)
	}
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, []byte("src-data"), 0o644); err != nil {
		t.Fatalf("write src: %v", err)
	}
	dst2 := filepath.Join(dir, "dst2")
	if err := os.Symlink(victim2, dst2+".tmp"); err != nil {
		t.Fatalf("plant dst2.tmp symlink: %v", err)
	}
	if err := copyFileAtomic(src, dst2, 0o644); err != nil {
		t.Fatalf("copyFileAtomic: %v", err)
	}
	if got, err := os.ReadFile(victim2); err != nil || string(got) != "victim2-original" {
		t.Fatalf("victim2 must be unchanged, got %q err=%v", got, err)
	}
	if got, err := os.ReadFile(dst2); err != nil || string(got) != "src-data" {
		t.Fatalf("dst2 must have src data, got %q err=%v", got, err)
	}
}

func TestDetectInstalledSkipsExecOutsideManagedDirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stubs require POSIX /bin/sh")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeDir := t.TempDir()
	marker := filepath.Join(fakeDir, "executed.marker")
	binName := executableName(ToolNumbat, runtime.GOOS)
	script := fmt.Sprintf("#!/bin/sh\n: > '%s'\necho \"numbat 1.2.3\"\n", marker)
	fakeBin := filepath.Join(fakeDir, binName)
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	t.Setenv("PATH", fakeDir)

	m := NewManager(Policy{})
	p, ver := m.detectInstalled(context.Background(), ToolNumbat)
	if p != fakeBin {
		t.Fatalf("expected installed path %q, got %q", fakeBin, p)
	}
	if ver != "" {
		t.Fatalf("unmanaged PATH binary must report empty version, got %q", ver)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("unmanaged PATH binary must not be executed (marker stat err=%v)", err)
	}

	// The same binary under a managed dir (~/.local/bin) may be probed.
	managedDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(managedDir, 0o755); err != nil {
		t.Fatalf("mkdir managed dir: %v", err)
	}
	managedBin := filepath.Join(managedDir, binName)
	if err := os.WriteFile(managedBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write managed fake binary: %v", err)
	}
	t.Setenv("PATH", managedDir)
	p, ver = m.detectInstalled(context.Background(), ToolNumbat)
	if p != managedBin {
		t.Fatalf("expected installed path %q, got %q", managedBin, p)
	}
	if ver != "v1.2.3" {
		t.Fatalf("managed PATH binary version = %q, want v1.2.3", ver)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("managed PATH binary should have been executed: %v", err)
	}
}
