// Package updater keeps Nightjar's upstream sensor & collection toolchain
// (Numbat and Gleaner) up to date with fail-closed cryptographic verification,
// atomic binary replacement, rollback backup, TamperMonitor hook re-baselining,
// and SQLite audit logging.
//
// Security invariants:
//   - Never executes `curl | sh` or unverified remote scripts.
//   - Every HTTP request and redirect hop is restricted to HTTPS (except explicit
//     loopback test/demo mode) and a strict GitHub host allowlist.
//   - GitHub Release archives must pass SHA-256 verification against the
//     release's `checksums.txt` AND (when present) the GitHub asset `digest`.
//   - Archive extraction rejects symlinks, hardlinks, absolute paths, and `..`
//     path traversal, extracting only the single target executable.
//   - Every new binary is smoke-tested before atomically replacing the live
//     binary (Numbat with `--version`; Gleaner, which rejects `--version`,
//     with `--help`); the previous binary is preserved as `.prev` and
//     restored on post-swap probe failure.
//   - Source installs for Gleaner (when no prebuilt release exists) pin an exact
//     40-character hex commit SHA with `cargo install --locked`.
//   - Source installs run cargo in a private temp dir with a private CARGO_HOME,
//     scrubbed env, and rustc-wrapper overrides so repo `.cargo/config.toml` is
//     never loaded.
package updater

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/store"
)

const (
	ToolNumbat  = "numbat"
	ToolGleaner = "gleaner"

	ModeOff   = "off"
	ModeCheck = "check"
	ModeAuto  = "auto"

	ChannelGitHubRelease     = "github_release"
	ChannelCargoLockedCommit = "cargo_locked_commit"

	DefaultAPIBaseURL      = "https://api.github.com"
	DefaultNumbatRepo      = "perplexityai/numbat"
	DefaultGleanerRepo     = "perplexityai/gleaner"
	DefaultCheckInterval   = 24 * time.Hour
	DefaultMaxArchiveBytes = 50 << 20 // 50 MiB
	maxChecksumsBytes      = 1 << 20  // 1 MiB
	maxAPIResponseBytes    = 4 << 20  // 4 MiB
)

// DefaultAllowedHosts restricts all update downloads and redirect hops to
// official GitHub API and immutable release asset hosts.
var DefaultAllowedHosts = []string{
	"api.github.com",
	"github.com",
	"objects.githubusercontent.com",
	"release-assets.githubusercontent.com",
	"codeload.github.com",
}

// Policy configures how Nightjar checks for and installs Numbat + Gleaner updates.
type Policy struct {
	Mode                   string        // off | check (default) | auto
	Interval               time.Duration // background check period (default 24h)
	InstallDir             string        // explicit install dir; empty => update existing writable dir or ~/.nightjar/bin
	RefreshNumbatHooks     bool          // rerun `numbat hook install` + rebaseline TamperMonitor after Numbat upgrade
	APIBaseURL             string        // defaults to https://api.github.com
	NumbatRepo             string        // defaults to perplexityai/numbat
	GleanerRepo            string        // defaults to perplexityai/gleaner
	AllowedDownloadHosts   []string      // defaults to DefaultAllowedHosts
	AllowInsecureLocalhost bool          // test/demo only: permits http://127.0.0.1 and http://localhost
	MaxArchiveBytes        int64         // defaults to 50 MiB
	GOOS                   string        // defaults to runtime.GOOS
	GOARCH                 string        // defaults to runtime.GOARCH
	HTTPClient             *http.Client  // optional custom client
	Store                  store.Store   // optional SQLite audit store
	OnHooksRefreshed       func() error  // called after authorized Numbat hook refresh (e.g. TamperMonitor.Rebaseline)

	// Injectable runners for deterministic testing.
	CargoRunner   func(ctx context.Context, rev, installRoot string) (string, error)
	HookRefresher func(ctx context.Context, numbatBin string) (string, error)
}

// NormalizePolicy fills safe defaults without mutating the caller's struct.
func NormalizePolicy(p Policy) Policy {
	switch strings.ToLower(strings.TrimSpace(p.Mode)) {
	case ModeOff:
		p.Mode = ModeOff
	case ModeAuto:
		p.Mode = ModeAuto
	default:
		p.Mode = ModeCheck
	}
	if p.Interval <= 0 {
		p.Interval = DefaultCheckInterval
	}
	if p.APIBaseURL == "" {
		p.APIBaseURL = DefaultAPIBaseURL
	}
	p.APIBaseURL = strings.TrimRight(p.APIBaseURL, "/")
	if p.NumbatRepo == "" {
		p.NumbatRepo = DefaultNumbatRepo
	}
	if p.GleanerRepo == "" {
		p.GleanerRepo = DefaultGleanerRepo
	}
	if len(p.AllowedDownloadHosts) == 0 {
		p.AllowedDownloadHosts = append([]string(nil), DefaultAllowedHosts...)
	}
	if p.MaxArchiveBytes <= 0 {
		p.MaxArchiveBytes = DefaultMaxArchiveBytes
	}
	if p.GOOS == "" {
		p.GOOS = runtime.GOOS
	}
	if p.GOARCH == "" {
		p.GOARCH = runtime.GOARCH
	}
	return p
}

// ToolStatus captures the current local installation and latest verified
// upstream release/commit for one toolchain component.
type ToolStatus struct {
	Tool             string    `json:"tool"`
	Repo             string    `json:"repo"`
	Channel          string    `json:"channel"` // github_release | cargo_locked_commit
	Installed        bool      `json:"installed"`
	InstalledPath    string    `json:"installed_path,omitempty"`
	InstalledVersion string    `json:"installed_version,omitempty"`
	LatestVersion    string    `json:"latest_version,omitempty"`
	LatestSHA256     string    `json:"latest_sha256,omitempty"` // GitHub asset digest or pinned git commit
	AssetName        string    `json:"asset_name,omitempty"`
	DownloadURL      string    `json:"download_url,omitempty"`
	ChecksumsURL     string    `json:"checksums_url,omitempty"`
	ReleaseURL       string    `json:"release_url,omitempty"`
	PublishedAt      time.Time `json:"published_at,omitempty"`
	UpdateAvailable  bool      `json:"update_available"`
	Status           string    `json:"status"` // up_to_date | update_available | not_installed | error
	Notes            string    `json:"notes,omitempty"`
	Error            string    `json:"error,omitempty"`
	CheckedAt        time.Time `json:"checked_at"`
}

// Report aggregates the latest check status across Numbat and Gleaner plus
// policy metadata and recent SQLite audit history.
type Report struct {
	Mode               string                   `json:"mode"`
	Interval           string                   `json:"interval"`
	InstallDir         string                   `json:"install_dir"`
	RefreshNumbatHooks bool                     `json:"refresh_numbat_hooks"`
	CheckedAt          time.Time                `json:"checked_at"`
	UpdatesAvailable   int                      `json:"updates_available"`
	Tools              []ToolStatus             `json:"tools"`
	History            []store.ToolUpdateRecord `json:"history"`
}

// ApplyOptions controls a manual or automatic update execution.
type ApplyOptions struct {
	Tool         string // all (default) | numbat | gleaner
	RefreshHooks bool   // rerun numbat hook install after upgrading Numbat
	DryRun       bool   // verify plan without writing binaries
	Force        bool   // reinstall even if versions appear equal
}

// ApplyResult summarizes one tool's update execution.
type ApplyResult struct {
	Tool           string `json:"tool"`
	FromVersion    string `json:"from_version"`
	ToVersion      string `json:"to_version"`
	Channel        string `json:"channel"`
	Status         string `json:"status"` // updated | up_to_date | dry_run | failed
	InstallPath    string `json:"install_path,omitempty"`
	BackupPath     string `json:"backup_path,omitempty"`
	VerifiedSHA256 string `json:"verified_sha256,omitempty"`
	HooksRefreshed bool   `json:"hooks_refreshed,omitempty"`
	Message        string `json:"message"`
}

// ApplySummary wraps results across one or more tools.
type ApplySummary struct {
	AppliedAt time.Time     `json:"applied_at"`
	Results   []ApplyResult `json:"results"`
	Report    Report        `json:"report"`
}

// Manager coordinates checks, verified installations, and periodic background
// auto-update loops.
type Manager struct {
	policy  Policy
	client  *http.Client
	mu      sync.RWMutex
	applyMu sync.Mutex
	last    Report
}

// NewManager constructs an auto-updater Manager with strict host-allowlisted
// HTTP transport.
func NewManager(p Policy) *Manager {
	p = NormalizePolicy(p)
	m := &Manager{policy: p}
	if p.HTTPClient != nil {
		m.client = p.HTTPClient
	} else {
		m.client = &http.Client{
			Timeout: 60 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 6 {
					return errors.New("too many redirects")
				}
				return m.validateURL(req.URL.String())
			},
		}
	}
	return m
}

// Policy returns the normalized policy snapshot.
func (m *Manager) Policy() Policy {
	return m.policy
}

// DefaultInstallDir returns the effective default directory where Nightjar
// installs managed sensor binaries.
func (m *Manager) DefaultInstallDir() string {
	if m.policy.InstallDir != "" {
		return m.policy.InstallDir
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".", ".nightjar", "bin")
	}
	return filepath.Join(home, ".nightjar", "bin")
}

// LastReport returns the most recent check report plus fresh SQLite history.
func (m *Manager) LastReport(ctx context.Context) Report {
	m.mu.RLock()
	rep := m.last
	m.mu.RUnlock()

	rep.Mode = m.policy.Mode
	rep.Interval = m.policy.Interval.String()
	rep.InstallDir = m.DefaultInstallDir()
	rep.RefreshNumbatHooks = m.policy.RefreshNumbatHooks

	// If no check has been executed yet, populate local installed tool snapshots
	// so the Cockpit immediately shows installed versions without blocking on GitHub.
	if len(rep.Tools) == 0 {
		now := time.Now().UTC()
		rep.Tools = []ToolStatus{
			m.inspectLocal(ctx, ToolNumbat, m.policy.NumbatRepo, now),
			m.inspectLocal(ctx, ToolGleaner, m.policy.GleanerRepo, now),
		}
	}
	rep.History = m.loadHistory(ctx, 20)
	return rep
}

// Check queries upstream GitHub metadata for Numbat and Gleaner and compares
// against local installed versions.
func (m *Manager) Check(ctx context.Context) (Report, error) {
	now := time.Now().UTC()
	numbatStatus := m.checkNumbat(ctx, now)
	gleanerStatus := m.checkGleaner(ctx, now)

	tools := []ToolStatus{numbatStatus, gleanerStatus}
	avail := 0
	var firstErr error
	for _, t := range tools {
		if t.UpdateAvailable {
			avail++
		}
		if t.Error != "" && firstErr == nil {
			firstErr = fmt.Errorf("%s: %s", t.Tool, t.Error)
		}
	}

	rep := Report{
		Mode:               m.policy.Mode,
		Interval:           m.policy.Interval.String(),
		InstallDir:         m.DefaultInstallDir(),
		RefreshNumbatHooks: m.policy.RefreshNumbatHooks,
		CheckedAt:          now,
		UpdatesAvailable:   avail,
		Tools:              tools,
		History:            m.loadHistory(ctx, 20),
	}

	m.mu.Lock()
	m.last = rep
	m.mu.Unlock()

	return rep, firstErr
}

// Apply checks upstream metadata and installs verified updates for the selected
// tool(s). All installations are serialized by applyMu.
func (m *Manager) Apply(ctx context.Context, opts ApplyOptions) (ApplySummary, error) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	filter := strings.ToLower(strings.TrimSpace(opts.Tool))
	if filter == "" {
		filter = "all"
	}
	if filter != "all" && filter != ToolNumbat && filter != ToolGleaner {
		return ApplySummary{}, fmt.Errorf("unknown tool %q (expected all, numbat, or gleaner)", opts.Tool)
	}

	// Always run a fresh upstream check so we verify current checksums/SHAs.
	rep, _ := m.Check(ctx)

	var results []ApplyResult
	var firstErr error
	for _, st := range rep.Tools {
		if filter != "all" && st.Tool != filter {
			continue
		}
		res := m.applyOne(ctx, st, opts)
		results = append(results, res)
		if res.Status == "failed" && firstErr == nil {
			firstErr = fmt.Errorf("%s update failed: %s", res.Tool, res.Message)
		}
	}

	// Refresh cached report after installs so installed versions reflect the new binaries.
	updatedRep, _ := m.Check(ctx)
	return ApplySummary{
		AppliedAt: time.Now().UTC(),
		Results:   results,
		Report:    updatedRep,
	}, firstErr
}

// StartLoop runs periodic background checks (and automatic verified updates
// when Policy.Mode == "auto") until ctx is canceled.
func (m *Manager) StartLoop(ctx context.Context, onReport func(Report)) {
	if m.policy.Mode == ModeOff {
		return
	}
	runCycle := func() {
		checkCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		rep, _ := m.Check(checkCtx)
		if m.policy.Mode == ModeAuto && rep.UpdatesAvailable > 0 {
			applyCtx, applyCancel := context.WithTimeout(ctx, 5*time.Minute)
			summary, _ := m.Apply(applyCtx, ApplyOptions{
				Tool:         "all",
				RefreshHooks: m.policy.RefreshNumbatHooks,
			})
			applyCancel()
			rep = summary.Report
		}
		if onReport != nil {
			onReport(rep)
		}
	}

	go func() {
		// Short initial delay so daemon startup logs settle before checking.
		initial := 2 * time.Second
		if m.policy.Interval < initial {
			initial = m.policy.Interval
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(initial):
		}
		runCycle()

		ticker := time.NewTicker(m.policy.Interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runCycle()
			}
		}
	}()
}

func (m *Manager) inspectLocal(ctx context.Context, tool, repo string, now time.Time) ToolStatus {
	binPath, ver := m.detectInstalled(ctx, tool)
	st := ToolStatus{
		Tool:             tool,
		Repo:             repo,
		Installed:        binPath != "",
		InstalledPath:    binPath,
		InstalledVersion: ver,
		Status:           "not_checked",
		CheckedAt:        now,
	}
	if tool == ToolNumbat {
		st.Channel = ChannelGitHubRelease
	} else {
		st.Channel = ChannelCargoLockedCommit
	}
	if !st.Installed {
		st.Status = "not_installed"
	}
	return st
}

func (m *Manager) checkNumbat(ctx context.Context, now time.Time) ToolStatus {
	binPath, installedVer := m.detectInstalled(ctx, ToolNumbat)
	st := ToolStatus{
		Tool:             ToolNumbat,
		Repo:             m.policy.NumbatRepo,
		Channel:          ChannelGitHubRelease,
		Installed:        binPath != "",
		InstalledPath:    binPath,
		InstalledVersion: installedVer,
		CheckedAt:        now,
	}

	relURL := fmt.Sprintf("%s/repos/%s/releases/latest", m.policy.APIBaseURL, m.policy.NumbatRepo)
	rel, statusCode, err := m.fetchGitHubRelease(ctx, relURL)
	if err != nil {
		st.Status = "error"
		st.Error = fmt.Sprintf("fetch latest release: %v", err)
		return st
	}
	if statusCode != http.StatusOK {
		st.Status = "error"
		st.Error = fmt.Sprintf("GitHub releases API returned HTTP %d", statusCode)
		return st
	}

	st.LatestVersion = strings.TrimSpace(rel.TagName)
	st.ReleaseURL = rel.HTMLURL
	st.PublishedAt = rel.PublishedAt

	asset, checksums, err := matchReleaseAssets(ToolNumbat, rel.TagName, m.policy.GOOS, m.policy.GOARCH, rel.Assets)
	if err != nil {
		st.Status = "error"
		st.Error = err.Error()
		return st
	}
	st.AssetName = asset.Name
	st.DownloadURL = asset.BrowserDownloadURL
	st.ChecksumsURL = checksums.BrowserDownloadURL
	st.LatestSHA256 = parseDigestSHA256(asset.Digest)
	st.Notes = "Official immutable GitHub Release verified via checksums.txt SHA-256. Refresh agent hooks with `numbat hook install` (or --refresh-hooks) after upgrade."

	if !st.Installed {
		st.Status = "not_installed"
		st.UpdateAvailable = true
		return st
	}
	if versionsEqual(st.InstalledVersion, st.LatestVersion) {
		st.Status = "up_to_date"
		st.UpdateAvailable = false
	} else {
		st.Status = "update_available"
		st.UpdateAvailable = true
	}
	return st
}

func (m *Manager) checkGleaner(ctx context.Context, now time.Time) ToolStatus {
	binPath, installedVer := m.detectInstalled(ctx, ToolGleaner)
	st := ToolStatus{
		Tool:             ToolGleaner,
		Repo:             m.policy.GleanerRepo,
		Channel:          ChannelCargoLockedCommit,
		Installed:        binPath != "",
		InstalledPath:    binPath,
		InstalledVersion: installedVer,
		CheckedAt:        now,
	}

	// Prefer prebuilt SHA-256-verified GitHub Releases automatically as soon as
	// upstream Gleaner publishes them (or in sandboxed demo/test emulators).
	relURL := fmt.Sprintf("%s/repos/%s/releases/latest", m.policy.APIBaseURL, m.policy.GleanerRepo)
	rel, statusCode, err := m.fetchGitHubRelease(ctx, relURL)
	if err == nil && statusCode == http.StatusOK {
		if asset, checksums, matchErr := matchReleaseAssets(ToolGleaner, rel.TagName, m.policy.GOOS, m.policy.GOARCH, rel.Assets); matchErr == nil {
			st.Channel = ChannelGitHubRelease
			st.LatestVersion = strings.TrimSpace(rel.TagName)
			st.ReleaseURL = rel.HTMLURL
			st.PublishedAt = rel.PublishedAt
			st.AssetName = asset.Name
			st.DownloadURL = asset.BrowserDownloadURL
			st.ChecksumsURL = checksums.BrowserDownloadURL
			st.LatestSHA256 = parseDigestSHA256(asset.Digest)
			st.Notes = "Prebuilt GitHub Release verified via checksums.txt SHA-256."
			if !st.Installed {
				st.Status = "not_installed"
				st.UpdateAvailable = true
			} else if versionsEqual(st.InstalledVersion, st.LatestVersion) {
				st.Status = "up_to_date"
				st.UpdateAvailable = false
			} else {
				st.Status = "update_available"
				st.UpdateAvailable = true
			}
			return st
		}
	}

	// Fallback: Gleaner currently ships as a Rust CLI on `main` with no prebuilt
	// release artifacts. Query latest `main` commit and pin exact 40-char SHA.
	commitURL := fmt.Sprintf("%s/repos/%s/commits/main", m.policy.APIBaseURL, m.policy.GleanerRepo)
	commit, cStatus, cErr := m.fetchGitHubCommit(ctx, commitURL)
	if cErr != nil {
		st.Status = "error"
		st.Error = fmt.Sprintf("fetch latest commit: %v", cErr)
		return st
	}
	if cStatus != http.StatusOK {
		st.Status = "error"
		st.Error = fmt.Sprintf("GitHub commits API returned HTTP %d", cStatus)
		return st
	}
	sha := strings.TrimSpace(commit.SHA)
	if !isHexSHA40(sha) {
		st.Status = "error"
		st.Error = fmt.Sprintf("invalid upstream commit SHA %q", sha)
		return st
	}

	shortSHA := sha[:12]
	st.LatestVersion = shortSHA
	st.LatestSHA256 = sha
	st.ReleaseURL = commit.HTMLURL
	st.PublishedAt = commit.Commit.Committer.Date
	firstLine := strings.TrimSpace(strings.Split(commit.Commit.Message, "\n")[0])
	if firstLine != "" {
		st.Notes = fmt.Sprintf("Pinned Rust commit (%s): %s. Installed via `cargo install --locked --rev %s`.", shortSHA, firstLine, shortSHA)
	} else {
		st.Notes = fmt.Sprintf("Pinned Rust commit %s installed via `cargo install --locked`.", shortSHA)
	}

	// Check sidecar or SQLite audit ledger for previously pinned commit SHA.
	// A hash-bound release identity (installedVer, from the release sidecar)
	// supersedes those unbound records: detectInstalledCommit reports no
	// commit then, and the release version is kept instead of a stale
	// short SHA from a previous cargo install.
	installedRev := m.detectInstalledCommit(ctx, ToolGleaner, binPath)
	if installedRev != "" && installedVer == "" {
		if len(installedRev) >= 12 {
			st.InstalledVersion = installedRev[:12]
		} else {
			st.InstalledVersion = installedRev
		}
	}

	if !st.Installed {
		st.Status = "not_installed"
		st.UpdateAvailable = true
		return st
	}
	if installedRev != "" && strings.EqualFold(installedRev, sha) {
		st.Status = "up_to_date"
		st.UpdateAvailable = false
	} else {
		st.Status = "update_available"
		st.UpdateAvailable = true
	}
	return st
}

func (m *Manager) applyOne(ctx context.Context, st ToolStatus, opts ApplyOptions) ApplyResult {
	res := ApplyResult{
		Tool:        st.Tool,
		FromVersion: st.InstalledVersion,
		ToVersion:   st.LatestVersion,
		Channel:     st.Channel,
	}

	if st.Error != "" {
		res.Status = "failed"
		res.Message = st.Error
		m.recordAudit(ctx, res)
		return res
	}
	if !st.UpdateAvailable && !opts.Force {
		res.Status = "up_to_date"
		res.InstallPath = st.InstalledPath
		res.Message = fmt.Sprintf("%s %s is already up to date", st.Tool, st.InstalledVersion)
		return res
	}

	targetDir := m.resolveTargetDir(st.InstalledPath)
	destBin := filepath.Join(targetDir, executableName(st.Tool, m.policy.GOOS))
	res.InstallPath = destBin

	if opts.DryRun {
		res.Status = "dry_run"
		res.VerifiedSHA256 = st.LatestSHA256
		res.Message = fmt.Sprintf("would update %s (%s -> %s) into %s via %s", st.Tool, emptyDash(st.InstalledVersion), st.LatestVersion, destBin, st.Channel)
		m.recordAudit(ctx, res)
		return res
	}

	switch st.Channel {
	case ChannelGitHubRelease:
		if err := m.applyGitHubRelease(ctx, st, targetDir, destBin, opts, &res); err != nil {
			res.Status = "failed"
			res.Message = err.Error()
			m.recordAudit(ctx, res)
			return res
		}
	case ChannelCargoLockedCommit:
		if err := m.applyCargoPinnedCommit(ctx, st, targetDir, destBin, &res); err != nil {
			res.Status = "failed"
			res.Message = err.Error()
			m.recordAudit(ctx, res)
			return res
		}
	default:
		res.Status = "failed"
		res.Message = fmt.Sprintf("unsupported update channel %q", st.Channel)
		m.recordAudit(ctx, res)
		return res
	}

	res.Status = "updated"
	m.recordAudit(ctx, res)
	return res
}

func (m *Manager) applyGitHubRelease(ctx context.Context, st ToolStatus, targetDir, destBin string, opts ApplyOptions, res *ApplyResult) error {
	if st.DownloadURL == "" || st.ChecksumsURL == "" {
		return errors.New("refusing unverified download: missing asset or checksums.txt URL")
	}
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return fmt.Errorf("create install dir %s: %w", targetDir, err)
	}

	// 1. Download & parse checksums.txt (fail-closed).
	checksumsBody, err := m.downloadBytes(ctx, st.ChecksumsURL, maxChecksumsBytes)
	if err != nil {
		return fmt.Errorf("download checksums.txt: %w", err)
	}
	expectedSHA, err := lookupChecksum(checksumsBody, st.AssetName)
	if err != nil {
		return fmt.Errorf("checksum verification failed: %w", err)
	}
	// Cross-check against GitHub API immutable asset digest when present.
	if st.LatestSHA256 != "" && !strings.EqualFold(expectedSHA, st.LatestSHA256) {
		return fmt.Errorf("checksum mismatch between checksums.txt (%s) and GitHub asset digest (%s)", expectedSHA, st.LatestSHA256)
	}

	// 2. Download archive to temp file while computing streaming SHA-256.
	archiveTmp, err := os.CreateTemp(targetDir, fmt.Sprintf(".%s-archive-*.tmp", st.Tool))
	if err != nil {
		return fmt.Errorf("create archive temp file: %w", err)
	}
	archivePath := archiveTmp.Name()
	defer os.Remove(archivePath)

	actualSHA, err := m.downloadToFileVerified(ctx, st.DownloadURL, archiveTmp, m.policy.MaxArchiveBytes)
	closeErr := archiveTmp.Close()
	if err != nil {
		return fmt.Errorf("download release archive: %w", err)
	}
	if closeErr != nil {
		return fmt.Errorf("close archive temp file: %w", closeErr)
	}
	if !strings.EqualFold(actualSHA, expectedSHA) {
		return fmt.Errorf("SHA-256 mismatch for %s: got %s, expected %s", st.AssetName, actualSHA, expectedSHA)
	}
	res.VerifiedSHA256 = actualSHA

	// 3. Extract ONLY the expected binary into a staging file inside targetDir.
	// stagedPath is only the final rename target: writeLimitedFile creates its
	// payload via os.CreateTemp (O_CREATE|O_EXCL) in targetDir and renames it
	// here, so a pre-planted symlink at stagedPath is never followed.
	binName := executableName(st.Tool, m.policy.GOOS)
	stagedPath := filepath.Join(targetDir, fmt.Sprintf(".%s.new.%d.tmp", st.Tool, time.Now().UnixNano()))
	defer os.Remove(stagedPath)

	switch {
	case strings.HasSuffix(strings.ToLower(st.AssetName), ".tar.gz"), strings.HasSuffix(strings.ToLower(st.AssetName), ".tgz"):
		if err := extractBinaryFromTarGz(archivePath, binName, stagedPath, m.policy.MaxArchiveBytes); err != nil {
			return fmt.Errorf("extract %s from tar.gz: %w", binName, err)
		}
	case strings.HasSuffix(strings.ToLower(st.AssetName), ".zip"):
		if err := extractBinaryFromZip(archivePath, binName, stagedPath, m.policy.MaxArchiveBytes); err != nil {
			return fmt.Errorf("extract %s from zip: %w", binName, err)
		}
	default:
		return fmt.Errorf("unsupported archive format %q", st.AssetName)
	}

	if err := os.Chmod(stagedPath, 0o755); err != nil {
		return fmt.Errorf("chmod staged binary: %w", err)
	}

	// 4. Smoke-test staged binary BEFORE replacing the active executable.
	smokeOut, err := probeToolBinary(ctx, st.Tool, stagedPath)
	if err != nil {
		return fmt.Errorf("staged binary failed `%s` smoke test: %w (%s)", probeArg(st.Tool), err, smokeOut)
	}

	// 5. Back up existing binary (if any) and atomically swap.
	backupPath := destBin + ".prev"
	hadPrev := false
	if _, statErr := os.Stat(destBin); statErr == nil {
		if err := copyFileAtomic(destBin, backupPath, 0o755); err != nil {
			return fmt.Errorf("backup previous binary: %w", err)
		}
		hadPrev = true
		res.BackupPath = backupPath
	}

	if err := os.Rename(stagedPath, destBin); err != nil {
		return fmt.Errorf("atomic swap into %s: %w", destBin, err)
	}

	// 6. Post-swap verification with automatic rollback if broken.
	if postOut, postErr := probeToolBinary(ctx, st.Tool, destBin); postErr != nil {
		if hadPrev {
			_ = os.Rename(backupPath, destBin)
		}
		return fmt.Errorf("post-swap `%s` verification failed (rolled back): %w (%s)", probeArg(st.Tool), postErr, postOut)
	}

	msg := fmt.Sprintf("installed %s %s (SHA-256 %s verified)", st.Tool, st.LatestVersion, shortHex(actualSHA))
	if st.Tool == ToolGleaner {
		// Gleaner cannot report its own version, so record which release this is.
		if err := recordInstalledRelease(st.Tool, destBin, st.LatestVersion); err != nil {
			msg += fmt.Sprintf("; could not record the installed version, so it will be offered again: %v", err)
		}
		// The release record above supersedes any cargo-era `.rev` sidecar:
		// leaving it would resurrect the stale pinned commit as this
		// binary's identity on checks that fall through to the cargo channel.
		revSidecar := filepath.Join(filepath.Dir(destBin), fmt.Sprintf(".%s.rev", st.Tool))
		if err := os.Remove(revSidecar); err != nil && !os.IsNotExist(err) {
			msg += fmt.Sprintf("; could not remove stale pinned-revision sidecar: %v", err)
		}
	}

	// 7. Optional Numbat hook refresh + TamperMonitor re-baselining.
	if st.Tool == ToolNumbat && (opts.RefreshHooks || m.policy.RefreshNumbatHooks) {
		hookMsg, hookErr := m.refreshNumbatHooks(ctx, destBin)
		if hookErr != nil {
			msg += fmt.Sprintf("; hook refresh warning: %v", hookErr)
		} else {
			res.HooksRefreshed = true
			if m.policy.OnHooksRefreshed != nil {
				if rbErr := m.policy.OnHooksRefreshed(); rbErr != nil {
					msg += fmt.Sprintf("; hooks refreshed (%s), tamper rebaseline warning: %v", hookMsg, rbErr)
				} else {
					msg += fmt.Sprintf("; hooks refreshed and TamperMonitor rebaselined (%s)", hookMsg)
				}
			} else {
				msg += fmt.Sprintf("; hooks refreshed (%s)", hookMsg)
			}
		}
	}

	res.Message = msg
	return nil
}

func (m *Manager) applyCargoPinnedCommit(ctx context.Context, st ToolStatus, targetDir, destBin string, res *ApplyResult) error {
	sha := strings.TrimSpace(st.LatestSHA256)
	if !isHexSHA40(sha) {
		return fmt.Errorf("refusing unpinned source install: invalid commit SHA %q", sha)
	}
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return fmt.Errorf("create install dir %s: %w", targetDir, err)
	}

	// `cargo install --root <root>` places executables into `<root>/bin/<tool>`.
	installRoot := filepath.Dir(targetDir)
	if filepath.Base(targetDir) != "bin" {
		installRoot = targetDir
		destBin = filepath.Join(targetDir, "bin", executableName(st.Tool, m.policy.GOOS))
		res.InstallPath = destBin
	}

	if m.policy.CargoRunner != nil {
		if _, err := m.policy.CargoRunner(ctx, sha, installRoot); err != nil {
			return fmt.Errorf("cargo install pinned commit %s: %w", sha[:12], err)
		}
	} else {
		cargoPath, err := resolveTrustedCargo()
		if err != nil {
			return err
		}
		workDir, err := os.MkdirTemp("", "nightjar-cargo-*")
		if err != nil {
			return fmt.Errorf("create private cargo work dir: %w", err)
		}
		defer os.RemoveAll(workDir)
		cargoHome := filepath.Join(workDir, "cargo-home")
		if err := os.MkdirAll(cargoHome, 0o700); err != nil {
			return fmt.Errorf("create private CARGO_HOME: %w", err)
		}
		repoURL := fmt.Sprintf("https://github.com/%s", m.policy.GleanerRepo)
		cmd := newCargoInstallCommand(ctx, cargoPath, repoURL, sha, installRoot, workDir, cargoHome)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("cargo install --locked --rev %s failed: %w (%s)", sha[:12], err, truncateOutput(string(out), 320))
		}
	}

	if _, err := os.Stat(destBin); err != nil {
		return fmt.Errorf("expected binary %s after cargo install: %w", destBin, err)
	}
	if smokeOut, err := probeToolBinary(ctx, st.Tool, destBin); err != nil {
		return fmt.Errorf("installed gleaner failed `%s` check: %w (%s)", probeArg(st.Tool), err, smokeOut)
	}

	// Persist pinned commit sidecar so subsequent checks know exact commit installed.
	sidecar := filepath.Join(filepath.Dir(destBin), ".gleaner.rev")
	_ = writeFileBytes(sidecar, []byte(sha+"\n"), 0o600)

	res.VerifiedSHA256 = sha
	res.Message = fmt.Sprintf("installed gleaner pinned commit %s via cargo --locked", sha[:12])
	return nil
}

// isolatedCargoEnv returns environ scrubbed of cargo/rustc-wrapper controls,
// with a private CARGO_HOME and wrappers explicitly disabled. Cargo config
// and env-based wrappers from the caller's environment (or a cloned repo)
// must never influence a pinned source install.
func isolatedCargoEnv(cargoHome string, environ []string) []string {
	out := make([]string, 0, len(environ)+5)
	for _, entry := range environ {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "CARGO_") || key == "RUSTC_WRAPPER" || key == "RUSTC_WORKSPACE_WRAPPER" || key == "RUSTFLAGS" {
			continue
		}
		out = append(out, entry)
	}
	return append(out,
		"CARGO_HOME="+cargoHome,
		"CARGO_BUILD_RUSTC_WRAPPER=",
		"CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER=",
		"RUSTC_WRAPPER=",
		"RUSTC_WORKSPACE_WRAPPER=",
	)
}

// newCargoInstallCommand builds the pinned cargo install invocation running
// in workDir (a private temp dir, never Nightjar's inherited CWD) with a
// private CARGO_HOME and explicit empty rustc-wrapper overrides, so cargo
// never discovers a repo `.cargo/config.toml`.
func newCargoInstallCommand(ctx context.Context, cargoPath, repoURL, sha, installRoot, workDir, cargoHome string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, cargoPath,
		"install", "--locked", "--force",
		"--git", repoURL,
		"--rev", sha,
		"--root", installRoot,
		"--config", `build.rustc-wrapper=""`,
		"--config", `build.rustc-workspace-wrapper=""`,
		"gleaner",
	)
	cmd.Dir = workDir
	cmd.Env = isolatedCargoEnv(cargoHome, os.Environ())
	return cmd
}

// isPathInsideDir reports whether path is dir itself or inside dir's tree,
// comparing on a separator boundary so sibling prefix names do not match.
func isPathInsideDir(path, dir string) bool {
	path = filepath.Clean(path)
	dir = filepath.Clean(dir)
	if path == dir {
		return true
	}
	prefix := dir + string(filepath.Separator)
	if dir == string(filepath.Separator) {
		prefix = dir
	}
	return strings.HasPrefix(path, prefix)
}

// resolveTrustedCargo locates cargo on PATH but refuses a binary inside the
// process current working directory tree (e.g. a repo-local `./cargo` shim)
// or one that is not a regular file.
func resolveTrustedCargo() (string, error) {
	found, err := exec.LookPath("cargo")
	if err != nil {
		return "", errors.New("cargo not found on PATH; install Rust (https://rustup.rs) to build Gleaner from its pinned commit, or wait for prebuilt Gleaner GitHub Releases")
	}
	abs, err := filepath.Abs(found)
	if err != nil {
		abs = found
	}
	resolved := abs
	if evaluated, err := filepath.EvalSymlinks(abs); err == nil {
		resolved = evaluated
	}
	if cwd, err := os.Getwd(); err == nil {
		cwdResolved := cwd
		if evaluated, err := filepath.EvalSymlinks(cwd); err == nil {
			cwdResolved = evaluated
		}
		if isPathInsideDir(resolved, cwd) || isPathInsideDir(resolved, cwdResolved) || isPathInsideDir(abs, cwd) || isPathInsideDir(abs, cwdResolved) {
			return "", fmt.Errorf("untrusted cargo path %q: cargo inside the current working directory is not trusted", resolved)
		}
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("untrusted cargo path %q: %w", resolved, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("untrusted cargo path %q: not a regular file", resolved)
	}
	return resolved, nil
}

func (m *Manager) refreshNumbatHooks(ctx context.Context, numbatBin string) (string, error) {
	if m.policy.HookRefresher != nil {
		return m.policy.HookRefresher(ctx, numbatBin)
	}
	cmd := exec.CommandContext(ctx, numbatBin, "hook", "install")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("numbat hook install: %w (%s)", err, truncateOutput(string(out), 240))
	}
	summary := strings.TrimSpace(string(out))
	if summary == "" {
		summary = "ok"
	}
	return truncateOutput(summary, 120), nil
}

func (m *Manager) detectInstalled(ctx context.Context, tool string) (string, string) {
	binName := executableName(tool, m.policy.GOOS)

	// 1. Explicit install dir always takes priority (ensures sandbox/demo isolation).
	if m.policy.InstallDir != "" {
		p := filepath.Join(m.policy.InstallDir, binName)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, m.probeInstalledVersion(ctx, tool, p)
		}
		return "", ""
	}

	// 2. Managed ~/.nightjar/bin takes priority over global PATH.
	managed := filepath.Join(m.DefaultInstallDir(), binName)
	if info, err := os.Stat(managed); err == nil && !info.IsDir() {
		return managed, m.probeInstalledVersion(ctx, tool, managed)
	}

	// 3. Fall back to system PATH, but never execute an unmanaged PATH hit:
	// a binary planted earlier on PATH would otherwise run with our privileges
	// just by being probed. Report its path with an empty version instead.
	if p, err := exec.LookPath(binName); err == nil {
		if !isManagedBinPath(p, m.DefaultInstallDir()) {
			return p, ""
		}
		return p, m.probeInstalledVersion(ctx, tool, p)
	}
	return "", ""
}

// probeInstalledVersion returns the version identity of a managed binary.
// Numbat reports its own through `--version`. Gleaner cannot, so its identity
// is what was recorded at install: a release here, or the pinned commit that
// checkGleaner reads through detectInstalledCommit.
func (m *Manager) probeInstalledVersion(ctx context.Context, tool, p string) string {
	if tool == ToolGleaner {
		return installedRelease(tool, p)
	}
	out, _ := runVersionCheck(ctx, p)
	return parseVersionOutput(tool, out)
}

// managedBinDirs lists directories whose binaries Nightjar may execute for
// tool-aware probing (`--version` for Numbat, `--help` for Gleaner): the
// install dir (and its bin subdir), the user's ~/.local/bin, and standard
// system install prefixes. Cleaned and deduped.
func managedBinDirs(installDir string) []string {
	candidates := []string{}
	if installDir != "" {
		candidates = append(candidates, installDir, filepath.Join(installDir, "bin"))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, ".local", "bin"))
	}
	candidates = append(candidates, "/usr/local/bin", "/opt/homebrew/bin", "/usr/bin")

	seen := make(map[string]bool, len(candidates))
	out := candidates[:0]
	for _, c := range candidates {
		c = filepath.Clean(c)
		if c == "." || c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return out
}

// isManagedBinPath reports whether path resolves (symlinks evaluated) into
// one of managedBinDirs(installDir).
func isManagedBinPath(p, installDir string) bool {
	if p == "" {
		return false
	}
	resolved := p
	if abs, err := filepath.Abs(resolved); err == nil {
		resolved = abs
	}
	if r, err := filepath.EvalSymlinks(resolved); err == nil {
		resolved = r
	}
	dir := filepath.Dir(resolved)
	for _, md := range managedBinDirs(installDir) {
		cand := md
		if abs, err := filepath.Abs(cand); err == nil {
			cand = abs
		}
		if r, err := filepath.EvalSymlinks(cand); err == nil {
			cand = r
		}
		if dir == cand {
			return true
		}
	}
	return false
}

func releaseSidecar(tool, binPath string) string {
	return filepath.Join(filepath.Dir(binPath), fmt.Sprintf(".%s.release", tool))
}

// recordInstalledRelease binds tag to the exact bytes installed at binPath.
func recordInstalledRelease(tool, binPath, tag string) error {
	sum, err := fileSHA256(binPath)
	if err != nil {
		return err
	}
	return writeFileBytes(releaseSidecar(tool, binPath), []byte(tag+" "+sum+"\n"), 0o600)
}

// installedRelease returns the recorded tag while the binary is still the one
// that was installed. A binary replaced since then has no known release.
func installedRelease(tool, binPath string) string {
	raw, err := os.ReadFile(releaseSidecar(tool, binPath))
	if err != nil {
		return ""
	}
	tag, want, ok := strings.Cut(strings.TrimSpace(string(raw)), " ")
	if !ok {
		return ""
	}
	if got, err := fileSHA256(binPath); err != nil || got != want {
		return ""
	}
	return tag
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (m *Manager) detectInstalledCommit(ctx context.Context, tool, binPath string) string {
	if binPath != "" {
		// A hash-bound release record is this binary's identity and
		// supersedes unbound 40-hex records (the `.rev` sidecar and ledger
		// rows), which may describe a previous cargo install of a different
		// binary. Report no pinned commit so callers keep the release
		// version instead of resurrecting a stale short SHA.
		if installedRelease(tool, binPath) != "" {
			return ""
		}
		sidecar := filepath.Join(filepath.Dir(binPath), fmt.Sprintf(".%s.rev", tool))
		if raw, err := os.ReadFile(sidecar); err == nil {
			rev := strings.TrimSpace(string(raw))
			if isHexSHA40(rev) {
				return rev
			}
		}
	}
	if m.policy.Store != nil {
		recs, err := m.policy.Store.ListToolUpdates(ctx, tool, 10)
		if err == nil {
			for _, r := range recs {
				if r.Status == "updated" && isHexSHA40(r.SHA256) {
					return r.SHA256
				}
			}
		}
	}
	return ""
}

func (m *Manager) resolveTargetDir(existingPath string) string {
	if m.policy.InstallDir != "" {
		return m.policy.InstallDir
	}
	// Adopt an existing binary's directory only when it is a managed dir:
	// adopting an arbitrary PATH directory would let a planted binary steer
	// installs (and later execution) into an attacker-chosen location.
	if existingPath != "" && isManagedBinPath(existingPath, m.DefaultInstallDir()) {
		dir := filepath.Dir(existingPath)
		if dir != "." && dir != "" && isDirWritable(dir) {
			return dir
		}
	}
	return m.DefaultInstallDir()
}

func (m *Manager) recordAudit(ctx context.Context, res ApplyResult) {
	if m.policy.Store == nil {
		return
	}
	_ = m.policy.Store.RecordToolUpdate(ctx, store.ToolUpdateRecord{
		Tool:        res.Tool,
		FromVersion: res.FromVersion,
		ToVersion:   res.ToVersion,
		SHA256:      res.VerifiedSHA256,
		Channel:     res.Channel,
		Status:      res.Status,
		InstallPath: res.InstallPath,
		Message:     res.Message,
		CreatedAt:   time.Now().UTC(),
	})
}

func (m *Manager) loadHistory(ctx context.Context, limit int) []store.ToolUpdateRecord {
	if m.policy.Store == nil {
		return []store.ToolUpdateRecord{}
	}
	recs, err := m.policy.Store.ListToolUpdates(ctx, "", limit)
	if err != nil || recs == nil {
		return []store.ToolUpdateRecord{}
	}
	return recs
}

// --- GitHub API & allowlisted HTTP helpers ---

type githubRelease struct {
	TagName     string        `json:"tag_name"`
	HTMLURL     string        `json:"html_url"`
	Body        string        `json:"body"`
	PublishedAt time.Time     `json:"published_at"`
	Assets      []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	Digest             string `json:"digest"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type githubCommit struct {
	SHA     string `json:"sha"`
	HTMLURL string `json:"html_url"`
	Commit  struct {
		Message   string `json:"message"`
		Committer struct {
			Date time.Time `json:"date"`
		} `json:"committer"`
	} `json:"commit"`
}

func (m *Manager) fetchGitHubRelease(ctx context.Context, rawURL string) (githubRelease, int, error) {
	var rel githubRelease
	body, status, err := m.doGitHubGET(ctx, rawURL, maxAPIResponseBytes)
	if err != nil || status != http.StatusOK {
		return rel, status, err
	}
	if err := json.Unmarshal(body, &rel); err != nil {
		return rel, status, fmt.Errorf("decode release JSON: %w", err)
	}
	return rel, status, nil
}

func (m *Manager) fetchGitHubCommit(ctx context.Context, rawURL string) (githubCommit, int, error) {
	var c githubCommit
	body, status, err := m.doGitHubGET(ctx, rawURL, maxAPIResponseBytes)
	if err != nil || status != http.StatusOK {
		return c, status, err
	}
	if err := json.Unmarshal(body, &c); err != nil {
		return c, status, fmt.Errorf("decode commit JSON: %w", err)
	}
	return c, status, nil
}

func (m *Manager) doGitHubGET(ctx context.Context, rawURL string, maxBytes int64) ([]byte, int, error) {
	if err := m.validateURL(rawURL); err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "nightjar-updater")
	if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" && !isLoopbackURL(rawURL) {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if int64(len(b)) > maxBytes {
		return nil, resp.StatusCode, fmt.Errorf("response exceeded %d bytes", maxBytes)
	}
	return b, resp.StatusCode, nil
}

func (m *Manager) downloadBytes(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	if err := m.validateURL(rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "nightjar-updater")
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s returned HTTP %d", rawURL, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("download exceeded %d byte limit", maxBytes)
	}
	return b, nil
}

func (m *Manager) downloadToFileVerified(ctx context.Context, rawURL string, dst io.Writer, maxBytes int64) (string, error) {
	if err := m.validateURL(rawURL); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "nightjar-updater")
	resp, err := m.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download returned HTTP %d", resp.StatusCode)
	}

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxBytes {
		return "", fmt.Errorf("archive exceeded max allowed size of %d bytes", maxBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (m *Manager) validateURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return errors.New("URL missing host")
	}
	if m.policy.AllowInsecureLocalhost && (host == "127.0.0.1" || host == "localhost" || host == "::1") {
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("disallowed URL scheme %q", u.Scheme)
		}
		return nil
	}
	if u.Scheme != "https" {
		return fmt.Errorf("refusing non-HTTPS URL scheme %q for host %s", u.Scheme, host)
	}
	for _, allowed := range m.policy.AllowedDownloadHosts {
		if strings.EqualFold(host, allowed) {
			return nil
		}
	}
	return fmt.Errorf("refusing download from non-allowlisted host %q", host)
}

func isLoopbackURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

// --- Asset matching, checksums & safe extraction ---

func matchReleaseAssets(tool, tag, goos, goarch string, assets []githubAsset) (githubAsset, githubAsset, error) {
	ver := strings.TrimPrefix(strings.TrimSpace(tag), "v")
	ext := ".tar.gz"
	if goos == "windows" {
		ext = ".zip"
	}
	exactName := fmt.Sprintf("%s_%s_%s_%s%s", tool, ver, goos, goarch, ext)
	altSuffix := fmt.Sprintf("_%s_%s%s", goos, goarch, ext)

	var (
		matched   githubAsset
		checksums githubAsset
		foundBin  bool
		foundCS   bool
	)
	for _, a := range assets {
		if strings.EqualFold(a.Name, "checksums.txt") {
			checksums = a
			foundCS = true
			continue
		}
		if a.Name == exactName {
			matched = a
			foundBin = true
		} else if !foundBin && strings.HasPrefix(a.Name, tool+"_") && strings.HasSuffix(a.Name, altSuffix) {
			matched = a
			foundBin = true
		}
	}
	if !foundBin {
		return githubAsset{}, githubAsset{}, fmt.Errorf("no %s release asset found for %s/%s (expected %s)", tool, goos, goarch, exactName)
	}
	if !foundCS {
		return githubAsset{}, githubAsset{}, fmt.Errorf("release %s is missing checksums.txt (refusing unverified install)", tag)
	}
	return matched, checksums, nil
}

func lookupChecksum(checksumsData []byte, assetName string) (string, error) {
	sc := bufio.NewScanner(strings.NewReader(string(checksumsData)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hash := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		if name == assetName {
			if !isHexSHA256(hash) {
				return "", fmt.Errorf("malformed SHA-256 entry for %s", assetName)
			}
			return hash, nil
		}
	}
	return "", fmt.Errorf("asset %q not listed in checksums.txt", assetName)
}

func parseDigestSHA256(digest string) string {
	d := strings.TrimSpace(strings.ToLower(digest))
	if !strings.HasPrefix(d, "sha256:") {
		return ""
	}
	hexPart := strings.TrimPrefix(d, "sha256:")
	if !isHexSHA256(hexPart) {
		return ""
	}
	return hexPart
}

func extractBinaryFromTarGz(archivePath, targetBinName, outPath string, maxBytes int64) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}
		clean, err := sanitizeArchiveMember(hdr.Name)
		if err != nil {
			return err
		}
		if path.Base(clean) != targetBinName {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return fmt.Errorf("refusing non-regular tar entry for %s (type %d)", targetBinName, hdr.Typeflag)
		}
		return writeLimitedFile(tr, outPath, maxBytes)
	}
	return fmt.Errorf("binary %q not found inside tar.gz archive", targetBinName)
}

func extractBinaryFromZip(archivePath, targetBinName, outPath string, maxBytes int64) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()

	for _, zf := range zr.File {
		clean, err := sanitizeArchiveMember(zf.Name)
		if err != nil {
			return err
		}
		if path.Base(clean) != targetBinName {
			continue
		}
		if zf.FileInfo().IsDir() || zf.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing directory or symlink entry for %s in zip", targetBinName)
		}
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		wErr := writeLimitedFile(rc, outPath, maxBytes)
		_ = rc.Close()
		return wErr
	}
	return fmt.Errorf("binary %q not found inside zip archive", targetBinName)
}

func sanitizeArchiveMember(name string) (string, error) {
	if strings.ContainsRune(name, '\x00') {
		return "", errors.New("refusing archive entry containing NUL byte")
	}
	unixName := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(unixName, "/") {
		return "", fmt.Errorf("refusing absolute path in archive: %q", name)
	}
	for _, seg := range strings.Split(unixName, "/") {
		if seg == ".." {
			return "", fmt.Errorf("refusing path traversal in archive: %q", name)
		}
	}
	clean := path.Clean(unixName)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("refusing unsafe archive path: %q", name)
	}
	return clean, nil
}

// prepareRenameDest rejects a directory destination and removes a pre-planted
// symlink destination itself (rename would replace the link rather than its
// target, but be explicit so the link is never followed).
func prepareRenameDest(dst string) error {
	info, err := os.Lstat(dst)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("refusing to replace directory %s", dst)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return os.Remove(dst)
	}
	return nil
}

// writeFileBytes atomically writes data to dst via an O_EXCL temp file in the
// same directory, so a pre-planted dst+".tmp" symlink is never followed.
func writeFileBytes(dst string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".nightjar-write-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := prepareRenameDest(dst); err != nil {
		return err
	}
	return os.Rename(tmpName, dst)
}

func writeLimitedFile(r io.Reader, outPath string, maxBytes int64) error {
	// Write via an O_EXCL CreateTemp in the destination directory and rename
	// into place; never OpenFile(O_TRUNC) the destination path directly.
	out, err := os.CreateTemp(filepath.Dir(outPath), ".nightjar-extract-*")
	if err != nil {
		return err
	}
	tmpName := out.Name()
	defer os.Remove(tmpName)
	if err := out.Chmod(0o755); err != nil {
		_ = out.Close()
		return err
	}
	n, copyErr := io.Copy(out, io.LimitReader(r, maxBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n > maxBytes {
		return fmt.Errorf("extracted binary exceeded max size %d bytes", maxBytes)
	}
	if err := prepareRenameDest(outPath); err != nil {
		return err
	}
	return os.Rename(tmpName, outPath)
}

func copyFileAtomic(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	// O_EXCL temp in the same directory: a pre-planted dst+".tmp" symlink
	// must never be followed.
	out, err := os.CreateTemp(filepath.Dir(dst), ".nightjar-write-*")
	if err != nil {
		return err
	}
	tmp := out.Name()
	defer os.Remove(tmp)
	if err := out.Chmod(mode); err != nil {
		_ = out.Close()
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := prepareRenameDest(dst); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func runVersionCheck(ctx context.Context, binPath string) (string, error) {
	vCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(vCtx, binPath, "--version")
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func runHelpCheck(ctx context.Context, binPath string) (string, error) {
	hCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(hCtx, binPath, "--help")
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// probeArg names the probe flag for a tool, for error messages.
func probeArg(tool string) string {
	if tool == ToolGleaner {
		return "--help"
	}
	return "--version"
}

// probeToolBinary smoke-tests a binary with the probe its tool actually
// supports. Numbat keeps `--version` (and version parsing of its output).
// Gleaner rejects `--version` (exit 2), so it is probed with `--help`
// under the same bounded context and must print recognizable usage
// carrying the `--batch` marker; no semantic version is derived from it.
func probeToolBinary(ctx context.Context, tool, binPath string) (string, error) {
	if tool != ToolGleaner {
		return runVersionCheck(ctx, binPath)
	}
	out, err := runHelpCheck(ctx, binPath)
	if err != nil {
		return out, err
	}
	if !looksLikeGleanerHelp(out) {
		return out, fmt.Errorf("unrecognized gleaner `--help` output: missing usage line or `--batch` marker")
	}
	return out, nil
}

func looksLikeGleanerHelp(raw string) bool {
	lower := strings.ToLower(raw)
	return strings.Contains(lower, "usage:") && strings.Contains(lower, "--batch")
}

// parseVersionOutput extracts a normalized version token (e.g. `v0.3.0`) from
// outputs such as `numbat 0.3.0` or `numbat version v0.3.0`. Gleaner never
// reaches here: it has no `--version` output to parse.
func parseVersionOutput(tool, raw string) string {
	line := strings.TrimSpace(strings.Split(raw, "\n")[0])
	if line == "" {
		return ""
	}
	for _, tok := range strings.Fields(line) {
		trimmed := strings.Trim(tok, ",()")
		if strings.EqualFold(trimmed, tool) || strings.EqualFold(trimmed, "version") {
			continue
		}
		if looksLikeVersion(trimmed) {
			if !strings.HasPrefix(trimmed, "v") && trimmed[0] >= '0' && trimmed[0] <= '9' {
				return "v" + trimmed
			}
			return trimmed
		}
	}
	return line
}

func looksLikeVersion(tok string) bool {
	s := strings.TrimPrefix(tok, "v")
	if len(s) < 3 || s[0] < '0' || s[0] > '9' {
		return false
	}
	return strings.Contains(s, ".")
}

func versionsEqual(a, b string) bool {
	na := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(a)), "v")
	nb := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(b)), "v")
	return na != "" && na == nb
}

func executableName(tool, goos string) string {
	if goos == "windows" {
		return tool + ".exe"
	}
	return tool
}

func isDirWritable(dir string) bool {
	f, err := os.CreateTemp(dir, ".nightjar-writable-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func isHexSHA40(s string) bool {
	if len(s) != 40 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func shortHex(s string) string {
	if len(s) <= 12 {
		return s
	}
	return s[:12]
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "none"
	}
	return s
}

func truncateOutput(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// ParseMode validates a user-supplied `--auto-update` mode string.
func ParseMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", ModeCheck:
		return ModeCheck, nil
	case ModeAuto:
		return ModeAuto, nil
	case ModeOff:
		return ModeOff, nil
	default:
		return "", fmt.Errorf("invalid auto-update mode %q (expected check, auto, or off)", raw)
	}
}

// ParseInterval parses an update check duration like "24h" or "30m".
func ParseInterval(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultCheckInterval, nil
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid update interval %q", raw)
	}
	return d, nil
}
