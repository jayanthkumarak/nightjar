package fleet

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/store"
)

const (
	approvedFileMaxHashBytes = 10 << 20

	approvedKindMissing    = "approved_file_missing"
	approvedKindUnreadable = "approved_file_unreadable"
	approvedKindDrift      = "approved_file_drift"
)

// ErrTokenReplayed is returned when a maintenance token nonce has already been
// consumed by an earlier successful re-baseline.
var ErrTokenReplayed = errors.New("maintenance token nonce already used")

// ApprovedBaseline holds the policy-approved SHA-256 hashes for managed files
// on this endpoint. Unlike the legacy TamperMonitor, Check never mutates the
// baseline on drift: unauthorized changes keep reporting non-compliant until a
// new signed PolicyBundle is applied or an admin-issued, Ed25519-signed,
// time-bounded, device-scoped, single-use MaintenanceToken re-baselines the
// specific changed paths.
type ApprovedBaseline struct {
	mu            sync.Mutex
	deviceID      string
	pinnedPub     ed25519.PublicKey
	approved      map[string]string // path -> expected sha256 hex
	policyVersion int64
	usedNonces    map[string]time.Time
}

// NewApprovedBaseline creates a baseline seeded from an approved path->sha256
// map (typically the initial enrolled policy's ApprovedFileHashes). The input
// map is copied and normalized so later caller mutations cannot alter baseline
// state.
func NewApprovedBaseline(deviceID string, pinnedPub ed25519.PublicKey, approved map[string]string) *ApprovedBaseline {
	clean := make(map[string]string, len(approved))
	for p, h := range approved {
		path := strings.TrimSpace(p)
		if path == "" {
			continue
		}
		clean[path] = strings.ToLower(strings.TrimSpace(h))
	}
	var pub ed25519.PublicKey
	if len(pinnedPub) == ed25519.PublicKeySize {
		pub = append(ed25519.PublicKey(nil), pinnedPub...)
	}
	return &ApprovedBaseline{
		deviceID:   strings.TrimSpace(deviceID),
		pinnedPub:  pub,
		approved:   clean,
		usedNonces: make(map[string]time.Time),
	}
}

// ApplyPolicy replaces the approved baseline with the clean copy of the
// verified policy bundle's ApprovedFileHashes and advances policyVersion.
// A bundle whose version is lower than the currently applied version is
// rejected with ErrPolicyRollback and leaves the baseline untouched.
func (b *ApprovedBaseline) ApplyPolicy(bundle PolicyBundle) error {
	if b == nil {
		return errors.New("approved baseline is nil")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if bundle.Version < b.policyVersion {
		return fmt.Errorf("%w: got v%d, current v%d", ErrPolicyRollback, bundle.Version, b.policyVersion)
	}
	next := make(map[string]string, len(bundle.ApprovedFileHashes))
	for p, h := range bundle.ApprovedFileHashes {
		path := strings.TrimSpace(p)
		if path == "" {
			continue
		}
		next[path] = strings.ToLower(strings.TrimSpace(h))
	}
	b.approved = next
	b.policyVersion = bundle.Version
	return nil
}

// Check hashes every policy-approved path on disk and reports missing,
// unreadable, or drifted files. It never mutates b.approved, so repeated calls
// while a file remains tampered keep returning the same non-compliant events.
func (b *ApprovedBaseline) Check(now time.Time) []store.TamperEvent {
	if b == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.approved) == 0 {
		return nil
	}

	paths := make([]string, 0, len(b.approved))
	for p := range b.approved {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var events []store.TamperEvent
	for _, p := range paths {
		expected := b.approved[p]
		actual, err := approvedHashFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				events = append(events, store.TamperEvent{
					Kind:      approvedKindMissing,
					Target:    p,
					Detail:    fmt.Sprintf("approved file missing (expected sha256=%s)", approvedShortHash(expected)),
					CreatedAt: now,
				})
				continue
			}
			events = append(events, store.TamperEvent{
				Kind:      approvedKindUnreadable,
				Target:    p,
				Detail:    fmt.Sprintf("approved file unreadable: %v", err),
				CreatedAt: now,
			})
			continue
		}
		if !strings.EqualFold(actual, expected) {
			events = append(events, store.TamperEvent{
				Kind:      approvedKindDrift,
				Target:    p,
				Detail:    fmt.Sprintf("sha256 drift: expected %s, got %s", approvedShortHash(expected), approvedShortHash(actual)),
				CreatedAt: now,
			})
		}
	}
	return events
}

// RebaselineWithToken authorizes a controlled re-baseline of the listed paths
// using a signed MaintenanceToken. The token must verify against this device's
// ID and pinned policy key, be unexpired, and carry a nonce that has never been
// consumed. Only the listed paths are re-hashed and updated in b.approved; all
// other approved paths retain their prior expected hashes.
func (b *ApprovedBaseline) RebaselineWithToken(tok MaintenanceToken, paths []string, now time.Time) error {
	if b == nil {
		return errors.New("approved baseline is nil")
	}
	if len(paths) == 0 {
		return errors.New("rebaseline requires at least one path")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if err := VerifyMaintenanceToken(tok, b.deviceID, b.pinnedPub, now); err != nil {
		return err
	}
	if b.usedNonces == nil {
		b.usedNonces = make(map[string]time.Time)
	}
	if _, alreadyUsed := b.usedNonces[tok.Nonce]; alreadyUsed {
		return ErrTokenReplayed
	}

	cleaned := make([]string, 0, len(paths))
	seen := make(map[string]struct{}, len(paths))
	for _, p := range paths {
		path := strings.TrimSpace(p)
		if path == "" {
			return errors.New("rebaseline path must not be empty")
		}
		if _, dup := seen[path]; dup {
			continue
		}
		seen[path] = struct{}{}
		cleaned = append(cleaned, path)
	}

	// Hash every requested path before mutating state so a missing or
	// unreadable file leaves both b.approved and the nonce table untouched.
	updated := make(map[string]string, len(cleaned))
	for _, p := range cleaned {
		h, err := approvedHashFile(p)
		if err != nil {
			return fmt.Errorf("rebaseline hash %s: %w", p, err)
		}
		updated[p] = h
	}
	for _, p := range cleaned {
		b.approved[p] = updated[p]
	}
	b.usedNonces[tok.Nonce] = now
	return nil
}

// approvedHashFile returns the lowercase SHA-256 hex digest of path's contents,
// bounding reads to 10 MiB so a hostile huge file cannot exhaust memory.
func approvedHashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, approvedFileMaxHashBytes)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// approvedShortHash renders the first 12 hex characters for tamper details.
func approvedShortHash(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return "<none>"
	}
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}
