package hunt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/store"
)

// isNightjarRuntimeDataFile reports whether p is one of Nightjar's own
// mutable runtime files. These must never be hash-watched: SQLite WAL
// churn would otherwise emit constant spurious tamper drift for
// Nightjar's own database (R4 self-monitoring fix).
func isNightjarRuntimeDataFile(p string) bool {
	base := path.Base(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"))
	switch strings.ToLower(base) {
	case "nightjar.db", "nightjar.db-wal", "nightjar.db-shm", "nightjar.lock":
		return true
	default:
		return false
	}
}

// TamperMonitor tracks SHA-256 hashes of local agent hook configs so silent
// hook removal or modification raises an immediate tamper alert.
type TamperMonitor struct {
	mu       sync.Mutex
	baseline map[string]string // path -> sha256 hex ("" if absent at baseline)
}

// NewTamperMonitor snapshots the current SHA-256 hashes of paths.
func NewTamperMonitor(paths []string) (*TamperMonitor, error) {
	m := &TamperMonitor{baseline: make(map[string]string, len(paths))}
	for _, p := range paths {
		if p == "" || isNightjarRuntimeDataFile(p) {
			continue
		}
		h, err := hashFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				m.baseline[p] = ""
				continue
			}
			return nil, fmt.Errorf("hash %s: %w", p, err)
		}
		m.baseline[p] = h
	}
	return m, nil
}

// Check compares each watched file against its baseline hash, recording any
// drift or deletion in st and returning the newly detected TamperEvents.
func (m *TamperMonitor) Check(ctx context.Context, st store.Store) ([]store.TamperEvent, error) {
	if m == nil {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.baseline) == 0 {
		return nil, nil
	}
	var detected []store.TamperEvent
	now := time.Now().UTC()
	for p, prev := range m.baseline {
		if isNightjarRuntimeDataFile(p) {
			delete(m.baseline, p)
			continue
		}
		curr, err := hashFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				if ev, ok := transitionEvent(p, prev, "", now); ok {
					detected = append(detected, ev)
					m.baseline[p] = ""
					if st != nil {
						_ = st.RecordTamper(ctx, ev)
					}
				}
				continue
			}
			// Unreadable config must not halt ingestion (NJ-RT-14):
			// record a tamper event, keep the baseline unchanged so a
			// later readable drift still re-detects, and continue.
			ev := store.TamperEvent{
				Kind:      "hook_config_unreadable",
				Target:    p,
				Detail:    fmt.Sprintf("watched config unreadable: %v", err),
				CreatedAt: now,
			}
			detected = append(detected, ev)
			if st != nil {
				_ = st.RecordTamper(ctx, ev)
			}
			continue
		}
		if ev, ok := transitionEvent(p, prev, curr, now); ok {
			detected = append(detected, ev)
			m.baseline[p] = curr
			if st != nil {
				_ = st.RecordTamper(ctx, ev)
			}
		}
	}
	return detected, nil
}

// transitionEvent builds the drift/created/deleted TamperEvent for a
// baseline transition prev -> curr, where curr == "" means the file is
// now absent. ok is false when prev == curr (no event).
func transitionEvent(p, prev, curr string, now time.Time) (store.TamperEvent, bool) {
	if curr == prev {
		return store.TamperEvent{}, false
	}
	if curr == "" {
		return store.TamperEvent{
			Kind:      "hook_config_deleted",
			Target:    p,
			Detail:    fmt.Sprintf("watched config deleted (baseline sha256=%s)", shortHash(prev)),
			CreatedAt: now,
		}, true
	}
	if prev == "" {
		return store.TamperEvent{
			Kind:      "hook_config_created",
			Target:    p,
			Detail:    fmt.Sprintf("file created sha256=%s", shortHash(curr)),
			CreatedAt: now,
		}, true
	}
	return store.TamperEvent{
		Kind:      "hook_config_drift",
		Target:    p,
		Detail:    fmt.Sprintf("sha256 changed %s -> %s", shortHash(prev), shortHash(curr)),
		CreatedAt: now,
	}, true
}

// RebaselinePaths re-snapshots only the listed paths that are already in
// the baseline map (e.g. hook configs touched by an authorized refresh).
// A changed or absent-transition produces the same drift/created/deleted
// event Check would record, the baseline is updated, and the event is
// recorded in st when non-nil. Paths not in the baseline are ignored.
func (m *TamperMonitor) RebaselinePaths(ctx context.Context, st store.Store, paths []string) ([]store.TamperEvent, error) {
	if m == nil {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var events []store.TamperEvent
	now := time.Now().UTC()
	for _, p := range paths {
		if isNightjarRuntimeDataFile(p) {
			delete(m.baseline, p)
			continue
		}
		prev, ok := m.baseline[p]
		if !ok {
			continue
		}
		curr, err := hashFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				if ev, changed := transitionEvent(p, prev, "", now); changed {
					events = append(events, ev)
					m.baseline[p] = ""
					if st != nil {
						_ = st.RecordTamper(ctx, ev)
					}
				}
				continue
			}
			return events, fmt.Errorf("rebaseline hash %s: %w", p, err)
		}
		if ev, changed := transitionEvent(p, prev, curr, now); changed {
			events = append(events, ev)
			m.baseline[p] = curr
			if st != nil {
				_ = st.RecordTamper(ctx, ev)
			}
		}
	}
	return events, nil
}

// Rebaseline silently re-snapshots the SHA-256 hashes of all watched files
// after an authorized tool upgrade (such as `numbat hook install`) so
// legitimate hook refreshes do not trigger false-positive tamper alerts.
// Only paths that hash without error (or are absent) are snapshotted and
// nothing is recorded; an unreadable path returns an error. Kept for
// callers that pass it as a func() error; prefer RebaselinePaths where a
// store and the touched paths are known so the diff is recorded.
func (m *TamperMonitor) Rebaseline() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for p := range m.baseline {
		h, err := hashFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				m.baseline[p] = ""
				continue
			}
			return fmt.Errorf("rebaseline hash %s: %w", p, err)
		}
		m.baseline[p] = h
	}
	return nil
}

func hashFile(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if fi.Mode()&os.ModeSymlink != 0 {
		linkTarget, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		h.Write([]byte(linkTarget))
		h.Write([]byte{0})
		f, err := os.Open(path)
		if err == nil {
			_, _ = io.Copy(h, io.LimitReader(f, 10<<20))
			_ = f.Close()
		} else if !os.IsNotExist(err) {
			// A dangling symlink (IsNotExist) hashes the link target
			// only; any other open failure (e.g. permission) must
			// surface so Check emits hook_config_unreadable.
			return "", fmt.Errorf("open symlink target %s: %w", path, err)
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := io.Copy(h, io.LimitReader(f, 10<<20)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func shortHash(h string) string {
	if len(h) <= 12 {
		if h == "" {
			return "<absent>"
		}
		return h
	}
	return h[:12]
}
