package hunt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/store"
)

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
		if p == "" {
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
		curr, err := hashFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				if prev != "" {
					ev := store.TamperEvent{
						Kind:      "hook_config_deleted",
						Target:    p,
						Detail:    fmt.Sprintf("watched config deleted (baseline sha256=%s)", prev[:12]),
						CreatedAt: now,
					}
					detected = append(detected, ev)
					m.baseline[p] = ""
					if st != nil {
						_ = st.RecordTamper(ctx, ev)
					}
				}
				continue
			}
			return detected, fmt.Errorf("re-hash %s: %w", p, err)
		}
		if curr != prev {
			kind := "hook_config_drift"
			detail := fmt.Sprintf("sha256 changed %s -> %s", shortHash(prev), shortHash(curr))
			if prev == "" {
				kind = "hook_config_created"
				detail = fmt.Sprintf("file created sha256=%s", shortHash(curr))
			}
			ev := store.TamperEvent{
				Kind:      kind,
				Target:    p,
				Detail:    detail,
				CreatedAt: now,
			}
			detected = append(detected, ev)
			m.baseline[p] = curr
			if st != nil {
				_ = st.RecordTamper(ctx, ev)
			}
		}
	}
	return detected, nil
}

// Rebaseline re-snapshots the SHA-256 hashes of all watched files after an
// authorized tool upgrade (such as `numbat hook install`) so legitimate hook
// refreshes do not trigger false-positive tamper alerts.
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
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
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
