// Package sensor adapts third-party endpoint security and telemetry engines
// (Numbat, Cisco DefenseClaw, North Pole Security Santa) into Nightjar's
// canonical normalize.Envelope pipeline, and probes the local host for known
// sensor engines without ever executing untrusted binaries.
package sensor

import (
	"fmt"
	"os"
	"os/exec"
	"sort"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/fleet"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

// Canonical sensor kinds understood by the Nightjar Fleet agent.
const (
	KindNumbat      = "numbat"
	KindDefenseClaw = "defenseclaw"
	KindMAKI        = "maki"
	KindSanta       = "santa"
	KindOSQuery     = "osquery"
	KindSRT         = "srt"
	KindPipelock    = "pipelock"
)

// Adapter converts one raw JSONL line from a sensor engine into a canonical
// normalize.Envelope. Implementations must never panic on malformed input;
// they return a descriptive error instead.
type Adapter interface {
	// Kind returns the canonical sensor kind this adapter handles.
	Kind() string

	// ParseLine normalizes one raw NDJSON line. defaultDeviceID is used when
	// the record carries no device identity of its own. A zero receivedAt
	// means "now".
	ParseLine(line []byte, defaultDeviceID string, receivedAt time.Time) (normalize.Envelope, error)
}

// NumbatAdapter passes raw local Numbat NDJSON lines straight through
// normalize.WrapLocalRecord.
type NumbatAdapter struct{}

// Kind implements Adapter.
func (NumbatAdapter) Kind() string { return KindNumbat }

// ParseLine implements Adapter by delegating to normalize.WrapLocalRecord.
func (NumbatAdapter) ParseLine(line []byte, defaultDeviceID string, receivedAt time.Time) (normalize.Envelope, error) {
	return normalize.WrapLocalRecord(line, defaultDeviceID, receivedAt)
}

// Registry maps canonical sensor kinds to their adapters.
type Registry struct {
	adapters map[string]Adapter
	kinds    []string
}

// NewDefaultRegistry returns a Registry pre-populated with the built-in
// Numbat, DefenseClaw, and Santa adapters.
func NewDefaultRegistry() *Registry {
	r := &Registry{adapters: make(map[string]Adapter)}
	r.Register(NumbatAdapter{})
	r.Register(DefenseClawAdapter{})
	r.Register(SantaAdapter{})
	return r
}

// Register adds (or replaces) the adapter for its kind. Nil adapters are
// ignored.
func (r *Registry) Register(a Adapter) {
	if a == nil {
		return
	}
	kind := a.Kind()
	if _, exists := r.adapters[kind]; !exists {
		r.kinds = append(r.kinds, kind)
	}
	r.adapters[kind] = a
}

// Get returns the adapter registered for kind.
func (r *Registry) Get(kind string) (Adapter, bool) {
	a, ok := r.adapters[kind]
	return a, ok
}

// Kinds returns the registered kinds in deterministic sorted order.
func (r *Registry) Kinds() []string {
	out := append([]string(nil), r.kinds...)
	sort.Strings(out)
	return out
}

// Parse looks up the adapter for kind and normalizes the line with it.
func (r *Registry) Parse(kind string, line []byte, defaultDeviceID string, receivedAt time.Time) (normalize.Envelope, error) {
	a, ok := r.Get(kind)
	if !ok {
		return normalize.Envelope{}, fmt.Errorf("sensor: no adapter registered for kind %q", kind)
	}
	return a.ParseLine(line, defaultDeviceID, receivedAt)
}

// HostProbe discovers sensor engines on the local host. LookPath and Stat
// are injectable so host detection is 100% deterministic in unit tests;
// both default to the real exec.LookPath and os.Stat. DetectSensors never
// executes any discovered binary.
type HostProbe struct {
	LookPath func(string) (string, error)
	Stat     func(string) (os.FileInfo, error)
}

// DetectSensors probes all seven supported engines and returns their status
// sorted by kind. It only checks binary/path presence (via LookPath/os.Stat)
// and never runs the binaries themselves.
func (p HostProbe) DetectSensors() []fleet.SensorStatus {
	lookPath := p.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	stat := p.Stat
	if stat == nil {
		stat = os.Stat
	}

	statuses := []fleet.SensorStatus{
		probePathSensor(KindNumbat, lookPath, "numbat"),
		probePathSensor(KindDefenseClaw, lookPath, "defenseclaw"),
		probePathSensor(KindMAKI, lookPath, "maki"),
		probeSantaSensor(stat, lookPath),
		probePathSensor(KindOSQuery, lookPath, "osqueryi", "osqueryd"),
		probePathSensor(KindSRT, lookPath, "srt"),
		probePathSensor(KindPipelock, lookPath, "pipelock"),
	}
	sort.Slice(statuses, func(i, j int) bool {
		return statuses[i].Kind < statuses[j].Kind
	})
	return statuses
}

// probePathSensor reports a sensor as installed when any of the given binary
// names resolves on PATH. It never executes the binary, so Active stays false
// until confirmed by a runtime process/daemon check.
func probePathSensor(kind string, lookPath func(string) (string, error), names ...string) fleet.SensorStatus {
	for _, name := range names {
		path, err := lookPath(name)
		if err == nil && path != "" {
			return fleet.SensorStatus{
				Kind:      kind,
				Installed: true,
				Active:    false,
				Mode:      "n.a.",
				Detail:    "detected " + name + " on PATH at " + path + " (runtime activity not probed)",
			}
		}
	}
	return fleet.SensorStatus{Kind: kind, Installed: false, Active: false, Mode: "n.a."}
}

// probeSantaSensor reports the Santa sensor as installed when santactl or the
// Santa.app bundle is present at its canonical macOS locations or on PATH.
func probeSantaSensor(stat func(string) (os.FileInfo, error), lookPath func(string) (string, error)) fleet.SensorStatus {
	for _, path := range []string{"/usr/local/bin/santactl", "/Applications/Santa.app"} {
		if _, err := stat(path); err == nil {
			return fleet.SensorStatus{
				Kind:      KindSanta,
				Installed: true,
				Active:    false,
				Mode:      "n.a.",
				Detail:    "detected " + path + " (runtime activity not probed)",
			}
		}
	}
	if path, err := lookPath("santactl"); err == nil && path != "" {
		return fleet.SensorStatus{
			Kind:      KindSanta,
			Installed: true,
			Active:    false,
			Mode:      "n.a.",
			Detail:    "detected santactl on PATH at " + path + " (runtime activity not probed)",
		}
	}
	return fleet.SensorStatus{Kind: KindSanta, Installed: false, Active: false, Mode: "n.a."}
}

// sanitizeDeviceID keeps only [A-Za-z0-9._-], replacing other bytes with '_',
// truncating to 64 characters, and falls back to "local" when empty. It
// mirrors the normalizer used by the normalize package.
func sanitizeDeviceID(id string) string {
	buf := make([]byte, 0, len(id))
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			buf = append(buf, c)
		} else {
			buf = append(buf, '_')
		}
	}
	if len(buf) > 64 {
		buf = buf[:64]
	}
	if len(buf) == 0 {
		return "local"
	}
	return string(buf)
}

// firstNonEmpty returns the first non-empty argument.
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
