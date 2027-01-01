package hunt

import (
	"context"
	"errors"

	"github.com/jayanthkumarak/nightjar/internal/store"
)

// multiSource fans a Poll out to several IngestSources and merges their
// reports. It is the seam that lets the native MAKI source run alongside
// Numbat's NDJSON source in `nightjar watch` without either side knowing
// about the other.
type multiSource struct {
	sources []IngestSource
}

// NewMultiSource returns an IngestSource that polls every non-nil source in
// order and merges the results. Nil sources are filtered out. With exactly
// one non-nil source it returns that source directly (no wrapper overhead);
// with zero non-nil sources it returns a no-op source whose Poll reports
// nothing.
func NewMultiSource(sources ...IngestSource) IngestSource {
	filtered := make([]IngestSource, 0, len(sources))
	for _, s := range sources {
		if s != nil {
			filtered = append(filtered, s)
		}
	}
	switch len(filtered) {
	case 0:
		return &multiSource{}
	case 1:
		return filtered[0]
	default:
		return &multiSource{sources: filtered}
	}
}

// Poll polls each source in order, never skipping a later source because an
// earlier one failed, sums the counters, ORs TamperDetected, merges
// TouchedSessions into an order-preserving de-duplicated slice, and returns
// every source error joined via errors.Join.
func (m *multiSource) Poll(ctx context.Context, st store.Store) (IngestReport, error) {
	var rep IngestReport
	var errs []error
	seen := make(map[string]struct{})
	var merged []string
	for _, s := range m.sources {
		if s == nil {
			continue
		}
		r, err := s.Poll(ctx, st)
		rep.LinesRead += r.LinesRead
		rep.ValidRecords += r.ValidRecords
		rep.SkippedFindings += r.SkippedFindings
		rep.InvalidLines += r.InvalidLines
		rep.InsertedEvents += r.InsertedEvents
		rep.Deduplicated += r.Deduplicated
		rep.TamperDetected = rep.TamperDetected || r.TamperDetected
		for _, sk := range r.TouchedSessions {
			if _, dup := seen[sk]; dup {
				continue
			}
			seen[sk] = struct{}{}
			merged = append(merged, sk)
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	if merged != nil {
		rep.TouchedSessions = merged
	}
	return rep, errors.Join(errs...)
}
