package engine

import (
	"time"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

func normalizeIndicator(kind, value string, ts time.Time, sampleEventID string) normalize.Indicator {
	return normalize.Indicator{
		Type:          kind,
		Value:         value,
		Count:         1,
		FirstSeen:     ts,
		LastSeen:      ts,
		SampleEventID: sampleEventID,
	}
}
