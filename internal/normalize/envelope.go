package normalize

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// Envelope wraps one raw Numbat NDJSON record with transport metadata.
// Record must remain the last field so MarshalJSON can splice the
// verbatim record bytes safely.
type Envelope struct {
	EnvelopeVersion int             `json:"envelope_version"`
	IngestID        string          `json:"ingest_id"`
	DeviceID        string          `json:"device_id"`
	UserRef         string          `json:"user_ref"`
	ReceivedAt      time.Time       `json:"received_at"`
	Source          string          `json:"source"`
	SchemaVersion   string          `json:"schema_version"`
	RecordType      string          `json:"record_type"`
	DedupeKey       string          `json:"dedupe_key"`
	Record          json.RawMessage `json:"record"`
}

// MarshalJSON encodes the envelope while preserving Record bytes verbatim.
func (e Envelope) MarshalJSON() ([]byte, error) {
	if e.Record != nil && !json.Valid(e.Record) {
		var probe bytes.Buffer
		if err := json.Compact(&probe, e.Record); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("json: invalid record")
	}
	type Alias Envelope
	aux := Alias(e)
	aux.Record = json.RawMessage("null")
	data, err := json.Marshal(aux)
	if err != nil {
		return nil, err
	}
	if e.Record == nil {
		return data, nil
	}
	suffix := []byte(`,"record":null}`)
	if !bytes.HasSuffix(data, suffix) {
		return nil, fmt.Errorf("json: envelope marshal: record field not found as trailing field")
	}
	cut := len(data) - len("null}")
	out := make([]byte, 0, len(data)-len("null")+len(e.Record))
	out = append(out, data[:cut]...)
	out = append(out, e.Record...)
	out = append(out, '}')
	return out, nil
}

// WrapLocalRecord constructs an Envelope directly from a raw local Numbat
// NDJSON line without needing an ingest gateway or Kafka hop.
func WrapLocalRecord(line []byte, defaultDeviceID string, receivedAt time.Time) (Envelope, error) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return Envelope{}, fmt.Errorf("empty line")
	}
	var probe struct {
		SchemaVersion string `json:"schema_version"`
		RecordType    string `json:"record_type"`
		Endpoint      struct {
			DeviceID string `json:"device_id"`
			Username string `json:"username"`
			Hostname string `json:"hostname"`
		} `json:"endpoint"`
	}
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return Envelope{}, fmt.Errorf("parse numbat record: %w", err)
	}
	deviceID := sanitizeDeviceID(firstNonEmpty(probe.Endpoint.DeviceID, defaultDeviceID, "local"))
	if receivedAt.IsZero() {
		receivedAt = time.Now().UTC()
	}
	env := Envelope{
		EnvelopeVersion: 1,
		DeviceID:        deviceID,
		UserRef:         probe.Endpoint.Username,
		ReceivedAt:      receivedAt.UTC(),
		Source:          "numbat",
		SchemaVersion:   probe.SchemaVersion,
		RecordType:      probe.RecordType,
		Record:          append(json.RawMessage(nil), trimmed...),
	}
	dk, err := DedupeKey(env)
	if err != nil {
		return Envelope{}, err
	}
	env.DedupeKey = dk
	return env, nil
}
