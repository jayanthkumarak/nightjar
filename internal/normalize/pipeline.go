package normalize

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
)

// Writer persists a Batch. Write may buffer; Flush must make every
// buffered row durable before it returns.
type Writer interface {
	Write(ctx context.Context, b Batch) error
	Flush(ctx context.Context) error
}

// Outgoing is one published message for downstream consumers.
type Outgoing struct {
	Topic string
	Key   string
	Value []byte
}

// Publisher publishes mapped events, signals and DLQ messages.
type Publisher interface {
	Publish(ctx context.Context, msgs []Outgoing) error
}

// Service processes raw envelope batches. Dedupe keys are recorded only
// AFTER durable Writer.Flush and Publisher.Publish succeed, eliminating
// silent batch loss on transient storage failure.
type Service struct {
	Deduper   Deduper
	Enricher  Enricher
	Writer    Writer
	Publisher Publisher
	Logger    *slog.Logger
}

func (s *Service) log() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

// Process handles one batch of raw envelope values.
func (s *Service) Process(ctx context.Context, values [][]byte) error {
	var batch Batch
	var outgoing []Outgoing
	var pendingKeys []string
	batchSeen := make(map[string]struct{}, len(values))

	for _, v := range values {
		env, err := parseEnvelope(v)
		if err != nil {
			outgoing = append(outgoing, dlqMessage("", "", "malformed envelope: "+shortErr(err)))
			continue
		}
		dedupe, err := DedupeKey(env)
		if err == nil {
			if _, dupInBatch := batchSeen[dedupe]; dupInBatch {
				continue
			}
			if s.Deduper != nil {
				hit, derr := s.Deduper.Contains(ctx, dedupe)
				if derr != nil {
					s.log().Warn("dedupe check failed, continuing", "error", derr.Error())
				} else if hit {
					continue
				}
			}
		}
		enr := Enrichment{}
		if s.Enricher != nil {
			e, lerr := s.Enricher.Lookup(ctx, env.DeviceID, env.UserRef)
			if lerr != nil {
				s.log().Warn("enrichment lookup failed, continuing without enrichment", "error", lerr.Error())
			} else {
				enr = e
			}
		}
		mapped, err := Map(env, enr)
		if err != nil {
			outgoing = append(outgoing, dlqMessage(env.DeviceID, env.IngestID, "mapping failed: "+shortErr(err)))
			continue
		}
		if dedupe != "" {
			batchSeen[dedupe] = struct{}{}
			pendingKeys = append(pendingKeys, dedupe)
		}
		batch.Events = append(batch.Events, mapped.Events...)
		batch.Signals = append(batch.Signals, mapped.Signals...)
		batch.Indicators = append(batch.Indicators, mapped.Indicators...)
		batch.Health = append(batch.Health, mapped.Health...)
		for _, ev := range mapped.Events {
			b, merr := json.Marshal(ev)
			if merr != nil {
				return fmt.Errorf("marshal normalized event: %w", merr)
			}
			outgoing = append(outgoing, Outgoing{Topic: TopicEventsNormalized, Key: ev.SessionKey, Value: b})
		}
		for _, sig := range mapped.Signals {
			b, merr := json.Marshal(sig)
			if merr != nil {
				return fmt.Errorf("marshal signal: %w", merr)
			}
			outgoing = append(outgoing, Outgoing{Topic: TopicSignals, Key: sig.SessionKey, Value: b})
		}
	}

	if s.Writer != nil && batch.Rows() > 0 {
		if err := s.Writer.Write(ctx, batch); err != nil {
			return fmt.Errorf("store write: %w", err)
		}
		if err := s.Writer.Flush(ctx); err != nil {
			return fmt.Errorf("store flush: %w", err)
		}
	}
	if s.Publisher != nil && len(outgoing) > 0 {
		if err := s.Publisher.Publish(ctx, outgoing); err != nil {
			return fmt.Errorf("publish: %w", err)
		}
	}
	if s.Deduper != nil && len(pendingKeys) > 0 {
		if err := s.Deduper.Mark(ctx, pendingKeys); err != nil {
			s.log().Warn("dedupe mark failed after durable write", "error", err.Error())
		}
	}
	return nil
}

func parseEnvelope(v []byte) (Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(v, &env); err != nil {
		return Envelope{}, err
	}
	if env.DeviceID == "" {
		return Envelope{}, fmt.Errorf("missing device_id")
	}
	if len(env.Record) == 0 {
		return Envelope{}, fmt.Errorf("missing record")
	}
	return env, nil
}

func dlqMessage(deviceID, ingestID, reason string) Outgoing {
	payload, _ := json.Marshal(map[string]string{
		"device_id": deviceID,
		"ingest_id": ingestID,
		"reason":    truncate(reason, 512),
	})
	return Outgoing{Topic: TopicDLQNormalize, Key: deviceID, Value: payload}
}

func shortErr(err error) string {
	return truncate(err.Error(), 256)
}
