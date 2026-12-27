// Package hunt provides local NDJSON telemetry ingestion, stateful
// cross-session behavioral threat hunts, tamper monitoring, and redacted
// evidence slicing for Guardian Decider.
package hunt

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/schema"
	"github.com/jayanthkumarak/nightjar/internal/store"
)

// IngestReport summarizes one Poll/Read pass over an IngestSource.
type IngestReport struct {
	LinesRead       int
	ValidRecords    int
	SkippedFindings int
	InvalidLines    int
	InsertedEvents  int
	Deduplicated    int
	TamperDetected  bool
	TouchedSessions []string
}

// IngestSource is the Prong-1 / Prong-2 ingest seam (local file tailing in
// Prong 1; HTTP/Kafka/S3 collector in Prong 2).
type IngestSource interface {
	Poll(ctx context.Context, st store.Store) (IngestReport, error)
}

// FileSourceOptions configures NDJSONFileSource.
type FileSourceOptions struct {
	Path            string
	DefaultDeviceID string
	ValidateSchema  bool
	// EventsOnly skips record_type=="finding" so benchmark runs evaluate
	// Nightjar hunts purely on raw events without synthetic finding leakage.
	EventsOnly bool
	// IgnoreCheckpoint reads from byte 0 without updating checkpoints (used for one-shot scan).
	IgnoreCheckpoint bool
	MaxLineBytes     int
}

// NDJSONFileSource tails or scans a local Numbat NDJSON file with inode/offset
// checkpointing and truncation tamper detection.
type NDJSONFileSource struct {
	opts      FileSourceOptions
	validator *schema.Validator
}

// NewNDJSONFileSource creates a local NDJSON file source.
func NewNDJSONFileSource(opts FileSourceOptions) (*NDJSONFileSource, error) {
	if opts.Path == "" {
		return nil, fmt.Errorf("file source path is required")
	}
	if opts.DefaultDeviceID == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			opts.DefaultDeviceID = h
		} else {
			opts.DefaultDeviceID = "local"
		}
	}
	if opts.MaxLineBytes <= 0 {
		opts.MaxLineBytes = 4 << 20 // 4 MiB per NDJSON record
	}
	var v *schema.Validator
	if opts.ValidateSchema {
		v = schema.NewValidator()
	}
	return &NDJSONFileSource{opts: opts, validator: v}, nil
}

// Poll reads any complete new NDJSON lines since the last checkpoint,
// atomically appends them to st, and saves the new checkpoint.
func (s *NDJSONFileSource) Poll(ctx context.Context, st store.Store) (IngestReport, error) {
	var rep IngestReport
	fi, err := os.Stat(s.opts.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return rep, nil
		}
		return rep, fmt.Errorf("stat %s: %w", s.opts.Path, err)
	}
	inode := fileInode(fi)
	size := fi.Size()

	var offset int64
	if !s.opts.IgnoreCheckpoint {
		cp, ok, err := st.GetCheckpoint(ctx, s.opts.Path)
		if err != nil {
			return rep, fmt.Errorf("get checkpoint: %w", err)
		}
		if ok {
			switch {
			case cp.Inode == inode && size < cp.ByteOffset:
				// Same inode shrank: log truncation tamper!
				rep.TamperDetected = true
				_ = st.RecordTamper(ctx, store.TamperEvent{
					Kind:      "log_truncated",
					Target:    s.opts.Path,
					Detail:    fmt.Sprintf("file shrank on same inode %d from %d to %d bytes", inode, cp.ByteOffset, size),
					CreatedAt: time.Now().UTC(),
				})
				offset = 0
			case cp.Inode != inode:
				// Normal log rotation onto a new inode.
				offset = 0
			default:
				offset = cp.ByteOffset
			}
		}
	}

	if offset >= size {
		return rep, nil
	}

	f, err := os.Open(s.opts.Path)
	if err != nil {
		return rep, fmt.Errorf("open %s: %w", s.opts.Path, err)
	}
	defer f.Close()

	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return rep, fmt.Errorf("seek %s to %d: %w", s.opts.Path, offset, err)
		}
	}

	reader := bufio.NewReaderSize(f, 64*1024)
	enr := normalize.Enrichment{
		Hostname:         s.opts.DefaultDeviceID,
		AllowProjectPath: true,
		AllowDisplayName: true,
		RetentionDays:    normalize.DefaultRetentionDays,
	}

	const flushEvery = 500
	var pending normalize.Batch
	touchedSet := make(map[string]struct{})
	newOffset := offset
	now := time.Now().UTC()

	flush := func() error {
		if pending.Rows() == 0 {
			return nil
		}
		ar, err := st.AppendBatch(ctx, pending)
		if err != nil {
			return err
		}
		rep.InsertedEvents += ar.InsertedEvents
		rep.Deduplicated += ar.DeduplicatedEvents
		for _, sk := range ar.TouchedSessions {
			touchedSet[sk] = struct{}{}
		}
		pending = normalize.Batch{}
		return nil
	}

	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			if err == io.EOF && line[len(line)-1] != '\n' {
				// Incomplete line still being written when tailing; allow on IgnoreCheckpoint scan.
				if !s.opts.IgnoreCheckpoint {
					break
				}
			}
			newOffset += int64(len(line))
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				rep.LinesRead++
				if len(trimmed) > s.opts.MaxLineBytes {
					rep.InvalidLines++
					continue
				}
				if s.validator != nil {
					if res := s.validator.ValidateLine(trimmed); res.Outcome != schema.OutcomeValid {
						rep.InvalidLines++
						continue
					}
				}
				env, werr := normalize.WrapLocalRecord(trimmed, s.opts.DefaultDeviceID, now)
				if werr != nil {
					rep.InvalidLines++
					continue
				}
				if s.opts.EventsOnly && env.RecordType == "finding" {
					rep.SkippedFindings++
					continue
				}
				b, merr := normalize.Map(env, enr)
				if merr != nil {
					rep.InvalidLines++
					continue
				}
				rep.ValidRecords++
				pending.Events = append(pending.Events, b.Events...)
				pending.Signals = append(pending.Signals, b.Signals...)
				pending.Indicators = append(pending.Indicators, b.Indicators...)
				pending.Health = append(pending.Health, b.Health...)
				if pending.Rows() >= flushEvery {
					if ferr := flush(); ferr != nil {
						return rep, ferr
					}
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return rep, fmt.Errorf("read %s: %w", s.opts.Path, err)
		}
	}

	if err := flush(); err != nil {
		return rep, err
	}

	if !s.opts.IgnoreCheckpoint && newOffset != offset {
		if err := st.SaveCheckpoint(ctx, store.Checkpoint{
			SourcePath: s.opts.Path,
			Inode:      inode,
			ByteOffset: newOffset,
			FileSize:   size,
			UpdatedAt:  time.Now().UTC(),
		}); err != nil {
			return rep, fmt.Errorf("save checkpoint: %w", err)
		}
	}

	rep.TouchedSessions = make([]string, 0, len(touchedSet))
	for sk := range touchedSet {
		rep.TouchedSessions = append(rep.TouchedSessions, sk)
	}
	return rep, nil
}

func fileInode(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		return st.Ino
	}
	return 0
}
