// Package hunt provides local NDJSON telemetry ingestion, stateful
// cross-session behavioral threat hunts, tamper monitoring, and redacted
// evidence slicing for Guardian Decider.
package hunt

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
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
	var cpInode uint64
	var cpOffset int64
	var cpTailHash string
	var cpTailWindow int64
	var cpExists bool
	if !s.opts.IgnoreCheckpoint {
		cp, ok, err := st.GetCheckpoint(ctx, s.opts.Path)
		if err != nil {
			return rep, fmt.Errorf("get checkpoint: %w", err)
		}
		if ok {
			cpExists = true
			cpInode = cp.Inode
			cpOffset = cp.ByteOffset
			cpTailHash = cp.TailHash
			cpTailWindow = cp.TailWindow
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

	// Re-stat the opened file (NJ-RT-15): catches truncation/rewrite and
	// swaps between the pre-Open Stat and Open that the size check missed.
	fst, err := f.Stat()
	if err != nil {
		return rep, fmt.Errorf("stat opened %s: %w", s.opts.Path, err)
	}
	fInode := fileInode(fst)
	if cpExists && !s.opts.IgnoreCheckpoint && fInode == cpInode && offset > fst.Size() {
		rep.TamperDetected = true
		if st != nil {
			_ = st.RecordTamper(ctx, store.TamperEvent{
				Kind:      "log_truncated",
				Target:    s.opts.Path,
				Detail:    fmt.Sprintf("file shrank on same inode %d from %d to %d bytes", fInode, cpOffset, fst.Size()),
				CreatedAt: time.Now().UTC(),
			})
		}
		offset = 0
	}
	if fInode != inode {
		// File swapped between Stat and Open: use opened-file values.
		inode = fInode
		size = fst.Size()
		if !s.opts.IgnoreCheckpoint && cpExists && fInode != cpInode {
			offset = 0
		}
	} else {
		size = fst.Size()
	}

	const tailWindow = 1024
	// Same-inode rewrite detection (NJ-RT tail digest): a larger rewrite
	// evades the shrink check, so verify the digest of the last
	// cpTailWindow bytes ending at the checkpoint offset before seeking.
	if cpExists && !s.opts.IgnoreCheckpoint && fInode == cpInode && offset == cpOffset && cpOffset > 0 && cpTailHash != "" && fst.Size() >= cpOffset {
		if digest, _, derr := tailDigest(f, cpOffset, cpTailWindow); derr == nil && digest != cpTailHash {
			rep.TamperDetected = true
			if st != nil {
				_ = st.RecordTamper(ctx, store.TamperEvent{
					Kind:      "log_rewritten",
					Target:    s.opts.Path,
					Detail:    fmt.Sprintf("file rewritten on same inode %d: tail digest mismatch at offset %d", fInode, cpOffset),
					CreatedAt: time.Now().UTC(),
				})
			}
			offset = 0
		}
	}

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

	oversizedRecorded := false
	for {
		line, totalBytes, oversized, complete, err := readBoundedLine(reader, s.opts.MaxLineBytes)
		if totalBytes > 0 {
			if err == io.EOF && !complete {
				// Incomplete line still being written when tailing; allow on IgnoreCheckpoint scan.
				if !s.opts.IgnoreCheckpoint {
					break
				}
			}
			newOffset += totalBytes
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				rep.LinesRead++
				if oversized {
					rep.InvalidLines++
					if !oversizedRecorded {
						oversizedRecorded = true
						rep.TamperDetected = true
						if st != nil {
							_ = st.RecordTamper(ctx, store.TamperEvent{
								Kind:      "ndjson_line_oversized",
								Target:    s.opts.Path,
								Detail:    fmt.Sprintf("ndjson line oversized: %d bytes exceeds max %d bytes", totalBytes, s.opts.MaxLineBytes),
								CreatedAt: time.Now().UTC(),
							})
						}
					}
					if err == io.EOF {
						break
					}
					continue
				}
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
		cp := store.Checkpoint{
			SourcePath: s.opts.Path,
			Inode:      inode,
			ByteOffset: newOffset,
			FileSize:   size,
			UpdatedAt:  time.Now().UTC(),
		}
		if digest, win, derr := tailDigest(f, newOffset, tailWindow); derr == nil {
			cp.TailHash = digest
			cp.TailWindow = win
		}
		if err := st.SaveCheckpoint(ctx, cp); err != nil {
			return rep, fmt.Errorf("save checkpoint: %w", err)
		}
	}

	rep.TouchedSessions = make([]string, 0, len(touchedSet))
	for sk := range touchedSet {
		rep.TouchedSessions = append(rep.TouchedSessions, sk)
	}
	return rep, nil
}

// readBoundedLine reads one '\n'-terminated line via ReadSlice, accumulating
// fragments only up to max+1 bytes. Beyond that it discards fragments until
// newline/EOF while counting the full byte length in total. complete reports
// whether the line ended with '\n'.
func readBoundedLine(r *bufio.Reader, max int) (line []byte, total int64, oversized bool, complete bool, err error) {
	limit := int64(max) + 1
	var buf []byte
	for {
		frag, rerr := r.ReadSlice('\n')
		if len(frag) > 0 {
			if len(frag) > 0 && frag[len(frag)-1] == '\n' {
				complete = true
			}
			total += int64(len(frag))
			if total <= limit {
				buf = append(buf, frag...)
			} else if int64(len(buf)) < limit {
				keep := limit - int64(len(buf))
				if keep > int64(len(frag)) {
					keep = int64(len(frag))
				}
				buf = append(buf, frag[:keep]...)
			}
			if total > limit {
				oversized = true
			}
		}
		if rerr == bufio.ErrBufferFull {
			continue
		}
		return buf, total, oversized, complete, rerr
	}
}

// tailDigest returns the hex sha256 of the last min(window, end) bytes
// ending at end, read via ReadAt so the file seek position is untouched.
// window is the effective window length actually hashed.
func tailDigest(f *os.File, end, window int64) (string, int64, error) {
	if end <= 0 || window <= 0 {
		return "", 0, fmt.Errorf("tail digest: invalid end %d window %d", end, window)
	}
	if window > end {
		window = end
	}
	start := end - window
	buf := make([]byte, window)
	n, err := f.ReadAt(buf, start)
	if err != nil && !(err == io.EOF && int64(n) == window) {
		return "", 0, err
	}
	if int64(n) != window {
		return "", 0, fmt.Errorf("tail digest: short read %d of %d", n, window)
	}
	sum := sha256.Sum256(buf)
	return fmt.Sprintf("%x", sum), window, nil
}

func fileInode(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		return st.Ino
	}
	return 0
}
