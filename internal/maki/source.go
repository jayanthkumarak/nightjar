package maki

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/store"
)

// SourceOptions configures the native MAKI ingest source. Every field is
// optional: zero values fall back to the home-directory defaults.
type SourceOptions struct {
	HomeDir   string
	Roots     []string
	SpoolPath string
	DeviceID  string
	// DisableSpool skips the live Lua bridge spool entirely, ingesting
	// only the at-rest MAKI session logs.
	DisableSpool bool
}

// Source polls the two native MAKI telemetry surfaces — the live Lua bridge
// spool (~/.nightjar/maki-events.ndjson) and the at-rest MAKI session JSONL
// logs — directly into the store via AppendBatch. It bypasses Numbat's
// closed source_agent enum (upstream Numbat 0.3.0 has no "maki") and never
// touches ~/.numbat/records.ndjson.
type Source struct {
	homeDir   string
	roots     []string
	spoolPath string
	deviceID  string

	disableSpool bool
	// mu guards parsers and serializes Poll so concurrent Poll calls on
	// the same Source are safe under -race.
	mu      sync.Mutex
	parsers map[string]*sessionParserCache
}

// sessionParserCache holds a warm SessionLogParser for one session file:
// the parser plus the byte offset (end of the last complete line fed to
// it) it has consumed, and the last emitted (post-interpolation)
// timestamp, used to anchor wall-clock interpolation on the next poll.
type sessionParserCache struct {
	parser        *SessionLogParser
	offset        int64
	lastEmittedTS time.Time
}

// NewSource resolves option defaults: home directory, session roots, spool
// path, and a sanitized device ID.
func NewSource(opts SourceOptions) *Source {
	homeDir := opts.HomeDir
	if homeDir == "" {
		homeDir, _ = os.UserHomeDir()
	}
	roots := opts.Roots
	if len(roots) == 0 {
		roots = DefaultSessionRoots(homeDir)
	} else {
		roots = append([]string(nil), roots...)
	}
	spoolPath := opts.SpoolPath
	if spoolPath == "" {
		spoolPath = DefaultSpoolPath(homeDir)
	}
	deviceID := opts.DeviceID
	if deviceID == "" {
		if h, err := os.Hostname(); err == nil {
			deviceID = h
		}
	}
	return &Source{
		homeDir:      homeDir,
		roots:        roots,
		spoolPath:    spoolPath,
		deviceID:     sanitizePollDeviceID(deviceID),
		disableSpool: opts.DisableSpool,
		parsers:      make(map[string]*sessionParserCache),
	}
}

const (
	spoolPollMaxLineBytes       = 2 * 1024 * 1024
	spoolPollBatchSize          = 500
	sessionPollMaxFileBytes     = 64 * 1024 * 1024
	spoolPollCapture            = "maki_lua_bridge"
	sessionPollCapture          = "maki_session"
	spoolPollCheckpointPrefix   = "maki-spool:"
	sessionPollCheckpointPrefix = "maki-sess:"
)

// sourcePollState accumulates one Poll pass: the merged report, the set of
// session keys that actually gained newly inserted events, and non-fatal
// per-surface errors.
type sourcePollState struct {
	rep     hunt.IngestReport
	touched map[string]struct{}
	errs    []error
	now     time.Time
}

// appendEvents appends one batch via the store and folds the result into the
// report. A batch's session keys are only marked touched when the batch
// actually inserted at least one event, so a fully deduplicated re-poll
// reports zero touched sessions.
func (p *sourcePollState) appendEvents(ctx context.Context, st store.Store, evs []normalize.AgentEvent) {
	if len(evs) == 0 {
		return
	}
	keys := make([]string, 0, len(evs))
	for _, ev := range evs {
		if ev.SessionKey != "" {
			keys = append(keys, ev.SessionKey)
		}
	}
	ar, err := st.AppendBatch(ctx, normalize.Batch{Events: evs})
	if err != nil {
		p.errs = append(p.errs, err)
		return
	}
	p.rep.InsertedEvents += ar.InsertedEvents
	p.rep.Deduplicated += ar.DeduplicatedEvents
	if ar.InsertedEvents > 0 {
		for _, sk := range keys {
			p.touched[sk] = struct{}{}
		}
	}
}

func (p *sourcePollState) sortedTouched() []string {
	if len(p.touched) == 0 {
		return nil
	}
	out := make([]string, 0, len(p.touched))
	for sk := range p.touched {
		out = append(out, sk)
	}
	sort.Strings(out)
	return out
}

// Poll ingests new spool lines and new session-log lines since the last
// checkpoints, then returns the merged report. Per-file and per-surface
// errors are joined and returned alongside the partial report; one bad file
// never starves the others.
func (s *Source) Poll(ctx context.Context, st store.Store) (hunt.IngestReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &sourcePollState{
		touched: make(map[string]struct{}),
		now:     time.Now().UTC(),
	}
	s.pollSpool(ctx, st, p)
	s.pollSessionRoots(ctx, st, p)
	p.rep.TouchedSessions = p.sortedTouched()
	return p.rep, errors.Join(p.errs...)
}

// ---------------------------------------------------------------------------
// Lua bridge spool polling
// ---------------------------------------------------------------------------

// spoolPollRecord mirrors one NDJSON line written by the MAKI Lua bridge
// (see BridgeLuaSource). Field names follow the bridge contract.
type spoolPollRecord struct {
	RecordType      string   `json:"record_type"`
	EventID         string   `json:"event_id"`
	Timestamp       string   `json:"timestamp"`
	TsUnix          *float64 `json:"ts_unix"`
	SessionID       string   `json:"session_id"`
	ParentSessionID string   `json:"parent_session_id"`
	SessionTreeID   string   `json:"session_tree_id"`
	EventType       string   `json:"event_type"`
	Command         string   `json:"command"`
	FilePath        string   `json:"file_path"`
	URL             string   `json:"url"`
	ToolName        string   `json:"tool_name"`
	MCPServer       string   `json:"mcp_server"`
	MCPTool         string   `json:"mcp_tool"`
	ToolInput       string   `json:"tool_input"`
	ToolResult      string   `json:"tool_result"`
	ContentPreview  string   `json:"content_preview"`
	Model           string   `json:"model"`
	ModelProvider   string   `json:"model_provider"`
	ProjectPath     string   `json:"project_path"`
	ExitCode        *int64   `json:"exit_code"`
	PromptIndex     *int     `json:"prompt_index"`
}

func (r *spoolPollRecord) timestamp(now time.Time) time.Time {
	if r.TsUnix != nil && *r.TsUnix > 0 {
		return time.Unix(int64(*r.TsUnix), 0).UTC()
	}
	if r.Timestamp != "" {
		if t, err := time.Parse(time.RFC3339Nano, r.Timestamp); err == nil {
			return t.UTC()
		}
		if t, err := time.Parse(time.RFC3339, r.Timestamp); err == nil {
			return t.UTC()
		}
	}
	return now
}

// toMappedEvent converts one spool record. The second return value is
// false when the record must be skipped entirely (empty or synthetic
// prompt text); the caller must not append it to the pending batch.
func (r *spoolPollRecord) toMappedEvent(now time.Time) (MappedEvent, bool) {
	sessionID := r.SessionID
	if sessionID == "" {
		sessionID = "maki-spool-unknown"
	}
	mev := MappedEvent{
		EventID:         r.EventID,
		SessionID:       sessionID,
		ParentSessionID: r.ParentSessionID,
		SessionTreeID:   r.SessionTreeID,
		Model:           r.Model,
		ModelProvider:   r.ModelProvider,
		ProjectPath:     r.ProjectPath,
		MCPServer:       r.MCPServer,
		MCPTool:         r.MCPTool,
		TS:              r.timestamp(now),
	}
	if mev.SessionTreeID == "" && r.ParentSessionID == "" {
		mev.SessionTreeID = sessionID
	}
	if r.ExitCode != nil {
		mev.ExitCode = *r.ExitCode
	}
	// A provider/model pair packed into one "provider/model" string (the
	// MAKI Lua ctx.model form) is split here when no explicit provider
	// arrived alongside it.
	if mev.ModelProvider == "" && strings.Contains(mev.Model, "/") {
		provider, model, _ := strings.Cut(mev.Model, "/")
		mev.ModelProvider = provider
		mev.Model = model
	}
	if r.EventType == "prompt.user" {
		mev.Kind = "prompt.user"
		mev.Actor = "user"
		norm := NormalizePromptText(firstNonEmptyPoll(r.ContentPreview, r.ToolResult))
		if norm == "" || strings.HasPrefix(norm, "\u003ccontext-update>") || strings.HasPrefix(norm, "\u003csystem-reminder>") {
			return MappedEvent{}, false
		}
		mev.Text = norm
		// Always derive the ID deterministically from the normalized
		// text (promptIndex ignored) so spool prompts deduplicate
		// against SessionLogParser prompts 100%, including across
		// Lua /reload counter resets and surrounding-whitespace
		// differences.
		mev.EventID = DeterministicPromptEventID(sessionID, norm, 0)
		return mev, true
	}
	mev.Kind = r.EventType
	mev.Target = firstNonEmptyPoll(r.Command, r.FilePath, r.URL)
	if mev.Target == "" {
		if r.MCPServer != "" || r.MCPTool != "" {
			mev.Target = r.MCPServer + ":" + r.MCPTool
		} else {
			mev.Target = r.ToolName
		}
	}
	mev.ToolInput = r.ToolInput
	mev.ToolResult = r.ToolResult
	if isMessageLikeSpoolKind(mev.Kind) || mev.Target == "" {
		mev.Text = r.ContentPreview
	}
	if mev.Kind == "command.result" || mev.Kind == "tool.result" {
		mev.Actor = "tool"
		if mev.Text == "" {
			mev.Text = r.ToolResult
		}
		mev.ToolResult = r.ToolResult
	}
	return mev, true
}

func (s *Source) pollSpool(ctx context.Context, st store.Store, p *sourcePollState) {
	if s.disableSpool {
		return
	}
	// Per-poll cache of session_key -> project_path so filling an empty
	// ProjectPath costs at most one GetSession per session key per poll.
	sessionCache := make(map[string]string)
	spoolAbs := s.spoolPath
	if abs, err := filepath.Abs(s.spoolPath); err == nil {
		spoolAbs = abs
	}
	cpKey := spoolPollCheckpointPrefix + spoolAbs

	fi, err := os.Stat(s.spoolPath)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		p.errs = append(p.errs, fmt.Errorf("stat maki spool %s: %w", s.spoolPath, err))
		return
	}
	size := fi.Size()
	if size == 0 {
		return
	}

	cp, ok, err := st.GetCheckpoint(ctx, cpKey)
	if err != nil {
		p.errs = append(p.errs, fmt.Errorf("get maki spool checkpoint: %w", err))
		return
	}
	var offset int64
	if ok && cp.ByteOffset > 0 && size >= cp.ByteOffset {
		offset = cp.ByteOffset
	}
	// Truncation (shrunk below the checkpoint) or a fresh file restarts at
	// offset 0; deterministic event IDs make re-inserts safe.
	if offset >= size {
		return
	}

	f, err := os.Open(s.spoolPath)
	if err != nil {
		p.errs = append(p.errs, fmt.Errorf("open maki spool %s: %w", s.spoolPath, err))
		return
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		p.errs = append(p.errs, fmt.Errorf("seek maki spool %s: %w", s.spoolPath, err))
		return
	}

	reader := bufio.NewReaderSize(f, 64*1024)
	newOffset := offset
	var pending []normalize.AgentEvent
	flush := func() {
		if len(pending) == 0 {
			return
		}
		p.appendEvents(ctx, st, pending)
		pending = nil
	}
	for {
		if ctx.Err() != nil {
			p.errs = append(p.errs, ctx.Err())
			break
		}
		line, total, oversized, complete, rerr := readSpoolBoundedLine(reader, spoolPollMaxLineBytes)
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			p.errs = append(p.errs, fmt.Errorf("read maki spool %s: %w", s.spoolPath, rerr))
			break
		}
		if !complete {
			// Partial trailing line (or clean EOF): do not advance past
			// it, so a half-written line is re-read on the next poll.
			break
		}
		newOffset += total
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			p.rep.LinesRead++
			switch {
			case oversized, len(trimmed) > spoolPollMaxLineBytes:
				p.rep.InvalidLines++
			default:
				var rec spoolPollRecord
				if jerr := json.Unmarshal(trimmed, &rec); jerr != nil {
					p.rep.InvalidLines++
				} else {
					mev, okEv := rec.toMappedEvent(p.now)
					if !okEv {
						continue
					}
					ev := ToAgentEvent(mev, s.deviceID, spoolPollCapture, p.now)
					if ev.ProjectPath == "" && ev.SessionKey != "" {
						pp, cached := sessionCache[ev.SessionKey]
						if !cached {
							if sr, found, gerr := st.GetSession(ctx, ev.SessionKey); gerr == nil && found {
								pp = sr.ProjectPath
							}
							sessionCache[ev.SessionKey] = pp
						}
						if pp != "" {
							ev.ProjectPath = pp
						}
					}
					pending = append(pending, ev)
					p.rep.ValidRecords++
					if len(pending) >= spoolPollBatchSize {
						flush()
					}
				}
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
	}
	if ctx.Err() == nil {
		flush()
		if newOffset != offset {
			if serr := st.SaveCheckpoint(ctx, store.Checkpoint{
				SourcePath: cpKey,
				ByteOffset: newOffset,
				FileSize:   size,
				UpdatedAt:  p.now,
			}); serr != nil {
				p.errs = append(p.errs, fmt.Errorf("save maki spool checkpoint: %w", serr))
			}
		}
	}
}

// ---------------------------------------------------------------------------
// MAKI at-rest session log polling
// ---------------------------------------------------------------------------

func (s *Source) pollSessionRoots(ctx context.Context, st store.Store, p *sourcePollState) {
	for _, root := range s.roots {
		if ctx.Err() != nil {
			p.errs = append(p.errs, ctx.Err())
			return
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			p.errs = append(p.errs, fmt.Errorf("read maki session root %s: %w", root, err))
			continue
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.IsDir() {
				continue // never descend into archive/, data/, locks/
			}
			if !strings.HasSuffix(e.Name(), ".jsonl") {
				continue
			}
			names = append(names, e.Name())
		}
		sort.Strings(names)
		for _, name := range names {
			if ctx.Err() != nil {
				p.errs = append(p.errs, ctx.Err())
				return
			}
			s.pollSessionFile(ctx, st, p, filepath.Join(root, name))
		}
	}
}

func (s *Source) pollSessionFile(ctx context.Context, st store.Store, p *sourcePollState, path string) {
	absPath := path
	if abs, err := filepath.Abs(path); err == nil {
		absPath = abs
	}
	fi, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		p.errs = append(p.errs, fmt.Errorf("stat maki session %s: %w", path, err))
		return
	}
	if !fi.Mode().IsRegular() {
		return
	}
	size := fi.Size()
	fingerprint := sessionFileFingerprint(size, fi.ModTime().UnixNano())
	cpKey := sessionPollCheckpointPrefix + absPath
	cp, ok, err := st.GetCheckpoint(ctx, cpKey)
	if err != nil {
		p.errs = append(p.errs, fmt.Errorf("get maki session checkpoint %s: %w", path, err))
		return
	}
	if ok && cp.FileSize == size && cp.TailHash == fingerprint {
		return // unchanged since last poll: zero parsing, zero DB writes
	}
	if size > sessionPollMaxFileBytes {
		p.errs = append(p.errs, fmt.Errorf("maki session %s too large: %d bytes", path, size))
		return
	}
	// startOffset is the byte offset of the first complete line that has
	// not yet been inserted. A checkpoint beyond the file size (truncation
	// or rotation) restarts from 0.
	var startOffset int64
	if ok && cp.ByteOffset >= 0 && !(cp.ByteOffset > size) {
		startOffset = cp.ByteOffset
	}
	if s.parsers == nil {
		s.parsers = make(map[string]*sessionParserCache)
	}
	var parser *SessionLogParser
	var parseFrom int64
	var anchorTS time.Time
	if cached := s.parsers[absPath]; cached != nil && cached.parser != nil && startOffset > 0 && cached.offset == startOffset {
		parser = cached.parser
		parseFrom = startOffset
		anchorTS = cached.lastEmittedTS
		if anchorTS.IsZero() {
			anchorTS = parser.LastTS()
		}
	} else {
		parser = NewSessionLogParser(absPath)
		parseFrom = 0
	}
	f, err := os.Open(path)
	if err != nil {
		p.errs = append(p.errs, fmt.Errorf("open maki session %s: %w", path, err))
		return
	}
	defer f.Close()
	var newMapped []MappedEvent
	lastCompleteOffset := parseFrom
	curOffset := parseFrom
	if size > parseFrom {
		section := io.NewSectionReader(f, parseFrom, size-parseFrom)
		reader := bufio.NewReaderSize(section, 64*1024)
		for {
			if ctx.Err() != nil {
				p.errs = append(p.errs, ctx.Err())
				return
			}
			lineOffset := curOffset
			line, rerr := reader.ReadBytes('\n')
			if len(line) == 0 {
				if rerr != nil && !errors.Is(rerr, io.EOF) {
					p.errs = append(p.errs, fmt.Errorf("read maki session %s: %w", path, rerr))
					return
				}
				break
			}
			if line[len(line)-1] != '\n' {
				break
			}
			curOffset += int64(len(line))
			lastCompleteOffset = curOffset
			if len(bytes.TrimSpace(line)) != 0 {
				mevs := parser.FeedLine(line, p.now)
				if lineOffset >= startOffset {
					newMapped = append(newMapped, mevs...)
				} else if len(mevs) > 0 {
					anchorTS = mevs[len(mevs)-1].TS
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					break
				}
				p.errs = append(p.errs, fmt.Errorf("read maki session %s: %w", path, rerr))
				return
			}
		}
	}
	// Distribute newly mapped events evenly across (startTS, endTS] so
	// session-log-only events land near the wall-clock time they were
	// appended (meta.updated_at / file mtime, capped at now) instead of
	// clustering at header.created_at. startTS is the last TS from
	// before this poll (warm cache) or from the discarded state-rebuild
	// lines (cold cache); it is captured before feeding new lines.
	if len(newMapped) > 0 {
		startTS := anchorTS
		if startTS.IsZero() {
			startTS = newMapped[0].TS.Add(-time.Millisecond)
		}
		endTS := fi.ModTime().UTC()
		if upd, hasUpd := parser.UpdatedAt(); hasUpd && upd.After(endTS) {
			endTS = upd
		}
		if endTS.After(p.now) {
			endTS = p.now
		}
		if !endTS.After(startTS) {
			endTS = startTS.Add(time.Duration(len(newMapped)+1) * time.Millisecond)
		}
		span := endTS.Sub(startTS)
		parts := int64(len(newMapped) + 1)
		step := span / time.Duration(parts)
		rem := span % time.Duration(parts)
		prevAssigned := startTS
		for i := range newMapped {
			ts := startTS.Add(step*time.Duration(i+1) + time.Duration(rem)*time.Duration(i+1)/time.Duration(parts))
			if !ts.After(prevAssigned) {
				ts = prevAssigned.Add(500 * time.Microsecond)
			}
			newMapped[i].TS = ts
			prevAssigned = ts
		}
		anchorTS = newMapped[len(newMapped)-1].TS
	} else if anchorTS.IsZero() {
		anchorTS = parser.LastTS()
	}
	if ctx.Err() != nil {
		p.errs = append(p.errs, ctx.Err())
		return
	}
	p.rep.ValidRecords += len(newMapped)
	for lo := 0; len(newMapped) > lo; lo += spoolPollBatchSize {
		hi := lo + spoolPollBatchSize
		if hi > len(newMapped) {
			hi = len(newMapped)
		}
		pending := make([]normalize.AgentEvent, 0, hi-lo)
		for _, mev := range newMapped[lo:hi] {
			pending = append(pending, ToAgentEvent(mev, s.deviceID, sessionPollCapture, p.now))
		}
		p.appendEvents(ctx, st, pending)
	}
	s.parsers[absPath] = &sessionParserCache{parser: parser, offset: lastCompleteOffset, lastEmittedTS: anchorTS}
	if ctx.Err() == nil {
		if serr := st.SaveCheckpoint(ctx, store.Checkpoint{
			SourcePath: cpKey,
			ByteOffset: lastCompleteOffset,
			FileSize:   size,
			TailHash:   fingerprint,
			UpdatedAt:  p.now,
		}); serr != nil {
			p.errs = append(p.errs, fmt.Errorf("save maki session checkpoint %s: %w", path, serr))
		}
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// readSpoolBoundedLine reads one newline-terminated line via ReadSlice,
// accumulating fragments only up to max+1 bytes and discarding the rest
// while counting the full byte length. complete reports whether the line
// ended with a newline.
func readSpoolBoundedLine(r *bufio.Reader, max int) (line []byte, total int64, oversized bool, complete bool, err error) {
	limit := int64(max) + 1
	var buf []byte
	for {
		frag, rerr := r.ReadSlice('\n')
		if len(frag) > 0 {
			if frag[len(frag)-1] == '\n' {
				complete = true
			}
			total += int64(len(frag))
			if limit >= total {
				buf = append(buf, frag...)
			} else if limit > int64(len(buf)) {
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

// sessionFileFingerprint cheaply fingerprints (size, mtime) so an unchanged
// session file is skipped without parsing. Session logs are append-only, so
// a size change alone signals new bytes; the mtime term catches a same-size
// rewrite.
func sessionFileFingerprint(size, mtimeNano int64) string {
	sum := sha256.Sum256([]byte(strconv.FormatInt(size, 10) + ":" + strconv.FormatInt(mtimeNano, 10)))
	return hex.EncodeToString(sum[:])
}

func isMessageLikeSpoolKind(kind string) bool {
	k := strings.ToLower(kind)
	return strings.Contains(k, "message") || strings.Contains(k, "prompt") || strings.Contains(k, "assistant") || strings.Contains(k, "text")
}

func firstNonEmptyPoll(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// sanitizePollDeviceID keeps [A-Za-z0-9._-], replaces every other rune with
// an underscore, caps the result at 64 runes, and falls back to "local".
func sanitizePollDeviceID(raw string) string {
	var b strings.Builder
	count := 0
	for _, r := range raw {
		if count >= 64 {
			break
		}
		switch {
		case r >= 'A' && 'Z' >= r, r >= 'a' && 'z' >= r, r >= '0' && '9' >= r, r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
		count++
	}
	if b.Len() == 0 {
		return "local"
	}
	return b.String()
}
