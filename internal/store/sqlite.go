package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"

	"github.com/jayanthkumarak/nightjar/internal/agents"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

const sqliteSchema = `
CREATE TABLE IF NOT EXISTS events (
	dedupe_key        TEXT PRIMARY KEY,
	device_id         TEXT NOT NULL,
	user_ref          TEXT NOT NULL DEFAULT '',
	session_key       TEXT NOT NULL,
	session_id        TEXT NOT NULL DEFAULT '',
	session_tree_id   TEXT NOT NULL DEFAULT '',
	parent_session_id TEXT NOT NULL DEFAULT '',
	run_id            TEXT NOT NULL DEFAULT '',
	ts                TEXT NOT NULL,
	ts_epoch          INTEGER NOT NULL DEFAULT 0,
	received_at       TEXT NOT NULL,
	event_id          TEXT NOT NULL,
	agent             TEXT NOT NULL,
	capture           TEXT NOT NULL DEFAULT '',
	kind              TEXT NOT NULL DEFAULT '',
	actor             TEXT NOT NULL DEFAULT '',
	target            TEXT NOT NULL DEFAULT '',
	mcp_server        TEXT NOT NULL DEFAULT '',
	mcp_tool          TEXT NOT NULL DEFAULT '',
	decision          TEXT NOT NULL DEFAULT '',
	approval_status   TEXT NOT NULL DEFAULT '',
	approval_actor    TEXT NOT NULL DEFAULT '',
	exit_code         INTEGER NOT NULL DEFAULT 0,
	model             TEXT NOT NULL DEFAULT '',
	model_provider    TEXT NOT NULL DEFAULT '',
	project_path      TEXT NOT NULL DEFAULT '',
	text              TEXT NOT NULL DEFAULT '',
	tool_input        TEXT NOT NULL DEFAULT '',
	tool_result       TEXT NOT NULL DEFAULT '',
	numbat_rule_id    TEXT NOT NULL DEFAULT '',
	severity          TEXT NOT NULL DEFAULT '',
	expire_at         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_events_session_ts ON events(session_key, ts);
CREATE INDEX IF NOT EXISTS idx_events_tree_ts ON events(session_tree_id, ts);

CREATE TABLE IF NOT EXISTS signals (
	signal_id   TEXT PRIMARY KEY,
	session_key TEXT NOT NULL,
	ts          TEXT NOT NULL,
	event_id    TEXT NOT NULL,
	source      TEXT NOT NULL,
	score       REAL NOT NULL,
	category    TEXT NOT NULL DEFAULT '',
	severity    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_signals_session ON signals(session_key);

CREATE TABLE IF NOT EXISTS indicators (
	type            TEXT NOT NULL,
	value           TEXT NOT NULL,
	count           INTEGER NOT NULL DEFAULT 1,
	first_seen      TEXT NOT NULL,
	last_seen       TEXT NOT NULL,
	sample_event_id TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (type, value)
);

CREATE TABLE IF NOT EXISTS sessions (
	session_key       TEXT PRIMARY KEY,
	session_id        TEXT NOT NULL DEFAULT '',
	session_tree_id   TEXT NOT NULL DEFAULT '',
	parent_session_id TEXT NOT NULL DEFAULT '',
	device_id         TEXT NOT NULL DEFAULT '',
	agent             TEXT NOT NULL DEFAULT '',
	project_path      TEXT NOT NULL DEFAULT '',
	first_ts          TEXT NOT NULL,
	last_ts           TEXT NOT NULL,
	event_count       INTEGER NOT NULL DEFAULT 0,
	last_scored_hash  TEXT NOT NULL DEFAULT '',
	last_verdict      TEXT NOT NULL DEFAULT '',
	last_severity     TEXT NOT NULL DEFAULT '',
	unscored_reason   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sessions_last_ts ON sessions(last_ts DESC);

CREATE TABLE IF NOT EXISTS decider_cache (
	content_hash   TEXT PRIMARY KEY,
	model          TEXT NOT NULL,
	rubric_version TEXT NOT NULL,
	response_json  TEXT NOT NULL,
	input_tokens   INTEGER NOT NULL DEFAULT 0,
	created_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ti_cache (
	provider     TEXT NOT NULL,
	ioc_type     TEXT NOT NULL,
	ioc_value    TEXT NOT NULL,
	verdict      TEXT NOT NULL,
	score        REAL NOT NULL DEFAULT 0,
	provider_ref TEXT NOT NULL DEFAULT '',
	detail_json  TEXT NOT NULL DEFAULT '',
	fetched_at   TEXT NOT NULL DEFAULT '',
	expires_at   TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (provider, ioc_type, ioc_value)
);
CREATE INDEX IF NOT EXISTS idx_ti_cache_expires ON ti_cache(expires_at);

CREATE TABLE IF NOT EXISTS alerts (
	alert_id            TEXT PRIMARY KEY,
	session_key         TEXT NOT NULL UNIQUE,
	session_tree_id     TEXT NOT NULL DEFAULT '',
	agent               TEXT NOT NULL DEFAULT '',
	verdict             TEXT NOT NULL,
	severity            TEXT NOT NULL,
	severity_floor      TEXT NOT NULL,
	reason              TEXT NOT NULL DEFAULT '',
	hunt_ids_json       TEXT NOT NULL DEFAULT '[]',
	decider_json        TEXT NOT NULL DEFAULT '{}',
	triage_l2_json      TEXT NOT NULL DEFAULT '',
	triage_l3_json      TEXT NOT NULL DEFAULT '',
	triage_disagreement INTEGER NOT NULL DEFAULT 0,
	disagreement_reason TEXT,
	resolution_status   TEXT NOT NULL DEFAULT 'open',
	auto_resolved       INTEGER NOT NULL DEFAULT 0,
	auto_resolve_rule   TEXT NOT NULL DEFAULT '',
	auto_resolve_reason TEXT NOT NULL DEFAULT '',
	auto_resolve_confidence REAL NOT NULL DEFAULT 0,
	created_at          TEXT NOT NULL,
	updated_at          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);

CREATE TABLE IF NOT EXISTS usage_log (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	provider      TEXT NOT NULL,
	model         TEXT NOT NULL,
	input_tokens  INTEGER NOT NULL DEFAULT 0,
	output_tokens INTEGER NOT NULL DEFAULT 0,
	cost_usd      REAL NOT NULL DEFAULT 0,
	created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_usage_provider_ts ON usage_log(provider, created_at);

CREATE TABLE IF NOT EXISTS checkpoints (
	source_path TEXT PRIMARY KEY,
	inode       INTEGER NOT NULL,
	byte_offset INTEGER NOT NULL,
	file_size   INTEGER NOT NULL,
	tail_hash   TEXT NOT NULL DEFAULT '',
	tail_window INTEGER NOT NULL DEFAULT 0,
	updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tamper_events (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	kind       TEXT NOT NULL,
	target     TEXT NOT NULL,
	detail     TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tamper_created ON tamper_events(created_at DESC);

CREATE TABLE IF NOT EXISTS alert_feedback (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	alert_id    TEXT NOT NULL,
	disposition TEXT NOT NULL,
	note        TEXT NOT NULL DEFAULT '',
	actor       TEXT NOT NULL DEFAULT 'owner',
	created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_feedback_alert ON alert_feedback(alert_id, id DESC);

CREATE TABLE IF NOT EXISTS gate_events (
	id             INTEGER PRIMARY KEY AUTOINCREMENT,
	agent          TEXT NOT NULL DEFAULT '',
	action_summary TEXT NOT NULL DEFAULT '',
	target         TEXT NOT NULL DEFAULT '',
	decision       TEXT NOT NULL,
	malicious_prob REAL NOT NULL DEFAULT 0,
	web_grounded   INTEGER NOT NULL DEFAULT 0,
	reason         TEXT NOT NULL DEFAULT '',
	created_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_gate_created ON gate_events(id DESC);

CREATE TABLE IF NOT EXISTS tool_updates (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	tool         TEXT NOT NULL,
	from_version TEXT NOT NULL DEFAULT '',
	to_version   TEXT NOT NULL DEFAULT '',
	sha256       TEXT NOT NULL DEFAULT '',
	channel      TEXT NOT NULL DEFAULT '',
	status       TEXT NOT NULL,
	install_path TEXT NOT NULL DEFAULT '',
	message      TEXT NOT NULL DEFAULT '',
	created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tool_updates_tool ON tool_updates(tool, id DESC);

CREATE TABLE IF NOT EXISTS triage_exec_counters (
	day   TEXT PRIMARY KEY,
	execs INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS triage_stages (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	session_key   TEXT NOT NULL,
	tier          TEXT NOT NULL,
	provider      TEXT NOT NULL DEFAULT '',
	model         TEXT NOT NULL DEFAULT '',
	status        TEXT NOT NULL,
	disposition   TEXT NOT NULL DEFAULT '',
	severity      TEXT NOT NULL DEFAULT '',
	confidence    REAL,
	headline      TEXT NOT NULL DEFAULT '',
	summary       TEXT NOT NULL DEFAULT '',
	citations_json TEXT NOT NULL DEFAULT '[]',
	error_class   TEXT NOT NULL DEFAULT '',
	started_at    TEXT NOT NULL DEFAULT '',
	completed_at  TEXT NOT NULL DEFAULT '',
	created_epoch INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_triage_stages_session ON triage_stages(session_key, id);

CREATE TABLE IF NOT EXISTS investigations (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	alert_id        TEXT NOT NULL,
	session_key     TEXT NOT NULL DEFAULT '',
	query           TEXT NOT NULL DEFAULT '',
	answer          TEXT NOT NULL DEFAULT '',
	citations_json  TEXT NOT NULL DEFAULT '[]',
	created_at      TEXT NOT NULL,
	created_epoch   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_investigations_alert ON investigations(alert_id, id DESC);

CREATE TABLE IF NOT EXISTS alert_enrichments (
	id             INTEGER PRIMARY KEY AUTOINCREMENT,
	alert_id       TEXT NOT NULL,
	session_key    TEXT NOT NULL DEFAULT '',
	kind           TEXT NOT NULL DEFAULT 'guardian_backfill',
	provider       TEXT NOT NULL DEFAULT '',
	model          TEXT NOT NULL DEFAULT '',
	response_json  TEXT NOT NULL DEFAULT '',
	decision_json  TEXT NOT NULL DEFAULT '',
	input_tokens   INTEGER NOT NULL DEFAULT 0,
	output_tokens  INTEGER NOT NULL DEFAULT 0,
	cost_usd       REAL NOT NULL DEFAULT 0,
	created_at     TEXT NOT NULL,
	created_epoch  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alert_enrichments_alert ON alert_enrichments(alert_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_events_parent_session ON events(parent_session_id) WHERE parent_session_id != '';
CREATE INDEX IF NOT EXISTS idx_events_dev_session ON events(device_id, session_id);
CREATE INDEX IF NOT EXISTS idx_events_session_id ON events(session_id);
CREATE INDEX IF NOT EXISTS idx_events_ts_epoch ON events(ts_epoch) WHERE ts_epoch > 0;
CREATE INDEX IF NOT EXISTS idx_events_session_kind_epoch ON events(session_key, kind, ts_epoch);
CREATE INDEX IF NOT EXISTS idx_signals_session_ts ON signals(session_key, ts);
CREATE INDEX IF NOT EXISTS idx_triage_stages_epoch ON triage_stages(created_epoch) WHERE created_epoch > 0;
CREATE INDEX IF NOT EXISTS idx_investigations_epoch ON investigations(created_epoch) WHERE created_epoch > 0;
CREATE INDEX IF NOT EXISTS idx_sessions_unscored ON sessions(unscored_reason) WHERE unscored_reason != '';
`

const currentSchemaVersion = 4

// schemaV2Indexes are created for existing databases when the stored
// user_version predates currentSchemaVersion (and, via sqliteSchema, for
// fresh databases). All statements are IF NOT EXISTS, so re-running is a
// no-op.
var schemaV2Indexes = []string{
	"CREATE INDEX IF NOT EXISTS idx_events_session_epoch ON events(session_key, ts_epoch)",
	"CREATE INDEX IF NOT EXISTS idx_events_tree_epoch ON events(session_tree_id, ts_epoch)",
	"CREATE INDEX IF NOT EXISTS idx_events_parent_session ON events(parent_session_id) WHERE parent_session_id != ''",
	"CREATE INDEX IF NOT EXISTS idx_events_dev_session ON events(device_id, session_id)",
	"CREATE INDEX IF NOT EXISTS idx_events_session_id ON events(session_id)",
	"CREATE INDEX IF NOT EXISTS idx_events_ts_epoch ON events(ts_epoch) WHERE ts_epoch > 0",
	"CREATE INDEX IF NOT EXISTS idx_events_session_kind_epoch ON events(session_key, kind, ts_epoch)",
	"CREATE INDEX IF NOT EXISTS idx_signals_session_ts ON signals(session_key, ts)",
	"CREATE INDEX IF NOT EXISTS idx_triage_stages_epoch ON triage_stages(created_epoch) WHERE created_epoch > 0",
	"CREATE INDEX IF NOT EXISTS idx_investigations_epoch ON investigations(created_epoch) WHERE created_epoch > 0",
	"CREATE INDEX IF NOT EXISTS idx_sessions_unscored ON sessions(unscored_reason) WHERE unscored_reason != ''",
}

// SQLiteStore is the local embedded WAL SQLite implementation of Store.
type SQLiteStore struct {
	db  *sql.DB // writer pool (single connection, serializes writes)
	rdb *sql.DB // reader pool (WAL reads); == db for :memory: databases
}

// isMemoryPath reports whether path denotes an in-memory database. Separate
// connections to ":memory:" would create separate empty databases, so such
// stores keep a single shared connection (rdb == db). Only a bare
// ":memory:" or an actual "file:" URI denoting memory counts; a plain
// filesystem path that merely contains "mode=memory" or ":memory:" as a
// directory name is a real file database and gets the WAL reader pool.
func isMemoryPath(path string) bool {
	if path == ":memory:" {
		return true
	}
	if !strings.HasPrefix(strings.ToLower(path), "file:") {
		return false
	}
	u, err := url.Parse(path)
	if err != nil {
		return false
	}
	if strings.EqualFold(u.Opaque, ":memory:") || strings.EqualFold(u.Path, ":memory:") || strings.EqualFold(u.Query().Get("mode"), "memory") {
		return true
	}
	// A percent-encoded separator (mode%3Dmemory) decodes to a query key
	// of "mode=memory" rather than a mode parameter.
	for key := range u.Query() {
		if strings.EqualFold(key, "mode=memory") {
			return true
		}
	}
	return false
}

// readerDSN builds the DSN for the read-only pool. Every pooled connection
// receives the pragmas via _pragma query params so they apply per-connection
// without a connector hook. Path handling uses url.URL escaping so spaces
// and other special characters survive.
func addReaderPragmas(u *url.URL) {
	q := u.Query()
	for _, p := range []string{"query_only(1)", "busy_timeout(5000)", "cache_size(-32000)", "temp_store(MEMORY)", "mmap_size(268435456)"} {
		q.Add("_pragma", p)
	}
	u.RawQuery = q.Encode()
}

// readerDSN builds the DSN for the read-only pool. It returns ok=false
// for a malformed file: URI so OpenSQLite falls back to the writer pool
// (rdb = db) instead of opening a corrupt multi-connection reader pool.
func readerDSN(path string) (string, bool) {
	if len(path) >= 5 && strings.EqualFold(path[:5], "file:") {
		u, err := url.Parse(path)
		if err != nil {
			return "", false
		}
		if u.Host != "" {
			// Preserve the host verbatim (file://host/share/db);
			// canonicalFileURI must never corrupt it to file:////host.
			addReaderPragmas(u)
			return u.String(), true
		}
		if u.Opaque != "" {
			// url.Parse does not validate percent escapes in the
			// opaque part (file:%zz parses cleanly), so validate here.
			decoded, err := url.PathUnescape(u.Opaque)
			if err != nil {
				return "", false
			}
			// Relative file:rel.db form: resolve to an absolute
			// canonical file:///... URI.
			abs, err := filepath.Abs(decoded)
			if err != nil {
				return "", false
			}
			slash := filepath.ToSlash(abs)
			if !strings.HasPrefix(slash, "/") {
				slash = "/" + slash
			}
			nu := &url.URL{Scheme: "file", Path: slash}
			// Preserve the caller's original query params (vfs=,
			// cache=, _pragma=, ...) onto the canonical URI.
			origQuery := u.Query()
			nu.RawQuery = origQuery.Encode()
			addReaderPragmas(nu)
			return canonicalFileURI(nu.String()), true
		}
		addReaderPragmas(u)
		return canonicalFileURI(u.String()), true
	}
	if strings.HasPrefix(path, `\\`) {
		// UNC path \\server\share\db: refuse WAL multi-connection
		// reader pool on SMB/UNC network shares where WAL is unsafe.
		// Falls back to the single writer connection (rdb = db).
		return "", false
	}
	abs := path
	if a, err := filepath.Abs(path); err == nil {
		abs = a
	}
	slash := filepath.ToSlash(abs)
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	u := &url.URL{Scheme: "file", Path: slash}
	addReaderPragmas(u)
	return canonicalFileURI(u.String()), true
}

// canonicalFileURI rewrites a "file:/..." URI to the canonical RFC 8089
// "file:///...". On Windows, url.URL with Path "/C:/Users/..." may render
// as "file:/C:/..." which modernc.org/sqlite fails to open (falling back
// to the writer pool); "file:///C:/Users/..." is the SQLite URI form that
// parses to zFile="C:/Users/...". On Unix it yields "file:///tmp/..." too.
func canonicalFileURI(s string) string {
	// file:///... and file://host/... are already canonical.
	if strings.HasPrefix(s, "file://") {
		return s
	}
	if strings.HasPrefix(s, "file:/") {
		return "file://" + strings.TrimPrefix(s, "file:")
	}
	return s
}

// sqlPlaceholders returns a comma-separated list of n "?" placeholders
// built without string formatting (SAST rule nightjar.go.sql-string-concat).
func sqlPlaceholders(n int) string {
	if n == 0 {
		return ""
	}
	ph := make([]string, n)
	for i := range ph {
		ph[i] = "?"
	}
	return strings.Join(ph, ", ")
}

// dedupeStrings returns the input with duplicates removed, preserving
// first-seen order.
func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// chunkStrings splits keys into chunks of at most size so SQLite variable
// limits are never exceeded.
func chunkStrings(keys []string, size int) [][]string {
	if size == 0 {
		return nil
	}
	var chunks [][]string
	for start := 0; ; start += size {
		if start >= len(keys) {
			break
		}
		end := start + size
		if end > len(keys) {
			end = len(keys)
		}
		chunks = append(chunks, keys[start:end])
	}
	return chunks
}

// isSharedDir reports whether dir is a shared or well-known directory
// that must never be re-permissioned to 0700: the current directory,
// the filesystem root, the OS temp dir (including "/tmp"), or $HOME.
func isSharedDir(dir string) bool {
	clean := filepath.Clean(dir)
	switch clean {
	case ".", "/", "/tmp":
		return true
	}
	if clean == filepath.Clean(os.TempDir()) {
		return true
	}
	if home := os.Getenv("HOME"); home != "" && clean == filepath.Clean(home) {
		return true
	}
	if up := os.Getenv("USERPROFILE"); up != "" && clean == filepath.Clean(up) {
		return true
	}
	if vol := filepath.VolumeName(clean); vol != "" && (clean == vol || clean == vol+string(os.PathSeparator)) {
		return true
	}
	if clean == `\` {
		return true
	}
	if len(clean) == 3 && clean[1] == ':' && (clean[2] == '\\' || clean[2] == '/') {
		return true
	}
	// filepath.Clean on Unix reduces a drive root such as "D:/" to "D:".
	if len(clean) == 2 && clean[1] == ':' {
		return true
	}
	return false
}

// OpenSQLite opens (or creates) a WAL-mode SQLite database at path.
// Pass ":memory:" for ephemeral tests.
func OpenSQLite(path string) (*SQLiteStore, error) {
	if !isMemoryPath(path) {
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("mkdir sqlite dir: %w", err)
			}
			// Tighten a pre-existing (e.g. 0755) dedicated directory
			// to private. Never re-permission a shared dir (".",
			// "/", $HOME, temp dir): MkdirAll's 0700 above applies
			// only when the directory is newly created.
			if !isSharedDir(dir) {
				if err := os.Chmod(dir, 0o700); err != nil {
					return nil, fmt.Errorf("chmod sqlite dir %s: %w", dir, err)
				}
			}
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Serialize writes cleanly to eliminate SQLITE_BUSY under parallel tests/watchers.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	// synchronous=NORMAL is deliberate with WAL: commits stay atomic and
	// crash-safe against an application crash, and the audit-trail WAL
	// checkpoints cleanly on Close. The accepted trade-off is that the
	// last WAL frame could be lost on a sudden OS power loss (FULL would
	// fsync every commit); NORMAL avoids that per-commit fsync cost.
	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA cache_size = -32000;",
		"PRAGMA temp_store = MEMORY;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("sqlite pragma %q: %w", p, err)
		}
	}
	// mmap is best-effort: unsupported on some filesystems/platforms.
	_, _ = db.Exec("PRAGMA mmap_size = 268435456;")
	var userVersion int
	if err := db.QueryRow("PRAGMA user_version").Scan(&userVersion); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite user_version: %w", err)
	}
	// Only migrate forward: a newer user_version (future schema) must
	// never be downgraded back to currentSchemaVersion.
	if userVersion < currentSchemaVersion {
		if _, err := db.Exec(sqliteSchema); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("sqlite migrate: %w", err)
		}
		for _, stmt := range []string{
			"ALTER TABLE checkpoints ADD COLUMN tail_hash TEXT",
			"ALTER TABLE checkpoints ADD COLUMN tail_window INTEGER",
		} {
			if _, err := db.Exec(stmt); err != nil && !strings.Contains(err.Error(), "duplicate column") {
				_ = db.Close()
				return nil, fmt.Errorf("sqlite checkpoint migrate: %w", err)
			}
		}
		if _, err := db.Exec("ALTER TABLE triage_stages ADD COLUMN citations_json TEXT NOT NULL DEFAULT '[]'"); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			_ = db.Close()
			return nil, fmt.Errorf("sqlite triage_stages migrate: %w", err)
		}
		if _, err := db.Exec("ALTER TABLE alerts ADD COLUMN disagreement_reason TEXT"); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			_ = db.Close()
			return nil, fmt.Errorf("sqlite alerts migrate: %w", err)
		}
		for _, stmt := range []string{
			"ALTER TABLE alerts ADD COLUMN resolution_status TEXT NOT NULL DEFAULT 'open'",
			"ALTER TABLE alerts ADD COLUMN auto_resolved INTEGER NOT NULL DEFAULT 0",
			"ALTER TABLE alerts ADD COLUMN auto_resolve_rule TEXT NOT NULL DEFAULT ''",
			"ALTER TABLE alerts ADD COLUMN auto_resolve_reason TEXT NOT NULL DEFAULT ''",
			"ALTER TABLE alerts ADD COLUMN auto_resolve_confidence REAL NOT NULL DEFAULT 0",
		} {
			if _, err := db.Exec(stmt); err != nil && !strings.Contains(err.Error(), "duplicate column") {
				_ = db.Close()
				return nil, fmt.Errorf("sqlite alerts v3 migrate: %w", err)
			}
		}
		if _, err := db.Exec("ALTER TABLE events ADD COLUMN ts_epoch INTEGER NOT NULL DEFAULT 0"); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			_ = db.Close()
			return nil, fmt.Errorf("sqlite events migrate: %w", err)
		}
		// Best-effort backfill for rows predating ts_epoch.
		_, _ = db.Exec(`UPDATE events SET ts_epoch = CAST(strftime('%s', ts) AS INTEGER)
		WHERE ts_epoch = 0 AND strftime('%s', ts) IS NOT NULL`)
		for _, stmt := range schemaV2Indexes {
			if _, err := db.Exec(stmt); err != nil {
				_ = db.Close()
				return nil, fmt.Errorf("sqlite events index migrate: %w", err)
			}
		}
		if currentSchemaVersion > userVersion {
			if _, err := db.Exec("CREATE TABLE IF NOT EXISTS ti_cache (provider TEXT NOT NULL, ioc_type TEXT NOT NULL, ioc_value TEXT NOT NULL, verdict TEXT NOT NULL, score REAL NOT NULL DEFAULT 0, provider_ref TEXT NOT NULL DEFAULT '', detail_json TEXT NOT NULL DEFAULT '', fetched_at TEXT NOT NULL DEFAULT '', expires_at TEXT NOT NULL DEFAULT '', PRIMARY KEY (provider, ioc_type, ioc_value))"); err != nil {
				_ = db.Close()
				return nil, fmt.Errorf("sqlite ti_cache migrate: %w", err)
			}
			if _, err := db.Exec("CREATE INDEX IF NOT EXISTS idx_ti_cache_expires ON ti_cache(expires_at)"); err != nil {
				_ = db.Close()
				return nil, fmt.Errorf("sqlite ti_cache index migrate: %w", err)
			}
		}
		if _, err := db.Exec("PRAGMA user_version = " + strconv.Itoa(currentSchemaVersion) + ";"); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("sqlite schema version: %w", err)
		}
	}
	if err := chmodPrivateDBFiles(path); err != nil {
		_ = db.Close()
		return nil, err
	}
	st := &SQLiteStore{db: db, rdb: db}
	if !isMemoryPath(path) {
		if dsn, ok := readerDSN(path); ok {
			if rdb, err := sql.Open("sqlite", dsn); err == nil {
				rdb.SetMaxOpenConns(4)
				rdb.SetMaxIdleConns(4)
				if err := rdb.Ping(); err != nil {
					_ = rdb.Close()
				} else {
					st.rdb = rdb
				}
			}
		}
	}
	// Fast startup retention probe: idx_events_ts_epoch makes this O(log N).
	// Only run the full prune when at least one expired event exists.
	cutoff := time.Now().UTC().Add(-retentionMaxAge).Unix()
	var expired int
	if err := st.rdb.QueryRowContext(context.Background(), `SELECT 1 FROM events WHERE ts_epoch > 0 AND ? > ts_epoch LIMIT 1`, cutoff).Scan(&expired); err == nil {
		_, _ = st.PruneOldEvents(context.Background(), retentionMaxAge)
	}
	return st, nil
}

const maxEventFieldBytes = 64 * 1024

const retentionMaxAge = 90 * 24 * time.Hour

// truncateUTF8 caps s at maxBytes bytes without splitting a rune.
func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := s[:maxBytes]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}

// PruneOldEvents deletes events with ts_epoch older than now-maxAge, then
// orphaned signals and sessions (scoring state lives on sessions) whose
// session has no events left. Alerts are retained as an audit trail.
func (s *SQLiteStore) PruneOldEvents(ctx context.Context, maxAge time.Duration) (int64, error) {
	cutoff := time.Now().UTC().Add(-maxAge).Unix()
	res, err := s.db.ExecContext(ctx, `DELETE FROM events WHERE ts_epoch > 0 AND ts_epoch < ?`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("prune old events: %w", err)
	}
	n, _ := res.RowsAffected()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM signals WHERE NOT EXISTS (SELECT 1 FROM events WHERE events.session_key = signals.session_key)`); err != nil {
		return n, fmt.Errorf("prune orphaned signals: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE NOT EXISTS (SELECT 1 FROM events WHERE events.session_key = sessions.session_key)`); err != nil {
		return n, fmt.Errorf("prune orphaned sessions: %w", err)
	}
	// Best-effort alongside the events prune: stage and investigation
	// bookkeeping must not fail retention of the primary event store.
	// Alert enrichments are retained with their alerts forever.
	_, _ = s.db.ExecContext(ctx, "DELETE FROM triage_stages WHERE created_epoch > 0 AND ? > created_epoch", cutoff)
	_, _ = s.db.ExecContext(ctx, "DELETE FROM investigations WHERE created_epoch > 0 AND ? > created_epoch", cutoff)
	return n, nil
}

// chmodPrivateDBFiles tightens the database file (and its -wal/-shm
// sidecars, when present) to 0600. A no-op for ":memory:".
func chmodPrivateDBFiles(path string) error {
	if path == "" || isMemoryPath(path) {
		return nil
	}
	for i, p := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chmod(p, 0o600); err != nil {
			if os.IsNotExist(err) && i > 0 {
				continue
			}
			return fmt.Errorf("chmod sqlite file %s: %w", p, err)
		}
	}
	return nil
}

func (s *SQLiteStore) Close() error {
	if s == nil {
		return nil
	}
	var err error
	if s.rdb != nil && s.rdb != s.db {
		err = s.rdb.Close()
	}
	if s.db != nil {
		if e := s.db.Close(); err == nil {
			err = e
		}
	}
	return err
}

func fmtTS(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTS(v string) time.Time {
	if v == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func (s *SQLiteStore) AppendBatch(ctx context.Context, batch normalize.Batch) (AppendResult, error) {
	var res AppendResult
	if batch.Rows() == 0 {
		return res, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	touched := make(map[string]struct{})

	if len(batch.Events) > 0 {
		evStmt, err := tx.PrepareContext(ctx, `
			INSERT OR IGNORE INTO events (
				dedupe_key, device_id, user_ref, session_key, session_id, session_tree_id,
				parent_session_id, run_id, ts, ts_epoch, received_at, event_id, agent, capture,
				kind, actor, target, mcp_server, mcp_tool, decision, approval_status,
				approval_actor, exit_code, model, model_provider, project_path, text,
				tool_input, tool_result, numbat_rule_id, severity, expire_at
			) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
		if err != nil {
			return res, fmt.Errorf("prepare event insert: %w", err)
		}
		defer evStmt.Close()

		sesStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO sessions (
				session_key, session_id, session_tree_id, parent_session_id,
				device_id, agent, project_path, first_ts, last_ts, event_count
			) VALUES (?,?,?,?,?,?,?,?,?,1)
			ON CONFLICT(session_key) DO UPDATE SET
				session_tree_id   = CASE WHEN excluded.session_tree_id != '' THEN excluded.session_tree_id ELSE sessions.session_tree_id END,
				parent_session_id = CASE WHEN excluded.parent_session_id != '' THEN excluded.parent_session_id ELSE sessions.parent_session_id END,
				project_path      = CASE WHEN excluded.project_path != '' THEN excluded.project_path ELSE sessions.project_path END,
				first_ts          = CASE WHEN excluded.first_ts < sessions.first_ts THEN excluded.first_ts ELSE sessions.first_ts END,
				last_ts           = CASE WHEN excluded.last_ts > sessions.last_ts THEN excluded.last_ts ELSE sessions.last_ts END,
				event_count       = sessions.event_count + 1`)
		if err != nil {
			return res, fmt.Errorf("prepare session upsert: %w", err)
		}
		defer sesStmt.Close()

		for _, ev := range batch.Events {
			ev.ToolInput = truncateUTF8(ev.ToolInput, maxEventFieldBytes)
			ev.ToolResult = truncateUTF8(ev.ToolResult, maxEventFieldBytes)
			ev.Text = truncateUTF8(ev.Text, maxEventFieldBytes)
			ev.Target = truncateUTF8(ev.Target, maxEventFieldBytes)
			ts := fmtTS(ev.TS)
			var tsEpoch int64
			if !ev.TS.IsZero() {
				tsEpoch = ev.TS.Unix()
			}
			r, err := evStmt.ExecContext(ctx,
				ev.DedupeKey, ev.DeviceID, ev.UserRef, ev.SessionKey, ev.SessionID, ev.SessionTreeID,
				ev.ParentSessionID, ev.RunID, ts, tsEpoch, fmtTS(ev.ReceivedAt), ev.EventID, ev.Agent, ev.Capture,
				ev.Kind, ev.Actor, ev.Target, ev.MCPServer, ev.MCPTool, ev.Decision, ev.ApprovalStatus,
				ev.ApprovalActor, ev.ExitCode, ev.Model, ev.ModelProvider, ev.ProjectPath, ev.Text,
				ev.ToolInput, ev.ToolResult, ev.NumbatRuleID, ev.Severity, fmtTS(ev.ExpireAt),
			)
			if err != nil {
				return res, fmt.Errorf("insert event %s: %w", ev.EventID, err)
			}
			n, _ := r.RowsAffected()
			if n == 0 {
				res.DeduplicatedEvents++
				continue
			}
			res.InsertedEvents++
			touched[ev.SessionKey] = struct{}{}
			if _, err := sesStmt.ExecContext(ctx,
				ev.SessionKey, ev.SessionID, ev.SessionTreeID, ev.ParentSessionID,
				ev.DeviceID, ev.Agent, ev.ProjectPath, ts, ts,
			); err != nil {
				return res, fmt.Errorf("upsert session %s: %w", ev.SessionKey, err)
			}
		}
	}

	if len(batch.Signals) > 0 {
		sigStmt, err := tx.PrepareContext(ctx, `
			INSERT OR IGNORE INTO signals (signal_id, session_key, ts, event_id, source, score, category, severity)
			VALUES (?,?,?,?,?,?,?,?)`)
		if err != nil {
			return res, fmt.Errorf("prepare signal insert: %w", err)
		}
		defer sigStmt.Close()
		for _, sig := range batch.Signals {
			r, err := sigStmt.ExecContext(ctx,
				sig.SignalID, sig.SessionKey, fmtTS(sig.TS), sig.EventID,
				sig.Source, sig.Score, sig.Category, sig.Severity,
			)
			if err != nil {
				return res, fmt.Errorf("insert signal %s: %w", sig.SignalID, err)
			}
			if n, _ := r.RowsAffected(); n > 0 {
				res.InsertedSignals++
				touched[sig.SessionKey] = struct{}{}
			}
		}
	}

	if len(batch.Indicators) > 0 {
		indStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO indicators (type, value, count, first_seen, last_seen, sample_event_id)
			VALUES (?,?,?,?,?,?)
			ON CONFLICT(type, value) DO UPDATE SET
				count     = indicators.count + excluded.count,
				last_seen = CASE WHEN excluded.last_seen > indicators.last_seen THEN excluded.last_seen ELSE indicators.last_seen END`)
		if err != nil {
			return res, fmt.Errorf("prepare indicator upsert: %w", err)
		}
		defer indStmt.Close()
		for _, ind := range batch.Indicators {
			if _, err := indStmt.ExecContext(ctx,
				ind.Type, ind.Value, int64(ind.Count), fmtTS(ind.FirstSeen), fmtTS(ind.LastSeen), ind.SampleEventID,
			); err != nil {
				return res, fmt.Errorf("upsert indicator: %w", err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return res, fmt.Errorf("commit batch: %w", err)
	}
	res.TouchedSessions = make([]string, 0, len(touched))
	for k := range touched {
		res.TouchedSessions = append(res.TouchedSessions, k)
	}
	return res, nil
}

func (s *SQLiteStore) GetSession(ctx context.Context, sessionKey string) (SessionRecord, bool, error) {
	row := s.rdb.QueryRowContext(ctx, `
		SELECT session_key, session_id, session_tree_id, parent_session_id, device_id,
		       agent, project_path, first_ts, last_ts, event_count, last_scored_hash,
		       last_verdict, last_severity, unscored_reason
		FROM sessions WHERE session_key = ?`, sessionKey)
	rec, err := scanSession(row)
	if err == sql.ErrNoRows {
		return SessionRecord{}, false, nil
	}
	if err != nil {
		return SessionRecord{}, false, err
	}
	return rec, true, nil
}

func (s *SQLiteStore) ListSessions(ctx context.Context, limit int) ([]SessionRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT session_key, session_id, session_tree_id, parent_session_id, device_id,
		       agent, project_path, first_ts, last_ts, event_count, last_scored_hash,
		       last_verdict, last_severity, unscored_reason
		FROM sessions ORDER BY last_ts DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionRecord
	for rows.Next() {
		rec, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// sessionStatusExpr classifies a joined session/alert row. Precedence:
// alerted > ignored > scored > unscored.
const sessionStatusExpr = `
	CASE
		WHEN a.alert_id IS NOT NULL AND a.alert_id != '' THEN 'alerted'
		WHEN s.unscored_reason = 'ignored_path' THEN 'ignored'
		WHEN s.last_scored_hash != '' THEN 'scored'
		ELSE 'unscored'
	END`

// agentFilterValues expands a raw or canonical agent filter (for example
// "omp", "OMP / Pi", "oh-my-pi", or "pi") to every stored spelling of the
// matching registered profile: canonical ID, display name, and aliases.
// Unknown agents expand to just themselves.
func agentFilterValues(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	seen := map[string]bool{}
	values := []string{}
	add := func(v string) {
		k := strings.ToLower(strings.TrimSpace(v))
		if k == "" || seen[k] {
			return
		}
		seen[k] = true
		values = append(values, v)
	}
	add(trimmed)
	canonical := agents.NormalizeAgentName(trimmed)
	for _, p := range agents.BuiltInProfiles() {
		matched := canonical == p.ID
		if strings.EqualFold(trimmed, p.DisplayName) {
			matched = true
		}
		if matched {
			add(p.ID)
			add(p.DisplayName)
			for _, a := range p.Aliases {
				add(a)
			}
		}
	}
	return values
}

func (s *SQLiteStore) QuerySessions(ctx context.Context, q SessionQuery) (SessionPage, error) {
	n := q.Limit
	n = max(n, 0)
	if n == 0 {
		n = 50
	}
	if n > 200 {
		n = 200
	}
	off := max(q.Offset, 0)
	tx, err := s.rdb.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return SessionPage{}, err
	}
	defer tx.Rollback()
	var counts SessionListCounts
	countsSQL := "SELECT COUNT(*), " +
		"COALESCE(SUM(CASE WHEN st.status = 'alerted' THEN 1 ELSE 0 END), 0), " +
		"COALESCE(SUM(CASE WHEN st.status = 'scored' THEN 1 ELSE 0 END), 0), " +
		"COALESCE(SUM(CASE WHEN st.status = 'unscored' THEN 1 ELSE 0 END), 0), " +
		"COALESCE(SUM(CASE WHEN st.status = 'ignored' THEN 1 ELSE 0 END), 0) " +
		"FROM (SELECT " + sessionStatusExpr + " AS status FROM sessions s LEFT JOIN alerts a ON a.session_key = s.session_key) st"
	if err := tx.QueryRowContext(ctx, countsSQL).Scan(&counts.Total, &counts.Alerted, &counts.Scored, &counts.Unscored, &counts.Ignored); err != nil {
		return SessionPage{}, err
	}
	agents := []string{}
	agentRows, err := tx.QueryContext(ctx, "SELECT DISTINCT agent FROM sessions WHERE agent != '' ORDER BY agent ASC")
	if err != nil {
		return SessionPage{}, err
	}
	for agentRows.Next() {
		var ag string
		if err := agentRows.Scan(&ag); err != nil {
			agentRows.Close()
			return SessionPage{}, err
		}
		agents = append(agents, ag)
	}
	if err := agentRows.Err(); err != nil {
		agentRows.Close()
		return SessionPage{}, err
	}
	agentRows.Close()
	conds := []string{}
	args := []any{}
	switch q.Status {
	case "alerted", "scored", "unscored", "ignored":
		conds = append(conds, "("+sessionStatusExpr+") = ?")
		args = append(args, q.Status)
	}
	if q.Agent != "" {
		vals := agentFilterValues(q.Agent)
		placeholders := make([]string, len(vals))
		for i := 0; i != len(vals); i++ {
			placeholders[i] = "LOWER(?)"
			args = append(args, vals[i])
		}
		conds = append(conds, "LOWER(s.agent) IN ("+strings.Join(placeholders, ", ")+")")
	}
	if q.Query != "" {
		escaped := strings.NewReplacer("\\", "\\\\", "%", "\\%", "_", "\\_").Replace(q.Query)
		pattern := "%" + escaped + "%"
		conds = append(conds, "(LOWER(s.session_key) LIKE LOWER(?) ESCAPE '\\' OR LOWER(s.agent) LIKE LOWER(?) ESCAPE '\\' OR LOWER(s.project_path) LIKE LOWER(?) ESCAPE '\\' OR LOWER(s.last_verdict) LIKE LOWER(?) ESCAPE '\\' OR LOWER(COALESCE(a.reason, '')) LIKE LOWER(?) ESCAPE '\\')")
		for i := 0; i != 5; i++ {
			args = append(args, pattern)
		}
	}
	where := ""
	if len(conds) != 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	joinSQL := " FROM sessions s LEFT JOIN alerts a ON a.session_key = s.session_key"
	var total int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*)"+joinSQL+where, args...).Scan(&total); err != nil {
		return SessionPage{}, err
	}
	pageArgs := append(append([]any{}, args...), n, off)
	pageSQL := "SELECT s.session_key, s.session_id, s.session_tree_id, s.parent_session_id, s.device_id, s.agent, s.project_path, s.first_ts, s.last_ts, s.event_count, s.last_scored_hash, s.last_verdict, s.last_severity, s.unscored_reason, COALESCE(a.alert_id, ''), COALESCE(a.severity, ''), COALESCE(a.verdict, ''), " + sessionStatusExpr + joinSQL + where + " ORDER BY s.last_ts DESC, s.session_key ASC LIMIT ? OFFSET ?"
	rows, err := tx.QueryContext(ctx, pageSQL, pageArgs...)
	if err != nil {
		return SessionPage{}, err
	}
	defer rows.Close()
	sessions := []SessionListEntry{}
	for rows.Next() {
		var e SessionListEntry
		var firstTS, lastTS string
		if err := rows.Scan(&e.SessionKey, &e.SessionID, &e.SessionTreeID, &e.ParentSessionID, &e.DeviceID, &e.Agent, &e.ProjectPath, &firstTS, &lastTS, &e.EventCount, &e.LastScoredHash, &e.LastVerdict, &e.LastSeverity, &e.UnscoredReason, &e.AlertID, &e.AlertSeverity, &e.AlertVerdict, &e.Status); err != nil {
			return SessionPage{}, err
		}
		e.FirstTS = parseTS(firstTS)
		e.LastTS = parseTS(lastTS)
		sessions = append(sessions, e)
	}
	if err := rows.Err(); err != nil {
		return SessionPage{}, err
	}
	return SessionPage{Sessions: sessions, Total: total, Counts: counts, Agents: agents, Limit: n, Offset: off, HasMore: total-(off+len(sessions)) > 0}, nil
}

// GetSessionPromptPreviews returns the first user prompt text for each
// requested session key in a single query, avoiding N+1 per-session reads.
// At most the first 200 keys are considered.
func (s *SQLiteStore) GetSessionPromptPreviews(ctx context.Context, sessionKeys []string) (map[string]string, error) {
	out := make(map[string]string)
	if len(sessionKeys) == 0 {
		return out, nil
	}
	keys := sessionKeys
	if len(keys) > 200 {
		keys = keys[:200]
	}
	placeholders := make([]string, len(keys))
	args := make([]any, len(keys))
	for i := 0; i != len(keys); i++ {
		placeholders[i] = "?"
		args[i] = keys[i]
	}
	query := "SELECT session_key, text FROM events WHERE session_key IN (" + strings.Join(placeholders, ", ") + ") AND kind IN ('prompt.user', 'user.prompt', 'prompt') AND (kind = 'prompt.user' OR LOWER(actor) = 'user') AND text != '' ORDER BY ts_epoch ASC, rowid ASC"
	rows, err := s.rdb.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, text string
		if err := rows.Scan(&key, &text); err != nil {
			return nil, err
		}
		if _, seen := out[key]; !seen {
			out[key] = text
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanSession(sc scanner) (SessionRecord, error) {
	var rec SessionRecord
	var firstTS, lastTS string
	if err := sc.Scan(
		&rec.SessionKey, &rec.SessionID, &rec.SessionTreeID, &rec.ParentSessionID,
		&rec.DeviceID, &rec.Agent, &rec.ProjectPath, &firstTS, &lastTS, &rec.EventCount,
		&rec.LastScoredHash, &rec.LastVerdict, &rec.LastSeverity, &rec.UnscoredReason,
	); err != nil {
		return SessionRecord{}, err
	}
	rec.FirstTS = parseTS(firstTS)
	rec.LastTS = parseTS(lastTS)
	return rec, nil
}

func (s *SQLiteStore) UpdateSessionScoring(ctx context.Context, sessionKey, scoredHash, verdict, severity, unscoredReason string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE sessions
		SET last_scored_hash = ?, last_verdict = ?, last_severity = ?, unscored_reason = ?
		WHERE session_key = ?`,
		scoredHash, verdict, severity, unscoredReason, sessionKey)
	return err
}

const eventSelectCols = `
	dedupe_key, device_id, user_ref, session_key, session_id, session_tree_id,
	parent_session_id, run_id, ts, received_at, event_id, agent, capture,
	kind, actor, target, mcp_server, mcp_tool, decision, approval_status,
	approval_actor, exit_code, model, model_provider, project_path, text,
	tool_input, tool_result, numbat_rule_id, severity, expire_at`

func scanEvent(sc scanner) (normalize.AgentEvent, error) {
	return scanEventInto(sc)
}

// scanEventInto scans the eventSelectCols columns plus any extra trailing
// columns (e.g. ts_epoch and rowid) into extra destinations, in order.
func scanEventInto(sc scanner, extra ...any) (normalize.AgentEvent, error) {
	var ev normalize.AgentEvent
	var ts, receivedAt, expireAt string
	dest := []any{
		&ev.DedupeKey, &ev.DeviceID, &ev.UserRef, &ev.SessionKey, &ev.SessionID, &ev.SessionTreeID,
		&ev.ParentSessionID, &ev.RunID, &ts, &receivedAt, &ev.EventID, &ev.Agent, &ev.Capture,
		&ev.Kind, &ev.Actor, &ev.Target, &ev.MCPServer, &ev.MCPTool, &ev.Decision, &ev.ApprovalStatus,
		&ev.ApprovalActor, &ev.ExitCode, &ev.Model, &ev.ModelProvider, &ev.ProjectPath, &ev.Text,
		&ev.ToolInput, &ev.ToolResult, &ev.NumbatRuleID, &ev.Severity, &expireAt,
	}
	dest = append(dest, extra...)
	if err := sc.Scan(dest...); err != nil {
		return normalize.AgentEvent{}, err
	}
	ev.TS = parseTS(ts)
	ev.ReceivedAt = parseTS(receivedAt)
	ev.ExpireAt = parseTS(expireAt)
	return ev, nil
}

func (s *SQLiteStore) GetSessionEvents(ctx context.Context, sessionKey string) ([]normalize.AgentEvent, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT `+eventSelectCols+` FROM events WHERE session_key = ? ORDER BY ts_epoch ASC, rowid ASC`, sessionKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []normalize.AgentEvent
	for rows.Next() {
		ev, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetSessionTreeEvents(ctx context.Context, sessionTreeID, fallbackSessionKey string) ([]normalize.AgentEvent, error) {
	// Iterative indexed expansion matching the former recursive CTE
	// semantics exactly, but with every branch served by an index instead
	// of a full-table scan: seeds are the fallback session_key plus any
	// session sharing sessionTreeID; then descendants (events whose
	// parent_session_id equals a frontier session_key/session_id) and
	// ancestors (frontier parent_session_id equals a candidate
	// session_key, or candidate session_id on the same device) are pulled
	// in level by level. parent_session_id holds the parent's session_id
	// in normalized records (and its session_key in some producers), so
	// match either. Tuples are deduped in a visited set, guaranteeing
	// termination on cyclic/self references (each level consumes only
	// fresh tuples from a finite row set), so no arbitrary depth cap
	// is needed: arbitrarily deep chains stitch completely.
	type treeTuple struct {
		sk   string
		sid  string
		psid string
		dev  string
	}
	const tupleCols = "session_key, session_id, parent_session_id, device_id"
	queryTuples := func(query string, args ...any) ([]treeTuple, error) {
		rows, err := s.rdb.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []treeTuple
		for rows.Next() {
			var t treeTuple
			if err := rows.Scan(&t.sk, &t.sid, &t.psid, &t.dev); err != nil {
				return nil, err
			}
			out = append(out, t)
		}
		return out, rows.Err()
	}
	visited := make(map[treeTuple]bool)
	sessionKeys := make(map[string]bool)
	addTuples := func(ts []treeTuple) []treeTuple {
		var fresh []treeTuple
		for _, t := range ts {
			if visited[t] {
				continue
			}
			visited[t] = true
			sessionKeys[t.sk] = true
			fresh = append(fresh, t)
		}
		return fresh
	}
	seed, err := queryTuples("SELECT DISTINCT "+tupleCols+" FROM events WHERE session_key = ?", fallbackSessionKey)
	if err != nil {
		return nil, err
	}
	frontier := addTuples(seed)
	if sessionTreeID != "" {
		seeded, err := queryTuples("SELECT DISTINCT "+tupleCols+" FROM events WHERE session_tree_id = ?", sessionTreeID)
		if err != nil {
			return nil, err
		}
		frontier = append(frontier, addTuples(seeded)...)
	}
	type devPair struct {
		dev string
		sid string
	}
	for len(frontier) != 0 {
		parentSeen := make(map[string]bool)
		var parentVals []string
		ancestorSeen := make(map[string]bool)
		var ancestorKeys []string
		pairSeen := make(map[devPair]bool)
		var pairs []devPair
		for _, t := range frontier {
			for _, v := range []string{t.sk, t.sid} {
				if v != "" && !parentSeen[v] {
					parentSeen[v] = true
					parentVals = append(parentVals, v)
				}
			}
			if t.psid != "" && !ancestorSeen[t.psid] {
				ancestorSeen[t.psid] = true
				ancestorKeys = append(ancestorKeys, t.psid)
			}
			if t.psid != "" && t.dev != "" {
				p := devPair{dev: t.dev, sid: t.psid}
				if !pairSeen[p] {
					pairSeen[p] = true
					pairs = append(pairs, p)
				}
			}
		}
		var next []treeTuple
		collect := func(ts []treeTuple) {
			next = append(next, addTuples(ts)...)
		}
		for _, chunk := range chunkStrings(parentVals, 400) {
			args := make([]any, len(chunk))
			for i, v := range chunk {
				args[i] = v
			}
			ts, err := queryTuples("SELECT DISTINCT "+tupleCols+" FROM events WHERE parent_session_id != '' AND parent_session_id IN ("+sqlPlaceholders(len(chunk))+")", args...)
			if err != nil {
				return nil, err
			}
			collect(ts)
		}
		for _, chunk := range chunkStrings(ancestorKeys, 400) {
			args := make([]any, len(chunk))
			for i, v := range chunk {
				args[i] = v
			}
			ts, err := queryTuples("SELECT DISTINCT "+tupleCols+" FROM events WHERE session_key IN ("+sqlPlaceholders(len(chunk))+")", args...)
			if err != nil {
				return nil, err
			}
			collect(ts)
		}
		for _, p := range pairs {
			ts, err := queryTuples("SELECT DISTINCT "+tupleCols+" FROM events WHERE device_id = ? AND session_id = ?", p.dev, p.sid)
			if err != nil {
				return nil, err
			}
			collect(ts)
		}
		frontier = next
	}
	if len(sessionKeys) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(sessionKeys))
	for k := range sessionKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fetch := func(chunk []string) ([]normalize.AgentEvent, error) {
		args := make([]any, len(chunk))
		for i, v := range chunk {
			args[i] = v
		}
		rows, err := s.rdb.QueryContext(ctx, "SELECT "+eventSelectCols+" FROM events WHERE session_key IN ("+sqlPlaceholders(len(chunk))+") ORDER BY ts_epoch ASC, rowid ASC LIMIT 5000", args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []normalize.AgentEvent
		for rows.Next() {
			ev, err := scanEvent(rows)
			if err != nil {
				return nil, err
			}
			out = append(out, ev)
		}
		return out, rows.Err()
	}
	chunks := chunkStrings(keys, 400)
	if len(chunks) == 1 {
		return fetch(keys)
	}
	// Multi-chunk merge parity with the single-query path: select the
	// hidden sort columns alongside every event, re-sort globally by
	// (ts_epoch, rowid), then truncate. Any event in the global top
	// 5000 is necessarily in its chunk's top 5000, so per-chunk LIMIT
	// 5000 plus global truncation matches ORDER BY ts_epoch, rowid
	// LIMIT 5000 exactly.
	type timedEvent struct {
		ev      normalize.AgentEvent
		tsEpoch int64
		rowid   int64
	}
	fetchTimed := func(chunk []string) ([]timedEvent, error) {
		args := make([]any, len(chunk))
		for i, v := range chunk {
			args[i] = v
		}
		rows, err := s.rdb.QueryContext(ctx, "SELECT "+eventSelectCols+", ts_epoch, rowid FROM events WHERE session_key IN ("+sqlPlaceholders(len(chunk))+") ORDER BY ts_epoch ASC, rowid ASC LIMIT 5000", args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []timedEvent
		for rows.Next() {
			var te timedEvent
			ev, err := scanEventInto(rows, &te.tsEpoch, &te.rowid)
			if err != nil {
				return nil, err
			}
			te.ev = ev
			out = append(out, te)
		}
		return out, rows.Err()
	}
	var mergedTimed []timedEvent
	for _, chunk := range chunks {
		evs, err := fetchTimed(chunk)
		if err != nil {
			return nil, err
		}
		mergedTimed = append(mergedTimed, evs...)
	}
	sort.Slice(mergedTimed, func(i, j int) bool {
		if mergedTimed[i].tsEpoch != mergedTimed[j].tsEpoch {
			return mergedTimed[i].tsEpoch < mergedTimed[j].tsEpoch
		}
		return mergedTimed[i].rowid < mergedTimed[j].rowid
	})
	if len(mergedTimed) > 5000 {
		mergedTimed = mergedTimed[:5000]
	}
	merged := make([]normalize.AgentEvent, len(mergedTimed))
	for i, te := range mergedTimed {
		merged[i] = te.ev
	}
	return merged, nil
}

func (s *SQLiteStore) GetSessionSignals(ctx context.Context, sessionKey string) ([]normalize.Signal, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT signal_id, session_key, ts, event_id, source, score, category, severity
		FROM signals WHERE session_key = ? ORDER BY ts ASC`, sessionKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []normalize.Signal
	for rows.Next() {
		var sig normalize.Signal
		var ts string
		if err := rows.Scan(&sig.SignalID, &sig.SessionKey, &ts, &sig.EventID, &sig.Source, &sig.Score, &sig.Category, &sig.Severity); err != nil {
			return nil, err
		}
		sig.TS = parseTS(ts)
		out = append(out, sig)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) HasIndicator(ctx context.Context, kind, value string) (bool, error) {
	var c int
	err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(1) FROM indicators WHERE type = ? AND value = ?`, kind, value).Scan(&c)
	return c > 0, err
}

func (s *SQLiteStore) RecordIndicator(ctx context.Context, ind normalize.Indicator) error {
	now := fmtTS(ind.LastSeen)
	if now == "" {
		now = fmtTS(time.Now().UTC())
	}
	first := fmtTS(ind.FirstSeen)
	if first == "" {
		first = now
	}
	cnt := ind.Count
	if cnt == 0 {
		cnt = 1
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO indicators (type, value, count, first_seen, last_seen, sample_event_id)
		VALUES (?,?,?,?,?,?)
		ON CONFLICT(type, value) DO UPDATE SET
			count = indicators.count + excluded.count,
			last_seen = excluded.last_seen`,
		ind.Type, ind.Value, int64(cnt), first, now, ind.SampleEventID)
	return err
}

func (s *SQLiteStore) GetDeciderCache(ctx context.Context, contentHash string) (DeciderCacheEntry, bool, error) {
	var e DeciderCacheEntry
	var created string
	err := s.rdb.QueryRowContext(ctx, `
		SELECT content_hash, model, rubric_version, response_json, input_tokens, created_at
		FROM decider_cache WHERE content_hash = ?`, contentHash).
		Scan(&e.ContentHash, &e.Model, &e.RubricVersion, &e.ResponseJSON, &e.InputTokens, &created)
	if err == sql.ErrNoRows {
		return DeciderCacheEntry{}, false, nil
	}
	if err != nil {
		return DeciderCacheEntry{}, false, err
	}
	e.CreatedAt = parseTS(created)
	return e, true, nil
}

func (s *SQLiteStore) PutDeciderCache(ctx context.Context, e DeciderCacheEntry) error {
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT OR REPLACE INTO decider_cache (content_hash, model, rubric_version, response_json, input_tokens, created_at)
		VALUES (?,?,?,?,?,?)`,
		e.ContentHash, e.Model, e.RubricVersion, e.ResponseJSON, e.InputTokens, fmtTS(e.CreatedAt))
	return err
}

func (s *SQLiteStore) GetTICache(ctx context.Context, provider, iocType, iocValue string, now time.Time) (*TICacheEntry, bool, error) {
	var e TICacheEntry
	var fetched, expires string
	err := s.rdb.QueryRowContext(ctx, `
		SELECT provider, ioc_type, ioc_value, verdict, score, provider_ref, detail_json, fetched_at, expires_at
		FROM ti_cache WHERE provider = ? AND ioc_type = ? AND ioc_value = ?`, provider, iocType, iocValue).
		Scan(&e.Provider, &e.IOCType, &e.IOCValue, &e.Verdict, &e.Score, &e.ProviderRef, &e.DetailJSON, &fetched, &expires)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	e.FetchedAt = parseTS(fetched)
	e.ExpiresAt = parseTS(expires)
	if !now.IsZero() && !e.ExpiresAt.IsZero() && !e.ExpiresAt.After(now) {
		return nil, false, nil
	}
	return &e, true, nil
}

func (s *SQLiteStore) PutTICache(ctx context.Context, entry TICacheEntry) error {
	if entry.FetchedAt.IsZero() {
		entry.FetchedAt = time.Now().UTC()
	}
	if entry.ExpiresAt.IsZero() {
		ttl := 24 * time.Hour
		if entry.Verdict == "error" || entry.Verdict == "unknown" {
			ttl = 1 * time.Minute
		}
		entry.ExpiresAt = entry.FetchedAt.Add(ttl)
	}
	nowStr := fmtTS(entry.FetchedAt)
	// Opportunistically purge expired rows so ti_cache (whose keys are
	// attacker-influenced) never grows unboundedly.
	if _, err := s.db.ExecContext(ctx, "DELETE FROM ti_cache WHERE expires_at \u003c ?", nowStr); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "INSERT OR REPLACE INTO ti_cache (provider, ioc_type, ioc_value, verdict, score, provider_ref, detail_json, fetched_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?)", entry.Provider, entry.IOCType, entry.IOCValue, entry.Verdict, entry.Score, entry.ProviderRef, entry.DetailJSON, fmtTS(entry.FetchedAt), fmtTS(entry.ExpiresAt)); err != nil {
		return err
	}
	var count int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM ti_cache").Scan(&count); err != nil {
		return err
	}
	if count > 10000 {
		if _, err := s.db.ExecContext(ctx, "DELETE FROM ti_cache WHERE rowid IN (SELECT rowid FROM ti_cache ORDER BY fetched_at ASC LIMIT ?)", count-10000); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStore) TICacheStats(ctx context.Context, now time.Time) (int, int, error) {
	var active, malicious int
	err := s.rdb.QueryRowContext(ctx, "SELECT COUNT(*), COALESCE(SUM(CASE WHEN verdict = 'malicious' THEN 1 ELSE 0 END), 0) FROM ti_cache WHERE expires_at > ?", fmtTS(now)).Scan(&active, &malicious)
	return active, malicious, err
}

func (s *SQLiteStore) UpsertAlert(ctx context.Context, a AlertRecord) error {
	now := time.Now().UTC()
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	}
	if a.UpdatedAt.IsZero() {
		a.UpdatedAt = now
	}
	disagree := 0
	if a.TriageDisagreement {
		disagree = 1
	}
	if a.ResolutionStatus == "" {
		a.ResolutionStatus = AlertResolutionOpen
	}
	autoResolved := 0
	if a.AutoResolved {
		autoResolved = 1
	}
	// Human-locked rows (human_reopened, human_confirmed_tp, or a human
	// "resolved" disposition) keep their resolution fields across benign
	// re-evaluations: an intermediate non-auto upsert must not wipe the
	// marker and let the next upsert auto-resolve. The lock breaks when
	// the verdict is confirmed_malicious, the floor is high/critical,
	// severity escalates, or the hunt set changes (new hunt fired). A
	// benign re-eval (excluded.auto_resolved = 1) against a
	// human_reopened/human_confirmed_tp open row therefore still keeps
	// 'open' plus the human marker.
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO alerts (
			alert_id, session_key, session_tree_id, agent, verdict, severity, severity_floor,
			reason, hunt_ids_json, decider_json, triage_l2_json, triage_l3_json,
			triage_disagreement, disagreement_reason, resolution_status, auto_resolved,
			auto_resolve_rule, auto_resolve_reason, auto_resolve_confidence, created_at, updated_at
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(session_key) DO UPDATE SET
			alert_id            = COALESCE(NULLIF(excluded.alert_id, ''), alerts.alert_id),
			session_tree_id     = COALESCE(NULLIF(excluded.session_tree_id, ''), alerts.session_tree_id),
			agent               = COALESCE(NULLIF(excluded.agent, ''), alerts.agent),
			verdict             = excluded.verdict,
			severity            = excluded.severity,
			severity_floor      = excluded.severity_floor,
			reason              = excluded.reason,
			hunt_ids_json       = excluded.hunt_ids_json,
			decider_json        = excluded.decider_json,
			triage_l2_json      = CASE WHEN excluded.triage_l2_json != '' THEN excluded.triage_l2_json ELSE alerts.triage_l2_json END,
			triage_l3_json      = CASE WHEN excluded.triage_l3_json != '' THEN excluded.triage_l3_json ELSE alerts.triage_l3_json END,
			triage_disagreement = CASE WHEN excluded.triage_l2_json != '' OR excluded.triage_l3_json != '' THEN excluded.triage_disagreement ELSE alerts.triage_disagreement END,
			disagreement_reason = CASE WHEN excluded.triage_l2_json != '' OR excluded.triage_l3_json != '' THEN (CASE WHEN excluded.triage_disagreement = 0 THEN '' ELSE excluded.disagreement_reason END) ELSE alerts.disagreement_reason END,
			resolution_status   = CASE WHEN excluded.verdict != 'confirmed_malicious' AND LOWER(excluded.severity_floor) NOT IN ('high', 'critical') AND NOT (CASE excluded.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END > CASE alerts.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) AND COALESCE(excluded.hunt_ids_json, '') = COALESCE(alerts.hunt_ids_json, '') AND (alerts.auto_resolve_rule IN ('human_reopened', 'human_confirmed_tp') OR alerts.resolution_status = 'resolved') THEN alerts.resolution_status ELSE excluded.resolution_status END,
			auto_resolved       = CASE WHEN excluded.verdict != 'confirmed_malicious' AND LOWER(excluded.severity_floor) NOT IN ('high', 'critical') AND NOT (CASE excluded.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END > CASE alerts.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) AND COALESCE(excluded.hunt_ids_json, '') = COALESCE(alerts.hunt_ids_json, '') AND (alerts.auto_resolve_rule IN ('human_reopened', 'human_confirmed_tp') OR alerts.resolution_status = 'resolved') THEN alerts.auto_resolved ELSE excluded.auto_resolved END,
			auto_resolve_rule   = CASE WHEN excluded.verdict != 'confirmed_malicious' AND LOWER(excluded.severity_floor) NOT IN ('high', 'critical') AND NOT (CASE excluded.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END > CASE alerts.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) AND COALESCE(excluded.hunt_ids_json, '') = COALESCE(alerts.hunt_ids_json, '') AND (alerts.auto_resolve_rule IN ('human_reopened', 'human_confirmed_tp') OR alerts.resolution_status = 'resolved') THEN alerts.auto_resolve_rule ELSE excluded.auto_resolve_rule END,
			auto_resolve_reason = CASE WHEN excluded.verdict != 'confirmed_malicious' AND LOWER(excluded.severity_floor) NOT IN ('high', 'critical') AND NOT (CASE excluded.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END > CASE alerts.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) AND COALESCE(excluded.hunt_ids_json, '') = COALESCE(alerts.hunt_ids_json, '') AND (alerts.auto_resolve_rule IN ('human_reopened', 'human_confirmed_tp') OR alerts.resolution_status = 'resolved') THEN alerts.auto_resolve_reason ELSE excluded.auto_resolve_reason END,
			auto_resolve_confidence = CASE WHEN excluded.verdict != 'confirmed_malicious' AND LOWER(excluded.severity_floor) NOT IN ('high', 'critical') AND NOT (CASE excluded.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END > CASE alerts.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) AND COALESCE(excluded.hunt_ids_json, '') = COALESCE(alerts.hunt_ids_json, '') AND (alerts.auto_resolve_rule IN ('human_reopened', 'human_confirmed_tp') OR alerts.resolution_status = 'resolved') THEN alerts.auto_resolve_confidence ELSE excluded.auto_resolve_confidence END,
			updated_at          = excluded.updated_at`,
		a.AlertID, a.SessionKey, a.SessionTreeID, a.Agent, a.Verdict, a.Severity, a.SeverityFloor,
		a.Reason, a.HuntIDsJSON, a.DeciderJSON, a.TriageL2JSON, a.TriageL3JSON,
		disagree, a.DisagreementReason, a.ResolutionStatus, autoResolved,
		a.AutoResolveRule, a.AutoResolveReason, a.AutoResolveConfidence, fmtTS(a.CreatedAt), fmtTS(a.UpdatedAt))
	return err
}

// UpdateAlertResolution sets the lifecycle resolution fields for one alert.
// Status must be one of open, auto_resolved, or resolved. Reopening with
// an empty rule always records "human_reopened" (including reopening a
// manually resolved alert) so a later re-evaluation cannot silently
// re-auto-resolve it. auto_resolved is 1 iff status is auto_resolved.
func (s *SQLiteStore) UpdateAlertResolution(ctx context.Context, alertID, status, rule, reason string, confidence float64) error {
	switch status {
	case AlertResolutionOpen, AlertResolutionAutoResolved, AlertResolutionResolved:
	default:
		return fmt.Errorf("invalid alert resolution status %q", status)
	}
	if status == AlertResolutionOpen && rule == "" {
		rule = "human_reopened"
	}
	autoResolved := 0
	if status == AlertResolutionAutoResolved {
		autoResolved = 1
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE alerts SET
			resolution_status = ?,
			auto_resolved = ?,
			auto_resolve_rule = ?,
			auto_resolve_reason = ?,
			auto_resolve_confidence = ?,
			updated_at = ?
		WHERE alert_id = ?`,
		status, autoResolved, rule, reason, confidence, fmtTS(time.Now().UTC()), alertID)
	return err
}

func scanAlert(sc scanner) (AlertRecord, error) {
	var a AlertRecord
	var disagree, autoResolved int
	var created, updated string
	if err := sc.Scan(
		&a.AlertID, &a.SessionKey, &a.SessionTreeID, &a.Agent, &a.Verdict, &a.Severity, &a.SeverityFloor,
		&a.Reason, &a.HuntIDsJSON, &a.DeciderJSON, &a.TriageL2JSON, &a.TriageL3JSON,
		&disagree, &a.DisagreementReason, &a.ResolutionStatus, &autoResolved,
		&a.AutoResolveRule, &a.AutoResolveReason, &a.AutoResolveConfidence, &created, &updated,
	); err != nil {
		return AlertRecord{}, err
	}
	a.TriageDisagreement = disagree != 0
	a.AutoResolved = autoResolved != 0
	if a.ResolutionStatus == "" {
		a.ResolutionStatus = AlertResolutionOpen
	}
	a.CreatedAt = parseTS(created)
	a.UpdatedAt = parseTS(updated)
	return a, nil
}

func (s *SQLiteStore) ListAlerts(ctx context.Context, limit int) ([]AlertRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT alert_id, session_key, session_tree_id, agent, verdict, severity, severity_floor,
		       reason, hunt_ids_json, decider_json, triage_l2_json, triage_l3_json,
		       triage_disagreement, COALESCE(disagreement_reason, ''), COALESCE(resolution_status, 'open'),
		       COALESCE(auto_resolved, 0), COALESCE(auto_resolve_rule, ''), COALESCE(auto_resolve_reason, ''),
		       COALESCE(auto_resolve_confidence, 0), created_at, updated_at
		FROM alerts ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertRecord
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetAlertBySession(ctx context.Context, sessionKey string) (AlertRecord, bool, error) {
	row := s.rdb.QueryRowContext(ctx, `
		SELECT alert_id, session_key, session_tree_id, agent, verdict, severity, severity_floor,
		       reason, hunt_ids_json, decider_json, triage_l2_json, triage_l3_json,
		       triage_disagreement, COALESCE(disagreement_reason, ''), COALESCE(resolution_status, 'open'),
		       COALESCE(auto_resolved, 0), COALESCE(auto_resolve_rule, ''), COALESCE(auto_resolve_reason, ''),
		       COALESCE(auto_resolve_confidence, 0), created_at, updated_at
		FROM alerts WHERE session_key = ?`, sessionKey)
	a, err := scanAlert(row)
	if err == sql.ErrNoRows {
		return AlertRecord{}, false, nil
	}
	if err != nil {
		return AlertRecord{}, false, err
	}
	return a, true, nil
}

func (s *SQLiteStore) GetAlertByID(ctx context.Context, alertID string) (AlertRecord, bool, error) {
	row := s.rdb.QueryRowContext(ctx, `
		SELECT alert_id, session_key, session_tree_id, agent, verdict, severity, severity_floor,
		       reason, hunt_ids_json, decider_json, triage_l2_json, triage_l3_json,
		       triage_disagreement, COALESCE(disagreement_reason, ''), COALESCE(resolution_status, 'open'),
		       COALESCE(auto_resolved, 0), COALESCE(auto_resolve_rule, ''), COALESCE(auto_resolve_reason, ''),
		       COALESCE(auto_resolve_confidence, 0), created_at, updated_at
		FROM alerts WHERE alert_id = ?`, alertID)
	a, err := scanAlert(row)
	if err == sql.ErrNoRows {
		return AlertRecord{}, false, nil
	}
	if err != nil {
		return AlertRecord{}, false, err
	}
	return a, true, nil
}

func (s *SQLiteStore) RecordAlertFeedback(ctx context.Context, fb AlertFeedback) error {
	if fb.CreatedAt.IsZero() {
		fb.CreatedAt = time.Now().UTC()
	}
	if fb.Actor == "" {
		fb.Actor = "owner"
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO alert_feedback (alert_id, disposition, note, actor, created_at)
		VALUES (?,?,?,?,?)`,
		fb.AlertID, fb.Disposition, fb.Note, fb.Actor, fmtTS(fb.CreatedAt))
	return err
}

func (s *SQLiteStore) ListAlertFeedback(ctx context.Context, alertID string, limit int) ([]AlertFeedback, error) {
	if limit <= 0 {
		limit = 50
	}
	var (
		rows *sql.Rows
		err  error
	)
	if alertID != "" {
		rows, err = s.rdb.QueryContext(ctx, `
			SELECT id, alert_id, disposition, note, actor, created_at
			FROM alert_feedback WHERE alert_id = ? ORDER BY id DESC LIMIT ?`, alertID, limit)
	} else {
		rows, err = s.rdb.QueryContext(ctx, `
			SELECT id, alert_id, disposition, note, actor, created_at
			FROM alert_feedback ORDER BY id DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertFeedback
	for rows.Next() {
		var fb AlertFeedback
		var created string
		if err := rows.Scan(&fb.ID, &fb.AlertID, &fb.Disposition, &fb.Note, &fb.Actor, &created); err != nil {
			return nil, err
		}
		fb.CreatedAt = parseTS(created)
		out = append(out, fb)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListIgnorePathFeedback(ctx context.Context) ([]string, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT note FROM alert_feedback
		WHERE disposition = 'ignore_path' AND note != ''
		GROUP BY note ORDER BY MIN(id)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var note string
		if err := rows.Scan(&note); err != nil {
			return nil, err
		}
		out = append(out, note)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) RecordInvestigation(ctx context.Context, rec InvestigationRecord) (int64, error) {
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO investigations (alert_id, session_key, query, answer, citations_json, created_at, created_epoch)
		VALUES (?,?,?,?,?,?,?)`,
		rec.AlertID, rec.SessionKey, rec.Query, rec.Answer, rec.CitationsJSON, fmtTS(rec.CreatedAt), rec.CreatedAt.Unix())
	if err != nil {
		return 0, fmt.Errorf("record investigation: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("record investigation id: %w", err)
	}
	return id, nil
}

func (s *SQLiteStore) ListInvestigations(ctx context.Context, alertID string, limit int) ([]InvestigationRecord, error) {
	if limit > 0 {
	} else {
		limit = 50
	}
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT id, alert_id, session_key, query, answer, citations_json, created_at
		FROM investigations WHERE alert_id = ? ORDER BY id DESC LIMIT ?`, alertID, limit)
	if err != nil {
		return nil, fmt.Errorf("list investigations: %w", err)
	}
	defer rows.Close()
	var out []InvestigationRecord
	for rows.Next() {
		var rec InvestigationRecord
		var created string
		if err := rows.Scan(&rec.ID, &rec.AlertID, &rec.SessionKey, &rec.Query, &rec.Answer, &rec.CitationsJSON, &created); err != nil {
			return nil, err
		}
		rec.CreatedAt = parseTS(created)
		out = append(out, rec)
	}
	return out, rows.Err()
}

const alertEnrichmentCols = `
	id, alert_id, session_key, kind, provider, model, response_json, decision_json,
	input_tokens, output_tokens, cost_usd, created_at`

func scanAlertEnrichment(sc scanner) (AlertEnrichment, error) {
	var e AlertEnrichment
	var created string
	if err := sc.Scan(
		&e.ID, &e.AlertID, &e.SessionKey, &e.Kind, &e.Provider, &e.Model,
		&e.ResponseJSON, &e.DecisionJSON, &e.InputTokens, &e.OutputTokens,
		&e.CostUSD, &created,
	); err != nil {
		return AlertEnrichment{}, err
	}
	e.CreatedAt = parseTS(created)
	return e, nil
}

func (s *SQLiteStore) RecordAlertEnrichment(ctx context.Context, e AlertEnrichment) (int64, error) {
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	if e.Kind == "" {
		e.Kind = "guardian_backfill"
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO alert_enrichments (alert_id, session_key, kind, provider, model, response_json, decision_json, input_tokens, output_tokens, cost_usd, created_at, created_epoch)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.AlertID, e.SessionKey, e.Kind, e.Provider, e.Model, e.ResponseJSON, e.DecisionJSON,
		e.InputTokens, e.OutputTokens, e.CostUSD, fmtTS(e.CreatedAt), e.CreatedAt.Unix())
	if err != nil {
		return 0, fmt.Errorf("record alert enrichment: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("record alert enrichment id: %w", err)
	}
	return id, nil
}

// ClaimAlertEnrichment inserts a placeholder enrichment row for alertID
// under BEGIN IMMEDIATE so concurrent claimants cannot both win. It
// refuses when the latest completed guardian_backfill enrichment is at or
// after the alert's updated_at, or when a placeholder younger than 600s
// exists; stale placeholders are deleted and replaced.
func (s *SQLiteStore) ClaimAlertEnrichment(ctx context.Context, alertID, sessionKey string) (int64, bool, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return 0, false, fmt.Errorf("claim alert enrichment conn: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return 0, false, fmt.Errorf("claim alert enrichment begin: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
	}()

	var updatedAt string
	err = conn.QueryRowContext(ctx, `SELECT updated_at FROM alerts WHERE alert_id = ?`, alertID).Scan(&updatedAt)
	if err == sql.ErrNoRows {
		return 0, false, fmt.Errorf("claim alert enrichment: alert %q not found", alertID)
	}
	if err != nil {
		return 0, false, fmt.Errorf("claim alert enrichment alert lookup: %w", err)
	}
	var alertEpoch int64
	if t := parseTS(updatedAt); !t.IsZero() {
		alertEpoch = t.Unix()
	}

	var completedEpoch int64
	err = conn.QueryRowContext(ctx, `
		SELECT created_epoch FROM alert_enrichments
		WHERE alert_id = ? AND kind = 'guardian_backfill' AND response_json != '{}'
		ORDER BY id DESC LIMIT 1`, alertID).Scan(&completedEpoch)
	if err != nil && err != sql.ErrNoRows {
		return 0, false, fmt.Errorf("claim alert enrichment completed lookup: %w", err)
	}
	if err == nil && completedEpoch >= alertEpoch {
		return 0, false, nil
	}

	now := time.Now().UTC()
	cutoff := now.Unix() - 600
	var fresh int
	if err := conn.QueryRowContext(ctx, `
		SELECT COUNT(1) FROM alert_enrichments
		WHERE alert_id = ? AND kind = 'guardian_backfill' AND response_json = '{}' AND created_epoch >= ?`,
		alertID, cutoff).Scan(&fresh); err != nil {
		return 0, false, fmt.Errorf("claim alert enrichment placeholder lookup: %w", err)
	}
	if fresh > 0 {
		return 0, false, nil
	}
	if _, err := conn.ExecContext(ctx, `
		DELETE FROM alert_enrichments
		WHERE alert_id = ? AND kind = 'guardian_backfill' AND response_json = '{}' AND NOT (created_epoch >= ?)`,
		alertID, cutoff); err != nil {
		return 0, false, fmt.Errorf("claim alert enrichment stale cleanup: %w", err)
	}
	res, err := conn.ExecContext(ctx, `
		INSERT INTO alert_enrichments (alert_id, session_key, kind, provider, model, response_json, decision_json, input_tokens, output_tokens, cost_usd, created_at, created_epoch)
		VALUES (?, ?, 'guardian_backfill', '', '', '{}', '{}', 0, 0, 0, ?, ?)`,
		alertID, sessionKey, fmtTS(now), now.Unix())
	if err != nil {
		return 0, false, fmt.Errorf("claim alert enrichment insert: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, false, fmt.Errorf("claim alert enrichment id: %w", err)
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return 0, false, fmt.Errorf("claim alert enrichment commit: %w", err)
	}
	committed = true
	return id, true, nil
}

// CompleteAlertEnrichment overwrites placeholder row id with e. Empty
// identity fields and a zero CreatedAt preserve the placeholder values.
func (s *SQLiteStore) CompleteAlertEnrichment(ctx context.Context, id int64, e AlertEnrichment) error {
	row := s.db.QueryRowContext(ctx, `
		SELECT `+alertEnrichmentCols+`
		FROM alert_enrichments WHERE id = ?`, id)
	existing, err := scanAlertEnrichment(row)
	if err == sql.ErrNoRows {
		return fmt.Errorf("complete alert enrichment %d: not found", id)
	}
	if err != nil {
		return fmt.Errorf("complete alert enrichment lookup: %w", err)
	}
	if e.AlertID == "" {
		e.AlertID = existing.AlertID
	}
	if e.SessionKey == "" {
		e.SessionKey = existing.SessionKey
	}
	if e.Kind == "" {
		e.Kind = existing.Kind
	}
	if e.Provider == "" {
		e.Provider = existing.Provider
	}
	if e.Model == "" {
		e.Model = existing.Model
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = existing.CreatedAt
	}
	_, err = s.db.ExecContext(ctx, `
		UPDATE alert_enrichments SET alert_id = ?, session_key = ?, kind = ?, provider = ?, model = ?,
		response_json = ?, decision_json = ?, input_tokens = ?, output_tokens = ?, cost_usd = ?,
		created_at = ?, created_epoch = ?
		WHERE id = ?`,
		e.AlertID, e.SessionKey, e.Kind, e.Provider, e.Model,
		e.ResponseJSON, e.DecisionJSON, e.InputTokens, e.OutputTokens, e.CostUSD,
		fmtTS(e.CreatedAt), e.CreatedAt.Unix(), id)
	if err != nil {
		return fmt.Errorf("complete alert enrichment update: %w", err)
	}
	return nil
}

// ReleaseAlertEnrichment deletes placeholder row id only; completed rows
// (response_json != '{}') are never deleted.
func (s *SQLiteStore) ReleaseAlertEnrichment(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM alert_enrichments WHERE id = ? AND response_json = '{}'`, id)
	if err != nil {
		return fmt.Errorf("release alert enrichment: %w", err)
	}
	return nil
}

func (s *SQLiteStore) LatestAlertEnrichment(ctx context.Context, alertID string) (*AlertEnrichment, error) {
	row := s.rdb.QueryRowContext(ctx, `
		SELECT `+alertEnrichmentCols+`
		FROM alert_enrichments WHERE alert_id = ? AND kind = 'guardian_backfill' AND response_json != '{}' ORDER BY id DESC LIMIT 1`, alertID)
	e, err := scanAlertEnrichment(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("latest alert enrichment: %w", err)
	}
	return &e, nil
}

// LatestAlertEnrichments returns the latest completed guardian_backfill
// enrichment per alert_id for alertIDs, matching LatestAlertEnrichment
// semantics per key (max id where kind = 'guardian_backfill' and
// response_json != '{}'). Missing IDs are absent from the result.
func (s *SQLiteStore) LatestAlertEnrichments(ctx context.Context, alertIDs []string) (map[string]*AlertEnrichment, error) {
	out := make(map[string]*AlertEnrichment)
	if len(alertIDs) == 0 {
		return out, nil
	}
	for _, chunk := range chunkStrings(dedupeStrings(alertIDs), 400) {
		args := make([]any, len(chunk))
		for i, v := range chunk {
			args[i] = v
		}
		rows, err := s.rdb.QueryContext(ctx, "SELECT "+alertEnrichmentCols+" FROM alert_enrichments WHERE alert_id IN ("+sqlPlaceholders(len(chunk))+") AND kind = 'guardian_backfill' AND response_json != '{}' ORDER BY alert_id ASC, id DESC", args...)
		if err != nil {
			return nil, fmt.Errorf("latest alert enrichments: %w", err)
		}
		for rows.Next() {
			e, err := scanAlertEnrichment(rows)
			if err != nil {
				rows.Close()
				return nil, fmt.Errorf("latest alert enrichments: %w", err)
			}
			if _, seen := out[e.AlertID]; !seen {
				enrichment := e
				out[e.AlertID] = &enrichment
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("latest alert enrichments: %w", err)
		}
		rows.Close()
	}
	return out, nil
}

func (s *SQLiteStore) ListAlertEnrichments(ctx context.Context, alertID string, limit int) ([]AlertEnrichment, error) {
	if limit > 0 {
	} else {
		limit = 50
	}
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT `+alertEnrichmentCols+`
		FROM alert_enrichments WHERE alert_id = ? ORDER BY id DESC LIMIT ?`, alertID, limit)
	if err != nil {
		return nil, fmt.Errorf("list alert enrichments: %w", err)
	}
	defer rows.Close()
	var out []AlertEnrichment
	for rows.Next() {
		e, err := scanAlertEnrichment(rows)
		if err != nil {
			return nil, fmt.Errorf("scan alert enrichment: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// BackfillCandidates returns alerts whose session was left unscored
// because the Guardian budget was exceeded or the decider errored, and
// that have no completed guardian_backfill enrichment at or after the
// alert's updated_at. Placeholder enrichments (response_json='{}') do not
// exclude an alert. alerts.updated_at is RFC3339Nano TEXT, so it is
// compared via its epoch seconds.
func (s *SQLiteStore) BackfillCandidates(ctx context.Context, limit int) ([]AlertRecord, error) {
	if limit > 0 {
	} else {
		limit = 50
	}
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT a.alert_id, a.session_key, a.session_tree_id, a.agent, a.verdict, a.severity, a.severity_floor,
		       a.reason, a.hunt_ids_json, a.decider_json, a.triage_l2_json, a.triage_l3_json,
		       a.triage_disagreement, COALESCE(a.disagreement_reason, ''), COALESCE(a.resolution_status, 'open'),
		       COALESCE(a.auto_resolved, 0), COALESCE(a.auto_resolve_rule, ''), COALESCE(a.auto_resolve_reason, ''),
		       COALESCE(a.auto_resolve_confidence, 0), a.created_at, a.updated_at
		FROM alerts a
		JOIN sessions s ON s.session_key = a.session_key
		WHERE s.unscored_reason IN ('budget_exceeded', 'decider_error')
		  AND s.unscored_reason NOT LIKE 'tamper:%'
		  AND a.session_key NOT LIKE 'tamper:%'
		  AND NOT EXISTS (
			SELECT 1 FROM alert_enrichments e
			WHERE e.alert_id = a.alert_id
			  AND e.kind = 'guardian_backfill'
			  AND e.response_json != '{}'
			  AND e.created_epoch >= CAST(strftime('%s', a.updated_at) AS INTEGER))
		ORDER BY a.updated_at ASC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("backfill candidates: %w", err)
	}
	defer rows.Close()
	var out []AlertRecord
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) RecordGateEvent(ctx context.Context, ev GateEvent) error {
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	wg := 0
	if ev.WebGrounded {
		wg = 1
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO gate_events (agent, action_summary, target, decision, malicious_prob, web_grounded, reason, created_at)
		VALUES (?,?,?,?,?,?,?,?)`,
		ev.Agent, ev.ActionSummary, ev.Target, ev.Decision, ev.MaliciousProb, wg, ev.Reason, fmtTS(ev.CreatedAt))
	return err
}

func (s *SQLiteStore) ListGateEvents(ctx context.Context, limit int) ([]GateEvent, error) {
	if limit <= 0 {
		limit = 40
	}
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT id, agent, action_summary, target, decision, malicious_prob, web_grounded, reason, created_at
		FROM gate_events ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GateEvent
	for rows.Next() {
		var ev GateEvent
		var wg int
		var created string
		if err := rows.Scan(&ev.ID, &ev.Agent, &ev.ActionSummary, &ev.Target, &ev.Decision, &ev.MaliciousProb, &wg, &ev.Reason, &created); err != nil {
			return nil, err
		}
		ev.WebGrounded = wg != 0
		ev.CreatedAt = parseTS(created)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) RecordToolUpdate(ctx context.Context, rec ToolUpdateRecord) error {
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO tool_updates (tool, from_version, to_version, sha256, channel, status, install_path, message, created_at)
		VALUES (?,?,?,?,?,?,?,?,?)`,
		rec.Tool, rec.FromVersion, rec.ToVersion, rec.SHA256, rec.Channel, rec.Status, rec.InstallPath, rec.Message, fmtTS(rec.CreatedAt))
	return err
}

func (s *SQLiteStore) ListToolUpdates(ctx context.Context, tool string, limit int) ([]ToolUpdateRecord, error) {
	if limit <= 0 {
		limit = 30
	}
	var (
		rows *sql.Rows
		err  error
	)
	if tool != "" {
		rows, err = s.rdb.QueryContext(ctx, `
			SELECT id, tool, from_version, to_version, sha256, channel, status, install_path, message, created_at
			FROM tool_updates WHERE tool = ? ORDER BY id DESC LIMIT ?`, tool, limit)
	} else {
		rows, err = s.rdb.QueryContext(ctx, `
			SELECT id, tool, from_version, to_version, sha256, channel, status, install_path, message, created_at
			FROM tool_updates ORDER BY id DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ToolUpdateRecord
	for rows.Next() {
		var r ToolUpdateRecord
		var created string
		if err := rows.Scan(&r.ID, &r.Tool, &r.FromVersion, &r.ToVersion, &r.SHA256, &r.Channel, &r.Status, &r.InstallPath, &r.Message, &created); err != nil {
			return nil, err
		}
		r.CreatedAt = parseTS(created)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListIndicators(ctx context.Context, limit int) ([]IndicatorRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT type, value, count, first_seen, last_seen, sample_event_id
		FROM indicators ORDER BY last_seen DESC, count DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IndicatorRecord
	for rows.Next() {
		var ind IndicatorRecord
		var first, last string
		if err := rows.Scan(&ind.Type, &ind.Value, &ind.Count, &first, &last, &ind.SampleEventID); err != nil {
			return nil, err
		}
		ind.FirstSeen = parseTS(first)
		ind.LastSeen = parseTS(last)
		out = append(out, ind)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) CacheStats(ctx context.Context) (CacheSummary, error) {
	var cs CacheSummary
	err := s.rdb.QueryRowContext(ctx, `
		SELECT COUNT(1), COALESCE(SUM(input_tokens), 0)
		FROM decider_cache`).Scan(&cs.Entries, &cs.TotalInputTokens)
	return cs, err
}

func (s *SQLiteStore) RecordUsage(ctx context.Context, rec UsageRecord) error {
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO usage_log (provider, model, input_tokens, output_tokens, cost_usd, created_at)
		VALUES (?,?,?,?,?,?)`,
		rec.Provider, rec.Model, rec.InputTokens, rec.OutputTokens, rec.CostUSD, fmtTS(rec.CreatedAt))
	return err
}

func (s *SQLiteStore) UsageSince(ctx context.Context, provider string, since time.Time) (UsageSummary, error) {
	var sum UsageSummary
	err := s.rdb.QueryRowContext(ctx, `
		SELECT COUNT(1), COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0), COALESCE(SUM(cost_usd), 0)
		FROM usage_log WHERE provider = ? AND created_at >= ?`,
		provider, fmtTS(since)).
		Scan(&sum.Calls, &sum.InputTokens, &sum.OutputTokens, &sum.CostUSD)
	return sum, err
}

func (s *SQLiteStore) RecordTriageStage(ctx context.Context, stage TriageStage) (int64, error) {
	epochAt := stage.CompletedAt
	if epochAt.IsZero() {
		epochAt = stage.StartedAt
	}
	var createdEpoch int64
	if !epochAt.IsZero() {
		createdEpoch = epochAt.Unix()
	}
	var confidence sql.NullFloat64
	if stage.Confidence != nil {
		confidence = sql.NullFloat64{Float64: *stage.Confidence, Valid: true}
	}
	citationsJSON := stage.CitationsJSON
	if citationsJSON == "" {
		citationsJSON = "[]"
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO triage_stages (session_key, tier, provider, model, status, disposition, severity, confidence, headline, summary, citations_json, error_class, started_at, completed_at, created_epoch)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		stage.SessionKey, stage.Tier, stage.Provider, stage.Model, stage.Status,
		stage.Disposition, stage.Severity, confidence, stage.Headline, stage.Summary,
		citationsJSON, stage.ErrorClass, fmtTS(stage.StartedAt), fmtTS(stage.CompletedAt), createdEpoch)
	if err != nil {
		return 0, fmt.Errorf("record triage stage: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("record triage stage id: %w", err)
	}
	return id, nil
}

func (s *SQLiteStore) UpdateTriageStage(ctx context.Context, id int64, st TriageStage) error {
	epochAt := st.CompletedAt
	if epochAt.IsZero() {
		epochAt = st.StartedAt
	}
	var createdEpoch int64
	if !epochAt.IsZero() {
		createdEpoch = epochAt.Unix()
	}
	var confidence sql.NullFloat64
	if st.Confidence != nil {
		confidence = sql.NullFloat64{Float64: *st.Confidence, Valid: true}
	}
	citationsJSON := st.CitationsJSON
	if citationsJSON == "" {
		citationsJSON = "[]"
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE triage_stages SET provider = ?, model = ?, status = ?, disposition = ?, severity = ?, confidence = ?, headline = ?, summary = ?, citations_json = ?, error_class = ?, completed_at = ?, created_epoch = ?
		WHERE id = ?`,
		st.Provider, st.Model, st.Status, st.Disposition, st.Severity, confidence, st.Headline, st.Summary,
		citationsJSON, st.ErrorClass, fmtTS(st.CompletedAt), createdEpoch, id)
	if err != nil {
		return fmt.Errorf("update triage stage: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("update triage stage rows: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("update triage stage: id %d not found", id)
	}
	return nil
}

const triageStageCols = `
	id, session_key, tier, provider, model, status, disposition, severity, confidence, headline, summary, citations_json, error_class, started_at, completed_at`

func scanTriageStage(sc scanner) (TriageStage, error) {
	var st TriageStage
	var confidence sql.NullFloat64
	var started, completed string
	if err := sc.Scan(&st.ID, &st.SessionKey, &st.Tier, &st.Provider, &st.Model, &st.Status, &st.Disposition, &st.Severity, &confidence, &st.Headline, &st.Summary, &st.CitationsJSON, &st.ErrorClass, &started, &completed); err != nil {
		return TriageStage{}, err
	}
	if confidence.Valid {
		v := confidence.Float64
		st.Confidence = &v
	}
	st.StartedAt = parseTS(started)
	st.CompletedAt = parseTS(completed)
	return st, nil
}

func (s *SQLiteStore) GetTriageStages(ctx context.Context, sessionKey string) ([]TriageStage, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT `+triageStageCols+`
		FROM triage_stages WHERE session_key = ? ORDER BY id ASC`, sessionKey)
	if err != nil {
		return nil, fmt.Errorf("get triage stages: %w", err)
	}
	defer rows.Close()
	var out []TriageStage
	for rows.Next() {
		st, err := scanTriageStage(rows)
		if err != nil {
			return nil, fmt.Errorf("scan triage stage: %w", err)
		}
		out = append(out, st)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("get triage stages: %w", err)
	}
	return out, nil
}

// GetTriageStagesBatch returns all triage stages keyed by session_key,
// ordered by id ASC within each key, matching GetTriageStages semantics
// per key. Missing keys are absent from the result.
func (s *SQLiteStore) GetTriageStagesBatch(ctx context.Context, sessionKeys []string) (map[string][]TriageStage, error) {
	out := make(map[string][]TriageStage)
	if len(sessionKeys) == 0 {
		return out, nil
	}
	for _, chunk := range chunkStrings(dedupeStrings(sessionKeys), 400) {
		args := make([]any, len(chunk))
		for i, v := range chunk {
			args[i] = v
		}
		rows, err := s.rdb.QueryContext(ctx, "SELECT "+triageStageCols+" FROM triage_stages WHERE session_key IN ("+sqlPlaceholders(len(chunk))+") ORDER BY session_key ASC, id ASC", args...)
		if err != nil {
			return nil, fmt.Errorf("get triage stages batch: %w", err)
		}
		for rows.Next() {
			st, err := scanTriageStage(rows)
			if err != nil {
				rows.Close()
				return nil, fmt.Errorf("scan triage stage: %w", err)
			}
			out[st.SessionKey] = append(out[st.SessionKey], st)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("get triage stages batch: %w", err)
		}
		rows.Close()
	}
	return out, nil
}

// IncrTriageExecs atomically increments the persisted muse triage exec
// count for day (YYYY-MM-DD, local) and returns the post-increment count.
func (s *SQLiteStore) IncrTriageExecs(day string) (int, error) {
	var execs int
	err := s.db.QueryRow(`
		INSERT INTO triage_exec_counters (day, execs) VALUES (?, 1)
		ON CONFLICT(day) DO UPDATE SET execs = execs + 1
		RETURNING execs`, day).Scan(&execs)
	if err != nil {
		return 0, fmt.Errorf("incr triage execs for %s: %w", day, err)
	}
	return execs, nil
}

// GetTriageExecs returns the persisted muse triage exec count for day
// (0 when no exec has been charged that day).
func (s *SQLiteStore) GetTriageExecs(day string) (int, error) {
	var execs int
	err := s.rdb.QueryRow(`SELECT execs FROM triage_exec_counters WHERE day = ?`, day).Scan(&execs)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("get triage execs for %s: %w", day, err)
	}
	return execs, nil
}

func (s *SQLiteStore) GetCheckpoint(ctx context.Context, sourcePath string) (Checkpoint, bool, error) {
	var cp Checkpoint
	var inode int64
	var updated string
	err := s.rdb.QueryRowContext(ctx, `
		SELECT source_path, inode, byte_offset, file_size, COALESCE(tail_hash, ''), COALESCE(tail_window, 0), updated_at
		FROM checkpoints WHERE source_path = ?`, sourcePath).
		Scan(&cp.SourcePath, &inode, &cp.ByteOffset, &cp.FileSize, &cp.TailHash, &cp.TailWindow, &updated)
	if err == sql.ErrNoRows {
		return Checkpoint{}, false, nil
	}
	if err != nil {
		return Checkpoint{}, false, err
	}
	cp.Inode = uint64(inode)
	cp.UpdatedAt = parseTS(updated)
	return cp, true, nil
}

func (s *SQLiteStore) SaveCheckpoint(ctx context.Context, cp Checkpoint) error {
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT OR REPLACE INTO checkpoints (source_path, inode, byte_offset, file_size, tail_hash, tail_window, updated_at)
		VALUES (?,?,?,?,?,?,?)`,
		cp.SourcePath, int64(cp.Inode), cp.ByteOffset, cp.FileSize, cp.TailHash, cp.TailWindow, fmtTS(cp.UpdatedAt))
	return err
}

func (s *SQLiteStore) RecordTamper(ctx context.Context, ev TamperEvent) error {
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO tamper_events (kind, target, detail, created_at)
		VALUES (?,?,?,?)`,
		ev.Kind, ev.Target, ev.Detail, fmtTS(ev.CreatedAt))
	return err
}

func (s *SQLiteStore) ListTamperEvents(ctx context.Context, limit int) ([]TamperEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT id, kind, target, detail, created_at
		FROM tamper_events ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TamperEvent
	for rows.Next() {
		var ev TamperEvent
		var created string
		if err := rows.Scan(&ev.ID, &ev.Kind, &ev.Target, &ev.Detail, &created); err != nil {
			return nil, err
		}
		ev.CreatedAt = parseTS(created)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) Coverage(ctx context.Context, now time.Time) (CoverageStats, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	stats := CoverageStats{UnscoredByReason: make(map[string]int)}
	if err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(1) FROM events`).Scan(&stats.TotalEvents); err != nil {
		return stats, err
	}
	if err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(1) FROM sessions`).Scan(&stats.TotalSessions); err != nil {
		return stats, err
	}
	if err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(1) FROM sessions WHERE last_verdict != ''`).Scan(&stats.ScoredSessions); err != nil {
		return stats, err
	}
	if err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(1) FROM alerts`).Scan(&stats.TotalAlerts); err != nil {
		return stats, err
	}
	if err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(1) FROM alerts WHERE triage_disagreement != 0`).Scan(&stats.Disagreements); err != nil {
		return stats, err
	}
	if err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(1) FROM tamper_events`).Scan(&stats.TamperEvents); err != nil {
		return stats, err
	}
	rows, err := s.rdb.QueryContext(ctx, `SELECT unscored_reason, COUNT(1) FROM sessions WHERE unscored_reason != '' GROUP BY unscored_reason`)
	if err != nil {
		return stats, err
	}
	defer rows.Close()
	for rows.Next() {
		var reason string
		var cnt int
		if err := rows.Scan(&reason, &cnt); err != nil {
			return stats, err
		}
		stats.UnscoredByReason[reason] = cnt
	}
	if stats.HourlyDeciderCost, err = s.UsageSince(ctx, "decider", now.Add(-time.Hour)); err != nil {
		return stats, err
	}
	if stats.DailyDeciderCost, err = s.UsageSince(ctx, "decider", now.Add(-24*time.Hour)); err != nil {
		return stats, err
	}
	return stats, nil
}
