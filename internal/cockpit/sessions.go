package cockpit

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/agents"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/redact"
	"github.com/jayanthkumarak/nightjar/internal/store"
	"github.com/jayanthkumarak/nightjar/internal/triage"
)

// SessionListItem is one scrubbed session row for GET /api/sessions. Every
// string field passes through the redact scrubber and triage.SanitizeText
// before encoding, so raw secrets, phishing URLs, and ignored-path bytes
// never reach the cockpit. Agent is the canonical display name resolved
// from agents.NormalizeAgentName; RawAgent preserves the stored value.
type SessionListItem struct {
	SessionKey     string    `json:"session_key"`
	SessionID      string    `json:"session_id"`
	SessionTreeID  string    `json:"session_tree_id"`
	Agent          string    `json:"agent"`
	RawAgent       string    `json:"raw_agent"`
	ProjectPath    string    `json:"project_path"`
	FirstTS        time.Time `json:"first_ts"`
	LastTS         time.Time `json:"last_ts"`
	DurationText   string    `json:"duration_text"`
	EventCount     int       `json:"event_count"`
	Status         string    `json:"status"`
	LastVerdict    string    `json:"last_verdict"`
	LastSeverity   string    `json:"last_severity"`
	UnscoredReason string    `json:"unscored_reason"`
	AlertID        string    `json:"alert_id"`
	AlertSeverity  string    `json:"alert_severity"`
	PromptPreview  string    `json:"prompt_preview"`
}

// scrubSessionText redacts secrets from s and strips markdown links, HTML,
// and raw URLs so nothing clickable or secret-bearing reaches the cockpit.
func scrubSessionText(scrubber *redact.Scrubber, s string) string {
	clean, _ := scrubber.Text(s)
	return triage.SanitizeText(clean, 0)
}

// sessionAgentDisplayName resolves a stored agent identifier to its
// canonical display name (for example "pi" -> "OMP / Pi") via
// agents.NormalizeAgentName, falling back to the canonical ID for
// unknown agents.
func sessionAgentDisplayName(raw string) string {
	canon := agents.NormalizeAgentName(raw)
	for _, p := range agents.BuiltInProfiles() {
		if p.ID == canon && p.DisplayName != "" {
			return p.DisplayName
		}
	}
	return canon
}

// parseSessionQueryInt reads an integer query parameter, falling back to
// def when the parameter is missing or unparsable.
func parseSessionQueryInt(r *http.Request, name string, def int) int {
	v := strings.TrimSpace(r.URL.Query().Get(name))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

// classifyEventBucket assigns a non-ignored event to one activity kind
// bucket for the session inspector's filter chips and counts_by_kind.
func classifyEventBucket(ev normalize.AgentEvent) string {
	kind := strings.ToLower(strings.TrimSpace(ev.Kind))
	switch {
	case kind == "command.exec" || strings.HasPrefix(kind, "command.") || strings.HasPrefix(kind, "shell."):
		return "command"
	case strings.HasPrefix(kind, "file."):
		return "file"
	case strings.HasPrefix(kind, "mcp.") || strings.TrimSpace(ev.MCPServer) != "" || strings.TrimSpace(ev.MCPTool) != "":
		return "mcp"
	case isUserPromptEvent(ev):
		return "prompt"
	case strings.HasPrefix(kind, "net.") || strings.HasPrefix(kind, "network.") || strings.HasPrefix(kind, "http.") || strings.HasPrefix(kind, "web."):
		return "network"
	default:
		return "other"
	}
}

// promptPreviewFromBatch builds the capped one-line prompt preview for
// one non-ignored session row from the batch-fetched raw first prompt,
// falling back to the session surface cache when the batch has no entry.
func (s *Server) promptPreviewFromBatch(row store.SessionListEntry, rawPrompts map[string]string, scrubber *redact.Scrubber, ignoreGen uint64) string {
	if raw, ok := rawPrompts[row.SessionKey]; ok && strings.TrimSpace(raw) != "" {
		if scrubber.ShouldIgnore(raw) {
			return ""
		}
		return capRunesWord(shortPromptPreview(scrubSessionText(scrubber, raw)), 160, true)
	}
	cacheKey := row.SessionKey + "\x00" + row.SessionTreeID
	s.mu.RLock()
	cached, ok := s.surfaceCache[cacheKey]
	s.mu.RUnlock()
	if ok && cached.ignoreGen == ignoreGen && s.now().Before(cached.expiresAt) {
		return capRunesWord(cached.userAskedShort, 160, true)
	}
	return ""
}

// handleSessions serves GET /api/sessions: a filtered, paginated,
// scrubbed session listing for the Activity explorer.
func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	limit := parseSessionQueryInt(r, "limit", 50)
	if !(limit > 0) {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	offset := parseSessionQueryInt(r, "offset", 0)
	if !(offset > 0) {
		offset = 0
	}
	q := r.URL.Query()
	page, err := s.cfg.Store.QuerySessions(r.Context(), store.SessionQuery{
		Status: strings.ToLower(strings.TrimSpace(q.Get("status"))),
		Agent:  strings.TrimSpace(q.Get("agent")),
		Query:  strings.TrimSpace(q.Get("q")),
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.mu.RLock()
	ign := append([]string(nil), s.ignore...)
	ignoreGen := s.ignoreGen
	s.mu.RUnlock()
	scrubber := redact.NewScrubber(ign)

	// One batch prompt fetch for the page's non-ignored sessions: zero
	// per-session full-history reads on the list path. Preview failures
	// are best-effort (cache fallback still applies per row).
	promptKeys := make([]string, 0, len(page.Sessions))
	for _, row := range page.Sessions {
		if row.Status == "ignored" || scrubber.ShouldIgnore(row.ProjectPath) {
			continue
		}
		promptKeys = append(promptKeys, row.SessionKey)
	}
	rawPrompts, promptsErr := s.cfg.Store.GetSessionPromptPreviews(r.Context(), promptKeys)
	if promptsErr != nil {
		rawPrompts = nil
	}

	items := make([]SessionListItem, 0, len(page.Sessions))
	for _, row := range page.Sessions {
		ignored := row.Status == "ignored" || scrubber.ShouldIgnore(row.ProjectPath)
		item := SessionListItem{
			SessionKey:     scrubSessionText(scrubber, row.SessionKey),
			SessionID:      scrubSessionText(scrubber, row.SessionID),
			SessionTreeID:  scrubSessionText(scrubber, row.SessionTreeID),
			Agent:          scrubSessionText(scrubber, sessionAgentDisplayName(row.Agent)),
			RawAgent:       scrubSessionText(scrubber, row.Agent),
			FirstTS:        row.FirstTS,
			LastTS:         row.LastTS,
			DurationText:   formatDurationText(row.FirstTS, row.LastTS),
			EventCount:     row.EventCount,
			Status:         scrubSessionText(scrubber, row.Status),
			LastVerdict:    scrubSessionText(scrubber, row.LastVerdict),
			LastSeverity:   scrubSessionText(scrubber, row.LastSeverity),
			UnscoredReason: scrubSessionText(scrubber, row.UnscoredReason),
			AlertID:        scrubSessionText(scrubber, row.AlertID),
			AlertSeverity:  scrubSessionText(scrubber, row.AlertSeverity),
		}
		if ignored {
			// Zero ignored-path bytes: mask the workspace and drop the
			// prompt preview entirely for ignored sessions.
			item.ProjectPath = "[IGNORED_PATH]"
			item.PromptPreview = ""
		} else {
			item.ProjectPath = scrubSessionText(scrubber, row.ProjectPath)
			item.PromptPreview = s.promptPreviewFromBatch(row, rawPrompts, scrubber, ignoreGen)
		}
		items = append(items, item)
	}

	agentNames := make([]string, 0, len(page.Agents))
	for _, a := range page.Agents {
		if clean := scrubSessionText(scrubber, a); clean != "" {
			agentNames = append(agentNames, clean)
		}
	}

	limitOut := page.Limit
	if !(limitOut > 0) {
		limitOut = limit
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sessions": items,
		"total":    page.Total,
		"counts":   page.Counts,
		"agents":   agentNames,
		"limit":    limitOut,
		"offset":   page.Offset,
		"has_more": page.HasMore,
	})
}
