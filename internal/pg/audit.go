package pg

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jayanthkumarak/nightjar/internal/hmac"
)

// AuditEntry describes a row to append to audit_log.
type AuditEntry struct {
	ActorType  string
	ActorID    string
	Action     string
	Target     string
	BeforeJSON map[string]any
	AfterJSON  map[string]any
	IP         string
	UserAgent  string
}

// ParseClientIP extracts a valid IP string suitable for PostgreSQL INET from
// an HTTP RemoteAddr (which may include a port) or X-Forwarded-For value.
// Returns nil if no valid IP can be parsed.
func ParseClientIP(raw string) *string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if idx := strings.IndexByte(s, ','); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return nil
	}
	out := addr.Unmap().String()
	return &out
}

// TokenAuditPayload returns metadata-only JSON fields for audit_log.
// Plaintext tokens and hashes are never included.
func TokenAuditPayload(tok EnrolmentToken) map[string]any {
	return map[string]any{
		"id":         tok.ID,
		"group_id":   tok.GroupID,
		"uses":       tok.Uses,
		"max_uses":   tok.MaxUses,
		"expires_at": tok.ExpiresAt,
		"revoked_at": tok.RevokedAt,
		"created_at": tok.CreatedAt,
	}
}

// DeviceAuditPayload returns metadata-only JSON fields for audit_log.
// Secrets and ciphertexts are never included.
func DeviceAuditPayload(dev Device, tokenID string) map[string]any {
	m := map[string]any{
		"id":                    dev.ID,
		"group_id":              dev.GroupID,
		"hostname":              dev.Hostname,
		"os":                    dev.OS,
		"arch":                  dev.Arch,
		"machine_ref":           dev.MachineRef,
		"mode":                  dev.Mode,
		"agent_version":         dev.AgentVersion,
		"health":                dev.Health,
		"rotate_secret_pending": dev.RotateSecretPending,
		"revoked_at":            dev.RevokedAt,
	}
	if tokenID != "" {
		m["token_id"] = tokenID
	}
	return m
}

func marshalOptionalJSON(m map[string]any) ([]byte, error) {
	if m == nil {
		return nil, nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal audit json: %w", err)
	}
	return b, nil
}

func insertAuditTx(ctx context.Context, tx pgx.Tx, entry AuditEntry) error {
	id, err := hmac.GenerateID("aud_", 12)
	if err != nil {
		return err
	}
	beforeBytes, err := marshalOptionalJSON(entry.BeforeJSON)
	if err != nil {
		return err
	}
	afterBytes, err := marshalOptionalJSON(entry.AfterJSON)
	if err != nil {
		return err
	}
	ip := ParseClientIP(entry.IP)
	var ua *string
	if entry.UserAgent != "" {
		s := entry.UserAgent
		ua = &s
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO audit_log (id, actor_type, actor_id, action, target, before_json, after_json, ip, user_agent)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::inet, $9)
	`, id, entry.ActorType, entry.ActorID, entry.Action, entry.Target, beforeBytes, afterBytes, ip, ua)
	if err != nil {
		return fmt.Errorf("insert audit_log %s: %w", entry.Action, err)
	}
	return nil
}
