package pg

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

const (
	defaultTokenListLimit = 50
	maxTokenListLimit     = 500
)

// CreateEnrolmentToken inserts a new enrolment token and appends an audit_log
// entry in the same PostgreSQL transaction.
func (s *Store) CreateEnrolmentToken(ctx context.Context, params CreateEnrolmentTokenParams, audit AuditMeta) (EnrolmentToken, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return EnrolmentToken{}, fmt.Errorf("begin create token tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if params.GroupID != nil {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_groups WHERE id = $1)`, *params.GroupID).Scan(&exists); err != nil {
			return EnrolmentToken{}, fmt.Errorf("check device_group %s: %w", *params.GroupID, err)
		}
		if !exists {
			return EnrolmentToken{}, ErrInvalidGroup
		}
	}

	var tok EnrolmentToken
	err = tx.QueryRow(ctx, `
		INSERT INTO enrollment_tokens (id, group_id, hash, max_uses, uses, expires_at)
		VALUES ($1, $2, $3, $4, 0, $5)
		RETURNING id, group_id, uses, max_uses, expires_at, revoked_at, created_at
	`, params.ID, params.GroupID, params.Hash, params.MaxUses, params.ExpiresAt).Scan(
		&tok.ID, &tok.GroupID, &tok.Uses, &tok.MaxUses, &tok.ExpiresAt, &tok.RevokedAt, &tok.CreatedAt,
	)
	if err != nil {
		if code, _, ok := pgConstraintName(err); ok && code == pgCodeForeignKeyViolation {
			return EnrolmentToken{}, ErrInvalidGroup
		}
		return EnrolmentToken{}, fmt.Errorf("insert enrollment_token: %w", err)
	}

	if err := insertAuditTx(ctx, tx, AuditEntry{
		ActorType: audit.ActorType,
		ActorID:   audit.ActorID,
		Action:    "enrolment_token.create",
		Target:    "enrolment_token:" + tok.ID,
		AfterJSON: TokenAuditPayload(tok),
		IP:        audit.IP,
		UserAgent: audit.UserAgent,
	}); err != nil {
		return EnrolmentToken{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return EnrolmentToken{}, fmt.Errorf("commit create token tx: %w", err)
	}
	return tok, nil
}

// ListEnrolmentTokens returns a cursor-paginated slice of enrolment tokens
// ordered by (created_at DESC, id DESC). Token hashes are never selected.
func (s *Store) ListEnrolmentTokens(ctx context.Context, cursor string, limit int) ([]EnrolmentToken, *string, error) {
	if limit <= 0 {
		limit = defaultTokenListLimit
	}
	if limit > maxTokenListLimit {
		limit = maxTokenListLimit
	}

	fetchLimit := limit + 1
	var rows pgx.Rows
	var err error
	if cursor != "" {
		cur, decErr := DecodeTokenCursor(cursor)
		if decErr != nil {
			return nil, nil, decErr
		}
		rows, err = s.pool.Query(ctx, `
			SELECT id, group_id, uses, max_uses, expires_at, revoked_at, created_at
			FROM enrollment_tokens
			WHERE (created_at, id) < ($1, $2)
			ORDER BY created_at DESC, id DESC
			LIMIT $3
		`, cur.CreatedAt, cur.ID, fetchLimit)
	} else {
		rows, err = s.pool.Query(ctx, `
			SELECT id, group_id, uses, max_uses, expires_at, revoked_at, created_at
			FROM enrollment_tokens
			ORDER BY created_at DESC, id DESC
			LIMIT $1
		`, fetchLimit)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("list enrollment_tokens: %w", err)
	}
	defer rows.Close()

	items := make([]EnrolmentToken, 0, limit)
	for rows.Next() {
		var tok EnrolmentToken
		if err := rows.Scan(&tok.ID, &tok.GroupID, &tok.Uses, &tok.MaxUses, &tok.ExpiresAt, &tok.RevokedAt, &tok.CreatedAt); err != nil {
			return nil, nil, fmt.Errorf("scan enrollment_token: %w", err)
		}
		items = append(items, tok)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("iterate enrollment_tokens: %w", err)
	}

	var nextCursor *string
	if len(items) > limit {
		items = items[:limit]
		last := items[len(items)-1]
		encoded := EncodeTokenCursor(last.CreatedAt, last.ID)
		nextCursor = &encoded
	}
	return items, nextCursor, nil
}

// RevokeEnrolmentToken marks an enrolment token revoked. Revoking an already
// revoked token is idempotent and returns the token unchanged.
func (s *Store) RevokeEnrolmentToken(ctx context.Context, tokenID string, audit AuditMeta) (EnrolmentToken, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return EnrolmentToken{}, fmt.Errorf("begin revoke token tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var tok EnrolmentToken
	err = tx.QueryRow(ctx, `
		SELECT id, group_id, uses, max_uses, expires_at, revoked_at, created_at
		FROM enrollment_tokens
		WHERE id = $1
		FOR UPDATE
	`, tokenID).Scan(&tok.ID, &tok.GroupID, &tok.Uses, &tok.MaxUses, &tok.ExpiresAt, &tok.RevokedAt, &tok.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return EnrolmentToken{}, ErrNotFound
		}
		return EnrolmentToken{}, fmt.Errorf("select enrollment_token %s: %w", tokenID, err)
	}

	if tok.RevokedAt != nil {
		if err := tx.Commit(ctx); err != nil {
			return EnrolmentToken{}, fmt.Errorf("commit idempotent revoke token tx: %w", err)
		}
		return tok, nil
	}

	before := TokenAuditPayload(tok)
	if err := tx.QueryRow(ctx, `
		UPDATE enrollment_tokens
		SET revoked_at = now()
		WHERE id = $1
		RETURNING revoked_at
	`, tokenID).Scan(&tok.RevokedAt); err != nil {
		return EnrolmentToken{}, fmt.Errorf("update enrollment_token %s revoke: %w", tokenID, err)
	}

	if err := insertAuditTx(ctx, tx, AuditEntry{
		ActorType:  audit.ActorType,
		ActorID:    audit.ActorID,
		Action:     "enrolment_token.revoke",
		Target:     "enrolment_token:" + tok.ID,
		BeforeJSON: before,
		AfterJSON:  TokenAuditPayload(tok),
		IP:         audit.IP,
		UserAgent:  audit.UserAgent,
	}); err != nil {
		return EnrolmentToken{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return EnrolmentToken{}, fmt.Errorf("commit revoke token tx: %w", err)
	}
	return tok, nil
}
