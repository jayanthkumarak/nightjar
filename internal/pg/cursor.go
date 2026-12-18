package pg

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
)

// TokenCursor is the decoded keyset pagination cursor for enrollment_tokens
// ordered by (created_at DESC, id DESC).
type TokenCursor struct {
	CreatedAt time.Time `json:"c"`
	ID        string    `json:"i"`
}

// EncodeTokenCursor encodes a keyset cursor as unpadded base64url JSON.
func EncodeTokenCursor(createdAt time.Time, id string) string {
	b, _ := json.Marshal(TokenCursor{
		CreatedAt: createdAt.UTC(),
		ID:        id,
	})
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeTokenCursor decodes and validates a base64url keyset cursor.
func DecodeTokenCursor(raw string) (TokenCursor, error) {
	if raw == "" {
		return TokenCursor{}, fmt.Errorf("%w: empty cursor", ErrInvalidCursor)
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return TokenCursor{}, fmt.Errorf("%w: %v", ErrInvalidCursor, err)
	}
	var cur TokenCursor
	if err := json.Unmarshal(b, &cur); err != nil {
		return TokenCursor{}, fmt.Errorf("%w: %v", ErrInvalidCursor, err)
	}
	if cur.ID == "" || cur.CreatedAt.IsZero() {
		return TokenCursor{}, fmt.Errorf("%w: missing fields", ErrInvalidCursor)
	}
	return cur, nil
}
