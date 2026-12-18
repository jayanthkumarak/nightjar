package auth

import (
	"context"
	"net/http"
)

// Principal represents the authenticated caller for admin API requests.
type Principal struct {
	ActorType   string
	ActorID     string
	Email       string
	DisplayName string
	Role        string
}

type contextKey struct{}

// WithPrincipal stores p on ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, contextKey{}, p)
}

// FromContext retrieves the authenticated principal from ctx.
func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(contextKey{}).(Principal)
	return p, ok
}

// FixtureAdmin returns the development fixture admin principal used until
// Phase 3 (T3.1) wires OIDC sessions and API-key authentication.
func FixtureAdmin() Principal {
	return Principal{
		ActorType:   "user",
		ActorID:     "user_7f3a",
		Email:       "alice@example.com",
		DisplayName: "Alice Example",
		Role:        "admin",
	}
}

// FixtureAdminMiddleware attaches FixtureAdmin to every incoming request
// context when no principal is already present.
func FixtureAdminMiddleware(next http.Handler) http.Handler {
	admin := FixtureAdmin()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := FromContext(r.Context()); !ok {
			r = r.WithContext(WithPrincipal(r.Context(), admin))
		}
		next.ServeHTTP(w, r)
	})
}
