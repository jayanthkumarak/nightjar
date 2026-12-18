package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPrincipalContextRoundTrip(t *testing.T) {
	if _, ok := FromContext(context.Background()); ok {
		t.Fatal("expected no principal on empty context")
	}

	want := Principal{
		ActorType:   "user",
		ActorID:     "user_123",
		Email:       "bob@example.com",
		DisplayName: "Bob",
		Role:        "owner",
	}
	ctx := WithPrincipal(context.Background(), want)
	got, ok := FromContext(ctx)
	if !ok {
		t.Fatal("expected principal on context")
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestFixtureAdminMiddleware(t *testing.T) {
	t.Run("injects fixture admin when absent", func(t *testing.T) {
		var got Principal
		var ok bool
		h := FixtureAdminMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got, ok = FromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if !ok {
			t.Fatal("expected principal injected by middleware")
		}
		if got != FixtureAdmin() {
			t.Fatalf("got %+v, want %+v", got, FixtureAdmin())
		}
	})

	t.Run("preserves existing principal", func(t *testing.T) {
		existing := Principal{ActorType: "api_key", ActorID: "key_1", Role: "fleet_operator"}
		var got Principal
		h := FixtureAdminMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got, _ = FromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
		req = req.WithContext(WithPrincipal(req.Context(), existing))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got != existing {
			t.Fatalf("got %+v, want %+v", got, existing)
		}
	})
}
