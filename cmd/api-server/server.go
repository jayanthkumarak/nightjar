// Skeleton API server implementation (T0.7). Handlers serve
// fixture identity/tenant data until Phase 3 wires real auth
// (OIDC session + API keys) and Postgres-backed tenants; the
// tenant is already resolved from the principal, never from a
// request parameter, per api/openapi.yaml.
package main

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/api"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

type server struct {
	mu     sync.Mutex
	tenant api.Tenant
	user   api.UserContext
}

var _ api.StrictServerInterface = (*server)(nil)

func strPtr(s string) *string { return &s }

func newServer() *server {
	return &server{
		tenant: api.Tenant{
			Id:            "t_7f3a",
			Name:          "Acme Corp",
			Status:        api.Active,
			Region:        api.Us,
			ZeroRetention: false,
			RetentionDays: 30,
			CreatedAt:     time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC),
		},
		user: api.UserContext{
			UserId:      "user_7f3a",
			Email:       openapi_types.Email("alice@example.com"),
			DisplayName: strPtr("Alice Example"),
			TenantId:    "t_7f3a",
			Role:        api.Admin,
		},
	}
}

func newHandler() http.Handler {
	strict := api.NewStrictHandler(newServer(), nil)
	mux := http.NewServeMux()
	return api.HandlerFromMux(strict, mux)
}

func (s *server) GetHealth(_ context.Context, _ api.GetHealthRequestObject) (api.GetHealthResponseObject, error) {
	return api.GetHealth200JSONResponse{Status: api.Ok, Version: version}, nil
}

func (s *server) GetAuthMe(_ context.Context, _ api.GetAuthMeRequestObject) (api.GetAuthMeResponseObject, error) {
	return api.GetAuthMe200JSONResponse(s.user), nil
}

func (s *server) PostAuthLogout(_ context.Context, _ api.PostAuthLogoutRequestObject) (api.PostAuthLogoutResponseObject, error) {
	return api.PostAuthLogout204Response{}, nil
}

func (s *server) GetTenant(_ context.Context, _ api.GetTenantRequestObject) (api.GetTenantResponseObject, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return api.GetTenant200JSONResponse(s.tenant), nil
}

func patchTenant400(detail string) api.PatchTenant400ApplicationProblemPlusJSONResponse {
	return api.PatchTenant400ApplicationProblemPlusJSONResponse{
		BadRequestApplicationProblemPlusJSONResponse: api.BadRequestApplicationProblemPlusJSONResponse(
			api.Problem{Type: "about:blank", Title: "Invalid tenant update", Status: http.StatusBadRequest, Detail: &detail}),
	}
}

func (s *server) PatchTenant(_ context.Context, request api.PatchTenantRequestObject) (api.PatchTenantResponseObject, error) {
	if request.Body == nil {
		return patchTenant400("request body is required"), nil
	}
	body := *request.Body
	if body.Name != nil && *body.Name == "" {
		return patchTenant400("name must not be empty"), nil
	}
	if body.RetentionDays != nil && *body.RetentionDays < 1 {
		return patchTenant400("retention_days must be at least 1"), nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if body.Name != nil {
		s.tenant.Name = *body.Name
	}
	if body.ZeroRetention != nil {
		s.tenant.ZeroRetention = *body.ZeroRetention
	}
	if body.RetentionDays != nil {
		s.tenant.RetentionDays = *body.RetentionDays
	}
	return api.PatchTenant200JSONResponse(s.tenant), nil
}
