// Skeleton API server implementation (T0.7). Handlers serve
// fixture identity/settings data until Phase 3 wires real auth
// (OIDC session + API keys) and Postgres-backed deployment
// settings, per api/openapi.yaml.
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
	mu       sync.Mutex
	settings api.DeploymentSettings
	user     api.UserContext
}

var _ api.StrictServerInterface = (*server)(nil)

func strPtr(s string) *string { return &s }

func newServer() *server {
	fixtureTime := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	return &server{
		settings: api.DeploymentSettings{
			Id:            "default",
			OrgName:       "Acme Corp",
			ZeroRetention: false,
			RetentionDays: 30,
			CreatedAt:     fixtureTime,
			UpdatedAt:     fixtureTime,
		},
		user: api.UserContext{
			UserId:      "user_7f3a",
			Email:       openapi_types.Email("alice@example.com"),
			DisplayName: strPtr("Alice Example"),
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

func (s *server) GetSettings(_ context.Context, _ api.GetSettingsRequestObject) (api.GetSettingsResponseObject, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return api.GetSettings200JSONResponse(s.settings), nil
}

func patchSettings400(detail string) api.PatchSettings400ApplicationProblemPlusJSONResponse {
	return api.PatchSettings400ApplicationProblemPlusJSONResponse{
		BadRequestApplicationProblemPlusJSONResponse: api.BadRequestApplicationProblemPlusJSONResponse(
			api.Problem{Type: "about:blank", Title: "Invalid settings update", Status: http.StatusBadRequest, Detail: &detail}),
	}
}

func (s *server) PatchSettings(_ context.Context, request api.PatchSettingsRequestObject) (api.PatchSettingsResponseObject, error) {
	if request.Body == nil {
		return patchSettings400("request body is required"), nil
	}
	body := *request.Body
	if body.OrgName != nil && *body.OrgName == "" {
		return patchSettings400("org_name must not be empty"), nil
	}
	if body.RetentionDays != nil && *body.RetentionDays < 1 {
		return patchSettings400("retention_days must be at least 1"), nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if body.OrgName != nil {
		s.settings.OrgName = *body.OrgName
	}
	if body.ZeroRetention != nil {
		s.settings.ZeroRetention = *body.ZeroRetention
	}
	if body.RetentionDays != nil {
		s.settings.RetentionDays = *body.RetentionDays
	}
	return api.PatchSettings200JSONResponse(s.settings), nil
}
