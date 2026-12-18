package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/api"
	"github.com/jayanthkumarak/nightjar/internal/auth"
	"github.com/jayanthkumarak/nightjar/internal/hmac"
	"github.com/jayanthkumarak/nightjar/internal/pg"
	"github.com/jayanthkumarak/nightjar/internal/telemetry"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

// AdminStore defines the persistence operations required by cmd/api-server.
// Implemented by *pg.Store in production and by an in-memory stub in unit tests.
type AdminStore interface {
	CreateEnrolmentToken(ctx context.Context, params pg.CreateEnrolmentTokenParams, audit pg.AuditMeta) (pg.EnrolmentToken, error)
	ListEnrolmentTokens(ctx context.Context, cursor string, limit int) ([]pg.EnrolmentToken, *string, error)
	RevokeEnrolmentToken(ctx context.Context, tokenID string, audit pg.AuditMeta) (pg.EnrolmentToken, error)
	RequestDeviceSecretRotation(ctx context.Context, deviceID string, audit pg.AuditMeta) (pg.Device, error)
}

type requestMeta struct {
	IP        string
	UserAgent string
}

type requestMetaKey struct{}

func requestMetaMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := r.Header.Get("X-Forwarded-For")
		if ip == "" {
			ip = r.RemoteAddr
		}
		meta := requestMeta{IP: ip, UserAgent: r.UserAgent()}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestMetaKey{}, meta)))
	})
}

func auditMetaFromContext(ctx context.Context) pg.AuditMeta {
	p, ok := auth.FromContext(ctx)
	if !ok {
		p = auth.FixtureAdmin()
	}
	meta, _ := ctx.Value(requestMetaKey{}).(requestMeta)
	return pg.AuditMeta{
		ActorType: p.ActorType,
		ActorID:   p.ActorID,
		IP:        meta.IP,
		UserAgent: meta.UserAgent,
	}
}

type server struct {
	mu       sync.Mutex
	settings api.DeploymentSettings
	user     api.UserContext
	store    AdminStore
	logger   *slog.Logger
	now      func() time.Time
}

var _ api.StrictServerInterface = (*server)(nil)

func strPtr(s string) *string { return &s }

func newServer(store AdminStore, logger *slog.Logger) *server {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	fixtureTime := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	admin := auth.FixtureAdmin()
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
			UserId:      admin.ActorID,
			Email:       openapi_types.Email(admin.Email),
			DisplayName: strPtr(admin.DisplayName),
			Role:        api.UserContextRole(admin.Role),
		},
		store:  store,
		logger: logger,
		now:    time.Now,
	}
}

func writeJSONProblem(w http.ResponseWriter, status int, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(api.Problem{
		Type:   "about:blank",
		Title:  title,
		Status: status,
		Detail: &detail,
	})
}

func newHandler(store AdminStore, logger *slog.Logger) http.Handler {
	srv := newServer(store, logger)
	strict := api.NewStrictHandlerWithOptions(srv, nil, api.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeJSONProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
		},
		ResponseErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			srv.logger.Error("api-server handler error", "trace_id", telemetry.TraceIDFromContext(r.Context()), "err", err)
			writeJSONProblem(w, http.StatusInternalServerError, "Internal Server Error", "internal server error")
		},
	})
	mux := http.NewServeMux()
	h := api.HandlerFromMux(strict, mux)
	return telemetry.TraceMiddleware(requestMetaMiddleware(auth.FixtureAdminMiddleware(h)))
}

func (s *server) GetHealth(_ context.Context, _ api.GetHealthRequestObject) (api.GetHealthResponseObject, error) {
	return api.GetHealth200JSONResponse{Status: api.HealthStatusOk, Version: version}, nil
}

func (s *server) GetAuthMe(ctx context.Context, _ api.GetAuthMeRequestObject) (api.GetAuthMeResponseObject, error) {
	if p, ok := auth.FromContext(ctx); ok {
		return api.GetAuthMe200JSONResponse{
			UserId:      p.ActorID,
			Email:       openapi_types.Email(p.Email),
			DisplayName: strPtr(p.DisplayName),
			Role:        api.UserContextRole(p.Role),
		}, nil
	}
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

func toAPIToken(t pg.EnrolmentToken) api.EnrolmentToken {
	return api.EnrolmentToken{
		Id:        t.ID,
		GroupId:   t.GroupID,
		Uses:      t.Uses,
		MaxUses:   t.MaxUses,
		ExpiresAt: t.ExpiresAt,
		RevokedAt: t.RevokedAt,
		CreatedAt: t.CreatedAt,
	}
}

func toAPIDeviceSummary(d pg.Device) api.DeviceSummary {
	return api.DeviceSummary{
		Id:                  d.ID,
		GroupId:             d.GroupID,
		Hostname:            d.Hostname,
		Os:                  d.OS,
		Arch:                d.Arch,
		Mode:                api.DeviceSummaryMode(d.Mode),
		Health:              api.DeviceSummaryHealth(d.Health),
		RotateSecretPending: d.RotateSecretPending,
		LastSeenAt:          d.LastSeenAt,
		RevokedAt:           d.RevokedAt,
	}
}

func createToken400(detail string) api.PostEnrolmentTokens400ApplicationProblemPlusJSONResponse {
	return api.PostEnrolmentTokens400ApplicationProblemPlusJSONResponse{
		BadRequestApplicationProblemPlusJSONResponse: api.BadRequestApplicationProblemPlusJSONResponse(
			api.Problem{Type: "about:blank", Title: "Invalid enrolment token request", Status: http.StatusBadRequest, Detail: &detail}),
	}
}

func (s *server) PostEnrolmentTokens(ctx context.Context, request api.PostEnrolmentTokensRequestObject) (api.PostEnrolmentTokensResponseObject, error) {
	if request.Body == nil {
		return createToken400("request body is required"), nil
	}
	body := *request.Body
	if body.MaxUses != nil && *body.MaxUses < 1 {
		return createToken400("max_uses must be at least 1 when set"), nil
	}
	if body.ExpiresAt != nil && !body.ExpiresAt.After(s.now()) {
		return createToken400("expires_at must be strictly in the future"), nil
	}
	if body.GroupId != nil && strings.TrimSpace(*body.GroupId) == "" {
		return createToken400("group_id must not be empty when set"), nil
	}

	tokenID, err := hmac.GenerateID("etok_", 8)
	if err != nil {
		return nil, err
	}
	plaintext, digest, err := hmac.GenerateEnrolmentToken()
	if err != nil {
		return nil, err
	}

	tok, err := s.store.CreateEnrolmentToken(ctx, pg.CreateEnrolmentTokenParams{
		ID:        tokenID,
		GroupID:   body.GroupId,
		Hash:      digest,
		MaxUses:   body.MaxUses,
		ExpiresAt: body.ExpiresAt,
	}, auditMetaFromContext(ctx))
	if err != nil {
		if errors.Is(err, pg.ErrInvalidGroup) {
			return createToken400("group_id does not reference an existing device group"), nil
		}
		return nil, err
	}

	s.logger.Info("enrolment token created",
		"trace_id", telemetry.TraceIDFromContext(ctx),
		"token_id", tok.ID,
	)

	return api.PostEnrolmentTokens201JSONResponse{
		Id:        tok.ID,
		Token:     plaintext,
		GroupId:   tok.GroupID,
		Uses:      tok.Uses,
		MaxUses:   tok.MaxUses,
		ExpiresAt: tok.ExpiresAt,
		RevokedAt: tok.RevokedAt,
		CreatedAt: tok.CreatedAt,
	}, nil
}

func listTokens400(detail string) api.GetEnrolmentTokens400ApplicationProblemPlusJSONResponse {
	return api.GetEnrolmentTokens400ApplicationProblemPlusJSONResponse{
		BadRequestApplicationProblemPlusJSONResponse: api.BadRequestApplicationProblemPlusJSONResponse(
			api.Problem{Type: "about:blank", Title: "Invalid list parameters", Status: http.StatusBadRequest, Detail: &detail}),
	}
}

func (s *server) GetEnrolmentTokens(ctx context.Context, request api.GetEnrolmentTokensRequestObject) (api.GetEnrolmentTokensResponseObject, error) {
	limit := 50
	if request.Params.Limit != nil {
		if *request.Params.Limit < 1 || *request.Params.Limit > 500 {
			return listTokens400("limit must be between 1 and 500"), nil
		}
		limit = *request.Params.Limit
	}
	cursor := ""
	if request.Params.Cursor != nil {
		cursor = *request.Params.Cursor
	}

	tokens, nextCursor, err := s.store.ListEnrolmentTokens(ctx, cursor, limit)
	if err != nil {
		if errors.Is(err, pg.ErrInvalidCursor) {
			return listTokens400("invalid pagination cursor"), nil
		}
		return nil, err
	}

	items := make([]api.EnrolmentToken, len(tokens))
	for i, t := range tokens {
		items[i] = toAPIToken(t)
	}
	return api.GetEnrolmentTokens200JSONResponse{
		Items:      items,
		NextCursor: nextCursor,
	}, nil
}

func (s *server) PostEnrolmentTokenRevoke(ctx context.Context, request api.PostEnrolmentTokenRevokeRequestObject) (api.PostEnrolmentTokenRevokeResponseObject, error) {
	tok, err := s.store.RevokeEnrolmentToken(ctx, request.TokenId, auditMetaFromContext(ctx))
	if err != nil {
		if errors.Is(err, pg.ErrNotFound) {
			detail := "enrolment token not found"
			return api.PostEnrolmentTokenRevoke404ApplicationProblemPlusJSONResponse{
				NotFoundApplicationProblemPlusJSONResponse: api.NotFoundApplicationProblemPlusJSONResponse(
					api.Problem{Type: "about:blank", Title: "Not Found", Status: http.StatusNotFound, Detail: &detail}),
			}, nil
		}
		return nil, err
	}
	s.logger.Info("enrolment token revoked",
		"trace_id", telemetry.TraceIDFromContext(ctx),
		"token_id", tok.ID,
	)
	return api.PostEnrolmentTokenRevoke200JSONResponse(toAPIToken(tok)), nil
}

func (s *server) PostDeviceRotateSecret(ctx context.Context, request api.PostDeviceRotateSecretRequestObject) (api.PostDeviceRotateSecretResponseObject, error) {
	dev, err := s.store.RequestDeviceSecretRotation(ctx, request.DeviceId, auditMetaFromContext(ctx))
	if err != nil {
		if errors.Is(err, pg.ErrNotFound) {
			detail := "device not found"
			return api.PostDeviceRotateSecret404ApplicationProblemPlusJSONResponse{
				NotFoundApplicationProblemPlusJSONResponse: api.NotFoundApplicationProblemPlusJSONResponse(
					api.Problem{Type: "about:blank", Title: "Not Found", Status: http.StatusNotFound, Detail: &detail}),
			}, nil
		}
		if errors.Is(err, pg.ErrDeviceRevoked) {
			detail := "cannot rotate secret for a revoked device"
			code := "device_revoked"
			return api.PostDeviceRotateSecret409ApplicationProblemPlusJSONResponse{
				ConflictApplicationProblemPlusJSONResponse: api.ConflictApplicationProblemPlusJSONResponse(
					api.Problem{Type: "about:blank", Title: "Conflict", Status: http.StatusConflict, Detail: &detail, Code: &code}),
			}, nil
		}
		return nil, err
	}
	s.logger.Info("device secret rotation requested",
		"trace_id", telemetry.TraceIDFromContext(ctx),
		"device_id", dev.ID,
	)
	return api.PostDeviceRotateSecret200JSONResponse(toAPIDeviceSummary(dev)), nil
}
