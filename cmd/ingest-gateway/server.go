package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/agentapi"
	"github.com/jayanthkumarak/nightjar/internal/hmac"
	"github.com/jayanthkumarak/nightjar/internal/kafka"
	"github.com/jayanthkumarak/nightjar/internal/pg"
	"github.com/jayanthkumarak/nightjar/internal/schema"
	"github.com/jayanthkumarak/nightjar/internal/telemetry"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// AgentStore defines the persistence operations required by cmd/ingest-gateway.
type AgentStore interface {
	hmac.DeviceKeyLookup
	EnrollDevice(ctx context.Context, params pg.EnrollDeviceParams, audit pg.AuditMeta) (pg.EnrollDeviceResult, error)
	GetDeviceConfig(ctx context.Context, deviceID string) (pg.DeviceConfigResult, error)
	RotateDeviceSecret(ctx context.Context, deviceID, newCiphertext string, audit pg.AuditMeta) error
	RecordHeartbeat(ctx context.Context, deviceID string, agentVersion, numbatVersion *string) (time.Time, error)
	ReplaceInventory(ctx context.Context, deviceID string, users []pg.DeviceUser) (time.Time, error)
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
	meta, _ := ctx.Value(requestMetaKey{}).(requestMeta)
	return pg.AuditMeta{
		ActorType: "system",
		IP:        meta.IP,
		UserAgent: meta.UserAgent,
	}
}

type server struct {
	store         AgentStore
	cipher        *hmac.SecretCipher
	ingestBaseURL string
	metrics       *telemetry.Metrics
	logger        *slog.Logger

	ingestAuth            IngestAuthStore
	ingestProducer        kafka.Producer
	ingestReplay          ReplayCache
	ingestValidator       *schema.Validator
	ingestLimiter         *RateLimiter
	ingestMaxCompressed   int64
	ingestMaxDecompressed int64
	ingestNow             func() time.Time
}

var _ agentapi.StrictServerInterface = (*server)(nil)

func writeProblem(w http.ResponseWriter, status int, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(agentapi.Problem{
		Type:   "about:blank",
		Title:  title,
		Status: status,
		Detail: &detail,
	})
}

func newHandler(store AgentStore, cipher *hmac.SecretCipher, ingestBaseURL string, metrics *telemetry.Metrics, logger *slog.Logger, opts ...IngestOption) http.Handler {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	srv := &server{
		store:                 store,
		cipher:                cipher,
		ingestBaseURL:         strings.TrimRight(ingestBaseURL, "/"),
		metrics:               metrics,
		logger:                logger,
		ingestValidator:       schema.NewValidator(),
		ingestLimiter:         NewRateLimiter(defaultRatePerSecond, defaultRateBurst, 0, 0),
		ingestMaxCompressed:   defaultMaxCompressedBytes,
		ingestMaxDecompressed: defaultMaxDecompressedBytes,
		ingestNow:             time.Now,
	}
	if auth, ok := store.(IngestAuthStore); ok {
		srv.ingestAuth = auth
	}
	for _, opt := range opts {
		if opt != nil {
			opt(srv)
		}
	}
	strict := agentapi.NewStrictHandlerWithOptions(srv, nil, agentapi.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
		},
		ResponseErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			devID, _ := hmac.DeviceIDFromContext(r.Context())
			srv.logger.Error("ingest-gateway handler error",
				"trace_id", telemetry.TraceIDFromContext(r.Context()),
				"device_id", devID,
				"err", err,
			)
			writeProblem(w, http.StatusInternalServerError, "Internal Server Error", "internal server error")
		},
	})

	apiHandler := agentapi.HandlerFromMux(strict, http.NewServeMux())
	hmacMW := hmac.Middleware(hmac.MiddlewareConfig{
		Lookup:  store,
		Cipher:  cipher,
		Metrics: metrics,
		Logger:  logger,
	})

	outer := http.NewServeMux()
	outer.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	outer.Handle("GET /metrics", promhttp.Handler())
	outer.Handle("/v1/agent/enroll", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, hmac.DefaultMaxBodyBytes)
		apiHandler.ServeHTTP(w, r)
	}))
	outer.Handle("/v1/agent/", hmacMW(apiHandler))
	outer.HandleFunc("POST /v1/ingest/numbat/{device_id}/{user_ref}", srv.handleIngest)

	return telemetry.TraceMiddleware(requestMetaMiddleware(outer))
}

func (s *server) ingestURL(deviceID string) string {
	return s.ingestBaseURL + "/v1/ingest/numbat/" + deviceID + "/{user_ref}"
}

func toAPIAgentConfig(cfg pg.AgentConfig) agentapi.AgentConfig {
	agents := cfg.Agents
	if agents == nil {
		agents = []string{}
	}
	return agentapi.AgentConfig{
		Agents:        agents,
		EmitMode:      cfg.EmitMode,
		ContentMode:   cfg.ContentMode,
		NumbatVersion: cfg.NumbatVersion,
		RulesBundle:   cfg.RulesBundle,
		Enforcement:   cfg.Enforcement,
	}
}

func enroll400(detail string) agentapi.PostAgentEnroll400ApplicationProblemPlusJSONResponse {
	return agentapi.PostAgentEnroll400ApplicationProblemPlusJSONResponse{
		BadRequestApplicationProblemPlusJSONResponse: agentapi.BadRequestApplicationProblemPlusJSONResponse(
			agentapi.Problem{Type: "about:blank", Title: "Invalid enrolment request", Status: http.StatusBadRequest, Detail: &detail}),
	}
}

func enroll401() agentapi.PostAgentEnroll401ApplicationProblemPlusJSONResponse {
	detail := "invalid enrolment token"
	return agentapi.PostAgentEnroll401ApplicationProblemPlusJSONResponse{
		UnauthorizedApplicationProblemPlusJSONResponse: agentapi.UnauthorizedApplicationProblemPlusJSONResponse(
			agentapi.Problem{Type: "about:blank", Title: "Unauthorized", Status: http.StatusUnauthorized, Detail: &detail}),
	}
}

func enroll409(code, detail string) agentapi.PostAgentEnroll409ApplicationProblemPlusJSONResponse {
	return agentapi.PostAgentEnroll409ApplicationProblemPlusJSONResponse{
		ConflictApplicationProblemPlusJSONResponse: agentapi.ConflictApplicationProblemPlusJSONResponse(
			agentapi.Problem{Type: "about:blank", Title: "Conflict", Status: http.StatusConflict, Detail: &detail, Code: &code}),
	}
}

func (s *server) PostAgentEnroll(ctx context.Context, request agentapi.PostAgentEnrollRequestObject) (agentapi.PostAgentEnrollResponseObject, error) {
	traceID := telemetry.TraceIDFromContext(ctx)
	if request.Body == nil {
		s.metrics.IncEnrolment("validation_error")
		return enroll400("request body is required"), nil
	}
	b := *request.Body
	if strings.TrimSpace(b.Token) == "" ||
		strings.TrimSpace(b.Hostname) == "" ||
		strings.TrimSpace(b.Os) == "" ||
		strings.TrimSpace(b.Arch) == "" ||
		strings.TrimSpace(b.MachineRef) == "" ||
		strings.TrimSpace(b.AgentVersion) == "" {
		s.metrics.IncEnrolment("validation_error")
		return enroll400("token, hostname, os, arch, machine_ref, and agent_version are required non-empty strings"), nil
	}

	force := false
	if b.ForceReenroll != nil {
		force = *b.ForceReenroll
	}

	res, err := s.store.EnrollDevice(ctx, pg.EnrollDeviceParams{
		TokenHash:     hmac.HashToken(b.Token),
		Hostname:      b.Hostname,
		OS:            b.Os,
		Arch:          b.Arch,
		MachineRef:    b.MachineRef,
		AgentVersion:  b.AgentVersion,
		ForceReenroll: force,
		NewDeviceCredentials: func() (string, string, string, error) {
			devID, idErr := hmac.GenerateDeviceID()
			if idErr != nil {
				return "", "", "", idErr
			}
			secret, secErr := hmac.GenerateDeviceSecret()
			if secErr != nil {
				return "", "", "", secErr
			}
			ct, encErr := s.cipher.Encrypt(devID, secret)
			if encErr != nil {
				return "", "", "", encErr
			}
			return devID, secret, ct, nil
		},
	}, auditMetaFromContext(ctx))
	if err != nil {
		switch {
		case errors.Is(err, pg.ErrTokenInvalid):
			s.metrics.IncEnrolment("token_invalid")
			s.logger.Warn("agent enrolment failed: invalid token", "trace_id", traceID)
			return enroll401(), nil
		case errors.Is(err, pg.ErrTokenExhausted):
			s.metrics.IncEnrolment("token_exhausted")
			s.logger.Warn("agent enrolment failed: token exhausted", "trace_id", traceID)
			return enroll409("token_exhausted", "enrolment token has reached its maximum uses"), nil
		case errors.Is(err, pg.ErrAlreadyEnrolled):
			s.metrics.IncEnrolment("already_enrolled")
			s.logger.Warn("agent enrolment failed: machine_ref already enrolled", "trace_id", traceID)
			return enroll409("already_enrolled", "an active device with this machine_ref is already enrolled"), nil
		default:
			s.metrics.IncEnrolment("error")
			return nil, err
		}
	}

	_, agentCfg, err := pg.ResolvePolicyConfig(res.Policy)
	if err != nil {
		s.metrics.IncEnrolment("error")
		return nil, err
	}

	s.metrics.IncEnrolment("success")
	s.logger.Info("agent enrolled", "trace_id", traceID, "device_id", res.Device.ID)

	return agentapi.PostAgentEnroll201JSONResponse{
		DeviceId:     res.Device.ID,
		DeviceSecret: res.PlaintextSecret,
		IngestUrl:    s.ingestURL(res.Device.ID),
		Config:       toAPIAgentConfig(agentCfg),
	}, nil
}

func (s *server) GetAgentConfig(ctx context.Context, _ agentapi.GetAgentConfigRequestObject) (agentapi.GetAgentConfigResponseObject, error) {
	deviceID, _ := hmac.DeviceIDFromContext(ctx)
	res, err := s.store.GetDeviceConfig(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	policyVersion, agentCfg, err := pg.ResolvePolicyConfig(res.Policy)
	if err != nil {
		return nil, err
	}
	return agentapi.GetAgentConfig200JSONResponse{
		DeviceId:      res.Device.ID,
		IngestUrl:     s.ingestURL(res.Device.ID),
		RotateSecret:  res.Device.RotateSecretPending,
		PolicyVersion: policyVersion,
		Config:        toAPIAgentConfig(agentCfg),
	}, nil
}

func (s *server) PostAgentRotate(ctx context.Context, _ agentapi.PostAgentRotateRequestObject) (agentapi.PostAgentRotateResponseObject, error) {
	traceID := telemetry.TraceIDFromContext(ctx)
	deviceID, _ := hmac.DeviceIDFromContext(ctx)

	newSecret, err := hmac.GenerateDeviceSecret()
	if err != nil {
		s.metrics.IncSecretRotation("error")
		return nil, err
	}
	newCiphertext, err := s.cipher.Encrypt(deviceID, newSecret)
	if err != nil {
		s.metrics.IncSecretRotation("error")
		return nil, err
	}

	if err := s.store.RotateDeviceSecret(ctx, deviceID, newCiphertext, auditMetaFromContext(ctx)); err != nil {
		if errors.Is(err, pg.ErrRotateNotPending) {
			s.metrics.IncSecretRotation("not_pending")
			detail := "no secret rotation is pending for this device"
			code := "rotate_not_pending"
			return agentapi.PostAgentRotate409ApplicationProblemPlusJSONResponse{
				ConflictApplicationProblemPlusJSONResponse: agentapi.ConflictApplicationProblemPlusJSONResponse(
					agentapi.Problem{Type: "about:blank", Title: "Conflict", Status: http.StatusConflict, Detail: &detail, Code: &code}),
			}, nil
		}
		s.metrics.IncSecretRotation("error")
		return nil, err
	}

	s.metrics.IncSecretRotation("success")
	s.logger.Info("agent secret rotated", "trace_id", traceID, "device_id", deviceID)

	return agentapi.PostAgentRotate200JSONResponse{
		DeviceId:     deviceID,
		DeviceSecret: newSecret,
		IngestUrl:    s.ingestURL(deviceID),
	}, nil
}

func (s *server) PostAgentHeartbeat(ctx context.Context, request agentapi.PostAgentHeartbeatRequestObject) (agentapi.PostAgentHeartbeatResponseObject, error) {
	deviceID, _ := hmac.DeviceIDFromContext(ctx)
	var agentVer, numbatVer *string
	if request.Body != nil {
		agentVer = request.Body.AgentVersion
		numbatVer = request.Body.NumbatVersion
	}
	serverTime, err := s.store.RecordHeartbeat(ctx, deviceID, agentVer, numbatVer)
	if err != nil {
		return nil, err
	}
	return agentapi.PostAgentHeartbeat200JSONResponse{
		DeviceId:   deviceID,
		ServerTime: serverTime,
	}, nil
}

func (s *server) PostAgentInventory(ctx context.Context, request agentapi.PostAgentInventoryRequestObject) (agentapi.PostAgentInventoryResponseObject, error) {
	deviceID, _ := hmac.DeviceIDFromContext(ctx)
	if request.Body == nil {
		detail := "request body is required"
		return agentapi.PostAgentInventory400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: agentapi.BadRequestApplicationProblemPlusJSONResponse(
				agentapi.Problem{Type: "about:blank", Title: "Invalid inventory request", Status: http.StatusBadRequest, Detail: &detail}),
		}, nil
	}
	users := make([]pg.DeviceUser, len(request.Body.Users))
	for i, u := range request.Body.Users {
		if strings.TrimSpace(u.UserRef) == "" {
			detail := "every inventory user must have a non-empty user_ref"
			return agentapi.PostAgentInventory400ApplicationProblemPlusJSONResponse{
				BadRequestApplicationProblemPlusJSONResponse: agentapi.BadRequestApplicationProblemPlusJSONResponse(
					agentapi.Problem{Type: "about:blank", Title: "Invalid inventory request", Status: http.StatusBadRequest, Detail: &detail}),
			}, nil
		}
		users[i] = pg.DeviceUser{
			UserRef:     u.UserRef,
			DisplayName: u.DisplayName,
			Agents:      u.Agents,
		}
	}
	receivedAt, err := s.store.ReplaceInventory(ctx, deviceID, users)
	if err != nil {
		return nil, err
	}
	return agentapi.PostAgentInventory200JSONResponse{
		DeviceId:   deviceID,
		Users:      len(users),
		ReceivedAt: receivedAt,
	}, nil
}
