# Nightjar Fleet Phase 1 — Architecture Plan & Contract Board

## 1. Design Decisions (50-Device Company, Single Central Console)

- **Product identity:** Keep **Nightjar** (`github.com/jayanthkumarak/nightjar`).
- **Sizing:** Single Go control-plane binary (`cmd/nightjar-fleet`) + embedded SQLite WAL (`modernc.org/sqlite`), built cleanly for ~50–500 endpoints without Kafka, Postgres clusters, or Kubernetes overhead.
- **Outbound-only endpoints & zero laptop API keys:** Managed laptops talk outbound over TLS 1.2+ to the central Fleet server. Guardian Decider and L2/L3 triage calls route through server-side broker endpoints (`/api/v1/fleet/broker/decide`, `/api/v1/fleet/broker/triage`) with per-device and fleet-wide budget caps so endpoints hold zero vendor API keys.
- **Pluggable 3-layer defense stack (avoiding single-engine lock-in):**
  1. **Semantic agent sensors (`internal/sensor`):** Keep Numbat working on day one (preserving the 30/30 TP, 0/100 FP purple-team parity gate), while adding a pluggable `sensor.Adapter` contract with initial adapters for **Cisco DefenseClaw** and **North Pole Security Santa** plus host posture discovery for `numbat`, `defenseclaw`, `maki`, `santa`, `osquery`, `srt`, and `pipelock`.
  2. **OS containment:** Policy bundles carry declarative containment recommendations/profiles (`srt` / `pipelock` / agent managed settings) alongside sensor rules.
  3. **EDR-grade tamper posture without a custom kernel driver:**
     - **Signed Ed25519 policy bundles** with monotonic version anti-rollback (`version > currentVersion`).
     - **Immutable approved SHA-256 tamper baselines** (`internal/fleet/tamper_baseline.go`) that never silently self-update on unauthorized drift, unlockable only by an Ed25519-signed, time-bounded, device-scoped **Maintenance Token**.
     - **macOS kernel enforcement via Santa FAA** (signed/notarized ESF system extension from North Pole Security) + **Fleet/MDM** for daemon/managed-setting deployment.
- **Code signing & AV hygiene track (packaging phase):** Local dev/canary testing runs unsigned/ad-hoc; fleet rollout adds Apple Developer Program ($99/yr, Developer ID + notarization) for macOS and either internal enterprise CA via MDM/GPO (free) or Azure Artifact Signing ($9.99/mo) for Windows.

## 2. Pinned Contract Board (Phase 1 Packages & Invariants)

### Package `internal/fleet` (Core Types & Crypto — owned by Frontier Lead)
- `types.go`: `Device`, `EnrollmentToken`, `PolicyBundle`, `SignedPolicyBundle`, `SensorPolicy`, `SensorStatus`, `HeartbeatRequest`, `HeartbeatResponse`, `EnrollRequest`, `EnrollResponse`, `AlertIngestRequest`, `TamperIngestRequest`, `BrokerDecideRequest`, `BrokerTriageRequest`, `MaintenanceToken`, `AuditEntry`, `FleetOverview`, `BrokerBudget`.
- `crypto.go`:
  - `GenerateEd25519Keypair() (ed25519.PublicKey, ed25519.PrivateKey, error)`
  - `SignPolicyBundle(bundle PolicyBundle, priv ed25519.PrivateKey) (SignedPolicyBundle, error)`
  - `VerifyPolicyBundle(signed SignedPolicyBundle, pub ed25519.PublicKey, minVersion int64) (PolicyBundle, error)`
  - `GenerateOpaqueToken(prefix string) (plain string, hash string, err error)`
  - `HashToken(plain string) string`
  - `VerifyTokenHash(plain, expectedHash string) bool`
  - `MintMaintenanceToken(deviceID, issuedBy, reason string, ttl time.Duration, priv ed25519.PrivateKey, now time.Time) (MaintenanceToken, error)`
  - `VerifyMaintenanceToken(tok MaintenanceToken, expectedDeviceID string, pub ed25519.PublicKey, now time.Time) error`

### Disjoint Worker Ownership
1. **Worker 1 (`fleet_store_worker`)**: `internal/fleet/store.go`, `internal/fleet/store_test.go`
   - `type FleetStore struct` backed by `modernc.org/sqlite` (WAL, `busy_timeout=5000`, `0700`/`0600` perms, bound `?` params only).
2. **Worker 2 (`fleet_server_worker`)**: `internal/fleet/server.go`, `internal/fleet/server_test.go`, `internal/fleet/ui.go`, `internal/fleet/static/console.html`
   - `type Server struct` + `ServerConfig` serving device API, broker API, admin API, and embedded 4-workspace Console UI.
3. **Worker 3 (`fleet_endpoint_worker`)**: `internal/fleet/client.go`, `internal/fleet/client_test.go`, `internal/fleet/tamper_baseline.go`, `internal/fleet/tamper_baseline_test.go`
   - `FleetClient`, `BrokerDeciderClient` (`decider.Client`), `BrokerTriageRunner` (`triage.Runner`), `FleetAlertSink` (`sink.AlertSink`), `ApprovedTamperBaseline`.
4. **Worker 4 (`sensor_adapter_worker`)**: `internal/sensor/sensor.go`, `internal/sensor/defenseclaw.go`, `internal/sensor/santa.go`, `internal/sensor/sensor_test.go`
   - Pluggable `Adapter` interface, `DefenseClawAdapter`, `SantaAdapter`, `DetectSensors()`.

### Hard Security & SAST Invariants (All Workers Must Satisfy)
- Zero `InsecureSkipVerify: true`; TLS >= 1.2 for all non-loopback HTTP clients.
- Every `&http.Server{...}` sets `ReadHeaderTimeout`.
- Every `&http.Client{...}` sets explicit `Timeout`; never use `http.DefaultClient`.
- Every SQL statement uses bound `?` parameters, never `fmt.Sprintf`.
- Never invoke `sh -c` / `bash -c` with dynamic strings.
- Never write `0o666` / `0o777` file permissions (strict `0o600` files / `0o700` dirs).
- Zero `eval`, `document.write`, `new Function`, `javascript:` URIs, `template.HTML`, or unsafe `innerHTML` with untrusted data in HTML/JS.
- Every worker is strictly edit-only (do not run git commands or edit files outside assigned paths).
