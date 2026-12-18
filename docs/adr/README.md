# Architecture Decision Records

Index of all ADRs. Newest decision on tenancy (ADR 0013) and device
secrets (ADR 0014) apply. ADR 0012 is fully superseded. ADR 0007 is
partly superseded.

| ADR | Status | Decision |
| --- | --- | --- |
| [0001](0001-local-repo-before-remote.md) | accepted | Start git locally with no remote until a human supplies the GitHub URL. |
| [0002](0002-stubbed-up-down-e2e.md) | accepted | Ship `up`, `down`, and `e2e` as failing stubs in T0.1 and wire them in T0.3/T0.5. |
| [0003](0003-provisional-module-and-lint.md) | accepted | Use the bare module name `nightjar` and `go vet` as lint until CI lands. |
| [0004](0004-dockerfile-builder-toolchain.md) | accepted | Build images from `golang:1.27.5-bookworm` onto distroless `static-debian13`. |
| [0005](0005-ci-pinning-and-scope.md) | accepted | Pin every CI action to a full commit SHA and define the T0.2 job scope. |
| [0006](0006-local-stack-object-storage.md) | accepted | Use Silo (MinIO-compatible) for local object storage with exact image pins. |
| [0007](0007-database-migrations-and-rls.md) | partly superseded by ADR 0013 | Use goose SQL migrations with least-privilege roles; the RLS half is removed with tenancy. |
| [0008](0008-mock-decider-and-gleaner-e2e.md) | accepted | Serve a mock Decider over TLS from YAML regex rules and prove the Gleaner screen task against it. |
| [0009](0009-fixture-corpus-synthetic.md) | accepted | Generate a fully synthetic labelled fixture corpus and vendor the Numbat schemas. |
| [0010](0010-go-floor-oapi-codegen.md) | accepted | Raise the Go floor to 1.26 to run oapi-codegen v2.9 for OpenAPI bindings. |
| [0011](0011-branch-protection-waived-plan-gated.md) | accepted waiver | Waive `main` branch protection because private-repo rulesets need GitHub Pro; keep checks green by discipline. |
| [0012](0012-single-tenant-customer-managed.md) | superseded by ADR 0013 | Deploy single-tenant customer-managed (kept schema inert); replaced by full removal. |
| [0013](0013-remove-tenancy-completely.md) | accepted | Remove tenancy completely from spec, schema, and API. |
| [0014](0014-device-secret-aes-gcm-encryption.md) | accepted | Encrypt device secrets at rest with AES-256-GCM so the gateway can verify HMAC-SHA256 requests. |
