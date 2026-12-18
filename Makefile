.PHONY: build test test-integration lint secret-scan generate generate-go generate-ts up down e2e help

help:
	@echo "build            - compile all Go packages"
	@echo "test             - run all Go unit and contract tests"
	@echo "test-integration - run Go integration tests (requires Docker)"
	@echo "lint             - golangci-lint if present, else go vet (CI runs golangci-lint)"
	@echo "secret-scan      - scan git history for secrets (pinned gitleaks, see versions.yaml)"
	@echo "generate         - regenerate Go + TypeScript API bindings from OpenAPI specs"
	@echo "up               - start local dev stack (deploy/compose, T0.3)"
	@echo "down             - stop local dev stack and remove its volumes"
	@echo "e2e              - not yet implemented (needs the Phase 1/2 pipeline)"

build:
	go build ./...

test:
	go test ./...

test-integration:
	go test -tags=integration -v ./internal/pg/... ./internal/ch/... ./cmd/ingest-gateway/... ./cmd/raw-archiver/...

lint:
	@if command -v golangci-lint >/dev/null 2>&1; then golangci-lint run ./...; else echo "golangci-lint not found; falling back to go vet (CI runs golangci-lint, see docs/adr/0005-ci-pinning-and-scope.md)"; go vet ./...; fi

secret-scan: ## Scan git history for secrets with the pinned gitleaks release (see versions.yaml)
	@set -eu; \
	version=$$(sed -n 's/^  gitleaks: *//p' versions.yaml); \
	sha=$$(sed -n 's/^  gitleaks_linux_x64_sha256: *//p' versions.yaml); \
	num=$$(printf '%s' "$$version" | sed 's/^v//'); \
	os=$$(uname -s); arch=$$(uname -m); \
	if [ "$$os" = Linux ] && [ "$$arch" = x86_64 ]; then plat=linux_x64; want="$$sha"; \
	elif [ "$$os" = Darwin ] && [ "$$arch" = arm64 ]; then plat=darwin_arm64; want=""; \
	elif [ "$$os" = Darwin ] && [ "$$arch" = x86_64 ]; then plat=darwin_x64; want=""; \
	elif [ "$$os" = Linux ] && [ "$$arch" = aarch64 ]; then plat=linux_arm64; want=""; \
	else echo "secret-scan: unsupported platform $$os/$$arch" >&2; exit 1; fi; \
	if command -v sha256sum >/dev/null 2>&1; then sum256="sha256sum"; else sum256="shasum -a 256"; fi; \
	tarball="gitleaks_$${num}_$${plat}.tar.gz"; \
	tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	curl -sSL -o "$$tmp/$$tarball" "https://github.com/gitleaks/gitleaks/releases/download/$$version/$$tarball"; \
	if [ -n "$$want" ]; then printf '%s  %s\n' "$$want" "$$tmp/$$tarball" | $$sum256 -c -; \
	else curl -sSL -o "$$tmp/checksums.txt" "https://github.com/gitleaks/gitleaks/releases/download/$$version/gitleaks_$${num}_checksums.txt"; \
	(cd "$$tmp" && grep -F " $$tarball" checksums.txt | $$sum256 -c -); fi; \
	tar -xzf "$$tmp/$$tarball" -C "$$tmp" gitleaks; \
	"$$tmp/gitleaks" git --config .gitleaks.toml --redact -v

generate-go: ## Regenerate Go API bindings from api/openapi.yaml and api/agent-openapi.yaml (pinned oapi-codegen, ADR 0010)
	mkdir -p internal/api internal/agentapi
	cd api && go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.9.0 -config oapi-codegen.yaml openapi.yaml
	cd api && go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.9.0 -config oapi-codegen-agent.yaml agent-openapi.yaml

generate-ts: ## Regenerate console TypeScript types from api/openapi.yaml
	pnpm --filter @nightjar/console exec openapi-typescript ../api/openapi.yaml -o src/api/schema.d.ts

generate: generate-go generate-ts ## Regenerate all API bindings

up:
	docker compose -f deploy/compose/docker-compose.yml up -d --wait --wait-timeout 90

down:
	docker compose -f deploy/compose/docker-compose.yml down -v

e2e:
	@echo "make e2e is not yet implemented: the T0.3 local stack is wired (make up), but e2e still needs the T0.5 mock Decider and the Phase 1/2 pipeline. See docs/adr/0002-stubbed-up-down-e2e.md"
	@exit 1
