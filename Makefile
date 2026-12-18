.PHONY: build test test-integration lint generate generate-go generate-ts up down e2e help

help:
	@echo "build            - compile all Go packages"
	@echo "test             - run all Go unit and contract tests"
	@echo "test-integration - run Go integration tests (requires Docker)"
	@echo "lint             - golangci-lint if present, else go vet (CI runs golangci-lint)"
	@echo "generate         - regenerate Go + TypeScript API bindings from OpenAPI specs"
	@echo "up               - start local dev stack (deploy/compose, T0.3)"
	@echo "down             - stop local dev stack and remove its volumes"
	@echo "e2e              - not yet implemented (needs the Phase 1/2 pipeline)"

build:
	go build ./...

test:
	go test ./...

test-integration:
	go test -tags=integration -v ./internal/pg/...

lint:
	@if command -v golangci-lint >/dev/null 2>&1; then golangci-lint run ./...; else echo "golangci-lint not found; falling back to go vet (CI runs golangci-lint, see docs/adr/0005-ci-pinning-and-scope.md)"; go vet ./...; fi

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
