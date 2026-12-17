.PHONY: build test lint up down e2e help

help:
	@echo "build  - compile all Go packages"
	@echo "test   - run all Go tests"
	@echo "lint   - go vet (golangci-lint arrives with CI in T0.2)"
	@echo "up     - not yet implemented (see T0.3)"
	@echo "down   - not yet implemented (see T0.3)"
	@echo "e2e    - not yet implemented (see T0.3 and T0.5)"

build:
	go build ./...

test:
	go test ./...

lint:
	@if command -v golangci-lint >/dev/null 2>&1; then golangci-lint run ./...; else echo "golangci-lint not found; falling back to go vet (CI runs golangci-lint, see docs/adr/0005-ci-pinning-and-scope.md)"; go vet ./...; fi

up:
	@echo "make up is not yet implemented: the local stack arrives in T0.3 (deploy/compose) and the mock Decider in T0.5. See docs/adr/0002-stubbed-up-down-e2e.md"
	@exit 1

down:
	@echo "make down is not yet implemented: it will remove the T0.3 local stack volumes. See docs/adr/0002-stubbed-up-down-e2e.md"
	@exit 1

e2e:
	@echo "make e2e is not yet implemented: it needs the T0.3 local stack, the T0.5 mock Decider, and the Phase 1/2 pipeline. See docs/adr/0002-stubbed-up-down-e2e.md"
	@exit 1
