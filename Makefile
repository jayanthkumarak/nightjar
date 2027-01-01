.PHONY: build build-fleet demo up cockpit doctor update update-check test purple lint sast security verify secret-scan clean help

help:
	@echo "build        - compile bin/nightjar, bin/nightjar-fleet, and all packages"
	@echo "build-fleet  - compile bin/nightjar-fleet central Fleet control plane"
	@echo "demo         - launch the full isolated end-to-end Nightjar demo + live Cockpit (127.0.0.1:7744)"
	@echo "up           - start live local Nightjar protection (Numbat watcher + tamper guard + Cockpit)"
	@echo "cockpit      - serve the loopback Cockpit UI over ~/.nightjar/nightjar.db"
	@echo "doctor       - check Numbat, Guardian API key, Muse, Gleaner, Tern, and 12-agent coverage"
	@echo "update-check - check upstream Numbat and Gleaner versions without installing"
	@echo "update       - download and install SHA-256-verified Numbat and Gleaner updates"
	@echo "test         - run all unit, contract, cockpit, demo, and purple-team tests with -race"
	@echo "purple       - run the 5-suite local purple-team pentest harness"
	@echo "lint         - run golangci-lint if installed, else go vet"
	@echo "sast         - run OpenGrep SAST security rules (.opengrep/nightjar.yaml)"
	@echo "security     - lint + SAST + govulncheck (if installed); secret-scan and CI CodeQL run separately"
	@echo "verify       - build + test + lint + SAST"
	@echo "secret-scan  - scan git history for secrets with pinned gitleaks"
	@echo "clean        - remove compiled binaries"

build:
	mkdir -p bin
	go build -o bin/nightjar ./cmd/nightjar
	go build -o bin/nightjar-fleet ./cmd/nightjar-fleet
	go build ./...

build-fleet:
	mkdir -p bin
	go build -o bin/nightjar-fleet ./cmd/nightjar-fleet

demo: build
	./bin/nightjar demo --repo .

up: build
	./bin/nightjar up --repo .

cockpit: build
	./bin/nightjar cockpit --repo .

doctor: build
	./bin/nightjar doctor --repo .

update-check: build
	./bin/nightjar update --check

update: build
	./bin/nightjar update --refresh-hooks

test:
	go test -race -count=1 ./...

purple: build
	./bin/nightjar purple --repo .

lint:
	@if command -v golangci-lint >/dev/null 2>&1; then golangci-lint run ./...; else go vet ./...; fi

sast:
	@bin=$$(command -v opengrep 2>/dev/null || ([ -x "$$HOME/.local/bin/opengrep" ] && echo "$$HOME/.local/bin/opengrep") || true); \
	if [ -z "$$bin" ]; then echo "opengrep not found; install v2.2.0 to ~/.local/bin/opengrep" >&2; exit 1; fi; \
	"$$bin" scan --config .opengrep/nightjar.yaml --error cmd internal policy scripts site

security: lint sast
	@if command -v govulncheck >/dev/null 2>&1; then govulncheck ./...; else echo "govulncheck not installed; skipping (CI runs govulncheck — see .github/workflows/ci.yml)"; fi
	@echo "security: lint + sast + govulncheck done; run 'make secret-scan' for secrets and see .github/workflows/codeql.yml for CI CodeQL"

verify: build test lint sast

clean:
	rm -rf bin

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
