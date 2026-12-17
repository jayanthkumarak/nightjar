package scaffold_test

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// T0.2 Accept: CI pipeline (GitHub Actions) with lint (golangci-lint,
// eslint), unit tests, build images, Trivy scan, SBOM (Syft), push to
// registry on main. Accept: a PR with a failing test or a critical CVE
// is blocked. Actions are pinned to full-length commit SHAs per
// GitHub's secure-use guidance (see research in the T0.2 PR body).

func TestWorkflowPinsActionsBySHA(t *testing.T) {
	root := repoRoot(t)
	wf := readFile(t, root, ".github/workflows/ci.yml")

	usesRe := regexp.MustCompile(`(?m)^\s*-?\s*uses:\s*(\S+)`)
	shaRe := regexp.MustCompile(`@[0-9a-f]{40}$`)
	matches := usesRe.FindAllStringSubmatch(wf, -1)
	if len(matches) < 8 {
		t.Fatalf("expected at least 8 action uses, found %d", len(matches))
	}
	for _, m := range matches {
		if !shaRe.MatchString(m[1]) {
			t.Errorf("action %q is not pinned to a full-length commit SHA", m[1])
		}
	}
}

func TestWorkflowJobsAndGates(t *testing.T) {
	root := repoRoot(t)
	wf := readFile(t, root, ".github/workflows/ci.yml")

	mustContain := []string{
		// triggers
		"pull_request:",
		"branches: [main]",
		// golangci-lint job
		"golangci-lint-action@",
		// Go unit tests job (via the Makefile gate)
		"make test",
		// eslint job: frozen workspace install, console lint script
		"pnpm install --frozen-lockfile",
		"pnpm --filter @nightjar/console run lint",
		// govulncheck job (spec Conventions: govulncheck in CI)
		"govulncheck-action@",
		// image build, Trivy gate on CRITICAL, Syft SBOM
		"docker/build-push-action@",
		"aquasecurity/trivy-action@",
		"severity: 'CRITICAL'",
		"exit-code: '1'",
		"anchore/sbom-action@",
		"spdx-json",
		// GHCR push, only on main, least-privilege permissions
		"ghcr.io",
		"packages: write",
		"refs/heads/main",
		// stable job names (future required status checks depend on these)
		"lint-go:",
		"lint-console:",
		"test:",
		"govulncheck:",
		"images:",
	}
	for _, s := range mustContain {
		if !strings.Contains(wf, s) {
			t.Errorf("ci.yml missing %q", s)
		}
	}
}

func TestDockerfileParameterised(t *testing.T) {
	root := repoRoot(t)
	df := readFile(t, root, "Dockerfile")

	mustContain := []string{
		"ARG SERVICE",
		"CGO_ENABLED=0",
		"gcr.io/distroless/static-debian13:nonroot",
		"USER nonroot:nonroot",
		"ENTRYPOINT",
	}
	for _, s := range mustContain {
		if !strings.Contains(df, s) {
			t.Errorf("Dockerfile missing %q", s)
		}
	}
	if !strings.HasPrefix(df, "#") {
		// first line should be a comment explaining the SERVICE arg contract
		t.Error("Dockerfile should start with a comment explaining the SERVICE build-arg")
	}
}

func TestDependabotConfig(t *testing.T) {
	root := repoRoot(t)
	dep := readFile(t, root, ".github/dependabot.yml")
	for _, eco := range []string{
		"package-ecosystem: \"github-actions\"",
		"package-ecosystem: \"gomod\"",
		"package-ecosystem: \"npm\"",
		"package-ecosystem: \"docker\"",
	} {
		if !strings.Contains(dep, eco) {
			t.Errorf("dependabot.yml missing %q", eco)
		}
	}
}

func TestConsoleEslintSetup(t *testing.T) {
	root := repoRoot(t)

	pkg := readFile(t, root, "console/package.json")
	for _, pin := range []string{
		`"eslint": "10.17.0"`,
		`"@eslint/js": "10.0.1"`,
		`"typescript-eslint": "8.76.0"`,
		`"typescript": "6.0.3"`,
		`"lint": "eslint . --max-warnings=0"`,
	} {
		if !strings.Contains(pkg, pin) {
			t.Errorf("console/package.json missing exact pin %q", pin)
		}
	}

	cfg := readFile(t, root, "console/eslint.config.js")
	for _, s := range []string{"@eslint/js", "typescript-eslint", "defineConfig"} {
		if !strings.Contains(cfg, s) {
			t.Errorf("eslint.config.js missing %q", s)
		}
	}

	main := readFile(t, root, "console/src/main.ts")
	if !strings.Contains(main, "placeholderStatus: string") {
		t.Error("console/src/main.ts should carry the typed placeholder export")
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatal(err)
	}
}
