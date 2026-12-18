package scaffold_test

import (
	"strings"
	"testing"
)

// T0.5 Accept: mock Decider implements POST /v1/decisions; Gleaner
// runs the screen-shaped task against it end to end and prints valid
// cases. The e2e proof (tools/mock-decider/e2e.sh) is wired into CI
// with a pinned Gleaner build; see ADR 0008.

const gleanerCommit = "d8acdce8ea480ce3066ddd59e9630e3c44960227"

func TestMockDeciderE2EWiring(t *testing.T) {
	root := repoRoot(t)

	main := readFile(t, root, "tools/mock-decider/main.go")
	if !strings.Contains(main, "/v1/decisions") {
		t.Error("mock-decider/main.go does not implement /v1/decisions")
	}

	e2e := readFile(t, root, "tools/mock-decider/e2e.sh")
	for _, want := range []string{"certgen", "SSL_CERT_FILE", "GLEANER_BIN"} {
		if !strings.Contains(e2e, want) {
			t.Errorf("e2e.sh missing %q", want)
		}
	}

	versions := readFile(t, root, "versions.yaml")
	if !strings.Contains(versions, "gleaner_commit: "+gleanerCommit) {
		t.Error("versions.yaml must pin the gleaner commit " + gleanerCommit)
	}

	wf := readFile(t, root, ".github/workflows/ci.yml")
	for _, want := range []string{
		"mock-decider-e2e:",
		"cargo install --locked --git https://github.com/perplexityai/gleaner --rev " + gleanerCommit,
		"tools/mock-decider/e2e.sh",
	} {
		if !strings.Contains(wf, want) {
			t.Errorf("ci.yml mock-decider-e2e job missing %q", want)
		}
	}
}
