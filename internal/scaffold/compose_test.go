package scaffold_test

import (
	"regexp"
	"strings"
	"testing"
)

// T0.3 Accept: local stack via deploy/compose/docker-compose.yml with
// Redpanda, PostgreSQL 16, ClickHouse, MinIO, Redis, Mailpit;
// `make up` brings all healthy within 90s; `make down` removes volumes.
// MinIO's community image no longer exists upstream (see ADR 0006), so
// the `minio` service runs the maintained Silo fork image instead.

func TestComposeStackServicesAndImages(t *testing.T) {
	root := repoRoot(t)
	compose := readFile(t, root, "deploy/compose/docker-compose.yml")

	for _, svc := range []string{"redpanda:", "postgres:", "clickhouse:", "minio:", "redis:", "mailpit:"} {
		if !strings.Contains(compose, "  "+svc) {
			t.Errorf("compose missing service %s", svc)
		}
	}

	// Exact tags verified against each registry on 2026-12-17 (see ADR 0006).
	for _, img := range []string{
		"redpandadata/redpanda:v26.1.22",
		"postgres:16-alpine",
		"clickhouse/clickhouse-server:26.9.59-alpine",
		"docker.io/pgsty/silo:RELEASE.2026-12-16T00-00-00Z",
		"redis:7-alpine",
		"axllent/mailpit:v1.34.1",
	} {
		if !strings.Contains(compose, "image: "+img) {
			t.Errorf("compose missing exact image %q", img)
		}
	}

	if n := strings.Count(compose, "healthcheck:"); n < 6 {
		t.Errorf("expected a healthcheck for each of the 6 services, found %d", n)
	}
	if !strings.Contains(compose, `"silo", "healthcheck", "ready"`) {
		t.Error("minio (Silo) service should use the upstream silo healthcheck probe")
	}
	if !strings.Contains(compose, "clickhouse-client") {
		t.Error("clickhouse service should probe with clickhouse-client (the alpine image has no working wget probe; CI run 50187152543)")
	}
}

func TestComposeHostPorts(t *testing.T) {
	root := repoRoot(t)
	compose := readFile(t, root, "deploy/compose/docker-compose.yml")

	// Host mappings: canonical except redpanda's external listener
	// (container 19092 published as host 9092) and minio/silo, whose
	// host API/console ports move to 9100/9101 because ClickHouse
	// native protocol also defaults to host port 9000.
	for _, p := range []string{
		"5432:5432",
		"6379:6379",
		"8123:8123",
		"9000:9000",
		"9092:19092",
		"9100:9000",
		"9101:9001",
		"1025:1025",
		"8025:8025",
	} {
		if !strings.Contains(compose, p) {
			t.Errorf("compose missing host port mapping %q", p)
		}
	}
}

// Gate 0 fix (Neon review): the broker must advertise the address
// host clients actually dial. Compose publishes container listener
// 19092 as host port 9092, so the advertised external address must
// be localhost:9092 — advertising localhost:19092 sends host
// clients to a port nothing publishes.
func TestRedpandaAdvertisedExternalPortMatchesPublishedHostPort(t *testing.T) {
	root := repoRoot(t)
	compose := readFile(t, root, "deploy/compose/docker-compose.yml")

	host := regexp.MustCompile(`"(\d+):19092"`).FindStringSubmatch(compose)
	if host == nil {
		t.Fatal("redpanda port mapping <host>:19092 not found")
	}
	adv := regexp.MustCompile(`external://localhost:(\d+)`).FindStringSubmatch(compose)
	if adv == nil {
		t.Fatal("redpanda advertised external localhost address not found")
	}
	if adv[1] != host[1] {
		t.Errorf("advertised external port %s != published host port %s: host Kafka clients would be redirected to an unpublished port", adv[1], host[1])
	}
}

func TestMakefileWiresComposeStack(t *testing.T) {
	root := repoRoot(t)
	mk := readFile(t, root, "Makefile")

	if !strings.Contains(mk, "docker compose -f deploy/compose/docker-compose.yml up -d --wait") {
		t.Error("make up should run docker compose up --wait against deploy/compose")
	}
	if !strings.Contains(mk, "--wait-timeout 90") {
		t.Error("make up should bound healthy-waiting to the 90s acceptance budget")
	}
	if !strings.Contains(mk, "docker compose -f deploy/compose/docker-compose.yml down -v") {
		t.Error("make down should remove volumes (down -v)")
	}
}

func TestCIRunsLocalStack(t *testing.T) {
	root := repoRoot(t)
	wf := readFile(t, root, ".github/workflows/ci.yml")

	for _, s := range []string{"local-stack:", "run: make up", "run: make down"} {
		if !strings.Contains(wf, s) {
			t.Errorf("ci.yml missing %q (T0.3 acceptance is proven on the ubuntu runner; no local Docker on the dev machine)", s)
		}
	}
}
