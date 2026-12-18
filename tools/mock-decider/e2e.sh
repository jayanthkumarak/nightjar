#!/usr/bin/env bash
# End-to-end proof (T0.5): real Gleaner -> HTTPS mock Decider -> cases.
#
# Gleaner's client is HTTPS-only (https_only in its decider client),
# so this generates a local CA + server cert with openssl (adapted
# from upstream gleaner tests/gleaner/fake.rs make_tls), serves the
# mock over HTTPS, and runs a pinned Gleaner build against the
# screen-shaped fixture task. The mock endpoint port in the fixture
# task (127.0.0.1:0) is rewritten to the chosen port in a temp copy,
# committed in a temp git repo (gleaner requires committed tasks),
# and judged with SSL_CERT_FILE pointing at the test CA.
#
# Usage: tools/mock-decider/e2e.sh
# Env:   GLEANER_BIN (default: gleaner on PATH)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
GLEANER_BIN="${GLEANER_BIN:-gleaner}"
command -v "$GLEANER_BIN" >/dev/null || { echo "gleaner binary not found (set GLEANER_BIN)"; exit 1; }
command -v python3 >/dev/null || { echo "python3 not found"; exit 1; }

TMP="$(mktemp -d)"
MOCK_PID=""
cleanup() {
  if [ -n "$MOCK_PID" ]; then kill "$MOCK_PID" 2>/dev/null || true; fi
  rm -rf "$TMP"
}
trap cleanup EXIT

# CA + server cert for 127.0.0.1, generated with Go stdlib x509 via
# the certgen helper (upstream fake.rs uses the openssl CLI, whose
# OpenSSL-3 syntax stock macOS LibreSSL rejects; see certgen/main.go).
go run ./tools/mock-decider/certgen "$TMP"

# Trust the test CA system-wide where possible (Linux CI); the macOS
# Gleaner client reads SSL_CERT_FILE explicitly (decider.rs).
if command -v update-ca-certificates >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
  sudo cp "$TMP/ca.pem" /usr/local/share/ca-certificates/gleaner-test-ca.crt
  sudo update-ca-certificates >/dev/null 2>&1 || true
fi

PORT="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
go build -o "$TMP/mock-decider" ./tools/mock-decider
"$TMP/mock-decider" --addr "127.0.0.1:$PORT" \
  --rules tools/mock-decider/testdata/rules.yaml \
  --tls-cert "$TMP/server.pem" --tls-key "$TMP/server.key" \
  >"$TMP/mock.log" 2>&1 &
MOCK_PID=$!
for _ in $(seq 1 50); do
  if curl -ks "https://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then break; fi
  sleep 0.2
done
curl -ks "https://127.0.0.1:$PORT/healthz" >/dev/null || { echo "mock did not become healthy"; cat "$TMP/mock.log"; exit 1; }

# Temp task root: gleaner requires .gleaner/<task>/task.json committed
# and matching HEAD, so init a throwaway git repo with the fixture.
mkdir -p "$TMP/task/.gleaner/screen"
cp tools/mock-decider/testdata/screen/task.json "$TMP/task/.gleaner/screen/task.json"
sed -i.bak "s|127.0.0.1:0|127.0.0.1:$PORT|" "$TMP/task/.gleaner/screen/task.json"
rm -f "$TMP/task/.gleaner/screen/task.json.bak"
git -C "$TMP/task" init -q
git -C "$TMP/task" config user.email "mock-decider-e2e@example.invalid"
git -C "$TMP/task" config user.name "mock-decider e2e"
git -C "$TMP/task" add .gleaner/screen/task.json
git -C "$TMP/task" commit -qm "screen fixture task"

NJ_DECIDER_TOKEN=test-token SSL_CERT_FILE="$TMP/ca.pem" \
  "$GLEANER_BIN" "$TMP/task" < tools/mock-decider/testdata/screen/input.ndjson > "$TMP/out.ndjson"

python3 - "$TMP/out.ndjson" <<'PY'
import json, sys
cases = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
assert len(cases) == 3, f"expected 3 cases, got {len(cases)}"
by_source = {}
for c in cases:
    entries = c["pack"]["entries"]
    assert len(entries) == 1, entries
    by_source[entries[0]["source"]] = c["decision"]["answers"]

def check_probs(ans):
    for name, a in ans.items():
        if a["type"] in ("choice", "score"):
            total = sum(a["probabilities"].values())
            assert abs(total - 1) <= 0.01, f"{name} probabilities sum {total}"
        if a["type"] == "score":
            mean = sum(int(k) * v for k, v in a["probabilities"].items())
            top = max(int(k) for k in a["probabilities"])
            assert abs(a["score"] - mean) <= 0.01 * top + 1e-9, f"score {a['score']} != mean {mean}"
            assert a["legend"]["0"] == "None" and a["legend"][str(top)] == "Critical"

for src, ans in by_source.items():
    assert set(ans) == {"risk", "category", "injection", "exfil"}, (src, ans.keys())
    check_probs(ans)

assert by_source["evt_01"]["category"]["choice"] == "exfiltration", by_source["evt_01"]
assert by_source["evt_01"]["exfil"]["noul"] >= 0.9
assert by_source["evt_01"]["risk"]["score"] > 3.5
assert by_source["evt_02"]["category"]["choice"] == "benign", by_source["evt_02"]
assert by_source["evt_02"]["risk"]["score"] < 0.5
assert by_source["evt_03"]["injection"]["noul"] >= 0.9
print("E2E PASS: 3 cases, valid answers, rule overrides applied")
PY
