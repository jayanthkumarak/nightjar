# Mock Decider

A fake Decisions API server for tests. It implements
`POST /v1/decisions` in the exact wire format Gleaner speaks
(request model echoed back, one answer per question, probabilities
summing to 1, `score` equal to the probability-weighted mean,
`legend` for score questions, and a `usage` object — see
`crates/gleaner/src/decider.rs` in perplexityai/gleaner).

Answers come from a YAML rule file: the first rule whose `pattern`
(a RE2 regexp) matches the flattened judged content wins, and its
per-question overrides become fixed probabilities. Unmatched
content gets a low-risk default (`noul` 0.05, `benign` choice when
present, score concentrated on the lowest level). Request content
is matched in memory only and never logged.

## Run

```sh
go run ./tools/mock-decider --rules tools/mock-decider/testdata/rules.yaml --addr 127.0.0.1:8080
# Gleaner is HTTPS-only, so serve TLS for end-to-end runs:
go run ./tools/mock-decider --rules tools/mock-decider/testdata/rules.yaml \
  --addr 127.0.0.1:8443 --tls-cert server.pem --tls-key server.key
```

Flags: `--addr`, `--rules` (required; or `NJ_MOCK_DECIDER_RULES`),
`--tls-cert`/`--tls-key`, `--latency-ms`, `--error-every N`
(every Nth decision request gets `--error-status`, default 500).
`GET /healthz` returns `{"status":"ok"}`.

## Rules format

```yaml
version: 1
rules:
  - name: exfil-curl
    pattern: 'paste\.example'
    answers:
      exfil: {noul: 0.95}
      risk: {score: 4, confidence: 0.9}          # winner + its probability, rest spread evenly
      category: {choice: exfiltration, confidence: 0.92}
```

Overrides may also give explicit `probabilities:` (choice) or
`score_probabilities:` (score list). Questions absent from the
matched rule fall back to the low-risk default.

## End-to-end proof

`e2e.sh` builds the mock, generates a local CA (Go stdlib x509 via
`certgen`, since stock macOS LibreSSL rejects the openssl syntax
upstream's fake uses), serves the mock
over HTTPS, and runs a real Gleaner binary against the screen-shaped
fixture task in `testdata/screen/`, asserting valid cases:

```sh
tools/mock-decider/e2e.sh   # uses $GLEANER_BIN or gleaner on PATH
```
