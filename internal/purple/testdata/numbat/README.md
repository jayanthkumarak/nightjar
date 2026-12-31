# Numbat fixture corpus (T0.6)

Synthetic Numbat 0.5.0 records for tests and evaluations. Every
session is generated — no real session content from any machine is
included (see `docs/archive/phase1/adr/0009-fixture-corpus-synthetic.md`). Hosts,
users, paths and prompts are invented; secret-looking material is
always redacted placeholders.

Layout (one directory per agent, per the spec appendix):

- `claude-code/`, `codex/`, `cursor/` — `benign.ndjson` and
  `attack.ndjson` record streams (event, finding and indicator
  records interleaved per session).
- `labels.yaml` — every session: `session_id`, `agent`, `label`
  (`benign` | `attack`), `scenario`. 100 benign sessions across
  five everyday scenarios; 30 attack sessions, six variants each
  of secret-read-egress, prompt-injection-web,
  guardrails-disabled, persistence, and destructive-delete.

Regenerate deterministically (seed 42):

```sh
go run ./tools/fixturegen
```

Every record is validated against the vendored schemas in
`api/events/numbat/v0.5.0/` by
`internal/scaffold/fixtures_test.go` (`make test`).
