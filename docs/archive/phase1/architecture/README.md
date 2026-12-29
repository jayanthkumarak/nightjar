# Architecture diagrams

## What this shows

`nightjar-t1.3.svg` (and its editable source `nightjar-t1.3.excalidraw`)
answers one question for a PR #16 reviewer: **what Nightjar already is,
and exactly what the T1.3 normalizer adds.** Data flows left to right —
Numbat on the endpoint, ClickHouse on the right, Postgres and Redis
below the main path. Solid gray was already built, orange/blue with a
★ is new in PR #16, and dashed gray is future work that does not exist
yet (including every Decider / Perplexity API call — none exists today).

## Built before PR #16 vs. added by it

Already built (solid): `cmd/ingest-gateway` (HMAC, schema validation,
Redis replay cache) publishing to `raw.numbat` / `dlq.ingest`; the
device registry in Postgres (`devices`, `device_groups`, `policies`,
`device_users`, `deployment_settings`) behind `cmd/api-server`; the
ClickHouse `nightjar.*` tables (migrations exist, unwritten until this
PR); and the `testdata/numbat/` fixture corpus plus `tools/mock-decider`.

Added by PR #16 (accent): `cmd/normalizer` consuming `raw.numbat` /
`raw.sentinel` (group `nightjar-normalizer`, manual offset commit),
Redis dedupe (`SET nj:dedupe:<key> NX EX 604800`, drop on hit), mapping
to `AgentEvent` (golden-tested), Postgres enrichment cache (display
name / `project_path` gated off by default), routing to
`events.normalized`, `signals`, `nightjar.signals`,
`nightjar.indicators`, `nightjar.device_health` and `dlq.normalize`,
and the ClickHouse batch writer (10,000 rows or 1s). Future placeholders
(`cmd/screen-worker`, `cmd/correlator`, `cmd/investigation-worker`,
`cmd/sentinel-connector`, `cmd/decider-gateway`, console) are dashed.

## Open and edit

Open `nightjar-t1.3.excalidraw` at [excalidraw.com](https://excalidraw.com)
via *Open → Load from file*, edit, then re-export the SVG and commit
both files together so they never drift. The SVG here is hand-authored
to match the JSON (same generator model, rough-stroke SVG filter,
handwritten-style labels) — it is not a byte-exact Excalidraw export.

## GitHub PR artifacts (research, Dec 2026)

The feature is real: **Pull request artifacts** entered public preview
on 15 Dec 2026 as Markdown (`generic`) or HTML (`embedded_html`)
documents in a PR's new **Artifacts** tab, each version tied to a
commit and published via REST
(`PUT /repos/{owner}/{repo}/pulls/{pull_number}/artifacts/{name}`),
the `gh-pr-artifact` CLI extension, GitHub MCP Server ≥ v2.3.0, or
workflows — it is not GitHub Actions artifacts (90-day default
retention) and not classic drag-and-drop comment attachments. The
preview docs publish **no retention period and no artifact-body size
limit** (only CLI attachment limits: ≤50 files, images ≤10 MB, videos
≤100 MB), the feature is per-account opt-in and subject to change, so
treat it as ephemeral: the durable path for this diagram is the
committed SVG embedded in the PR body via its
`raw.githubusercontent` URL, with a PR artifact as a bonus copy.
Sources: [changelog, 15 Dec 2026](https://blog.github.com/changelog/2026-12-15-pull-request-artifacts-public-preview/),
[Pull request artifacts reference](https://docs.github.com/en/pull-requests/reference/pull-request-artifacts),
[Adding artifacts to a pull request](https://docs.github.com/en/pull-requests/how-tos/review-pull-requests/adding-artifacts-to-a-pull-request),
[REST API endpoints for pull request artifacts](https://docs.github.com/en/rest/pulls/artifacts).
