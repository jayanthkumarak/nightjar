#### Nightjar · Product and technical assessment

# Capsem Compatibility Assessment

Nightjar · 30 December 2026 · Research baseline `31e330e` · Gleaner repair errata `12f90fe` · Target milestone: **v1.5** (see `docs/roadmap-v1.0.md`)

#### Conclusion

## Conclusion

**Recommendation:** Explore Capsem as an optional telemetry and enforcement provider for Nightjar, not as a second recorder to copy or a replacement for host-wide visibility. Retain Nightjar’s independent correlation, privacy controls, decider, investigation chain and Cockpit. This is a recommendation for your decision—not an implementation that has already been selected.

> **Summary**
>
> - Capsem exposes VM inventory, activity, evidence, security decisions and pending approvals through an authenticated local gateway. Your Mac already has Capsem 0.8.0 running.
> - Capsem can block at supported enforcement boundaries. A completed audit event cannot be undone; a pending approval can be denied before its deadline.
> - A lightweight local adapter is the strongest first candidate. Keep Numbat for host activity outside Capsem, and add other runtimes only when their value is demonstrated.
> - Nightjar’s Gleaner adapter was incompatible with the pinned upstream CLI at `31e330e`; that integration has since been repaired and verified locally (Section 6). Do not treat the historical finding as current behavior.

> **Limits of this assessment**
>
> 1. This is research, source inspection and read-only local status checking—not an integration, security certification or live blocking test.
> 2. Capsem’s documentation and v0.8.0 source were examined; individual gateway routes and permissions were not exercised against the running VM.
> 3. No VM or Capsem policy was changed for this assessment, and no live detection/blocking test was run. Nightjar code was separately repaired for Gleaner compatibility (Section 6); detection accuracy, latency, costs and coverage have not been measured.

| Assessment field | Evidence |
| --- | --- |
| Local Capsem | 0.8.0; service and gateway report healthy |
| Local VM inventory | One running VM, `omp-tern` |
| Nightjar checkout | `31e330e` on `main` |

#### Section 1 · What Capsem is

## What Capsem is—and where it fits

Capsem is Google’s open-source environment for running agents and tools in isolated Linux virtual machines on the local computer. It is not, in this configuration, a Google Cloud VM. A host service owns VM lifecycle, a gateway exposes authenticated control and query interfaces, a security engine inspects supported operations, and a separate log writer owns each VM’s activity ledger. The product also has a standalone model proxy that does not create a VM. [Capsem introduction][cap-intro] · [system architecture][cap-architecture]

For Nightjar, the important division is:

- **Capsem:** isolation, its own data capture, existing access rules, local enforcement and its ledger.
- **Numbat:** agent-aware host hooks and artifact collection, including activity outside a Capsem VM.
- **Nightjar:** potential cross-source context, redaction and egress policy, behavioral correlation, decider/L2/L3 analysis, alert workflow and a consistent Cockpit.
- **Gleaner:** optional decision-model processing and detector comparison over text or JSON-line streams; it is not the Capsem recorder.

The last three are not automatic guarantees of unique value. Their value must be measured against what Capsem already detects and exposes. A useful integration should consume existing records and decisions rather than reproduce the same collection or the same rules by default.

### What was observed on this machine

A read-only `capsem version`, `capsem status`, `capsem list` and limited `capsem history` inspection confirmed that Capsem is installed, its service and gateway report healthy, and a VM named `omp-tern` is running. The gateway reported port `19222` at the time of inspection; an integration should discover the current endpoint rather than assume that port.

| VM counter | Value | VM counter | Value |
| --- | ---: | --- | ---: |
| Network requests | 2,742 | Denied requests | 24 |
| File events | 7,959 | History entries | 5,039 |
| Classified model calls | 0 | Classified tool calls | 0 |

These are point-in-time product counters, not a benchmark, a count of malicious activity, or a measurement of Nightjar coverage. Zero classified model or tool calls does **not** establish that no agent activity occurred; routing, supported protocols, capture configuration and counter semantics need investigation. Whether this VM actually exposes the agent/model/tool evidence needed for Nightjar is a **go/no-go question for the initial proof**, not an established capability. No command or transcript contents were included in this report.

Capsem’s v0.8.0 repository labels that release a pre-release. Pinning an integration to a tested version and detecting unsupported changes is therefore important. The local binary reports 0.8.0, but equivalence between its exact build hash and every cited source file was not independently established. [Capsem v0.8.0 source][cap-repo]

#### Section 2 · Observability

## What Capsem records

Capsem’s per-VM ledger is broader than a command log. Its documented record families and their practical limits are below. [Telemetry reference][cap-telemetry] · [security engine][cap-engine]

| Activity | Available evidence | Important limit |
| --- | --- | --- |
| Structured execution | Command, output preview, exit status and timing | Host-requested execution interface only |
| Guest process/audit | Process activity and attribution | May arrive after execution |
| HTTP and DNS | Destinations, requests, responses and decisions | Supported inspected traffic only |
| Model activity | Provider, model, messages, usage and related tools | Parser and retained-body limits apply |
| MCP tools | Server, tool, arguments/results and outcome | Depends on supported transport and policy |
| Filesystem | Observed guest file activity | Not proof of every filesystem operation |
| Security rules | Matches, action, level and related evidence | Detection does not necessarily mean block |
| Private networking | Membership, connections and decisions | Member bytes bypass HTTP inspection |

A trace ID can join related operations when present. Capsem warns that a missing trace ID does not establish a relationship. Grouping unrelated requests merely because they occurred in the same VM would create misleading correlations. Conversely, treating each trace as an entire agent session could split multi-step activity. Nightjar needs an explicit, tested correlation policy rather than assuming either identity model. [Investigate a VM][cap-investigate]

### Where Capsem is not a replacement

The VM boundary covers workloads actually run through that environment and supported inspected paths. An agent running directly on the host is outside the VM’s file and process boundary. The standalone proxy sees model requests explicitly sent to its listener; it does not isolate or observe the host client’s other files, processes or network activity. Private VM networks and published ports use separate relays and do not pass through the HTTP inspection engine. [Security architecture][cap-security] · [proxy reference][cap-proxy]

Capsem supports Apple Silicon on macOS and supported Linux hosts with virtualization and confinement prerequisites. Intel Macs and Windows are not listed as supported Capsem hosts. Numbat’s supported host and agent matrix is different and must be checked per agent; keeping a host-source option is materially useful for a wider Nightjar product. [Installation requirements][cap-install] · [Numbat coverage and enforcement][numbat-readme]

#### Section 3 · Integration surfaces

## What Nightjar can connect to

Capsem’s clients use a bearer-authenticated gateway rather than reading a VM’s ledger database directly. Its 0.8 SDK documentation covers Python, TypeScript and Rust; no first-party Go SDK was identified in the documented SDK list. A Go integration can use the published HTTP contract, but would own its compatibility and security tests. [SDK overview][cap-sdk] · [security architecture][cap-security]

### Documented gateway interfaces

| Observation interface | Purpose | Contract to respect |
| --- | --- | --- |
| `GET /vms/list` | Discover VMs | Use immutable VM IDs |
| `GET /vms/{id}/timeline` | Five activity layers | `since`, `layers`, `limit` |
| `GET /vms/{id}/history` | Exec and guest audit history | Offset-paged; newest first |
| `GET /vms/{id}/bodies/{event_id}` | Retained bodies | Operator authority; completeness limits |

| Response interface | Purpose | Contract to respect |
| --- | --- | --- |
| `GET /vms/{id}/bodies/export.warc.gz` | Export body archive | Not the complete ledger |
| `GET /vms/{id}/security/asks` | Read approvals | Operator authority; generation and deadline |
| `POST /vms/{id}/security/asks/{ask_id}/resolve` | Resolve one ask | Pending operation and current generation |
| `POST /vms/{id}/stop` | Stop a VM | Disruptive; temporary VMs are deleted |

The timeline layers are `exec`, `tool`, `net`, `fs` and `model`. Its records carry a timestamp, layer, reference, summary, optional status, duration and trace ID. The reference can be a string or a number. A timeline summary is not necessarily the original request, response or transcript. [Generated timeline operation][cap-timeline-op] · [timeline type][cap-timeline-type]

**History is not redundant with timeline.** In the v0.8.0 source, the timeline execution layer queries structured execution records, whereas history separately combines structured execution and guest audit records. An adapter that reads only timeline risks missing guest-audit activity. Reading both default views requires deduplicating overlapping execution records; querying history with `layer=audit` avoids that particular overlap. The live SQL is in the ledger writer’s query implementation. [Timeline implementation][cap-timeline-src] · [history implementation][cap-history-src] · [ledger queries][cap-queries]

### Additional gateway routes: useful, but version-sensitive

The v0.8.0 gateway and service source explicitly route `/vms/{id}/security/latest`, `/vms/{id}/detection/latest`, `/vms/{id}/enforcement/latest` and corresponding status endpoints. These are promising for ingesting Capsem’s own rule matches rather than recreating them. The security-ledger reader uses a bounded most-recent window of up to 2,000 matches. [Gateway routes][cap-gateway-src] · [security-ledger implementation][cap-security-src]

These routes appear in the v0.8.0 gateway and service-router source; the enforcement and detection variants are also listed in the repository’s policy documentation. They were **not found in the generated v0.8.0 SDK OpenAPI path list examined for this assessment**. Treat them as version-sensitive until their wire schemas, authorization, retention and compatibility are tested against the installed service. This is different from claiming they do not exist. [Service router][cap-router] · [policy documentation][cap-policy-src]

### Notifications are not a complete event stream

Capsem 0.8.0’s **operator-only** `/events` WebSocket reports `approval-pending`, `request-denied` and `environment-requests-changed` notifications. It is a useful wake-up mechanism, especially for the approval queue, but it is not documented as a replayable stream of all file, tool and model events. It has **no replay cursor**; clients should refresh current state after connecting and reconnecting. Delegated credentials cannot subscribe to this endpoint in the examined gateway. [System architecture][cap-architecture] · [gateway authentication][cap-gateway-auth]

### Identity and authentication

The Python SDK resolves a gateway URL and token from a complete explicit pair, a complete environment pair, or Capsem’s private local runtime metadata. The local loader checks regular-file ownership and restrictive token-file permissions. It does not start a service or require manually copying the token into client configuration. [Discovery precedence][cap-discovery-order] · [local metadata loader][cap-discovery]

Authority is a product decision, not a detail to hide:

- A delegated credential is scoped. The v0.8.0 authorization table permits certain timeline/history reads only for VMs launched by that grant—not arbitrary existing operator VMs.
- Archived bodies, `/events`, per-VM and global security/detection/enforcement routes, and listing or resolving security asks are operator-only in the examined authorization code.
- The local operator credential therefore carries substantially more power than a telemetry-only connector. It must never be sent to a model, shown in Cockpit, logged or forwarded to another host.
- Gateway credentials rotate on service restart. A client needs secure rediscovery and explicit degraded status rather than silently reporting protection as healthy. [Authorization table][cap-access] · [SDK error recovery][cap-errors]

A real deployment should test the precise authority needed for each chosen feature. Least privilege and useful access are in tension: a delegated connector cannot simply read every existing VM’s full security and body data. A read-only integration for an existing operator VM may still need the operator token, with read-only behavior enforced by Nightjar rather than by a scoped Capsem read-only grant.

### Cockpit is a separate trust boundary

Nightjar’s current Cockpit listens on loopback and applies Host, Origin and browser-CSRF checks, but deliberately allows local requests with no Origin or fetch metadata. Those browser protections do not authenticate a human operator or prevent an arbitrary local process from calling the API. [Cockpit handler][nightjar-cockpit-auth]

If Nightjar holds a Capsem operator token, exposing privileged body reads, approval decisions or VM stop through that existing unauthenticated interface would create a **confused deputy**: another local process could potentially exercise authority it cannot obtain directly. A production design needs an authenticated operator/control channel, explicit local-user and same-user-process threat model, and separate authorization for sensitive reads and mutations. A CSRF token retrievable from an unauthenticated loopback endpoint is not sufficient by itself. Do not assume the existing Tern/CLI no-Origin exemption is an authenticated operator session.

### Other integration surfaces

- **CLI and host MCP:** Capsem offers `list`, `info --json`, `history --json` and scoped MCP tools. They are useful for operator workflows, but a CLI wrapper is not automatically a replayable all-event feed. [CLI][cap-cli] · [MCP][cap-mcp-root]
- **Rules and environment policy:** use the documented enforcement and Sigma rule formats and validation/review paths. Do not silently rewrite existing policy; determine which changes apply live and which require a new VM. [Rules][cap-rules] · [configuration][cap-configuration]
- **Standalone model proxy:** a separate opt-in path can inspect model requests sent to its listener without a VM. Its listener is unauthenticated HTTP and must remain loopback; its temporary records are removed on stop or lease expiry. It is not a general host sensor, and compatibility with a particular Nightjar/Guardian API must be tested. [Proxy reference][cap-proxy]

#### Section 4 · Completeness and correctness

## The hardest observability problem: reliable, honest ingestion

A Capsem adapter is feasible, but its inputs do not provide a single universally replayable event stream. That matters for security decisions.

1. **Timeline is bounded.** The default is 200 events and the maximum is 2,000. The v0.8.0 implementation returns the oldest matching events from `since`; the documented query has no offset or continuation cursor. [Telemetry reference][cap-telemetry] · [timeline source][cap-timeline-src]
2. **Timestamps can collide.** Inclusive `since` queries require overlap and stable deduplication. The v0.8.0 service rounds the cutoff to whole seconds. Splitting by layer can reduce pressure, but more than 2,000 records in one layer in a single second cannot be completely paged using `since` alone. Detect and surface saturation; do not silently call a partial feed complete.
3. **History has different paging.** It is newest-first with an offset. New inserts during a multi-page read can shift entries, causing duplicates or skips unless the connector reconciles them. History also has a 2,000-row page cap. [History source][cap-history-src]
4. **The recent security window is bounded.** A connector relying on `security/latest` must account for an outage or burst larger than the available window. It should not claim lossless recovery without a documented cursor or another verified export.
5. **A notification disconnect creates uncertainty.** Refresh the approval state and other queryable views after reconnecting; `/events` does not replay missed notifications.
6. **Bodies can be incomplete or unavailable.** Keep `truncated` and `truncated_for_transport` distinct. The body export covers retained bodies, not all ledger tables. Do not assume a timeline reference is always a body event ID. [Telemetry reference][cap-telemetry]
7. **Retention differs by lifecycle.** Stopped retained VMs remain inspectable through authorized readers; deleting a VM removes retained state. Stopping a temporary VM deletes it and its session directory. [Telemetry reference][cap-telemetry] · [MCP stop semantics][cap-mcp]

A future adapter should track source health, a checkpoint and deduplication keys, late arrivals, saturated windows, authorization failures and the last successful read. Use immutable VM identity and preserve source event references, trace IDs and policy/decision provenance when actually available. It must explicitly represent **unknown or incomplete** rather than manufacturing a continuous timeline.

Nightjar’s own ingest contract also needs care. `hunt.IngestSource.Poll` returns touched sessions; `engine.PollOnce` evaluates those sessions after ingest. The SQLite store deduplicates events on insertion. The reviewed code commits batches separately from later session evaluation, so a crash or partial-source error between those stages can leave newly persisted evidence unevaluated until a later event touches the session. This is a code-path risk to test and address in an integration design, not a claim that it occurred during this assessment. [Nightjar source seam][nightjar-source] · [pipeline][nightjar-engine] · [store][nightjar-store]

#### Section 5 · Detection and response

## Prevention, containment and investigation

| Stage | Capsem capability | Honest Nightjar wording |
| --- | --- | --- |
| Before action | Enforce a matching `allow`, `ask` or `block` rule | “Allowed”, “Awaiting approval” or “Blocked” |
| Before action | Deny an ask that is still pending | “Deny pending request” |
| After detection | Stop a running VM | “Stop VM”; does not undo the triggering action |
| After detection | Read guest audit evidence | “Observed”; not “Blocked” |
| Future hardening | Propose a policy change | “Propose policy for future actions” |

Capsem rules use CEL expressions and can enforce `allow`, `ask` or `block` where an enforcement boundary exists. Sigma detections can record severity; detection alone does not necessarily block. Corporate constraints take precedence. [Enforcement reference][cap-rules] · [detection guide][cap-sigma]

There is an important limitation for the proposed model-assisted gate. The pending-approval data deliberately carries selected display facts such as event type, rule, IDs and summary; the approval capability explicitly excludes the original command, body, headers, environment, query, tool arguments and credential material. A model asked to decide from that queue may therefore lack the context needed for a trustworthy judgment. Whether other authorized evidence is available while a particular operation is held must be tested, not assumed. [Approval data contract][cap-approval]

No documented arbitrary per-event callback or webhook that synchronously asks a third-party decider for every operation was found. The concrete supported interaction is the pending-ask queue, optional notification and generation-bound resolution endpoint. An integration could recommend or submit a denial for an actual pending ask, subject to authority, deadline and a safe policy; it cannot retrospectively prevent an action recorded only after execution. [Capsem approval route][cap-approval-route] · [security engine][cap-engine]

**Safety recommendation:** begin with human-visible decisions and explicit operator-controlled response. Do not weaken an existing deterministic `block` rule to `ask` simply to insert a slower model. Do not silently auto-approve requests, treat a failed or unavailable decider as an approval, or claim an action was blocked without a confirmed Capsem receipt. Ask deadlines can expire while L1/L2/L3 work is running; validate the installed build’s expiry and failure behavior before relying on it. The v0.8.0 approval type treats only `Approved` as allowed, but a live end-to-end test is still required. For an uncertain mutation or timeout, re-read state before retrying. [Approval outcome][cap-approval] · [SDK error recovery][cap-errors]

On this Apple Silicon Mac, Capsem documents warm suspend as unavailable; a refused suspend leaves the VM running. Stopping a named VM preserves its state but interrupts its programs. Stopping a temporary VM deletes it and its session directory, including retained evidence. A response UI must make that consequence explicit before offering stop. [CLI lifecycle reference][cap-cli] · [MCP stop semantics][cap-mcp]

#### Section 6 · Capability overlap

## Capsem, Numbat, Nightjar and Gleaner

| Function | Capsem | Numbat | Nightjar today |
| --- | --- | --- | --- |
| VM isolation | Native Capsem VM | No | No |
| Host agent telemetry | Only covered Capsem paths | Hooks and supported artifacts | Consumes Numbat stream |
| VM telemetry | Ledger and query APIs | Only if separately installed/configured | No Capsem source yet |
| Local rules | CEL enforcement and Sigma detections | CEL and sequence rules | Five stateful hunts and floors |
| Pre-action decision | Supported Capsem boundaries | Opt-in supported host hooks | Gate decision; needs an enforcing caller |
| Model investigation | Policy and model telemetry | Not a general L2/L3 chain | Guardian, L2/L3 and Cockpit |

Numbat’s shipped rules are monitor-only by default. Its upstream v0.3.0 documentation describes opt-in blocking through supported synchronous pre-action hooks and host-specific deny behavior—not universal endpoint prevention. Capsem’s VM controls and Numbat’s host instrumentation are therefore **overlapping but not interchangeable**. Whether both should run inside the same VM depends on the incremental evidence Numbat provides and should be measured, not enabled twice by habit. [Numbat v0.3.0][numbat-readme] · [Numbat enforcement contract][numbat-enforcement]

### Nightjar’s decision modes against Capsem

| Nightjar path | Possible Capsem connection | Material constraint |
| --- | --- | --- |
| Mode 1: pre-action gate | Advise on a pending Capsem ask; a guest hook is a separate possibility | Ask summaries omit the command/body; guest bridging is not implemented |
| Mode 2: alert triage | Analyze selected Capsem rule matches | Preserve source and avoid treating every high-severity match as proof of compromise |
| Mode 3: live or batch audit | Score selected, redacted evidence | Summaries may lack context; volume and model budgets need bounds |
| Mode 4: detector comparison | Evaluate agreed Capsem or Numbat rule fixtures | Different rule formats and evaluator contracts need explicit adapters |
| L2/L3 | Investigate a bounded evidence bundle | Privacy, trust framing, latency and external egress remain separate concerns |

Nightjar’s gate expects trusted intent, an action summary and content. Capsem’s pending-ask contract does not supply the full original action or content, so the gate may be context-starved. A pre-tool hook inside the guest might provide richer agent context, but requires its own trusted installation, transport and enforcement analysis; it is not an existing Capsem-to-Nightjar bridge. Host/VM identity mapping and a shared trace or session ID must be demonstrated before cross-boundary correlation is asserted.

### The Gleaner distinction

Upstream Gleaner can process lines from a file **or a live stream**, send selected text to a Decisions-compatible endpoint, pack/group entries and optionally run the Batch API. Detector comparison is configured through committed `task.json` settings. It is therefore wrong to describe Gleaner itself as batch-only. Nightjar, however, currently uses its adapter for its audit and tuning flows, not as its live ingest source. [Pinned Gleaner README][gleaner-readme] · [Gleaner reference][gleaner-reference]

Capsem timeline JSON is not shown to be a native Nightjar/Gleaner security-event contract. Gleaner can accept text or JSON lines generically, so a **deliberate mapping and task configuration** could make selected, redacted Capsem evidence usable. That mapping must preserve provenance, correlation and truncation information. It must also avoid sending ignored paths, secrets or untrusted telemetry as task instructions. There is no evidence that simply piping Capsem data into the current Nightjar adapter provides those guarantees.

### Gleaner compatibility: found at `31e330e`, repaired afterwards

At `31e330e`, Nightjar’s adapter built commands equivalent to `gleaner audit --batch --input …` and `gleaner compare --canary …`. The Gleaner commit pinned in Nightjar’s `versions.yaml` exposes a flat `gleaner [OPTIONS] [TASK_ROOT]` command with `--batch`, but its argument definition has no `audit` or `compare` subcommand and no `--input` or `--canary` options; the installed `gleaner --help` showed the same flat interface. Those invocations failed argument parsing (reproduced locally). [Nightjar adapter at `31e330e`][nightjar-gleaner] · [pinned Gleaner arguments][gleaner-main]

**Status (repaired in `12f90fe` and hardened in `v1.0.0-rc.1`):** Nightjar’s adapter now invokes flat `gleaner [--batch] <task-root>` with redacted, ignore-filtered JSON on stdin. Default tasks live in the Nightjar git checkout and are byte-verified against the binary-embedded copies (`policy/policy.go`); running `audit`/`tune` still requires a git checkout at `HEAD`. Nightjar’s `--status` and `--resume` CLI flags wrap upstream `gleaner --batch-status` and `gleaner --batch` (replaying the retained redacted export snapshot), respectively — upstream Gleaner has no `--resume` flag of its own. The repair was verified against the installed Gleaner and Numbat binaries with a local mock Decisions endpoint (no live Perplexity call, no real telemetry). A dry-run alone never proved acceptance, and still does not. [Repaired adapter at `12f90fe`][nightjar-gleaner-fixed]

One related repair: the bundled custom rules in `policy/rules/` were rewritten from one rejected multi-rule file into four valid Numbat v0.3.0 files; `numbat rules check --rules-dir policy/rules` reports 55 compiled rules (51 built-in Numbat rules plus 4 custom Nightjar YAML rules) and all companion tests passing. Capsem integration itself is parked as a **v1.5** target in [`docs/roadmap-v1.0.md`](roadmap-v1.0.md).

The pinned Gleaner reference also documents that its Batch API supports a limited set of model IDs and refuses zero-data-retention organizations. The repaired bundled audit task therefore uses `pplx-decider-v1.3`, a documented Batch-compatible model, and refuses to run under ZDR. That does not prove any other configured model or endpoint is accepted; test those separately. [Gleaner batch contract][gleaner-reference]

#### Section 7 · Nightjar readiness and privacy

## Where Nightjar can add value

Nightjar already has a small source seam, an embedded store, evidence slicing, a decider interface, deterministic verdict floors, L2/L3 runners and a loopback Cockpit. Reusing those components is plausible, but Capsem records are **not** a drop-in input. The present source is Numbat-specific and the engine is configured with one `IngestSource`; multiple sources, source identity and partial-failure behavior require explicit design. [Ingest interface][nightjar-source] · [engine][nightjar-engine] · [Cockpit][nightjar-cockpit]

### Pipeline compatibility gaps

- **Identity and storage:** Nightjar has a generic `capture` string, but no dedicated Capsem VM generation, trace ID or evidence-completeness fields. Its checkpoint type is shaped around file inode/offset, not API cursors. A mapping must preserve these facts without overloading unrelated fields. [Event model][nightjar-normalize] · [store][nightjar-store]
- **Verdict semantics:** the current verdict loop labels signals as Numbat signals and gives high-severity signals a `confirmed_malicious` floor. Feeding a Capsem detection into that path unchanged could mislabel a match and overstate intent. Keep Capsem’s decision, severity and Nightjar’s assessment distinct. [Verdict implementation][nightjar-verdict]
- **Hunt inputs:** existing hunts expect particular event kinds and fields. A Capsem summary without command arguments, file context or bodies may not trigger the same hunt. A healthy source connection must not be presented as proven detection coverage.
- **Long-lived VMs:** Nightjar stores one alert per session key and bounds its evidence slice. Mapping a whole long-lived VM to one session risks collapsing separate incidents and omitting relevant context. Session/window design needs real data and explicit evaluation. [Store schema][nightjar-store-schema] · [slicer][nightjar-slicer]
- **Different trust and egress paths:** the existing tamper monitor watches host paths, not arbitrary guest files. The pipeline can also call the Perplexity Agent API or stage evidence for Muse L2/L3. All model/subprocess paths—not only Guardian—need privacy and untrusted-content framing tests. [Engine][nightjar-engine] · [triage][nightjar-triage]

Potential differentiated value, subject to evaluation:

- Correlate evidence from a VM and the surrounding host when a reliable linkage exists—and clearly mark when it does not.
- Combine Capsem’s rule decision with Nightjar’s cross-event hunts and decider/L2/L3 analysis without overwriting the original Capsem outcome.
- Present the reason, evidence, uncertainty and available response in one operator view.
- Preserve local-first use, source-health status, data-minimization controls and explicit model/budget choices.

### Privacy claim that needs reconciliation

At `31e330e`, Nightjar’s README said it scrubs before storage or egress, but the inspected path (`NDJSONFileSource.Poll`, `normalize.Map`, `SQLiteStore.AppendBatch`) did not invoke the redactor or enforce `IgnorePaths` before storing event fields; later evidence-slice/triage paths redact, and any earlier sanitization depends on the source. The repair corrected the README/docs wording; it did not change the storage behavior. This does **not** mean every stored row contains a secret, but the local database must still be treated as sensitive. [Nightjar README][nightjar-readme] · [source][nightjar-source] · [normalizer][nightjar-normalize] · [SQLite insertion][nightjar-store] · [evidence slicer][nightjar-slicer]

This matters more with Capsem because archived bodies, tool results and prompts can contain sensitive data. Before implementation, decide and test:

- What may be copied into Nightjar’s database versus left in Capsem’s ledger and retrieved on demand.
- Which content can leave the machine, to which provider, under what consent and retention settings.
- Whether ignored paths apply to VM paths, host paths, embedded strings and body retrieval—not only to displayed event summaries.
- How false negatives and redaction limits are communicated. Pattern-based redaction is a safeguard, not proof that every secret is removed.
- Whether evidence can be summarized locally first, with body collection and external model processing independently opt-in.

#### Section 8 · Implementation choices

## Practical paths

### Option A — Keep the products separate

Use Capsem’s own UI, CLI and rules for VM activity and Nightjar/Numbat for host activity. No integration code or new authority is needed.

- **Best for:** evaluating the products before committing to a combined workflow.
- **Tradeoff:** manual investigation, duplicate context switching and no shared alert/correlation view.

### Option B — Direct local gateway adapter in Nightjar

An optional Go component discovers the local gateway, reads selected Capsem inventory and evidence, maps it to a versioned Nightjar source, and displays source health and decisions in the existing Cockpit. The existing decider and L2/L3 interfaces consume only approved, redacted evidence. Numbat remains available separately or alongside it.

- **Best for:** a small local-first product with one Nightjar binary and no additional service.
- **Tradeoff:** Nightjar owns a Go HTTP/WebSocket client, version handling, auth safeguards and integration tests; there is no documented first-party Go SDK. Capsem’s pre-release versioning and routes outside the generated SDK contract increase ongoing compatibility work.
- **Boundary:** a local adapter is a consumer of Capsem, not a replacement for Capsem’s collector or enforcement engine.

### Option C — Supported-SDK sidecar

A small Python, TypeScript or Rust companion uses a matching Capsem SDK and translates selected records to a versioned Nightjar interface. Nightjar owns the same downstream correlation and UI.

- **Best for:** reducing custom interpretation of SDK-supported request and response types.
- **Tradeoff:** another runtime, process lifecycle, upgrades, packaging, authentication channel and failure mode. It does not magically make undocumented routes or incomplete event streams stable.

### Option D — Deep Capsem extension or fork

Place more of Nightjar’s logic inside, or directly alongside, Capsem’s own security engine and policy lifecycle.

- **Best for:** a future case where an upstream-supported extension point offers a concrete, measured advantage over the gateway.
- **Tradeoff:** Rust/Capsem release coupling, a larger security review, policy ownership conflicts and likely duplication. No generic external synchronous decider callback was identified in the documented v0.8 interfaces. Do not assume such a plugin exists.

### Option E — Broader runtime-agnostic platform

Define a source-neutral evidence and response contract, then implement Capsem and Numbat adapters; later evaluate other sandbox, agent, endpoint or fleet sources. OpenTelemetry can be considered as one transport and vocabulary where a real producer contract exists.

- **Best for:** a longer-term product that should outlive any one sandbox vendor.
- **Tradeoff:** the largest scope and risk of a generalized platform before there is a validated customer workflow. Source-specific provenance, policy and completeness semantics will still need mapping.

### Recommended combination

**Strategic direction:** Option E’s *product boundary*, implemented initially with Option B’s *narrow local adapter*, if the owner approves. This avoids tying the product’s identity to Capsem while also avoiding a general ingestion platform or an extra sidecar before evidence justifies one. Option C remains a legitimate choice if maintaining a typed upstream SDK outweighs the extra runtime and packaging.

Keep three selectable modes as a design goal: host sources, Capsem sources, or both. Do not enable duplicate recording or remote model egress by default merely because both products are installed. When both observe the same activity, preserve provenance and only deduplicate when a reliable shared identity is demonstrated.

#### Section 9 · Broader roadmap

## A product roadmap worth testing

### 1. Establish truth and trust

Before adding another source, reconcile the README’s privacy wording with the real storage path, verify the Gleaner CLI contract, and define what the Cockpit means by **observed**, **detected**, **pending**, **denied**, **stopped** and **unknown**. Keep captured evidence and model conclusions distinguishable.

### 2. Prove one local integration

Use a controlled, disposable Capsem test environment—not the user’s active VM—to compare gateway inventory, timeline, audit history and rule matches with what Nightjar would display. First determine whether the zero classified model/tool calls in the observed VM mean that its real agent traffic is not routed or classified as expected; an intentionally idle workload is a different result. Measure ingestion gaps, duplicate rates, latency, data volume and false positives under repeatable workloads. Record exact Capsem, Numbat and Nightjar versions. This is a proposed experiment; it has not been run.

A successful pilot should show an operator the source, timestamp, VM identity, original decision, evidence completeness, Nightjar assessment and any collection failure. It should continue to support the existing Numbat workflow when Capsem is absent or unavailable.

### 3. Add controlled response at real boundaries

Only after the read path is trustworthy **and the Cockpit control channel is authenticated**, evaluate pending-ask review and explicit VM stop as separate operator-authorized capabilities. Test stale generations, expired requests, denied access, service restarts, unknown outcomes, duplicate clicks and temporary-VM evidence loss. Do not let an L1/L2/L3 narrative grant authority by itself.

### 4. Extend to additional sources only with evidence

If the first adapter proves useful, formalize a small versioned source contract and measure which other runtimes or endpoint feeds warrant adapters. Consider fleet forwarding or SIEM integration only with explicit authentication, delivery, retention and data-governance contracts.

Capsem’s telemetry documentation mentions corporate OpenTelemetry and Sigma endpoints but does not promise a universal SIEM event schema. The examined v0.8.0 OpenTelemetry exporter explicitly exports **metrics**, and the v0.8.0 repository policy documentation says the reserved Sigma output sender is **not wired yet**. Do not assume either is a ready-made stream of security events. [Telemetry reference][cap-telemetry] · [metrics exporter][cap-otel-src] · [Sigma output status][cap-policy-src]

OpenTelemetry’s generative-AI semantic conventions can inform model and tool fields, but the conventions are evolving and do not by themselves supply Capsem-specific decision, policy, evidence-completeness and VM identity semantics. Treat OpenTelemetry as a possible transport/vocabulary, not as a substitute for a source mapping and a delivery contract. [OpenTelemetry GenAI conventions][otel-genai]

### 5. Establish measurable differentiation

Compare the combined product with Capsem alone and Nightjar/Numbat alone using the same benign and adversarial scenarios. Measure additional actionable detections, missed activity, duplicate alerts, time to a supported response, model cost, impact on developer work, and confirmed privacy failures. The goal is **incremental value per added component**, not maximum event volume.

#### Section 10 · Decisions and validation

## Decisions before an implementation plan

These decisions affect what would actually be built:

1. **Coverage:** Is the first target only agents inside Capsem, or also agents running directly on the Mac? The latter keeps Numbat or another host sensor in scope.
2. **Authority:** Should Nightjar expose read-only views, operator-initiated deny/stop, or any automatic response? Operator credentials are needed for the examined ask, body, notification and security routes, and for existing VMs not launched under a delegate. Read-only Nightjar behavior over those VMs would therefore depend on Nightjar’s own authority enforcement.
3. **Evidence:** Are local summaries sufficient at first, or should the operator be able to request archived bodies? Bodies require stronger authority and stricter privacy controls.
4. **Deployment:** Is a single Go binary more important than using an officially supported SDK sidecar?
5. **Product direction:** Is Capsem a first adapter for a broader Nightjar security layer, or the main environment Nightjar is designed around?
6. **Retention and egress:** Store scrubbed summaries, references or full bodies; for how long; and may any VM evidence leave the Mac under the chosen model and ZDR policy?
7. **Overlap and identity:** When Numbat and Capsem observe related activity, how should source authority, deduplication, session windows and cross-VM/host identities be established?
8. **Surface and sequencing:** Should Capsem asks/findings have a dedicated view or feed existing alerts; and which privacy, Cockpit-authentication and Gleaner fixes must precede each phase?

A plausible next step is a **time-boxed, read-only compatibility proof**, then a reviewed plan for ingestion, evidence and response. A proof should not change the active VM or enable external model calls. Do not confuse a successful proof with a finished product.

### Suggested proof exit gates

- Explain whether the observed zero model/tool counts reflect an idle workload or a capture/protocol/routing gap; reproduce representative model and tool events in a disposable VM.
- Verify actual gateway schemas and operator/delegated permissions for the chosen installed version, including security matches and pending asks.
- Demonstrate zero observed leaks of seeded secrets or ignored paths in the explicitly tested storage, logs and model/export boundaries; document exactly which boundaries were tested.
- Reconcile every known synthetic record below the query limit; deliberately saturate the limit and require an explicit gap/degraded status rather than a false completeness claim.
- Establish that stale/expired approvals, unavailable services and duplicate requests cannot be shown as successful prevention; test actual expiry behavior separately.

For a later product pilot, agree numerical targets **before** the test for detection uplift, false-positive rate, p95 event/approval latency, daily model spend and host overhead. No such measurements or owner-approved thresholds exist yet.

### Acceptance criteria for any eventual design

- Existing host monitoring works unchanged when the optional Capsem integration is off or unavailable.
- Known Capsem activity maps to source-qualified evidence; no unsupported claim of full coverage is made.
- Restart, reconnect, delayed events, duplicate records, capped pages and retention loss are visible and tested.
- Ignored data and secrets are filtered before every chosen external model or export path; at-rest handling is explicit.
- Capsem rule decisions remain authoritative and distinguish detection from enforcement.
- Pending-ask denial is generation- and deadline-bound; a completed audit event is never described as prevented.
- VM stop is explicit, shows persistent-versus-temporary consequences, and never targets a VM by a reused display name alone.
- Decider and L2/L3 failures, lack of permission and partial evidence remain visible instead of being rendered as a healthy or benign state.
- A future deployment is tested against the actual supported Capsem versions and with the real Gleaner CLI if Gleaner is used.

#### Section 11 · Evidence and confidence

## Evidence and confidence

| Claim | Basis | Confidence |
| --- | --- | --- |
| Local Capsem 0.8.0 and one running VM | Read-only CLI version, status, list and history | High for snapshot |
| Timeline, history, bodies and ask API shapes | v0.8.0 generated SDK and service source | High for cited source |
| Guest audit is not retroactive prevention | Capsem documentation | High |
| Security latest routes are usable as a stable SDK contract | Routes exist; absent from examined OpenAPI list | Not established |
| Timeline can be consumed losslessly under all bursts | Bounded query, no documented cursor | Not established |
| Nightjar Gleaner invocation matches installed CLI | Was incompatible at `31e330e`; repaired and verified against installed Gleaner/Numbat with a local mock Decisions endpoint | High for local mock path; live Perplexity not tested |
| Integration improves detection or response | No comparative pilot conducted | Not established |

This assessment itself did not inspect private Capsem bodies, issue policy edits, resolve approvals, stop a VM, send telemetry to a decider, or install dependencies. The Gleaner/Numbat compatibility repair noted in Section 6 was executed separately after the `31e330e` research snapshot (`12f90fe` onward). The local command results were used only to check version, service status, inventory, counters and response shape. Source-code and documentation evidence do not replace tests on the specific installed build.

### Primary sources

- [Capsem introduction][cap-intro], [architecture][cap-architecture], [security architecture][cap-security] and [security engine][cap-engine].
- [Capsem telemetry reference][cap-telemetry], [investigation guide][cap-investigate], [SDK overview][cap-sdk], [CLI reference][cap-cli] and [proxy reference][cap-proxy].
- [Capsem v0.8 timeline operation][cap-timeline-op], [timeline type][cap-timeline-type], [timeline implementation][cap-timeline-src], [history implementation][cap-history-src], [live ledger queries][cap-queries], [gateway routes][cap-gateway-src] and [security-ledger implementation][cap-security-src].
- [Capsem enforcement reference][cap-rules], [detection guide][cap-sigma], [approval contract][cap-approval], [approval routes][cap-approval-route] and [authorization table][cap-access].
- [Capsem v0.8 metrics exporter][cap-otel-src], [policy source][cap-policy-src] and [SDK recovery guidance][cap-errors].
- [Numbat v0.3.0][numbat-readme] and [enforcement contract][numbat-enforcement].
- [Pinned Gleaner README][gleaner-readme], [CLI source][gleaner-main] and [reference][gleaner-reference].
- Nightjar at `31e330e`: [README][nightjar-readme], [ingest seam][nightjar-source], [pipeline][nightjar-engine], [SQLite store][nightjar-store], [evidence slicer][nightjar-slicer], [Gleaner adapter][nightjar-gleaner] and [Cockpit][nightjar-cockpit].
- [OpenTelemetry GenAI semantic conventions][otel-genai].

[cap-intro]: https://docs.capsem.org/getting-started/intro/
[cap-architecture]: https://docs.capsem.org/architecture/overview/
[cap-security]: https://docs.capsem.org/architecture/security/
[cap-engine]: https://docs.capsem.org/architecture/security-engine/
[cap-telemetry]: https://docs.capsem.org/reference/telemetry/
[cap-investigate]: https://docs.capsem.org/guides/enterprise/investigate-a-vm/
[cap-configuration]: https://docs.capsem.org/reference/configuration/
[cap-mcp-root]: https://docs.capsem.org/reference/mcp/
[cap-install]: https://docs.capsem.org/getting-started/installation/
[cap-sdk]: https://docs.capsem.org/sdk/
[cap-cli]: https://docs.capsem.org/reference/cli/
[cap-mcp]: https://docs.capsem.org/reference/mcp/#capsem_vm_stop
[cap-proxy]: https://docs.capsem.org/reference/proxy/
[cap-rules]: https://docs.capsem.org/reference/enforcement-rules/
[cap-sigma]: https://docs.capsem.org/guides/enterprise/write-detection-rules/
[cap-errors]: https://docs.capsem.org/sdk/errors/
[cap-repo]: https://github.com/google/capsem/tree/v0.8.0
[cap-timeline-op]: https://github.com/google/capsem/blob/v0.8.0/sdk/python/capsem/_operations/get_vm_timeline.py
[cap-timeline-type]: https://github.com/google/capsem/blob/v0.8.0/crates/capsem-api/src/timeline.rs
[cap-timeline-src]: https://github.com/google/capsem/blob/v0.8.0/crates/capsem-service/src/ledger_routes/timeline.rs
[cap-history-src]: https://github.com/google/capsem/blob/v0.8.0/crates/capsem-service/src/ledger_routes/history.rs
[cap-gateway-src]: https://github.com/google/capsem/blob/v0.8.0/crates/capsem-gateway/src/main.rs
[cap-gateway-auth]: https://github.com/google/capsem/blob/v0.8.0/crates/capsem-gateway/src/auth.rs
[cap-router]: https://github.com/google/capsem/blob/v0.8.0/crates/capsem-service/src/router_runtime.rs
[cap-queries]: https://github.com/google/capsem/blob/v0.8.0/crates/capsem-logger/src/ledger_server/queries.rs
[cap-security-src]: https://github.com/google/capsem/blob/v0.8.0/crates/capsem-service/src/ledger_routes/security.rs
[cap-discovery]: https://github.com/google/capsem/blob/v0.8.0/sdk/python/capsem/_local.py
[cap-discovery-order]: https://github.com/google/capsem/blob/v0.8.0/sdk/python/capsem/discovery.py
[cap-access]: https://github.com/google/capsem/blob/v0.8.0/crates/capsem-service/src/service_peer/access.rs
[cap-approval]: https://github.com/google/capsem/blob/v0.8.0/crates/capsem-proto/src/approval.rs
[cap-approval-route]: https://github.com/google/capsem/blob/v0.8.0/crates/capsem-service/src/approval_routes.rs
[cap-otel-src]: https://github.com/google/capsem/blob/v0.8.0/crates/capsem-telemetry/src/export.rs
[cap-policy-src]: https://github.com/google/capsem/blob/v0.8.0/web/docs/src/content/docs/security/policy.md
[numbat-readme]: https://github.com/perplexityai/numbat/blob/v0.3.0/README.md
[numbat-enforcement]: https://github.com/perplexityai/numbat/blob/v0.3.0/docs/enforcement.md
[gleaner-readme]: https://github.com/perplexityai/gleaner/blob/d8acdce8ea480ce3066ddd59e9630e3c44960227/README.md
[gleaner-main]: https://github.com/perplexityai/gleaner/blob/d8acdce8ea480ce3066ddd59e9630e3c44960227/crates/gleaner/src/main.rs
[gleaner-reference]: https://github.com/perplexityai/gleaner/blob/d8acdce8ea480ce3066ddd59e9630e3c44960227/docs/reference.md
[nightjar-readme]: https://github.com/jayanthkumarak/nightjar/blob/31e330e04706240b10392362f7c7d009e84190eb/README.md
[nightjar-source]: https://github.com/jayanthkumarak/nightjar/blob/31e330e04706240b10392362f7c7d009e84190eb/internal/hunt/source.go#L18-L36
[nightjar-normalize]: https://github.com/jayanthkumarak/nightjar/blob/31e330e04706240b10392362f7c7d009e84190eb/internal/normalize/normalize.go#L100-L137
[nightjar-verdict]: https://github.com/jayanthkumarak/nightjar/blob/31e330e04706240b10392362f7c7d009e84190eb/internal/verdict/verdict.go#L150-L180
[nightjar-triage]: https://github.com/jayanthkumarak/nightjar/blob/31e330e04706240b10392362f7c7d009e84190eb/internal/triage/triage.go#L30-L48
[nightjar-store-schema]: https://github.com/jayanthkumarak/nightjar/blob/31e330e04706240b10392362f7c7d009e84190eb/internal/store/sqlite.go#L18-L142
[nightjar-cockpit-auth]: https://github.com/jayanthkumarak/nightjar/blob/31e330e04706240b10392362f7c7d009e84190eb/internal/cockpit/server.go#L228-L302
[nightjar-engine]: https://github.com/jayanthkumarak/nightjar/blob/31e330e04706240b10392362f7c7d009e84190eb/internal/engine/engine.go#L143-L205
[nightjar-store]: https://github.com/jayanthkumarak/nightjar/blob/31e330e04706240b10392362f7c7d009e84190eb/internal/store/sqlite.go#L376-L450
[nightjar-slicer]: https://github.com/jayanthkumarak/nightjar/blob/31e330e04706240b10392362f7c7d009e84190eb/internal/hunt/slicer.go#L79-L120
[nightjar-gleaner]: https://github.com/jayanthkumarak/nightjar/blob/31e330e04706240b10392362f7c7d009e84190eb/internal/gleaner/adapter.go#L139-L260
[nightjar-gleaner-fixed]: https://github.com/jayanthkumarak/nightjar/blob/12f90fe/internal/gleaner/adapter.go
[nightjar-cockpit]: https://github.com/jayanthkumarak/nightjar/blob/31e330e04706240b10392362f7c7d009e84190eb/internal/cockpit/server.go#L41-L78
[otel-genai]: https://github.com/open-telemetry/semantic-conventions-genai
