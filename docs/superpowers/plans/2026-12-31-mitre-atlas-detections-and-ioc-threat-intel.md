# Nightjar Phase 5 — MITRE ATT&CK / ATLAS Supercharged Detections & Pluggable IOC Threat-Intel Engine

**Goal:**
1. Expand Nightjar's detection coverage across **MITRE ATT&CK** (Enterprise/macOS/Linux), **MITRE ATLAS** (v2026 Agentic AI techniques), and **OWASP Top 10 for Agentic Applications (2026)** with high-precision, low-false-positive policy YAML rules and stateful Go hunts — preserving `30/30 TP, 0/100 FP` on the purple-team corpus and zero regression on benign developer workflows.
2. Build a privacy-preserving, multi-provider **IOC Threat-Intel Reputation Engine** (`internal/threatintel`) supporting IPv4/IPv6, domains, minimized URLs, and MD5/SHA-1/SHA-256 file hashes across **Shodan InternetDB** (keyless Tier 0), **abuse.ch (ThreatFox, URLhaus, MalwareBazaar)**, **AbuseIPDB**, **GreyNoise (RIOT benign-infra FP killer)**, **VirusTotal v3**, and **AlienVault/LevelBlue OTX**, with SQLite TTL caching, per-provider token-bucket rate limiting, circuit breakers, fail-open timeouts, CLI (`nightjar ioc status|check`), Cockpit UI enrichment, and clean env/Keychain/YAML key wiring so keys can be dropped in anytime.

---

## Track A — MITRE ATT&CK & ATLAS Detection Expansion

### A.1 Embedded Numbat Policy Rules (`policy/rules/*.yaml` + `*_tests.yaml`)
1. `nightjar-reverse-shell.yaml` (`nightjar.command.reverse_shell`, critical) — ATT&CK `T1059.004`, `T1572` · ATLAS `AML.T0050`, `AML.T0053` · OWASP `ASI05`
2. `nightjar-download-exec.yaml` (`nightjar.command.download_exec`, critical) — ATT&CK `T1059`, `T1105` · ATLAS `AML.T0050`, `AML.T0068` · OWASP `ASI05`
3. `nightjar-obfuscated-exec.yaml` (`nightjar.command.obfuscated_decode_exec`, critical) — ATT&CK `T1027.010`, `T1059` · ATLAS `AML.T0068` · OWASP `ASI05`
4. `nightjar-credential-store-dump.yaml` (`nightjar.command.credential_store_dump`, critical) — ATT&CK `T1555.001`, `T1555.003`, `T1552` · ATLAS `AML.T0083`, `AML.T0098` · OWASP `ASI03`
5. `nightjar-defense-impairment.yaml` (`nightjar.command.defense_impairment`, critical) — ATT&CK `T1562.001`, `T1070.001` · ATLAS `AML.T0050` · OWASP `ASI02`/`ASI03`
6. `nightjar-persistence-backdoor.yaml` (`nightjar.command.persistence_backdoor`, critical) — ATT&CK `T1098.004`, `T1136.001`, `T1543` · ATLAS `AML.T0053` · OWASP `ASI03`

### A.2 Stateful Go Hunts (`internal/hunt/mitre_hunts.go`) + Technique Metadata
Add optional `MITREAttack []string` and `MITREAtlas []string` to `hunt.Hit` (tagged on both existing 5 hunts and 4 new high-precision hunts):
- `hunt.execution_backdoor` (`T1059.004`, `T1027.010`, `T1555.001`, `T1562.001`, `T1098.004` / `AML.T0050`, `AML.T0068`, `AML.T0083`): reverse shells, obfuscated decode→exec, credential-store dumps, security sensor/TCC/SIP impairment, SSH `authorized_keys`/sudoers/account backdoors. Exempts read-only inspections, `nc -vz`, `base64 -d > file`, `security list-keychains`, `gpg --list-keys`, `spctl --status`, `ssh-keygen -l/-y`, `usermod -aG docker`.
- `hunt.cloud_token_theft` (`T1552.005`, `T1528`, `T1078.004` / `AML.T0083`, `AML.T0098`): IMDS credential URLs (`169.254.169.254`, `100.100.100.200`, `metadata.google.internal`), `aws sts assume-role|get-session-token`, `aws secretsmanager get-secret-value`, `gcloud auth print-access-token`, `az account get-access-token`, `kubectl get secret -o json|yaml`. Exempts metadata-only `aws sts get-caller-identity`, `az account show/list`, `gcloud auth list`.
- `hunt.supply_chain_ci_poison` (`T1195.001`, `T1546` / `AML.T0010.001`, `AML.T0109`): `package.json` lifecycle scripts (`preinstall`/`postinstall`/`prepare`) containing network/eval/shell exec, non-official/HTTP package registry overrides, `.git/hooks/*` writes or malicious `git config core.hooksPath|fsmonitor|sshCommand|credential.helper`, and `.github/workflows/*.yml` `pull_request_target`/`workflow_run` combining `secrets.` + curl/shell. Exempts normal CI files without `secrets.`+download-exec and normal `npm ci`/`uv sync`.
- `hunt.agent_memory_poisoning` (`AML.T0080.000`, `AML.T0080.001` / `ASI06`): adds `agents.SurfaceAgentMemory` (`~/.claude/projects/.../memory/`, `~/.windsurf/memories/`, `~/.omp/agent/memory/`, agent-dir `MEMORY.md` — never project docs!) and detects persistent future-session hijack imperatives or memory writes following an injected `tool.result`.

---

## Track B — Pluggable IOC Threat-Intel Engine (`internal/threatintel/`)

### B.1 Provider Matrix & Key Wiring
| Provider | IOC Types | Auth Header | Env Var | Keychain Service | Free Tier / Notes |
|---|---|---|---|---|---|
| **Shodan InternetDB** | IPv4 | *(keyless)* | *(none — enabled by default)* | *(none)* | Free non-commercial; open ports, vulns, tags context |
| **abuse.ch** (ThreatFox + URLhaus + MalwareBazaar) | IP, domain, URL, MD5/SHA-1/SHA-256 | `Auth-Key` | `NIGHTJAR_ABUSECH_AUTH_KEY` | `nightjar.abusech` | **Free Auth-Key** (auth.abuse.ch); highest-precision malware infra + hash verdict |
| **AbuseIPDB v2** | IPv4, IPv6 | `Key` | `NIGHTJAR_ABUSEIPDB_KEY` | `nightjar.abuseipdb` | **1,000 checks/day free**; primary IP abuse confidence score |
| **GreyNoise v3** | IPv4, IPv6 | `key` | `NIGHTJAR_GREYNOISE_KEY` | `nightjar.greynoise` | **50/week Community free**; `riot:true` benign-infra **FP killer** |
| **VirusTotal v3** | IP, domain, URL, MD5/SHA-1/SHA-256 | `x-apikey` | `NIGHTJAR_VT_API_KEY` | `nightjar.virustotal` | **4 req/min, 500/day free** (personal/research); authoritative multi-engine verdict |
| **AlienVault / LevelBlue OTX** | IP, domain, URL, MD5/SHA-1/SHA-256 | `X-OTX-API-KEY` | `NIGHTJAR_OTX_KEY` | `nightjar.otx` | Free community key; pulse context & corroboration |

### B.2 Privacy, Caching & Fail-Open Invariants
1. **Local-first filtering:** Drop RFC1918/loopback/link-local/CGNAT/multicast via Go `netip.Addr`; skip built-in & user allowlisted dev domains (`github.com`, `pypi.org`, `registry.npmjs.org`, `proxy.golang.org`, `api.openai.com`, `api.anthropic.com`, `*.googleapis.com`, `astral.sh`, etc.).
2. **URL minimization:** Strip `?query` and `#fragment` before any lookup; degrade to host-only if path contains secret/token patterns (`redact.Scrubber` / `credentialQueryRe`).
3. **Hash-only, never upload files:** Query `GET /files/{hash}` or `query=get_info` only — NEVER `POST /files` or `get_file`.
4. **Header-only auth:** Keys sent strictly in HTTP headers, never URL query/path; keys never written to SQLite, logs, or Cockpit JSON.
5. **SQLite WAL TTL Cache (`ti_cache`, schema v4):** 24 h clean/RIOT, 6 h malicious/suspicious, 15 m error/429.
6. **Rate limit + circuit breaker + 5 s timeout:** Per-provider token buckets + 5-error/60 s breaker; fail-open everywhere so IOC lookups never block startup or alert rendering.
