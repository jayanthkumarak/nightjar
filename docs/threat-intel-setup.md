# IOC Threat-Intel Setup

Nightjar's IOC reputation engine enriches alerts with external indicators
(public IPs, domains, minimized URLs, and file hashes) observed in an agent
session. It works with **zero configuration**: Shodan InternetDB is keyless
and enabled by default, so `nightjar ioc status` and the Cockpit IOC panel
answer immediately. Add free API keys for the other five providers whenever
you want broader coverage — no restart-time rewiring, no keys in the
database, logs, or Cockpit JSON.

## Providers at a glance

| Provider | IOC types | Tier | Free allowance | Env var | macOS Keychain service | Role |
|---|---|---|---|---|---|---|
| Shodan InternetDB | IP | `tier0_keyless` | Free, keyless (120/min local cap) | none needed | none | Open ports, tags, vulnerabilities for IPs |
| GreyNoise | IP | `tier1_free_key` | Community key, 50/week free (6/min local cap) | `NIGHTJAR_GREYNOISE_KEY` | `nightjar.greynoise.api_key` | RIOT benign-infrastructure signals that kill false positives, plus scanner noise context |
| abuse.ch (ThreatFox, URLhaus, MalwareBazaar) | IP, domain, URL, MD5, SHA-1, SHA-256 | `tier1_free_key` | Free Auth-Key from auth.abuse.ch (60/min local cap) | `NIGHTJAR_ABUSECH_AUTH_KEY` | `nightjar.abusech.auth_key` | Highest-precision malware infrastructure and hash verdicts |
| AbuseIPDB | IP | `tier1_free_key` | 1,000 checks/day free (60/min local cap) | `NIGHTJAR_ABUSEIPDB_KEY` | `nightjar.abuseipdb.api_key` | IP abuse-confidence score and ISP/report context |
| VirusTotal v3 | IP, domain, URL, MD5, SHA-1, SHA-256 | `tier1_free_key` | 4 req/min, 500/day free personal/research (4/min local cap) | `NIGHTJAR_VT_API_KEY` | `nightjar.virustotal.api_key` | Authoritative multi-engine detection verdicts |
| AlienVault / LevelBlue OTX | IP, domain, URL, MD5, SHA-1, SHA-256 | `tier1_free_key` | Free community key (30/min local cap) | `NIGHTJAR_OTX_KEY` | `nightjar.otx.api_key` | Pulse corroboration; OTX alone never marks an IOC malicious |

Paid upgrades are optional everywhere: raising a provider quota (for
example a VirusTotal commercial plan or a GreyNoise paid tier) only changes
the allowance. The env var, Keychain service, and YAML keys below stay the
same.

## Key wiring (in precedence order)

Resolution order per provider: environment variable wins over
`config.yaml`, and macOS Keychain fills any still-empty key lazily on first
use when enabled. Pick **one** method per provider.

### 1. Environment variables (simplest)

```bash
export NIGHTJAR_ABUSECH_AUTH_KEY="..."
export NIGHTJAR_ABUSEIPDB_KEY="..."
export NIGHTJAR_GREYNOISE_KEY="..."
export NIGHTJAR_VT_API_KEY="..."
export NIGHTJAR_OTX_KEY="..."
```

### 2. macOS Keychain (recommended for a long-lived `nightjar watch`)

Set `use_keychain: true` in `config.yaml` (below), then store each key
under your current macOS user account:

```bash
security add-generic-password -a "$USER" -s nightjar.abusech.auth_key -w "YOUR_ABUSECH_AUTH_KEY"
security add-generic-password -a "$USER" -s nightjar.abuseipdb.api_key -w "YOUR_ABUSEIPDB_KEY"
security add-generic-password -a "$USER" -s nightjar.greynoise.api_key -w "YOUR_GREYNOISE_KEY"
security add-generic-password -a "$USER" -s nightjar.virustotal.api_key -w "YOUR_VT_API_KEY"
security add-generic-password -a "$USER" -s nightjar.otx.api_key -w "YOUR_OTX_KEY"
```

Keychain reads never happen at startup (they can block for seconds); the
service resolves them lazily on the first status or IOC check. To opt out
of Keychain entirely, set `NIGHTJAR_DISABLE_KEYCHAIN=1`.

### 3. config.yaml (least preferred: plaintext on disk)

Add a `threat_intel:` section to `~/.nightjar/config.yaml`. Keep the file
mode `0600`:

```yaml
threat_intel:
  enabled: true
  use_keychain: true
  timeout: 5s
  allow_domains:
    - example.internal
  abusech:
    api_key: ""
  abuseipdb:
    api_key: ""
  greynoise:
    api_key: ""
  virustotal:
    api_key: ""
  otx:
    api_key: ""
  internetdb:
    disabled: false
```

Per-provider `disabled: true` turns a single provider off. Environment
variables override any `api_key` set here for the same provider.

## CLI

```bash
# Provider table (tier, configured, key source/env var, IOC types, role)
# plus SQLite cache counts (active, malicious):
nightjar ioc status
nightjar ioc status --db ~/.nightjar/nightjar.db --json

# Single-IOC reputation check (IP, domain, URL, or MD5/SHA-1/SHA-256 hash):
nightjar ioc check 185.220.101.4
nightjar ioc check https://example.com/path?token=secret
nightjar ioc check d41d8cd98f00b204e9800998ecf8427e --json
```

For URLs the query string and fragment are stripped before lookup, and the
CLI prints a note when that happened.

## Cockpit

- The Inspector shows an **IOC Threat Intelligence** section per alert:
  a cache-only read on selection (SQLite `ti_cache`, zero network latency),
  summary chips, per-IOC verdicts with per-provider detail, and a
  **Check IOCs** button that runs live lookups (CSRF-protected POST,
  per-provider 5s timeout, fail-open) and populates the cache.
- **System** tab, **Threat Intel Providers (IOC Reputation)** card: every
  provider's tier, IOC types, configured status (`Ready (keyless)`,
  `Configured (env:...)`, or `Not configured — set NIGHTJAR_...`), rate
  limit, role, and cache counts. API keys themselves are never displayed.

## Privacy guarantees

- **Local-first filtering:** RFC1918, loopback, link-local, CGNAT, and
  multicast addresses are dropped locally via Go `netip.Addr` and never
  sent anywhere. Built-in developer domains (for example `github.com`,
  `pypi.org`, `registry.npmjs.org`, `proxy.golang.org`) and your
  `allow_domains` are allowlisted locally.
- **URL minimization:** query strings and fragments are stripped before
  any lookup; URLs whose path looks secret-bearing degrade to host-only.
- **Hash-only, never file upload:** file reputation uses hash lookups only
  (`GET /files/{hash}` style queries). Nightjar never uploads file bytes.
- **Header-only auth:** API keys travel strictly in HTTP headers, never in
  URL query parameters or paths, and are never written to SQLite, logs, or
  Cockpit JSON.
- **Caching and fail-open:** SQLite WAL `ti_cache` with TTLs per verdict
  (24h clean/RIOT, 6h malicious/suspicious, 15m error/429). Per-provider
  rate limiting, circuit breakers, and a 5s timeout mean a slow or down
  provider degrades to `unknown` instead of blocking startup or alert
  rendering.
