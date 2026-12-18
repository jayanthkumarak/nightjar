# ADR 0014: Encrypt device secrets at rest with AES-256-GCM instead of one-way hashing

Status: accepted 2026-12-18 (owner approval of T1.1 Design v2)

## Context

`docs/PRODUCT_SPEC.md` (task T1.1, line 852) describes device secret
storage as "hashed storage". However, the same specification requires
`cmd/ingest-gateway` to verify `numbat ship` and agent control-plane
requests using HMAC-SHA256 (Hash-based Message Authentication Code using
SHA-256) with the raw device secret (spec lines 71, 173, 207, 274).

A one-way cryptographic hash of the device secret cannot be used to
compute an HMAC-SHA256 digest on the server. Storing `SHA-256(secret)`
and instructing `njagent` to sign with that hex digest would make the
stored hash itself a usable signing key, so a database read leak would
compromise every enrolled device. Storing secrets in plaintext provides
no protection at rest.

## Decision

- **Encrypt device secrets at rest with AES-256-GCM** (Advanced
  Encryption Standard with a 256-bit key in Galois/Counter Mode, an
  authenticated encryption cipher).
- Supply the 32-byte deployment master key to `cmd/ingest-gateway` only,
  via `NJ_SECRET_ENCRYPTION_KEY` (base64-encoded 32 raw bytes, validated
  at start-up). `cmd/api-server` never receives this key and never reads
  or writes device secrets.
- Generate a fresh random 96-bit nonce (unique per-encryption value) for
  every encryption and bind the device's `device_id` as Additional
  Authenticated Data (AAD — authenticated by the cipher tag without
  being encrypted) so ciphertext cannot be copied from one device row to
  another.
- Store the result as `enc:v1:<base64(nonce || ciphertext || tag)>` in
  the existing `devices.secret_hash` column, retaining the column name
  for backward compatibility with migration `00007_devices.sql` and the
  data-model table in `docs/PRODUCT_SPEC.md` (line 594).
- Decrypt device secrets only in memory during HMAC verification and
  secret rotation. Never log plaintext secrets, ciphertext, or master
  key material.
- Enrolment tokens are presented once during installation and are not
  used for HMAC signing, so they continue to be stored as one-way
  SHA-256 hex digests in `enrollment_tokens.hash`.

## Consequences

- A PostgreSQL dump or read-only database compromise without
  `NJ_SECRET_ENCRYPTION_KEY` yields no usable device credentials.
- Rotating `NJ_SECRET_ENCRYPTION_KEY` in the future requires a key-ID
  version prefix (e.g. `enc:v2:`) and a re-encryption pass; the `enc:v1:`
  prefix reserves that format.
- `devices.secret_hash` holds versioned ciphertext rather than a hash,
  which is documented here and in `docs/device-registry.md`.
