# Canonical JSON for Communiqué Signing

Before computing `canonical_hash` and signing, every communiqué is serialized to a deterministic byte sequence so independent implementations agree on exactly what gets hashed.

## Rules

1. **Field set**: serialize every field of the envelope EXCEPT `signatures` and `canonical_hash`.
2. **Object key ordering**: keys of every object (including nested) sorted ascending by Unicode codepoint.
3. **Array order**: preserve as-authored. Do NOT sort arrays.
4. **Strings**: UTF-8, JSON-escaped per RFC 8259. Shortest escape where multiple are valid (e.g. `\n` not `\u000a`). Non-ASCII characters emitted as raw UTF-8 bytes, not `\uXXXX` escapes.
5. **Numbers**: integers as decimal, no leading zeros, no `+`, no trailing `.0`. No floats in this schema — if a field needs a fraction, encode as a string.
6. **Booleans / null**: `true`, `false`, `null` literals.
7. **Timestamps**: ISO 8601 with `Z` suffix for UTC. No local offsets. Second precision minimum; sub-second allowed as fractional.
8. **No whitespace**: zero spaces, zero newlines, zero indentation between tokens.
9. **Empty objects/arrays**: `{}` and `[]`.

This matches RFC 8785 (JSON Canonicalization Scheme, JCS) with one deviation: JCS mandates `\uXXXX` escapes for non-ASCII; we take raw UTF-8. Implementations picking a JCS library should check that setting.

## Hash

```
canonical_hash = base64url( SHA-256( canonical_bytes ) )
```

Base64url per RFC 4648 §5, no padding.

## Signature

```
sig = base64url( ed25519_sign( private_key, canonical_bytes ) )
```

Note: we sign over `canonical_bytes`, not over `canonical_hash`. The hash exists in the envelope as a cheap integrity check and a short handle; the signature is over the full bytes to defeat hash-collision attacks on the handle.

## Verification sequence

A receiver that gets an envelope:

1. Parse JSON.
2. Pull signatures out.
3. Pull canonical_hash out.
4. Re-canonicalize the remaining object per the rules above → `canonical_bytes'`.
5. Compute `SHA-256( canonical_bytes' )` → compare base64url against `canonical_hash`. Mismatch → reject.
6. For each signature:
   a. Resolve `signer_id` → `agent_card`.
   b. Resolve `kid` → `verification_keys[]` entry with `status == "active"` and current time within `[not_before, not_after]`.
   c. `ed25519_verify( public_key, canonical_bytes', sig_bytes )`.
   d. Any failure → reject the signature; do not accept partial trust.
7. Require at least one valid signature from an agent whose `id` matches `sender.id`. Co-signatures from relayed agents are allowed and MAY be recorded, but are not sufficient.

## Why this design

- **Deterministic:** independent implementations in Rust, Go, TS, Dart all compute the same bytes.
- **Rotatable:** `kid` indirection lets a seat rotate keys without invalidating historical envelopes (old kids stay verifiable, new envelopes sign with new kid).
- **Relay-safe:** a relaying agent cannot modify payload without invalidating the signature. The relay can add itself to `provenance.relay_chain` BEFORE the sender signs, but the sender signs the resulting bytes — so what the receiver verifies is exactly what the sender saw at sign time.
- **Receiver-responsible:** receivers that accept unsigned or unverifiable envelopes are breaking the protocol, not the format. Loud rejection is the right failure.
