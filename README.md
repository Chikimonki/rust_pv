# rust_pv — Rust PartyVault

A Rust port of [PartyVault](https://github.com/Chikimonki/partyvault) — the
cryptographic party identity service (Zig / LuaJIT / Perl / Julia).

**Differential-tested against the frozen golden reference.**

---

## What this is

The original PartyVault is the golden reference — a multi-language pipeline
(Perl ingestion → Zig Ed25519/BLAKE3 crypto → LuaJIT regulatory rules →
Julia analytics). This repository is an independent Rust implementation
of the cryptographic layer, verified byte-for-byte against the golden
Zig signatures.

The port follows the same discipline as the
[Gullwing Protocol](https://github.com/Chikimonki/Gullwing-Protocol) rebuild
([cormorant](https://github.com/Chikimonki/cormorant)): the golden reference
is frozen and never modified; every new implementation is differential-tested
against it; disagreements are resolved against the format specification,
not against either implementation.

---

## Status

| Layer | Status |
| :--- | :--- |
| Ed25519 sign / verify (`ring`) | ✅ **differential vs golden Zig — PASS** |
| BLAKE3 fingerprint | ✅ implemented |
| Keypair load / generate | ✅ implemented |
| Perl ingestion, LuaJIT rules, Julia analytics | not yet ported |

---

## The differential finding — a one-byte newline

Ed25519 is deterministic: same keypair + same message bytes → same
signature, every time. Two signatures that differed would indicate either a
key mismatch or a message mismatch. Same keypair here (`8d5e79f7…`), so the
message differed.

The golden capture signs the message with a trailing newline (`echo` adds
it); the Lua `test_attestation.lua` signs the bare message. Same keypair,
one byte different, two different signatures:

| Message | Signature |
| :--- | :--- |
| `LEI\|5493001KJTIIGC8Y1R12\|Herausgebergemeinschaft` | `be95b2f2…` (`test_attestation.lua`) |
| `LEI\|5493001KJTIIGC8Y1R12\|Herausgebergemeinschaft\n` | `eea6231a…` (golden capture) |

The Rust `ring` implementation signs the newline version and matches the
golden Zig signature **byte-for-byte** — `eea6231a…`.

This is not a crypto discrepancy — both implementations are correct
RFC 8032. It is a message-input discrepancy, caught by the differential
test exactly as designed.

---

## The differential test

```bash
cd /mnt/d/dsh-work/rust_pv
cargo test --test differential_crypto


The test reads the 32-byte Ed25519 seed from the frozen golden reference's
output/keypair.txt (format: SEED:<64 hex>|PUBLIC:<64 hex>), signs the
golden message with Rust ring, and asserts the signature equals the
golden Zig signature eea6231a….

The production seed is never re-exposed in this repository — the test
reads it from the golden reference on the local disk (PV_GOLDEN_DIR,
default /mnt/d/dsh-work/partyvault).

Build
bash
cargo build --release
Dependencies: ring (Ed25519), blake3, serde, serde_json.

Related repositories
Repository	What
Chikimonki/partyvault	PartyVault golden reference (Zig/LuaJIT/Perl/Julia)
Chikimonki/Gullwing-Protocol	Gullwing — 9-layer binary analysis suite (LuaJIT/Zig)
Chikimonki/cormorant	Rust rebuild of the Gullwing engine
License
MIT

text

## The About panel — description + topics

**Description** (About → gear):

> Rust port of PartyVault — Ed25519 attestation and BLAKE3 fingerprinting, differential-tested byte-for-byte against the frozen Zig/LuaJIT golden reference.

**Topics** (About → gear):
rust ed25519 blake3 cryptography attestation differential-testing partyvault
