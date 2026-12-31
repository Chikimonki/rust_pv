//! Differential test: Rust Ed25519 signs the same message as the frozen
//! golden Zig/LuaJIT PartyVault, and the two signatures must be
//! byte-for-byte identical.
//!
//! Finding: the golden capture signs the message with a trailing newline
//! (`echo` adds it). The Lua test_attestation.lua signs bare. Same keypair,
//! one byte different, two different signatures:
//!   bare message   → be95b2f2… (test_attestation.lua)
//!   message + "\n" → eea6231a… (golden capture)
//! The differential uses the newline version to match the golden.

use partyvault::crypto::{load_keypair, sign_attestation};
use std::path::PathBuf;

const GOLDEN_MESSAGE: &str = "LEI|5493001KJTIIGC8Y1R12|Herausgebergemeinschaft\n";

const GOLDEN_SIGNATURE_HEX: &str = "eea6231ae1eae6b4b60d5e5c113fab463b9f9fc28bd0617756dd5616cb92a1c6c9d558c37aa3d588c624bb88ed2be4ec21422f474c6b622c707c433261cc4707";

#[test]
fn differential_matches_golden_signature() {
    let seed_bytes = load_seed();
    let keypair = load_keypair(&seed_bytes);
    let signature = sign_attestation(&keypair, GOLDEN_MESSAGE);
    assert_eq!(
        signature, GOLDEN_SIGNATURE_HEX,
        "Rust signature must match the golden Zig signature"
    );
}

/// Read the 32-byte Ed25519 seed from the frozen golden reference's
/// output/keypair.txt. Format: SEED:<64 hex>|PUBLIC:<64 hex>
fn load_seed() -> [u8; 32] {
    let golden_dir = std::env::var("PV_GOLDEN_DIR")
        .unwrap_or_else(|_| "/mnt/d/dsh-work/partyvault".to_string());
    let path = PathBuf::from(&golden_dir).join("output/keypair.txt");
    let content = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read {}: {}", path.display(), e));

    let seed_hex = find_seed_hex(&content).unwrap_or_else(|| {
        panic!(
            "no SEED label in {} — format starts {:?}",
            path.display(),
            &content[..content.len().min(8)]
        )
    });

    if seed_hex.len() != 64 {
        panic!("seed hex must be 64 chars, got {}", seed_hex.len());
    }
    let mut seed = [0u8; 32];
    for i in 0..32 {
        seed[i] = u8::from_str_radix(&seed_hex[i * 2..i * 2 + 2], 16)
            .unwrap_or_else(|_| panic!("invalid hex: {}", &seed_hex[i * 2..i * 2 + 2]));
    }
    seed
}

/// Look for the seed hex under any of the possible labels — the golden
/// keypair.txt uses SEED: (colon); older or alternate formats use SEED=.
fn find_seed_hex(s: &str) -> Option<String> {
    for label in ["SEED:", "SEED=", "secret:", "secret=", "SECRET:", "SECRET="] {
        if let Some(pos) = s.find(label) {
            let rest = &s[pos + label.len()..];
            let end = rest.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(rest.len());
            let hex = &rest[..end];
            if hex.len() == 64 {
                return Some(hex.to_string());
            }
        }
    }
    None
}
