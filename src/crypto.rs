use blake3::Hasher;
use ring::rand::SystemRandom;
use ring::signature::Ed25519KeyPair;

/// Generate a new Ed25519 keypair
pub fn generate_keypair() -> Ed25519KeyPair {
    let rng = SystemRandom::new();
    let pkcs8_bytes = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    Ed25519KeyPair::from_pkcs8(pkcs8_bytes.as_ref()).unwrap()
}

/// Load keypair from raw 32‑byte seed
pub fn load_keypair(seed_bytes: &[u8]) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(seed_bytes).unwrap()
}

/// Compute BLAKE3 fingerprint
pub fn blake3_fingerprint(data: &[u8]) -> String {
    let mut hasher = Hasher::new();
    hasher.update(data);
    let hash = hasher.finalize();
    hex::encode(hash.as_bytes())
}

/// Sign a party attestation message
pub fn sign_attestation(keypair: &Ed25519KeyPair, message: &str) -> String {
    let signature = keypair.sign(message.as_bytes());
    hex::encode(signature.as_ref())
}
