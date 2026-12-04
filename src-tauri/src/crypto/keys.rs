use rand::rngs::OsRng;
use rand::RngCore;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// A random X25519 private key, from OS-provided cryptographic randomness
/// via `OsRng`: 32 random bytes, as `StaticSecret::random_from_rng` takes
/// them. (x25519-dalek 3 takes a generator of rand_core 0.10, and `OsRng`
/// here is rand 0.8's, so the bytes are drawn here.)
///
/// SECURITY: the buffer is zeroized on drop; the key itself is
/// `ZeroizeOnDrop`, cleared when dropped. The by-value copy handed to
/// `StaticSecret::from` is not wiped, as with `random_from_rng`.
pub fn random_static_secret() -> StaticSecret {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *bytes);
    StaticSecret::from(*bytes)
}

/// Generate a random X25519 keypair for ECDH key exchange.
///
/// Uses OS-provided cryptographic randomness via `OsRng`.
/// The private key is `ZeroizeOnDrop`: it is cleared when dropped.
pub fn generate_x25519_keypair() -> (StaticSecret, PublicKey) {
    let secret = random_static_secret();
    let public = PublicKey::from(&secret);
    (secret, public)
}

/// Compute a shared secret using X25519 ECDH.
///
/// Takes our private key and the peer's public key, returns the 32-byte
/// shared secret. The caller is responsible for deriving an encryption key
/// from this shared secret (e.g., via HKDF) -- never use it directly as
/// an encryption key.
///
/// SECURITY: The returned bytes should be zeroized after use.
pub fn compute_shared_secret(private: &StaticSecret, peer_public: &PublicKey) -> [u8; 32] {
    let shared = private.diffie_hellman(peer_public);
    *shared.as_bytes()
}

/// Generate `n` cryptographically random bytes.
///
/// Uses OS-provided randomness. Panics if the OS RNG fails, which
/// indicates a catastrophic system-level failure.
pub fn generate_random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    OsRng.fill_bytes(&mut buf);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        hex::decode(s).expect("hex").try_into().expect("32 bytes")
    }

    /// RFC 7748 §5.2 (the first X25519 test vector) and §6.1 (Alice and
    /// Bob), through `StaticSecret::from` and `compute_shared_secret`, as
    /// this crate uses them. Each fails if a byte of the result changes.
    #[test]
    fn x25519_matches_rfc_7748() {
        let scalar = StaticSecret::from(hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"));
        let u = PublicKey::from(hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"));
        assert_eq!(
            hex::encode(compute_shared_secret(&scalar, &u)),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );

        let alice = StaticSecret::from(hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
        let bob = StaticSecret::from(hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"));
        let (alice_pub, bob_pub) = (PublicKey::from(&alice), PublicKey::from(&bob));
        assert_eq!(hex::encode(alice_pub.as_bytes()), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        assert_eq!(hex::encode(bob_pub.as_bytes()), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let k = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
        assert_eq!(hex::encode(compute_shared_secret(&alice, &bob_pub)), k);
        assert_eq!(hex::encode(compute_shared_secret(&bob, &alice_pub)), k);
    }

    #[test]
    fn test_keypair_generation() {
        let (secret1, public1) = generate_x25519_keypair();
        let (secret2, public2) = generate_x25519_keypair();

        // Two keypairs should produce different public keys
        assert_ne!(public1.as_bytes(), public2.as_bytes());

        // ECDH should be commutative: A*b == B*a
        let shared1 = compute_shared_secret(&secret1, &public2);
        let shared2 = compute_shared_secret(&secret2, &public1);
        assert_eq!(shared1, shared2);
    }

    #[test]
    fn test_generate_random_bytes() {
        let bytes = generate_random_bytes(32);
        assert_eq!(bytes.len(), 32);

        // Two calls should produce different output (with overwhelming probability)
        let bytes2 = generate_random_bytes(32);
        assert_ne!(bytes, bytes2);
    }

    #[test]
    fn test_generate_random_bytes_zero_length() {
        let bytes = generate_random_bytes(0);
        assert!(bytes.is_empty());
    }
}
