//! Labelled Ed25519 signatures (VAULT-MESSAGING §4.1): the signature is
//! over `label ‖ msg`, so a signature for one purpose never verifies for
//! another.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use super::SuiteError;

/// The identity key `ik` for a 32-byte seed (§3.2).
pub fn identity_from_seed(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed)
}

/// `label ‖ msg`, in a buffer of its final size that is wiped when dropped
/// (`msg` can hold a secret, such as an ICE configuration's credentials).
fn labelled(label: &str, msg: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut m = Zeroizing::new(Vec::with_capacity(label.len() + msg.len()));
    m.extend_from_slice(label.as_bytes());
    m.extend_from_slice(msg);
    m
}

/// Sign `label ‖ msg`.
pub fn sign(key: &SigningKey, label: &str, msg: &[u8]) -> [u8; 64] {
    key.sign(&labelled(label, msg)).to_bytes()
}

/// Verify a signature over `label ‖ msg`. `verify_strict`: as Go's
/// `ed25519.Verify` (S < L), and also refusing small-order keys and R,
/// which an honest key never produces.
pub fn verify(key: &VerifyingKey, label: &str, msg: &[u8], sig: &[u8]) -> Result<(), SuiteError> {
    let sig = Signature::from_slice(sig).map_err(|_| SuiteError::Signature)?;
    key.verify_strict(&labelled(label, msg), &sig).map_err(|_| SuiteError::Signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suite::vectors;

    /// RFC 8032 §7.1, TEST 1 (empty message) and TEST 2 (one byte).
    const RFC8032: [(&str, &str, &str, &str); 2] = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
    ];

    fn hex32(s: &str) -> [u8; 32] {
        hex::decode(s).expect("hex").try_into().expect("32 bytes")
    }

    /// With an empty label, `sign` and `verify` are plain Ed25519 over the
    /// message: RFC 8032's keys, signatures and verification, exactly.
    #[test]
    fn sign_and_verify_match_rfc_8032() {
        for (seed, public, msg, sig) in RFC8032 {
            let key = identity_from_seed(&hex32(seed));
            assert_eq!(hex::encode(key.verifying_key().as_bytes()), public);
            let msg = hex::decode(msg).unwrap();
            assert_eq!(hex::encode(sign(&key, "", &msg)), sig);
            let vk = VerifyingKey::from_bytes(&hex32(public)).unwrap();
            assert!(verify(&vk, "", &msg, &hex::decode(sig).unwrap()).is_ok());
            // One bit off in the message, or under a label, fails.
            assert!(verify(&vk, "", b"x", &hex::decode(sig).unwrap()).is_err() || msg == b"x");
            assert!(verify(&vk, "l", &msg, &hex::decode(sig).unwrap()).is_err());
        }
    }

    /// What `verify_strict` refuses: a small-order key, a small-order R, or
    /// both, each a vector the plain Ed25519 check accepts (so each case
    /// fails if `verify` stops being strict); and S >= L, which both checks
    /// refuse in ed25519-dalek 3 (kept as a guard on canonical S).
    #[test]
    fn verify_refuses_small_order_and_non_canonical_s() {
        use ed25519_dalek::Verifier;
        fn sig64(s: &str) -> [u8; 64] {
            hex::decode(s).expect("hex").try_into().expect("64 bytes")
        }
        // The identity point (order 1), encoded.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let small = VerifyingKey::from_bytes(&identity).expect("the identity point decodes");

        // Both: the identity as the key and as R, with S = 0. The
        // cofactorless equation holds for any message.
        let mut forged = [0u8; 64];
        forged[..32].copy_from_slice(&identity);
        for msg in [&b""[..], b"any message"] {
            assert!(small.verify(msg, &Signature::from_bytes(&forged)).is_ok(), "the plain check accepts a small-order key and R");
            assert!(verify(&small, "", msg, &forged).is_err(), "a small-order key and R");
        }

        // R only: TEST 1's key, the empty message, R = the identity and
        // S = k*a mod L (k = H(R || A || M)), so [S]B = R + [k]A holds.
        let (seed, public, msg, _) = RFC8032[0];
        let key = identity_from_seed(&hex32(seed));
        let vk = VerifyingKey::from_bytes(&hex32(public)).unwrap();
        let msg = hex::decode(msg).unwrap();
        let r_only = sig64(
            "0100000000000000000000000000000000000000000000000000000000000000\
             756cf9b1d6f0d7a979b9d2af3dc2bc1294ec7cb6daa20eaff534c024fc57920f",
        );
        assert!(vk.verify(&msg, &Signature::from_bytes(&r_only)).is_ok(), "the plain check accepts a small-order R");
        assert!(verify(&vk, "", &msg, &r_only).is_err(), "a small-order R");

        // A only: the identity as the key, R = the basepoint and S = 1, so
        // [1]B = B + [k]identity holds for any message.
        let a_only = sig64(
            "5866666666666666666666666666666666666666666666666666666666666666\
             0100000000000000000000000000000000000000000000000000000000000000",
        );
        for msg in [&b""[..], b"any message"] {
            assert!(small.verify(msg, &Signature::from_bytes(&a_only)).is_ok(), "the plain check accepts a small-order key");
            assert!(verify(&small, "", msg, &a_only).is_err(), "a small-order key");
        }

        // S + L (the group order): the same signature, non-canonical.
        const L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0x10,
        ];
        let good = sign(&key, "", &msg);
        let mut high = good;
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(high[32 + i]) + u16::from(L[i]) + carry;
            high[32 + i] = v as u8;
            carry = v >> 8;
        }
        assert_eq!(carry, 0);
        assert!(verify(&vk, "", &msg, &good).is_ok());
        assert!(vk.verify(&msg, &Signature::from_bytes(&high)).is_err(), "the plain check refuses S >= L");
        assert!(verify(&vk, "", &msg, &high).is_err(), "S >= L");
    }

    /// keys.json: each identity seed gives its `ik` public key.
    #[test]
    fn identity_keys_vector() {
        use base64::Engine;
        let v = vectors::load("keys");
        for party in ["vault", "initiator"] {
            let ik = identity_from_seed(&vectors::seed(&v[party]["ik_seed_hex"]));
            assert_eq!(
                base64::engine::general_purpose::STANDARD.encode(ik.verifying_key().as_bytes()),
                v[party]["ik_pk_b64"].as_str().unwrap(),
                "{party}"
            );
        }
    }

    /// keys.json: each relay seed gives its relay key and mailbox id (the
    /// relay crate's §3.2 derivation).
    #[test]
    fn relay_keys_vector() {
        let v = vectors::load("keys");
        for party in ["vault", "initiator"] {
            let key = ed25519_dalek::SigningKey::from_bytes(&vectors::seed(&v[party]["relay_seed_hex"]));
            assert_eq!(vettid_relay::auth::encode_key(&key.verifying_key()), v[party]["relay_pk_b64"].as_str().unwrap(), "{party}");
            assert_eq!(vettid_relay::auth::mailbox_id(&key.verifying_key()), v[party]["mailbox"].as_str().unwrap(), "{party}");
        }
    }

    /// A signature verifies only for its own label, message and key.
    #[test]
    fn labels_bind_signatures() {
        let k = identity_from_seed(&[4; 32]);
        let sig = sign(&k, "vettid/vms/2/sig-resp", b"th");
        assert_eq!(verify(&k.verifying_key(), "vettid/vms/2/sig-resp", b"th", &sig), Ok(()));
        assert_eq!(verify(&k.verifying_key(), "vettid/vms/2/sig-fin", b"th", &sig), Err(SuiteError::Signature));
        assert_eq!(verify(&k.verifying_key(), "vettid/vms/2/sig-resp", b"tx", &sig), Err(SuiteError::Signature));
        let other = identity_from_seed(&[5; 32]);
        assert_eq!(verify(&other.verifying_key(), "vettid/vms/2/sig-resp", b"th", &sig), Err(SuiteError::Signature));
        assert_eq!(verify(&k.verifying_key(), "vettid/vms/2/sig-resp", b"th", &sig[..63]), Err(SuiteError::Signature));
    }
}
