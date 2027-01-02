//! VettID messaging, suite 2 (VAULT-MESSAGING §3.2, §4).
//!
//! [`suite`] holds the primitives: the MLKEM768X25519 (X-Wing) KEM,
//! single-shot HPKE base mode, the session AEAD, kids and labelled
//! signatures. [`envelope`] is the v2 envelope (§5): its byte layout,
//! padding and the inner plaintext, read with [`strict_json`].
//! [`handshake`] is the session handshake's initiator side (§6.1–§6.3).
//! [`invite`] reads invitations and pairing codes (§6.4). [`call`] is the
//! wire crypto of call signalling, form 2 (§10.10). [`rotation`] follows
//! the vault's identity rotations (§3.4). The device engine follows in
//! its own module.
//!
//! Nothing here logs. Secret types print nothing in `Debug` and are wiped
//! when dropped.

// curve25519-dalek must be built with its serial backend (RUSTSEC-2026-0620,
// a wrong result in the AVX-512 one); the repository's .cargo/config.toml
// sets the cfg for every crate. A build without it (a RUSTFLAGS or a
// target's rustflags replacing that list, or cargo run from outside the
// repository) stops here.
#[cfg(not(curve25519_dalek_backend = "serial"))]
compile_error!("build with --cfg curve25519_dalek_backend=\"serial\" (.cargo/config.toml): RUSTSEC-2026-0620");

pub mod call;
pub mod envelope;
pub mod handshake;
pub mod invite;
pub mod paircode;
pub mod relay_link;
pub mod rotation;
pub mod strict_json;
pub mod suite;
