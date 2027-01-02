//! A relay link (VAULT-MESSAGING §3.4.1 rule U, 0.90.3): the vault's relay
//! key `old` was replaced by `new`, and both signed it. A
//! `relay.address.update` carries the chain of them, `relay_links`, from
//! the key the update was deposited with to the one it announces.
//!
//! ```text
//! {"v":1,"suite":2,"old","new","sig_old","sig_new"}
//! m       = "vettid/vms/2/relay-rotate" || old (32) || new (32)
//! sig_old = Ed25519(old, m)        sig_new = Ed25519(new, m)
//! ```
//!
//! As in the identity link, `v` and `suite` are not bytes of `m`: the
//! label binds suite 2, and `v` 1 is this layout. Any other `v` or
//! `suite`, or a missing one, is refused, not reinterpreted.
//!
//! This is the vault's `vms/handshake/relaylink.go`, and it reproduces the
//! vault's `relay_rotate.json`. What the device keeps of a chain (rule C's
//! seen links) and how it follows one are the caller's.
//!
//! Pure functions: nothing here stores, sends or logs. The keys are public
//! keys; nothing here is secret.

use ed25519_dalek::{SigningKey, VerifyingKey};

use crate::strict_json::{self, Builder, JsonError, Object};
use crate::suite::{sign, LABEL_RELAY_ROTATE, SUITE_2};

/// The most links a chain may carry, and the fewest is one (rule U, §6.2).
pub const MAX_RELAY_LINKS: usize = 32;

const KEY_SIZE: usize = 32;
const SIG_SIZE: usize = 64;

/// Why a chain was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RelayLinkError {
    /// The message as a whole is malformed (a member twice, JSON that
    /// isn't valid, `relay_links` not an array): malformed wins over
    /// `relay_unlinked` (rule U, "Precedence").
    Malformed,
    /// `relay_unlinked`: a link's form, its `v` or `suite`, the count, a
    /// signature, `old` = `new`, a break, a repeated key, or an end.
    Unlinked,
}

impl std::fmt::Display for RelayLinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed relay links",
            Self::Unlinked => "relay links refused",
        })
    }
}

impl std::error::Error for RelayLinkError {}

/// One relay link. Parsed strictly; [`RelayLink::verify`] checks it.
#[derive(Clone, PartialEq, Eq)]
pub struct RelayLink {
    old: [u8; KEY_SIZE],
    new: [u8; KEY_SIZE],
    sig_old: [u8; SIG_SIZE],
    sig_new: [u8; SIG_SIZE],
}

impl std::fmt::Debug for RelayLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RelayLink")
    }
}

fn message(old: &[u8; KEY_SIZE], new: &[u8; KEY_SIZE]) -> [u8; 2 * KEY_SIZE] {
    let mut m = [0u8; 2 * KEY_SIZE];
    m[..KEY_SIZE].copy_from_slice(old);
    m[KEY_SIZE..].copy_from_slice(new);
    m
}

/// A form fault that the strict parse of the whole message refuses is
/// [`RelayLinkError::Malformed`]; any other is the link's own.
fn form(e: JsonError) -> RelayLinkError {
    match e {
        JsonError::Duplicate | JsonError::Syntax | JsonError::Utf8 | JsonError::Bom | JsonError::Depth | JsonError::Surrogate => RelayLinkError::Malformed,
        _ => RelayLinkError::Unlinked,
    }
}

fn bytes_of<const N: usize>(o: &Object<'_>, name: &str) -> Result<[u8; N], RelayLinkError> {
    o.base64(name, Some(N)).map_err(form)?.try_into().map_err(|_| RelayLinkError::Unlinked)
}

impl RelayLink {
    /// Signs a link from `old` to `new`: the vault's side, for tests.
    pub fn create(old: &SigningKey, new: &SigningKey) -> Result<Self, RelayLinkError> {
        let (o, n) = (old.verifying_key().to_bytes(), new.verifying_key().to_bytes());
        if o == n {
            return Err(RelayLinkError::Unlinked);
        }
        let m = message(&o, &n);
        Ok(Self { old: o, new: n, sig_old: sign::sign(old, LABEL_RELAY_ROTATE, &m), sig_new: sign::sign(new, LABEL_RELAY_ROTATE, &m) })
    }

    /// Parses one link strictly, from an element of a message already
    /// checked by [`strict_json::parse_object`]: `v` the number 1, `suite`
    /// the number 2, the keys and signatures canonical standard base64 of
    /// exactly 32 and 64 bytes. Other members are ignored (§10.1). It does
    /// not verify it.
    pub fn parse(raw: &str, level: usize) -> Result<Self, RelayLinkError> {
        let o = strict_json::as_object(raw, level).map_err(form)?;
        o.uint("v", 1, 1).map_err(form)?;
        o.uint("suite", u64::from(SUITE_2), u64::from(SUITE_2)).map_err(form)?;
        Ok(Self { old: bytes_of(&o, "old")?, new: bytes_of(&o, "new")?, sig_old: bytes_of(&o, "sig_old")?, sig_new: bytes_of(&o, "sig_new")? })
    }

    /// Both signatures verify (`verify_strict`), and `old` ≠ `new`.
    pub fn verify(&self) -> Result<(), RelayLinkError> {
        if self.old == self.new {
            return Err(RelayLinkError::Unlinked);
        }
        let m = message(&self.old, &self.new);
        for (k, sig) in [(&self.old, &self.sig_old), (&self.new, &self.sig_new)] {
            let key = VerifyingKey::from_bytes(k).map_err(|_| RelayLinkError::Unlinked)?;
            sign::verify(&key, LABEL_RELAY_ROTATE, &m, sig).map_err(|_| RelayLinkError::Unlinked)?;
        }
        Ok(())
    }

    /// The link as the wire carries it, in rule U's member order.
    pub fn marshal(&self) -> String {
        Builder::new()
            .uint("v", 1)
            .uint("suite", u64::from(SUITE_2))
            .base64("old", &self.old)
            .base64("new", &self.new)
            .base64("sig_old", &self.sig_old)
            .base64("sig_new", &self.sig_new)
            .finish()
    }

    pub fn old_key(&self) -> &[u8; KEY_SIZE] {
        &self.old
    }

    pub fn new_key(&self) -> &[u8; KEY_SIZE] {
        &self.new
    }
}

/// The links of a `relay_links` member given as its elements' raw text
/// ([`Object::array`] of a checked message, at nesting `level`): 1 to
/// [`MAX_RELAY_LINKS`], each parsed, none verified.
pub fn parse_links(raw: &[&str], level: usize) -> Result<Vec<RelayLink>, RelayLinkError> {
    let links = raw.iter().map(|r| RelayLink::parse(r, level)).collect::<Result<Vec<_>, _>>()?;
    if links.is_empty() || links.len() > MAX_RELAY_LINKS {
        return Err(RelayLinkError::Unlinked);
    }
    Ok(links)
}

/// Checks a chain as rule U requires: 1 to [`MAX_RELAY_LINKS`] links, each
/// verifying, each `old` the previous `new`, no key twice (so A→B→A, and a
/// chain whose first `old` is its last `new`, are refused), the first
/// `old` `first` (the key the message was deposited with) and the last
/// `new` `last` (the key it announces, an update's `relay.pk`).
pub fn verify_chain(first: &[u8; KEY_SIZE], last: &[u8; KEY_SIZE], chain: &[RelayLink]) -> Result<(), RelayLinkError> {
    if chain.is_empty() || chain.len() > MAX_RELAY_LINKS {
        return Err(RelayLinkError::Unlinked);
    }
    let mut cur = first;
    let mut seen = vec![first];
    for l in chain {
        l.verify()?;
        if l.old != *cur || seen.contains(&&l.new) {
            return Err(RelayLinkError::Unlinked);
        }
        seen.push(&l.new);
        cur = &l.new;
    }
    if cur != last {
        return Err(RelayLinkError::Unlinked);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
