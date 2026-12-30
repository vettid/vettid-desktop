//! A vault's identity rotation (VAULT-MESSAGING §3.4): the
//! `identity.rotate` statement, one link of the vault's rotation chain,
//! and the rules a device follows a chain by.
//!
//! ```text
//! {"v":1,"suite":2,"old_ik","new_ik","new_kem","sig_old","sig_new"}
//! m       = old_ik (32) || new_ik (32) || new_kem (1216)
//! sig_old = Ed25519(old_ik, "vettid/vms/2/rotate" || m)
//! sig_new = Ed25519(new_ik, "vettid/vms/2/rotate" || m)
//! ```
//!
//! [`follow`] resolves the links a notice carries against what the device
//! already followed (its stored `ik` and chain): leading links already
//! followed are skipped and must end at the stored `ik`; the first new link
//! starts at the stored `ik`; each link starts where the one before ended;
//! at most 32 links; never back to a key already held. A second valid
//! successor of a key ([`RotationError::Conflict`]) comes before every
//! other refusal: two copies of the vault are rotating, and the device
//! keeps neither (what it then does is the session's, not this module's).
//!
//! A [`RotationError::Body`] or [`RotationError::Chain`] is also what a
//! notice delivered out of order gets (a later chain followed first makes
//! an earlier notice end behind the stored `ik`): its caller drops it.
//! Only a conflict is evidence of anything.
//!
//! Stricter than the vault's own reference device (`client/client.go`),
//! as the spec's text is: a chain whose leading links weren't followed
//! here but end at the stored `ik` is refused (that device adopts them,
//! for devices from before it kept a chain; this one always has); a
//! `rotations` that isn't an array, or whose last link isn't `rotation`,
//! is refused rather than ignored; and a link back to a key already held
//! is refused.
//!
//! Pure functions: nothing here stores, sends or logs. The keys are public
//! keys; nothing here is secret.

use ed25519_dalek::{SigningKey, VerifyingKey};

use crate::strict_json::{self, Builder, Object};
use crate::suite::kem::PublicKey as KemPublicKey;
use crate::suite::{check_suite, sign, EK_SIZE, LABEL_ROTATE, SUITE_2};

/// The most links a chain may carry (§3.4).
pub const MAX_ROTATIONS: usize = 32;

const IK_SIZE: usize = 32;
const SIG_SIZE: usize = 64;

/// Why a notice or a chain was refused.
#[derive(Clone, PartialEq, Eq)]
pub enum RotationError {
    /// Not a well-formed statement or notice: a missing member, a
    /// wrong `v` or `suite`, a key that doesn't parse, an empty or
    /// over-long chain.
    Body,
    /// A signature that doesn't verify, or `old_ik` = `new_ik`.
    Signature,
    /// The links don't make a chain from the stored `ik`: they don't join,
    /// start elsewhere, return to a key already held, or skip links that
    /// don't end at the stored `ik`.
    Chain,
    /// Two valid statements give one key two successors.
    Conflict(Conflict),
}

/// Two valid successors of one key (§3.4 "One successor per key").
#[derive(Clone, PartialEq, Eq)]
pub struct Conflict {
    /// The key with two successors.
    pub old_ik: [u8; IK_SIZE],
    /// The successor met first: one already followed, or the earlier one
    /// in the notice.
    pub first: [u8; IK_SIZE],
    /// The other successor.
    pub second: [u8; IK_SIZE],
}

impl std::fmt::Debug for RotationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Body => "Body",
            Self::Signature => "Signature",
            Self::Chain => "Chain",
            Self::Conflict(_) => "Conflict",
        })
    }
}

impl std::fmt::Display for RotationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Body => "malformed identity rotation",
            Self::Signature => "identity rotation signature does not verify",
            Self::Chain => "identity rotation does not follow from the stored key",
            Self::Conflict(_) => "two successors for one identity key",
        })
    }
}

impl std::error::Error for RotationError {}

/// One `identity.rotate` statement. Parsed strictly; [`Rotation::verify`]
/// checks it.
#[derive(Clone)]
pub struct Rotation {
    old_ik: [u8; IK_SIZE],
    new_ik: [u8; IK_SIZE],
    new_kem: KemPublicKey,
    sig_old: [u8; SIG_SIZE],
    sig_new: [u8; SIG_SIZE],
}

impl std::fmt::Debug for Rotation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rotation").field("new_kem", &self.new_kem).finish_non_exhaustive()
    }
}

fn message(old_ik: &[u8; IK_SIZE], new_ik: &[u8; IK_SIZE], new_kem: &KemPublicKey) -> Vec<u8> {
    let mut m = Vec::with_capacity(2 * IK_SIZE + EK_SIZE);
    m.extend_from_slice(old_ik);
    m.extend_from_slice(new_ik);
    m.extend_from_slice(new_kem.as_bytes());
    m
}

fn ik_of(o: &Object<'_>, name: &str) -> Result<[u8; IK_SIZE], RotationError> {
    let b: [u8; IK_SIZE] = o.base64(name, Some(IK_SIZE)).map_err(|_| RotationError::Body)?.try_into().map_err(|_| RotationError::Body)?;
    VerifyingKey::from_bytes(&b).map_err(|_| RotationError::Body)?;
    Ok(b)
}

fn sig_of(o: &Object<'_>, name: &str) -> Result<[u8; SIG_SIZE], RotationError> {
    o.base64(name, Some(SIG_SIZE)).map_err(|_| RotationError::Body)?.try_into().map_err(|_| RotationError::Body)
}

impl Rotation {
    /// Signs a rotation from `old` to `new`, announcing `new_kem`: the
    /// vault's side, for tests and vectors.
    pub fn create(old: &SigningKey, new: &SigningKey, new_kem: &KemPublicKey) -> Result<Self, RotationError> {
        let (old_ik, new_ik) = (old.verifying_key().to_bytes(), new.verifying_key().to_bytes());
        if old_ik == new_ik {
            return Err(RotationError::Signature);
        }
        let m = message(&old_ik, &new_ik, new_kem);
        Ok(Self {
            old_ik,
            new_ik,
            new_kem: new_kem.clone(),
            sig_old: sign::sign(old, LABEL_ROTATE, &m),
            sig_new: sign::sign(new, LABEL_ROTATE, &m),
        })
    }

    /// Parses a statement strictly (§3.4, §5.3): its seven members with
    /// their exact types and sizes, `v` 1 and `suite` 2. Other members are
    /// ignored, as the vault's parser ignores them. It does not verify it.
    pub fn parse(raw: &str) -> Result<Self, RotationError> {
        let o = strict_json::parse_object(raw.as_bytes()).map_err(|_| RotationError::Body)?;
        Self::from_object(&o)
    }

    fn from_object(o: &Object<'_>) -> Result<Self, RotationError> {
        o.uint("v", 1, 1).map_err(|_| RotationError::Body)?;
        let s = o.uint("suite", 0, 255).map_err(|_| RotationError::Body)?;
        check_suite(s as u8).map_err(|_| RotationError::Body)?;
        let ek = o.base64("new_kem", Some(EK_SIZE)).map_err(|_| RotationError::Body)?;
        Ok(Self {
            old_ik: ik_of(o, "old_ik")?,
            new_ik: ik_of(o, "new_ik")?,
            new_kem: KemPublicKey::parse(&ek).map_err(|_| RotationError::Body)?,
            sig_old: sig_of(o, "sig_old")?,
            sig_new: sig_of(o, "sig_new")?,
        })
    }

    /// Both signatures verify (`verify_strict`), and `old_ik` ≠ `new_ik`.
    pub fn verify(&self) -> Result<(), RotationError> {
        if self.old_ik == self.new_ik {
            return Err(RotationError::Signature);
        }
        let m = message(&self.old_ik, &self.new_ik, &self.new_kem);
        for (ik, sig) in [(&self.old_ik, &self.sig_old), (&self.new_ik, &self.sig_new)] {
            let key = VerifyingKey::from_bytes(ik).map_err(|_| RotationError::Signature)?;
            sign::verify(&key, LABEL_ROTATE, &m, sig).map_err(|_| RotationError::Signature)?;
        }
        Ok(())
    }

    /// The statement as the wire carries it.
    pub fn marshal(&self) -> String {
        Builder::new()
            .uint("v", 1)
            .uint("suite", u64::from(SUITE_2))
            .base64("old_ik", &self.old_ik)
            .base64("new_ik", &self.new_ik)
            .base64("new_kem", self.new_kem.as_bytes())
            .base64("sig_old", &self.sig_old)
            .base64("sig_new", &self.sig_new)
            .finish()
    }

    pub fn old_ik(&self) -> &[u8; IK_SIZE] {
        &self.old_ik
    }

    pub fn new_ik(&self) -> &[u8; IK_SIZE] {
        &self.new_ik
    }

    pub fn new_kem(&self) -> &KemPublicKey {
        &self.new_kem
    }

    /// The same link: the same `old_ik`, `new_ik` and `new_kem` (§3.4).
    fn same_link(&self, other: &Self) -> bool {
        self.old_ik == other.old_ik && self.new_ik == other.new_ik && self.new_kem.ct_eq(&other.new_kem)
    }
}

/// The links an `identity.rotate` body carries: `{rotation}`, and (S8)
/// `rotations`, the whole chain since the epoch's signer, when present and
/// not empty. Then the last of `rotations` must be `rotation`.
pub fn parse_notice(body: &str) -> Result<Vec<Rotation>, RotationError> {
    let o = strict_json::parse_object(body.as_bytes()).map_err(|_| RotationError::Body)?;
    let one = Rotation::from_object(&o.object("rotation", 1).map_err(|_| RotationError::Body)?)?;
    if !o.has("rotations") {
        return Ok(vec![one]);
    }
    let raw = o.array("rotations").map_err(|_| RotationError::Body)?;
    if raw.is_empty() {
        return Ok(vec![one]);
    }
    if raw.len() > MAX_ROTATIONS {
        return Err(RotationError::Body);
    }
    let links = raw.iter().map(|r| Rotation::parse(r)).collect::<Result<Vec<_>, _>>()?;
    if links.last().expect("not empty").marshal() != one.marshal() {
        return Err(RotationError::Body);
    }
    Ok(links)
}

/// What following a chain gives: the new keys and the links to append to
/// the stored chain.
#[derive(Debug)]
pub struct Followed {
    /// The vault's identity key now.
    pub ik: [u8; IK_SIZE],
    /// Its KEM key now: the last new link's `new_kem`.
    pub kem: KemPublicKey,
    /// The links followed, in order, to append to the stored chain.
    pub links: Vec<Rotation>,
}

/// Follows `links` from the stored `ik`, against `known`, the links
/// already followed (the stored chain, in order, its first link's `old_ik`
/// the key paired with). `Ok(None)`: every link was already followed.
///
/// The order of the checks: a second valid successor of a key, against
/// `known` or within `links`, first ([`RotationError::Conflict`]); then
/// every signature; then the chain rules.
pub fn follow(ik: &[u8; IK_SIZE], known: &[Rotation], links: &[Rotation]) -> Result<Option<Followed>, RotationError> {
    if links.is_empty() || links.len() > MAX_ROTATIONS {
        return Err(RotationError::Body);
    }
    let valid: Vec<bool> = links.iter().map(|l| l.verify().is_ok()).collect();
    // One successor per key: the followed links, then the notice's valid
    // ones in order.
    let mut successors: Vec<(&[u8; IK_SIZE], &[u8; IK_SIZE])> = known.iter().map(|k| (&k.old_ik, &k.new_ik)).collect();
    for (l, _) in links.iter().zip(&valid).filter(|(_, v)| **v) {
        match successors.iter().find(|(old, _)| *old == &l.old_ik) {
            Some((_, first)) if *first != &l.new_ik => {
                return Err(RotationError::Conflict(Conflict { old_ik: l.old_ik, first: **first, second: l.new_ik }));
            }
            Some(_) => {}
            None => successors.push((&l.old_ik, &l.new_ik)),
        }
    }
    if valid.contains(&false) {
        return Err(RotationError::Signature);
    }
    // Leading links already followed: they join, and end at the stored ik.
    let skipped = links.iter().take_while(|l| known.iter().any(|k| k.same_link(l))).count();
    for (i, l) in links[..skipped].iter().enumerate() {
        if i > 0 && l.old_ik != links[i - 1].new_ik {
            return Err(RotationError::Chain);
        }
    }
    if skipped > 0 && links[skipped - 1].new_ik != *ik {
        return Err(RotationError::Chain);
    }
    if skipped == links.len() {
        return Ok(None);
    }
    // The new links: from the stored ik, joined, to no key already held.
    let mut held: Vec<&[u8; IK_SIZE]> = known.iter().flat_map(|k| [&k.old_ik, &k.new_ik]).collect();
    held.push(ik);
    let mut cur = ik;
    for l in &links[skipped..] {
        if &l.old_ik != cur || held.contains(&&l.new_ik) {
            return Err(RotationError::Chain);
        }
        held.push(&l.new_ik);
        cur = &l.new_ik;
    }
    let last = links.last().expect("not empty");
    Ok(Some(Followed { ik: last.new_ik, kem: last.new_kem.clone(), links: links[skipped..].to_vec() }))
}

#[cfg(test)]
mod tests;
