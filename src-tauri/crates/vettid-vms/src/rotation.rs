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
//! [`VaultKeys`] is what the device trusts: the vault's `ik`, its `kem`
//! and the chain of links followed since pairing, checked whenever it is
//! made. [`VaultKeys::follow`] takes a notice's links against it and the
//! links kept as seen: the order and the rules are on that function. It
//! also gives back the whole seen list to store (bounded, pruned).
//!
//! **A conflict** (§3.4.1 rule C, "Between a vault and its own device or
//! agent", where nothing suspends): a second valid successor of one of the
//! vault's keys. The first successor, followed or seen, stays; the second
//! is refused, and the app shows a lasting warning, across restarts. Two
//! copies of the vault are rotating.
//!
//! **Any other refusal** is dropped by the caller, with a fixed log code
//! and no keys. A copy of a notice already followed is not one: it gives
//! nothing to follow. A real gap (a chain from a key this device never
//! held) leaves the device on its key while the vault's rekeys fail; the
//! session says so to the member when they keep failing.
//!
//! Stricter than the vault's own reference device (`client/client.go`),
//! as the spec's text is: a chain whose leading links weren't followed
//! here but end at the stored `ik` is refused (that device adopts them,
//! for devices from before it kept a chain; this one always has); a
//! `rotations` that isn't an array, or whose last link isn't `rotation`,
//! is refused rather than ignored; and a link back to a key already held
//! is refused.
//!
//! For the session that uses this: only links from a message opened under
//! the vault's session count; the new keys, the chain and the seen links
//! are stored in one write before the ack and before any rekey is judged;
//! a rekey's `hs.init` carries `rotations` (S8), which the handshake must
//! then take rather than refuse; a notice of 8 links or more is larger
//! than the inbox's body limit; and a desktop paired before this starts
//! from [`VaultKeys::paired`] with a notice possibly already in its inbox.
//!
//! Pure functions: nothing here stores, sends or logs. The keys are public
//! keys; nothing here is secret.

use ed25519_dalek::{SigningKey, VerifyingKey};

use crate::strict_json::{self, Builder, Object};
use crate::suite::kem::PublicKey as KemPublicKey;
use crate::suite::{check_suite, sign, EK_SIZE, LABEL_ROTATE, SUITE_2};

/// The most links a chain may carry (§3.4).
pub const MAX_ROTATIONS: usize = 32;

/// The most seen links kept ([`Followed::seen`]; §3.4.1 rule C).
pub const MAX_SEEN: usize = 32;

/// The largest statement read: one is about 2 KB.
pub const MAX_STATEMENT_BYTES: usize = 4 * 1024;

/// The largest notice read: `rotation` and 32 links are about 66 KB.
pub const MAX_NOTICE_BYTES: usize = 80 * 1024;

const IK_SIZE: usize = 32;
const SIG_SIZE: usize = 64;

/// Why a notice or a chain was refused.
#[derive(Clone, PartialEq, Eq)]
pub enum RotationError {
    /// Not a well-formed statement or notice: too large, a missing
    /// member, a wrong `v` or `suite`, a key that doesn't parse, an empty
    /// or over-long chain.
    Body,
    /// A signature that doesn't verify, or `old_ik` = `new_ik`.
    Signature,
    /// The links don't make a chain from the stored `ik`: they don't join,
    /// repeat a key, start elsewhere, return to a key already held, or
    /// skip links that don't end at the stored `ik`; or a stored chain
    /// that doesn't hold together.
    Chain,
    /// Two valid statements give one of the vault's keys two successors.
    Conflict(Conflict),
}

/// Two valid successors of one key (§3.4 "One successor per key").
#[derive(Clone, PartialEq, Eq)]
pub struct Conflict {
    /// The key with two successors.
    pub old_ik: [u8; IK_SIZE],
    /// The successor recorded first, followed or seen: it stays.
    pub first: [u8; IK_SIZE],
    /// The other successor: refused.
    pub second: [u8; IK_SIZE],
}

impl std::fmt::Debug for Conflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Conflict")
    }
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
        if raw.len() > MAX_STATEMENT_BYTES {
            return Err(RotationError::Body);
        }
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
    if body.len() > MAX_NOTICE_BYTES {
        return Err(RotationError::Body);
    }
    let o = strict_json::parse_object(body.as_bytes()).map_err(|_| RotationError::Body)?;
    let one = Rotation::from_object(&o.object("rotation", 1).map_err(|_| RotationError::Body)?)?;
    if !o.has("rotations") {
        return Ok(vec![one]);
    }
    let links = parse_links(&o.array("rotations").map_err(|_| RotationError::Body)?)?;
    let Some(last) = links.last() else { return Ok(vec![one]) };
    if last.marshal() != one.marshal() {
        return Err(RotationError::Body);
    }
    Ok(links)
}

/// The statements of a `rotations` array (an `identity.rotate`'s, or a
/// rekey `hs.init`'s, §6.2, S8): at most [`MAX_ROTATIONS`], each parsed,
/// none verified. An empty one reads as absent.
pub fn parse_links(raw: &[&str]) -> Result<Vec<Rotation>, RotationError> {
    if raw.len() > MAX_ROTATIONS {
        return Err(RotationError::Body);
    }
    raw.iter().map(|r| Rotation::parse(r)).collect()
}

/// The vault's keys as this device holds them: its identity key, its KEM
/// key, and the links it followed from the key it paired with, in order.
/// Made only by [`VaultKeys::paired`], by [`VaultKeys::load`], which checks
/// a stored chain, or by [`VaultKeys::follow`]: every link in it verifies
/// and they join, end at `ik` and `kem`, and never repeat a key.
#[derive(Clone)]
pub struct VaultKeys {
    paired: [u8; IK_SIZE],
    ik: [u8; IK_SIZE],
    kem: KemPublicKey,
    chain: Vec<Rotation>,
}

impl std::fmt::Debug for VaultKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultKeys").field("kem", &self.kem).field("links", &self.chain.len()).finish_non_exhaustive()
    }
}

/// The outcome of [`VaultKeys::follow`].
#[derive(Debug)]
pub struct Followed {
    /// The vault's keys now (`Some`), or nothing to follow (`None`: every
    /// link was followed already, as in a late copy of a notice); or why
    /// the notice was refused.
    pub outcome: Result<Option<VaultKeys>, RotationError>,
    /// The whole list of **seen** links to store now (§3.4.1 rule C),
    /// whatever the outcome, in place of the one passed in: valid links
    /// not followed, at most one per `old_ik`, each from a key that is the
    /// vault's (paired with or followed) or the `new_ik` of a link kept
    /// before it; at most [`MAX_SEEN`], nothing recorded past that. Links
    /// now followed, or no longer reached, are dropped. A later link
    /// giving one of these keys another successor is a conflict once the
    /// key is the vault's. As the vault's own `seenRelevant` and
    /// `pruneSeen`: links of keys unrelated to the vault are never kept,
    /// so they can't take the places of one that matters.
    pub seen: Vec<Rotation>,
}

impl VaultKeys {
    /// The keys a device paired with: no links yet.
    pub fn paired(ik: [u8; IK_SIZE], kem: KemPublicKey) -> Self {
        Self { paired: ik, ik, kem, chain: Vec::new() }
    }

    /// Keys stored with their chain, checked again: the chain starts at
    /// `paired`, the key the device paired with (stored apart from the
    /// chain), every link verifies, they join, never repeat a key, and the
    /// last ends at `ik` and `kem`; with no links, `ik` is `paired`.
    ///
    /// A refusal means the stored keys can't be trusted. The caller never
    /// falls back to [`VaultKeys::paired`], which would take again a key
    /// the vault rotated away from: it stops using the vault's keys, tells
    /// the member, and the device is paired again.
    pub fn load(paired: [u8; IK_SIZE], ik: [u8; IK_SIZE], kem: KemPublicKey, chain: Vec<Rotation>) -> Result<Self, RotationError> {
        let Some(last) = chain.last() else {
            return if ik == paired { Ok(Self::paired(ik, kem)) } else { Err(RotationError::Chain) };
        };
        if chain[0].old_ik != paired || last.new_ik != ik || !last.new_kem.ct_eq(&kem) {
            return Err(RotationError::Chain);
        }
        let mut keys = vec![&paired];
        for (i, l) in chain.iter().enumerate() {
            l.verify()?;
            if i > 0 && l.old_ik != chain[i - 1].new_ik || keys.contains(&&l.new_ik) {
                return Err(RotationError::Chain);
            }
            keys.push(&l.new_ik);
        }
        Ok(Self { paired, ik, kem, chain })
    }

    /// The key the device paired with, to store with the chain.
    pub fn paired_ik(&self) -> &[u8; IK_SIZE] {
        &self.paired
    }

    pub fn ik(&self) -> &[u8; IK_SIZE] {
        &self.ik
    }

    pub fn kem(&self) -> &KemPublicKey {
        &self.kem
    }

    /// The links followed, from the key paired with.
    pub fn chain(&self) -> &[Rotation] {
        &self.chain
    }

    /// Whether `ik` is one of the vault's former keys: the one paired with
    /// or one followed since, other than the key now.
    pub fn is_former(&self, ik: &[u8; IK_SIZE]) -> bool {
        ik != &self.ik && self.own().contains(&ik)
    }

    /// The vault's keys: the one paired with and every one followed since.
    fn own(&self) -> Vec<&[u8; IK_SIZE]> {
        std::iter::once(&self.paired).chain(self.chain.iter().map(|l| &l.new_ik)).collect()
    }

    /// Follows the links of a notice ([`parse_notice`]), with `seen`, the
    /// list of seen links stored so far; [`Followed::seen`] is the list to
    /// store in its place.
    ///
    /// 1. **Rule C**, over every link that verifies, in order, whatever
    ///    else is wrong with the notice (a link that doesn't verify counts
    ///    for nothing). The vault's keys are the one paired with, those
    ///    followed, and the `new_ik` of each seen link kept. A link from
    ///    one of them that already has a followed or seen successor other
    ///    than its `new_ik` is a [`RotationError::Conflict`]: the first
    ///    successor stays, and this one is refused. One from one of them
    ///    with no successor yet is kept as seen (while there is a place),
    ///    and its `new_ik` is then the vault's. A link from any other key
    ///    is neither a conflict nor kept.
    /// 2. Then a link that doesn't verify refuses the notice.
    /// 3. **Following:** the links must join and repeat no key (the first
    ///    `old_ik`, then each `new_ik`). Links all followed already give
    ///    nothing. Otherwise the new ones start at `ik` and reach no key
    ///    the vault held.
    pub fn follow(&self, seen: &[Rotation], links: &[Rotation]) -> Followed {
        self.judge(seen, links, true)
    }

    /// Rule C over `links` (step 1 and 2 of [`VaultKeys::follow`]) without
    /// following any: a conflict or a fault refuses as there, otherwise
    /// `Ok(None)`; and the seen list to store if these keys stay as they
    /// are, the valid links not followed kept as seen. For links the caller
    /// refuses after all (a rekey refused for another reason, §6.5). It is
    /// `follow`'s own code (`judge`), stopping before step 3: rule C is
    /// written once, and the two can't drift apart.
    pub fn observe(&self, seen: &[Rotation], links: &[Rotation]) -> Followed {
        self.judge(seen, links, false)
    }

    fn judge(&self, seen: &[Rotation], links: &[Rotation], follow: bool) -> Followed {
        let stored: Vec<&Rotation> = seen.iter().filter(|s| s.verify().is_ok()).collect();
        let kept = self.prune(&stored);
        if links.is_empty() || links.len() > MAX_ROTATIONS {
            return Followed { outcome: Err(RotationError::Body), seen: kept };
        }
        // 1. Rule C.
        let mut ours = self.own();
        ours.extend(kept.iter().map(|l| &l.new_ik));
        let mut successors: Vec<(&[u8; IK_SIZE], &[u8; IK_SIZE])> = self.chain.iter().chain(&kept).map(|l| (&l.old_ik, &l.new_ik)).collect();
        let mut added: Vec<&Rotation> = Vec::new();
        let mut fault = None;
        let mut conflict = None;
        for l in links {
            if l.verify().is_err() {
                fault.get_or_insert(RotationError::Signature);
                continue;
            }
            if !ours.contains(&&l.old_ik) {
                continue;
            }
            match successors.iter().find(|(old, _)| *old == &l.old_ik) {
                Some((_, first)) if *first != &l.new_ik => {
                    conflict = Some(Conflict { old_ik: l.old_ik, first: **first, second: l.new_ik });
                    break;
                }
                Some(_) => {}
                None if kept.len() + added.len() < MAX_SEEN => {
                    successors.push((&l.old_ik, &l.new_ik));
                    added.push(l);
                    ours.push(&l.new_ik);
                }
                // The list is full: nothing more is recorded.
                None => {}
            }
        }
        let candidates: Vec<&Rotation> = kept.iter().chain(added).collect();
        let refused = |e: RotationError| Followed { outcome: Err(e), seen: self.prune(&candidates) };
        if let Some(c) = conflict {
            return refused(RotationError::Conflict(c));
        }
        // 2. A fault.
        if let Some(e) = fault {
            return refused(e);
        }
        if !follow {
            return Followed { outcome: Ok(None), seen: self.prune(&candidates) };
        }
        // 3. Following.
        let mut keys = vec![&links[0].old_ik];
        for (i, l) in links.iter().enumerate() {
            if i > 0 && l.old_ik != links[i - 1].new_ik || keys.contains(&&l.new_ik) {
                return refused(RotationError::Chain);
            }
            keys.push(&l.new_ik);
        }
        let skipped = links.iter().take_while(|l| self.chain.iter().any(|k| k.same_link(l))).count();
        if skipped == links.len() {
            return Followed { outcome: Ok(None), seen: self.prune(&candidates) };
        }
        // Leading followed links then end at `ik`: they join, and the
        // first new link must start at `ik`.
        let held = self.own();
        let mut cur = &self.ik;
        for l in &links[skipped..] {
            if &l.old_ik != cur || held.contains(&&l.new_ik) {
                return refused(RotationError::Chain);
            }
            cur = &l.new_ik;
        }
        let last = links.last().expect("not empty");
        let mut chain = self.chain.clone();
        chain.extend_from_slice(&links[skipped..]);
        let keys = Self { paired: self.paired, ik: last.new_ik, kem: last.new_kem.clone(), chain };
        let seen = keys.prune(&candidates);
        Followed { outcome: Ok(Some(keys)), seen }
    }

    /// The seen links to keep of `links` (in order, the stored ones first):
    /// not followed, one per `old_ik`, none from a key with a followed
    /// successor, each from one of the vault's keys or the `new_ik` of a
    /// link kept before it, at most [`MAX_SEEN`].
    fn prune(&self, links: &[&Rotation]) -> Vec<Rotation> {
        let mut reached: Vec<[u8; IK_SIZE]> = self.own().into_iter().copied().collect();
        let mut kept: Vec<Rotation> = Vec::new();
        // A link can be reached only through one kept after it in `links`:
        // go again while anything was added.
        loop {
            let before = kept.len();
            for l in links {
                if kept.len() >= MAX_SEEN {
                    return kept;
                }
                if self.chain.iter().any(|k| k.old_ik == l.old_ik) || kept.iter().any(|k| k.old_ik == l.old_ik) || !reached.contains(&l.old_ik) {
                    continue;
                }
                kept.push((*l).clone());
                reached.push(l.new_ik);
            }
            if kept.len() == before {
                return kept;
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
