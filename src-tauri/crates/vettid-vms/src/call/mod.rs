//! The wire crypto of call signalling, form 2 (VAULT-MESSAGING §10.10
//! "Signed key-exchange shares", "Call forms", "Key confirmation",
//! "Changing a call", "Vault-signed ICE configuration"; §10 "Calls"), as
//! the vault's `vms/callwire` does it.
//!
//! The caller's device makes an ephemeral KEM key for each call
//! ([`place`]); the answering device encapsulates to it and proves that it
//! holds the call key with `confirm` ([`VerifiedOffer::answer`]); the
//! calling device gets the call key only once `confirm` has verified
//! ([`PendingCall::accept`]). Each side's key has a type of its own that
//! only that function makes, so no code can reach a key that hasn't passed
//! every check: [`CallKey`], the caller's, confirmed; [`AnswerKey`], the
//! callee's, which the caller hasn't confirmed yet (the callee sends
//! nothing under it before a frame from the caller decrypts, §10.10 "Key
//! confirmation").
//!
//! **Form 1 is not built** (the lead's word, Ground Control #37507): no
//! form 1 `k_call` and no signature over form 1's `m`. A form 1 share
//! never verifies here, since form 2's roles differ.
//!
//! Every check of what the other side sent fails with one error,
//! [`CallError::Refused`]: a signature, the KEM, `confirm`, a list or a
//! party, so that nothing outside tells which one failed.
//!
//! Nothing here logs; the secret types print nothing and are wiped when
//! dropped.

mod ice;
#[cfg(test)]
mod tests;

pub use ice::{verify_ice, IceConfig, IceServer, MAX_ICE_CONFIG};

use ed25519_dalek::{SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::envelope::valid_ulid;
use crate::suite::hpke::{self, Sender};
use crate::suite::kem::{PrivateKey, PublicKey};
use crate::suite::{ct_eq, sign, ENC_SIZE, EK_SIZE};

/// The HPKE `info` prefix of a call; `call_id` follows it.
pub const LABEL_CALL: &str = "vettid/vms/2/call";
/// The HPKE exporter context of `K`.
pub const LABEL_CALL_KEY: &str = "vettid/vms/2/call-key";
/// The salt of `k_call`.
pub const MEDIA_SALT: &str = "vettid-call-v1";
/// The salt of `k_confirm`.
pub const LABEL_CONFIRM: &str = "vettid/vms/2/call-confirm";
/// The device's signature of a share or an update.
pub const LABEL_SHARE: &str = "vettid/vms/2/call-share";
/// The vault's vouching for its device's share or update.
pub const LABEL_VOUCH: &str = "vettid/vms/2/call-vouch";
/// The vault's signature of an ICE configuration.
pub const LABEL_ICE: &str = "vettid/vms/2/ice";

/// Form 2's roles in `m2`, and `call.update`'s in `mu`.
pub const ROLE_OFFER2: &str = "offer2";
pub const ROLE_ANSWER2: &str = "answer2";
pub const ROLE_UPDATE_OFFER: &str = "update-offer";
pub const ROLE_UPDATE_ANSWER: &str = "update-answer";

/// A `suites` or `offered` list holds 1 to 8 suites, each 1–65,535.
pub const MAX_SUITES: usize = 8;
/// An update's `seq` is 1–65,535.
pub const MAX_UPDATE_SEQ: u64 = 65_535;
/// `confirm` is 32 bytes.
pub const CONFIRM_SIZE: usize = 32;
/// An Ed25519 signature.
pub const SIG_SIZE: usize = 64;
/// An Ed25519 public key (an `ik`).
pub const IK_SIZE: usize = 32;

/// Why a call function refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallError {
    /// What the other side sent (or the vault said of it) failed a check:
    /// a signature, the KEM, `confirm`, a suite list, a party, a size or
    /// an ICE configuration. One error for all of them, by design.
    Refused,
    /// This side's own arguments are not valid (a `call_id` that is no
    /// ULID, a suite it didn't offer), or its random source failed. Nothing
    /// was signed or derived.
    Invalid,
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Refused => "call share refused",
            Self::Invalid => "invalid call arguments",
        })
    }
}

impl std::error::Error for CallError {}

/// A call's `media`: `audio` or `video`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Media {
    Audio,
    Video,
}

impl Media {
    pub fn as_str(self) -> &'static str {
        match self {
            Media::Audio => "audio",
            Media::Video => "video",
        }
    }

    /// `audio` or `video`, nothing else.
    pub fn parse(s: &str) -> Option<Media> {
        match s {
            "audio" => Some(Media::Audio),
            "video" => Some(Media::Video),
            _ => None,
        }
    }
}

/// A `suites` or `offered` list: 1 to [`MAX_SUITES`] suites, each
/// 1–65,535, none repeated, the preferred first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteList(Vec<u16>);

impl SuiteList {
    /// The list, if it is within its limits. The numbers are as a message
    /// carries them (JSON integers), so anything out of range is refused
    /// here, not truncated.
    pub fn new(list: &[u64]) -> Option<SuiteList> {
        if list.is_empty() || list.len() > MAX_SUITES {
            return None;
        }
        let mut out = Vec::with_capacity(list.len());
        for &s in list {
            let s = u16::try_from(s).ok().filter(|&s| s >= 1)?;
            if out.contains(&s) {
                return None;
            }
            out.push(s);
        }
        Some(SuiteList(out))
    }

    pub fn as_slice(&self) -> &[u16] {
        &self.0
    }

    pub fn contains(&self, suite: u16) -> bool {
        self.0.contains(&suite)
    }

    /// `list(x)`: the numbers in decimal without leading zeros, joined by
    /// one space ("2 1").
    pub fn text(&self) -> String {
        self.0.iter().map(u16::to_string).collect::<Vec<_>>().join(" ")
    }
}

/// The two members of a call, as form 2 names them: the calling and the
/// called member's vault identity keys. They travel in no message: each
/// party puts them in from its own records (§10.10 "Form 2 names both
/// members"): the calling device its own vault's `ik` and the connection's
/// as its vault gives it; the called device the offer's `peer_ik` and its
/// own vault's `ik`.
/// `Debug` shows neither key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Parties {
    pub caller: [u8; IK_SIZE],
    pub callee: [u8; IK_SIZE],
}

impl std::fmt::Debug for Parties {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Parties { .. }")
    }
}

/// `m2 = role || 0 || call_id || 0 || media || 0 || suites || 0 ||
/// caller_ik || callee_ik || share`.
fn m2(role: &str, call_id: &str, media: &str, suites: &str, p: &Parties, share: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(role.len() + call_id.len() + media.len() + suites.len() + 4 + 2 * IK_SIZE + share.len());
    for part in [role, call_id, media, suites] {
        m.extend_from_slice(part.as_bytes());
        m.push(0);
    }
    m.extend_from_slice(&p.caller);
    m.extend_from_slice(&p.callee);
    m.extend_from_slice(share);
    m
}

/// A form 2 offer's signed bytes: `"offer2" || 0 || call_id || 0 || media
/// || 0 || list(offered) || 0 || caller_ik || callee_ik || ek`.
pub fn offer_message2(call_id: &str, media: Media, offered: &SuiteList, p: &Parties, ek: &[u8]) -> Vec<u8> {
    m2(ROLE_OFFER2, call_id, media.as_str(), &offered.text(), p, ek)
}

/// A form 2 answer's signed bytes: `"answer2" || 0 || call_id || 0 || "" ||
/// 0 || chosen || 0 || list(offered) || 0 || caller_ik || callee_ik ||
/// enc`, with `offered` the caller's list as the answering device read
/// it.
pub fn answer_message2(call_id: &str, chosen: u16, offered: &SuiteList, p: &Parties, enc: &[u8]) -> Vec<u8> {
    m2(ROLE_ANSWER2, call_id, "", &format!("{chosen}\0{}", offered.text()), p, enc)
}

/// A `call.update`'s role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateRole {
    Offer,
    Answer,
}

impl UpdateRole {
    fn as_str(self) -> &'static str {
        match self {
            UpdateRole::Offer => ROLE_UPDATE_OFFER,
            UpdateRole::Answer => ROLE_UPDATE_ANSWER,
        }
    }
}

/// `mu`, a `call.update`'s signed bytes: `role || 0 || call_id || 0 || seq
/// || 0 || media || 0 || caller_ik || callee_ik` (seq in decimal without
/// leading zeros). `None` for a `call_id` that is no ULID or a `seq`
/// outside 1–65,535.
pub fn update_message(role: UpdateRole, call_id: &str, seq: u64, media: Media, p: &Parties) -> Option<Vec<u8>> {
    if !valid_ulid(call_id) || !(1..=MAX_UPDATE_SEQ).contains(&seq) {
        return None;
    }
    let seq = seq.to_string();
    let mut m = Vec::with_capacity(role.as_str().len() + call_id.len() + seq.len() + 5 + 4 + 2 * IK_SIZE);
    for part in [role.as_str(), call_id, &seq, media.as_str()] {
        m.extend_from_slice(part.as_bytes());
        m.push(0);
    }
    m.extend_from_slice(&p.caller);
    m.extend_from_slice(&p.callee);
    Some(m)
}

/// The device's signature of a share or update: `Ed25519(device ik,
/// "vettid/vms/2/call-share" || m)`.
fn sign_share(device: &SigningKey, m: &[u8]) -> [u8; SIG_SIZE] {
    sign::sign(device, LABEL_SHARE, m)
}

/// A vouched share or update, as the peer device checks it: the device's
/// signature under `device_ik`, and its vault's (`Ed25519(vault ik,
/// "vettid/vms/2/call-vouch" || device_ik || m)`) under `vault_ik`, the
/// key this device's own vault has on record for the connection
/// (`peer_ik`). Both are checked; either failing is [`CallError::Refused`].
fn verify_vouched(vault_ik: &[u8; IK_SIZE], device_ik: &[u8; IK_SIZE], m: &[u8], device_sig: &[u8], vault_sig: &[u8]) -> Result<(), CallError> {
    let device = VerifyingKey::from_bytes(device_ik).map_err(|_| CallError::Refused)?;
    let vault = VerifyingKey::from_bytes(vault_ik).map_err(|_| CallError::Refused)?;
    let mut vouched = Vec::with_capacity(IK_SIZE + m.len());
    vouched.extend_from_slice(device_ik);
    vouched.extend_from_slice(m);
    let d = sign::verify(&device, LABEL_SHARE, m, device_sig).is_ok();
    let v = sign::verify(&vault, LABEL_VOUCH, &vouched, vault_sig).is_ok();
    if d && v {
        Ok(())
    } else {
        Err(CallError::Refused)
    }
}

/// `info = "vettid/vms/2/call" || call_id`.
fn call_info(call_id: &str) -> Vec<u8> {
    let mut info = LABEL_CALL.as_bytes().to_vec();
    info.extend_from_slice(call_id.as_bytes());
    info
}

/// A 32-byte secret: on the heap, so moving it copies no bytes, and wiped
/// when dropped. (What `hkdf` and `hmac` keep inside while they run is the
/// libraries': they wipe nothing; that is their limit, not this module's.)
type Secret32 = Box<Zeroizing<[u8; 32]>>;

fn secret32() -> Secret32 {
    Box::new(Zeroizing::new([0u8; 32]))
}

/// From the HPKE exporter secret `K`: form 2's
/// `k_call = HKDF-SHA-256(ikm = K, salt = "vettid-call-v1", info = call_id
/// || caller_ik || callee_ik, L = 32)`.
fn k_call2(k: &[u8; 32], call_id: &str, p: &Parties) -> Secret32 {
    let mut info = Vec::with_capacity(call_id.len() + 2 * IK_SIZE);
    info.extend_from_slice(call_id.as_bytes());
    info.extend_from_slice(&p.caller);
    info.extend_from_slice(&p.callee);
    let mut out = secret32();
    Hkdf::<Sha256>::new(Some(MEDIA_SALT.as_bytes()), k).expand(&info, &mut out[..]).expect("32 bytes is a valid HKDF length");
    out
}

/// `k_confirm = HKDF-SHA-256(ikm = k_call, salt =
/// "vettid/vms/2/call-confirm", info = call_id, L = 32)`.
fn k_confirm(k_call: &[u8; 32], call_id: &str) -> Secret32 {
    let mut out = secret32();
    Hkdf::<Sha256>::new(Some(LABEL_CONFIRM.as_bytes()), k_call)
        .expand(call_id.as_bytes(), &mut out[..])
        .expect("32 bytes is a valid HKDF length");
    out
}

/// `confirm = HMAC-SHA-256(k_confirm, chosen || 0 || list(offered) || 0 ||
/// call_id || caller_ik || callee_ik)`.
fn confirm(k_confirm: &[u8; 32], chosen: u16, offered: &SuiteList, call_id: &str, p: &Parties) -> [u8; CONFIRM_SIZE] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(k_confirm).expect("HMAC takes any key length");
    mac.update(format!("{chosen}\0{}\0{call_id}", offered.text()).as_bytes());
    mac.update(&p.caller);
    mac.update(&p.callee);
    mac.finalize().into_bytes().into()
}

/// The calling device's key for a call, `k_call` (form 2), once the
/// answer's `confirm` has verified: the media keys come from it (DC3).
/// Only [`PendingCall::accept`] makes one, after every check of the
/// answer. Wiped when dropped; prints nothing.
pub struct CallKey(Secret32);

/// The answering device's key for a call, `k_call` (form 2). The caller
/// hasn't confirmed it yet: the answering device receives under it at
/// once, but sends nothing (no microphone, no camera) before a frame from
/// the caller has decrypted under it (§10.10 "Key confirmation"). Only
/// [`VerifiedOffer::answer`] makes one. Wiped when dropped; prints
/// nothing.
pub struct AnswerKey(Secret32);

impl AnswerKey {
    /// The key's bytes, for deriving the media keys (VAULT-MESSAGING
    /// §10.10 "Media suites and keys"). Never stored, sent or logged.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for AnswerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AnswerKey(..)")
    }
}

impl CallKey {
    /// The key's bytes, for deriving the media keys (VAULT-MESSAGING
    /// §10.10 "Media suites and keys"). Never stored, sent or logged.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for CallKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CallKey(..)")
    }
}

// ---------------------------------------------------------------------------
// The calling device.

/// What a form 2 `call.start` carries of the share: the ephemeral `ek` and
/// `ek_sig2`, the device's signature over the offer's `m2`.
pub struct Offer {
    pub ek: Box<[u8; EK_SIZE]>,
    pub ek_sig2: [u8; SIG_SIZE],
}

impl std::fmt::Debug for Offer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Offer(..)")
    }
}

/// An outgoing call waiting for its answer: the ephemeral KEM key's private
/// half, and the call as this device offered it, with the parties as of
/// its offer (they are fixed then: an answer naming another `callee_ik`
/// fails). Consumed by [`PendingCall::accept`]; wiped when dropped.
pub struct PendingCall {
    sk: PrivateKey,
    call_id: String,
    offered: SuiteList,
    parties: Parties,
}

impl std::fmt::Debug for PendingCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingCall(..)")
    }
}

/// Place a call in form 2: a fresh ephemeral KEM key, and the device's
/// signature over the offer's `m2`. `parties` are the caller's own vault
/// `ik` and the connection's as its vault gives it.
pub fn place(device: &SigningKey, call_id: &str, media: Media, offered: SuiteList, parties: Parties) -> Result<(Offer, PendingCall), CallError> {
    let sk = PrivateKey::generate().map_err(|_| CallError::Invalid)?;
    place_with(device, call_id, media, offered, parties, sk)
}

fn place_with(device: &SigningKey, call_id: &str, media: Media, offered: SuiteList, parties: Parties, sk: PrivateKey) -> Result<(Offer, PendingCall), CallError> {
    if !valid_ulid(call_id) || parties.caller == parties.callee {
        return Err(CallError::Invalid);
    }
    let ek = Box::new(*sk.public().as_bytes());
    let ek_sig2 = sign_share(device, &offer_message2(call_id, media, &offered, &parties, &ek[..]));
    Ok((Offer { ek, ek_sig2 }, PendingCall { sk, call_id: call_id.to_owned(), offered, parties }))
}

/// A form 2 `call.answer` event as it reached the calling device: its
/// `suite`, `offered`, `confirm` and `enc`, the answering device's
/// `device_ik` and `device_sig` (its `enc_sig`), the callee's vault's
/// `vault_sig`, and `peer_ik`. The values as the message carries them;
/// [`PendingCall::accept`] checks them all.
pub struct AnswerShare<'a> {
    pub suite: u64,
    pub offered: &'a [u64],
    pub confirm: &'a [u8],
    pub enc: &'a [u8],
    pub device_ik: &'a [u8],
    pub device_sig: &'a [u8],
    pub vault_sig: &'a [u8],
    pub peer_ik: &'a [u8],
}

/// A form 2 answer the calling device has accepted.
pub struct Accepted {
    /// `k_call`, after `confirm` verified.
    pub key: CallKey,
    /// The suite the answer chose.
    pub suite: u16,
    /// The answering device's `ik`: its later `call.update`s must be
    /// signed by it.
    pub peer_device_ik: [u8; IK_SIZE],
}

impl std::fmt::Debug for Accepted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Accepted").field("suite", &self.suite).finish_non_exhaustive()
    }
}

impl PendingCall {
    pub fn call_id(&self) -> &str {
        &self.call_id
    }

    /// The parties the call was placed with (fixed at [`place`]).
    pub fn parties(&self) -> &Parties {
        &self.parties
    }

    /// Check a form 2 answer and derive the call's key (§10.10 "Call
    /// forms", the calling device; "Key confirmation"). In order:
    /// `peer_ik` is the connection the call was placed to (rule 6, as
    /// `callee_ik`); `offered` is the list this device sent and `suite` is
    /// in it and in `supported`; the answer's signatures verify over this
    /// device's own `m2`; then the KEM, `k_call`, `k_confirm`, and
    /// `confirm` compared in constant time. Only when all hold does a
    /// [`CallKey`] exist. Any failure is [`CallError::Refused`] and the
    /// pending call is gone with it (the call is then refused
    /// `not_encrypted`).
    pub fn accept(self, a: &AnswerShare<'_>, supported: &[u16]) -> Result<Accepted, CallError> {
        let peer_ik: [u8; IK_SIZE] = a.peer_ik.try_into().map_err(|_| CallError::Refused)?;
        let device_ik: [u8; IK_SIZE] = a.device_ik.try_into().map_err(|_| CallError::Refused)?;
        if peer_ik != self.parties.callee {
            return Err(CallError::Refused);
        }
        let offered = SuiteList::new(a.offered).ok_or(CallError::Refused)?;
        let suite = u16::try_from(a.suite).map_err(|_| CallError::Refused)?;
        if offered != self.offered || !self.offered.contains(suite) || !supported.contains(&suite) {
            return Err(CallError::Refused);
        }
        if a.enc.len() != ENC_SIZE || a.confirm.len() != CONFIRM_SIZE {
            return Err(CallError::Refused);
        }
        let m = answer_message2(&self.call_id, suite, &self.offered, &self.parties, a.enc);
        verify_vouched(&peer_ik, &device_ik, &m, a.device_sig, a.vault_sig)?;

        let r = hpke::setup_recipient(a.enc, &self.sk, &call_info(&self.call_id)).map_err(|_| CallError::Refused)?;
        let mut k = secret32();
        r.export(LABEL_CALL_KEY.as_bytes(), &mut k[..]).map_err(|_| CallError::Refused)?;
        let k_call = k_call2(&k, &self.call_id, &self.parties);
        drop(k);
        let want = Zeroizing::new(confirm(&k_confirm(&k_call, &self.call_id), suite, &self.offered, &self.call_id, &self.parties));
        if !ct_eq(&want[..], a.confirm) {
            return Err(CallError::Refused);
        }
        Ok(Accepted { key: CallKey(k_call), suite, peer_device_ik: device_ik })
    }
}

// ---------------------------------------------------------------------------
// The called device.

/// A form 2 `call.offer` event as it reached the called device: its
/// `call_id`, `media`, `suites` and `ek`, the calling device's `device_ik`
/// and `device_sig2`, the caller's vault's `vault_sig2`, and `peer_ik`.
/// The values as the message carries them; [`check_offer`] checks them.
pub struct OfferShare<'a> {
    pub call_id: &'a str,
    pub media: &'a str,
    pub suites: &'a [u64],
    pub ek: &'a [u8],
    pub device_ik: &'a [u8],
    pub device_sig2: &'a [u8],
    pub vault_sig2: &'a [u8],
    pub peer_ik: &'a [u8],
}

/// A form 2 offer whose signatures verified: the device may ring for it.
pub struct VerifiedOffer {
    call_id: String,
    media: Media,
    suites: SuiteList,
    ek: PublicKey,
    parties: Parties,
    peer_device_ik: [u8; IK_SIZE],
}

impl std::fmt::Debug for VerifiedOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedOffer").field("media", &self.media).finish_non_exhaustive()
    }
}

/// Check a form 2 offer (the called device, §10.10 "What each party
/// checks"): the `call_id`, `media` and `suites` well formed, `ek` a valid
/// KEM key, and both signatures over this device's own `m2`, with
/// `caller_ik` = the offer's `peer_ik` and `callee_ik` = `own_vault_ik`.
/// `peer_ik` must be `connection_ik`, the connection's `ik` as this
/// device's own vault has it on record (rule 6). An offer that fails
/// doesn't ring.
pub fn check_offer(o: &OfferShare<'_>, connection_ik: &[u8; IK_SIZE], own_vault_ik: &[u8; IK_SIZE]) -> Result<VerifiedOffer, CallError> {
    let peer_ik: [u8; IK_SIZE] = o.peer_ik.try_into().map_err(|_| CallError::Refused)?;
    if peer_ik != *connection_ik || peer_ik == *own_vault_ik {
        return Err(CallError::Refused);
    }
    let device_ik: [u8; IK_SIZE] = o.device_ik.try_into().map_err(|_| CallError::Refused)?;
    if !valid_ulid(o.call_id) {
        return Err(CallError::Refused);
    }
    let media = Media::parse(o.media).ok_or(CallError::Refused)?;
    let suites = SuiteList::new(o.suites).ok_or(CallError::Refused)?;
    let ek = PublicKey::parse(o.ek).map_err(|_| CallError::Refused)?;
    // A low-order X25519 half: nothing could be encapsulated to it, so the
    // call would ring and then fail when answered. It doesn't ring.
    if ek.x25519_low_order() {
        return Err(CallError::Refused);
    }
    let parties = Parties { caller: peer_ik, callee: *own_vault_ik };
    let m = offer_message2(o.call_id, media, &suites, &parties, o.ek);
    verify_vouched(&peer_ik, &device_ik, &m, o.device_sig2, o.vault_sig2)?;
    Ok(VerifiedOffer { call_id: o.call_id.to_owned(), media, suites, ek, parties, peer_device_ik: device_ik })
}

/// What a form 2 `call.answer` carries of the share: `enc`, `enc_sig` (the
/// device's signature over the answer's `m2`), `suite`, `offered` (the
/// list as this device read it) and `confirm`.
pub struct AnswerOut {
    pub enc: Box<[u8; ENC_SIZE]>,
    pub enc_sig: [u8; SIG_SIZE],
    pub suite: u16,
    pub offered: SuiteList,
    pub confirm: [u8; CONFIRM_SIZE],
}

impl std::fmt::Debug for AnswerOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnswerOut").field("suite", &self.suite).finish_non_exhaustive()
    }
}

impl VerifiedOffer {
    pub fn call_id(&self) -> &str {
        &self.call_id
    }

    /// The parties the offer was checked with.
    pub fn parties(&self) -> &Parties {
        &self.parties
    }

    pub fn media(&self) -> Media {
        self.media
    }

    pub fn suites(&self) -> &SuiteList {
        &self.suites
    }

    /// The calling device's `ik`: its later `call.update`s must be signed
    /// by it.
    pub fn peer_device_ik(&self) -> &[u8; IK_SIZE] {
        &self.peer_device_ik
    }

    /// The first of the offer's suites (the preferred first) that this
    /// device supports, if any.
    pub fn choose(&self, supported: &[u16]) -> Option<u16> {
        self.suites.as_slice().iter().copied().find(|s| supported.contains(s))
    }

    /// Answer in form 2 with the first of the offer's suites that this
    /// device supports ([`VerifiedOffer::choose`]): encapsulate to `ek`,
    /// derive `k_call` and `k_confirm`, compute `confirm`, and sign the
    /// answer's `m2`. Returns what the `call.answer` carries and the call's
    /// key. ([`CallError::Invalid`]: no suite in common.)
    pub fn answer(self, device: &SigningKey, supported: &[u16]) -> Result<(AnswerOut, AnswerKey), CallError> {
        let chosen = self.choose(supported).ok_or(CallError::Invalid)?;
        let (enc, sender) = hpke::setup_sender(&self.ek, &call_info(&self.call_id)).map_err(|_| CallError::Refused)?;
        self.finish_answer(device, chosen, enc, &sender)
    }

    fn finish_answer(self, device: &SigningKey, chosen: u16, enc: [u8; ENC_SIZE], sender: &Sender) -> Result<(AnswerOut, AnswerKey), CallError> {
        let mut k = secret32();
        sender.export(LABEL_CALL_KEY.as_bytes(), &mut k[..]).map_err(|_| CallError::Refused)?;
        let k_call = k_call2(&k, &self.call_id, &self.parties);
        drop(k);
        let confirm = confirm(&k_confirm(&k_call, &self.call_id), chosen, &self.suites, &self.call_id, &self.parties);
        let enc_sig = sign_share(device, &answer_message2(&self.call_id, chosen, &self.suites, &self.parties, &enc));
        Ok((AnswerOut { enc: Box::new(enc), enc_sig, suite: chosen, offered: self.suites, confirm }, AnswerKey(k_call)))
    }
}

// ---------------------------------------------------------------------------
// call.update.

/// The device's `update_sig` over `mu`.
pub fn sign_update(device: &SigningKey, role: UpdateRole, call_id: &str, seq: u64, media: Media, parties: &Parties) -> Result<[u8; SIG_SIZE], CallError> {
    let mu = update_message(role, call_id, seq, media, parties).ok_or(CallError::Invalid)?;
    Ok(sign_share(device, &mu))
}

/// Which member of a call this device's is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Caller,
    Callee,
}

impl Parties {
    /// The other member's vault `ik`, for a device on `own` side.
    pub fn peer(&self, own: Side) -> &[u8; IK_SIZE] {
        match own {
            Side::Caller => &self.callee,
            Side::Callee => &self.caller,
        }
    }
}

/// A peer's `call.update` event (§10.10 "Changing a call", the peer's
/// device): its `device_sig` under `device_ik`, which MUST be the `ik`
/// that signed the call's offer or answer (`call_device_ik`, kept from
/// [`Accepted`] or [`VerifiedOffer`]), and its `vault_sig` under the
/// other member's vault `ik` (for a device on `own` side, from the call's
/// parties, never from the event), over this device's own `mu` with the
/// call's parties. An update its own vault vouched for fails here.
/// Whether `seq` is the next one is not judged here: that is the call
/// engine's (a repeated or older `seq` verifies here, since its signature
/// is genuine); a `seq`, role or media other than the signed one fails.
#[allow(clippy::too_many_arguments)]
pub fn verify_update(
    own: Side,
    call_device_ik: &[u8; IK_SIZE],
    device_ik: &[u8],
    role: UpdateRole,
    call_id: &str,
    seq: u64,
    media: Media,
    parties: &Parties,
    device_sig: &[u8],
    vault_sig: &[u8],
) -> Result<(), CallError> {
    let device_ik: [u8; IK_SIZE] = device_ik.try_into().map_err(|_| CallError::Refused)?;
    if device_ik != *call_device_ik {
        return Err(CallError::Refused);
    }
    let mu = update_message(role, call_id, seq, media, parties).ok_or(CallError::Refused)?;
    verify_vouched(parties.peer(own), &device_ik, &mu, device_sig, vault_sig)
}
