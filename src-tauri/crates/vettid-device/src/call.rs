//! The parties of a call (VAULT-MESSAGING §10.10 "Form 2 names both
//! members", "Rules for a device" rule 6, "Mixed releases"; CALLS-PLAN
//! §14.2, §14.4 DC1): what a device needs from its own vault before it can
//! place, ring for or answer a call. The wire crypto is `vettid_vms::call`;
//! the call engine that uses this follows.
//!
//! - **The vault's level** ([`CallLevels`]): one `call.list` under each
//!   unlock, when a call first needs it. Only `v: 3` is form 2 with key confirmation. No `v` and `v: 2`
//!   are a vault that still needs form 1, which this desktop doesn't build
//!   (CALLS-PLAN §14.2): [`CallLevel::NeedsNewerVault`], so the member can
//!   be told. `unsupported_type`, and a `v` this build doesn't know, are no
//!   calls. The level is kept under the vault's `unlock_id`, and only while
//!   the vault is known to be open; it is read again under another unlock
//!   or none.
//! - **The other member** (read by `connection.get` each time, never
//!   kept): an `active` connection only (rule 6: one that is unknown,
//!   pending, stale or blocked takes no part in a call), whose `ik` is a
//!   valid key that isn't of small order.
//! - **The parties**: both members' vault keys, from those records only,
//!   never from a message. This device's own is the one its session holds
//!   ([`Session::vault_ik`]) when the answer is checked; no caller passes
//!   it in. A call placed gets them from [`Outgoing::placed`], an offer
//!   from [`Incoming::checked`] (rule 6 and
//!   `vettid_vms::call::check_offer`), both only after a read asked at
//!   [`CallLevel::Form2`] ([`Outgoing::ask`], [`Incoming::ask`]). Nothing else in this crate calls
//!   `vettid_vms::call::check_offer`: the crate's `clippy.toml` disallows
//!   it outside this module.
//! - **How long a reading counts:** one `connection.get` for each call
//!   placed and each offer, and one more before an offer is answered
//!   ([`Incoming::confirmed`]): the contact may have been blocked or removed,
//!   or changed its key, while the call rang. The parties stay those of
//!   the offer.
//!
//! **Each read is two halves** (the call driver waits for no answer under
//! the link's lock): one makes the request after its checks
//! ([`CallLevels::ask`], [`Outgoing::ask`], [`Outgoing::ask_again`],
//! [`Incoming::ask`], [`Incoming::confirm_ask`]); the other takes the answer
//! with that ask and makes every check of the answer itself
//! ([`CallLevels::answered`], [`Outgoing::placed`],
//! [`Outgoing::after_refusal`], [`Incoming::checked`],
//! [`Incoming::confirmed`]). The caller sends and matches the answer by its
//! id; none of the checks is the caller's.
//!
//! The answers' parsers rely on the session to drop an answer whose type
//! isn't its request's (§8.1; `Session::handle_inner`): they read only the
//! body.
//!
//! **When a key changes** (an `identity.rotate`, §3.4).
//! - *The contact's key:* this member's own vault refuses a share signed
//!   over the contact's old key (`bad_request`). [`Outgoing::after_refusal`]
//!   reads the connection once more, and the call is placed again once,
//!   with a new `call_id`, only if the parties changed (§10.10). In a
//!   running call, the updates signed after the change fail their check
//!   both ways.
//! - *This member's own vault key:* the session follows it only from this
//!   device's own vault through the session, never from a call message
//!   ([`Session::vault_ik`] is then the new key).
//!   - *Before the session followed it:* a call being placed is refused by
//!     the vault (`bad_request`). An offer or answer the peer's device
//!     signed under the new key doesn't verify here, so the offer doesn't
//!     ring and the answer is refused; an ICE configuration the vault
//!     signed under the new key doesn't verify either, so its servers
//!     aren't used.
//!   - *After it followed it:* [`Outgoing::after_refusal`] finds the
//!     parties changed and a refused call is placed again once, with a new
//!     `call_id`. A new offer, answer or ICE configuration under the new
//!     key verifies; one under the old key doesn't. An offer already
//!     ringing was checked under the old key: it keeps those parties, so
//!     this device's answer is signed over the old key, and the vault, once
//!     rotated, refuses it and ends the call.
//!   - *A call in progress* keeps the parties fixed at its offer and
//!     answer, and `k_call`. A `call.update` either device signed before
//!     the change still verifies until it expires; one signed after it
//!     doesn't, and the update is refused (the call stays as it was). This
//!     device's own `call.update` and an ICE restart are signed over the
//!     call's parties, so the vault refuses them after the change.

use ed25519_dalek::VerifyingKey;
use vettid_vms::call::{check_offer, Media, OfferShare, Parties, VerifiedOffer, IK_SIZE};
use vettid_vms::envelope::{Inner, Status};
use vettid_vms::strict_json::{self, Builder};

use crate::access::{Access, VaultState, OWNER_CHECK_REQUIRED, STATUS_EXP_MARGIN};
use crate::pairing::Clock;
use crate::session::{Session, SessionError, REQUEST_TIMEOUT};
use crate::transport::Transport;

pub const TYPE_CALL_LIST: &str = "call.list";
pub const TYPE_CONNECTION_GET: &str = "connection.get";
/// The longest `connection_id` this device sends or accepts.
pub const MAX_CONNECTION_ID: usize = 64;
/// How long a read of this module may wait to be sent or answered (its
/// `exp`): [`REQUEST_TIMEOUT`], and the clock margin `vault.status` has.
pub const REQUEST_TTL: chrono::TimeDelta = REQUEST_TIMEOUT.checked_add(&STATUS_EXP_MARGIN).expect("a short time");

/// The vault's error codes this module names; any other is "other", so
/// nothing the vault wrote is printed.
const KNOWN_CODES: &[&str] =
    &["bad_request", "busy", "calls_off", "expired", "forbidden", "internal", "limit", "not_found", "rate_limited", "session_required", "unavailable", "unsupported_type"];

/// Why a call can't go ahead. Carries no key and no id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// The session engine failed (relay, store, refused, timed out).
    Session(SessionError),
    /// The vault's level gives no calls ([`CallLevel`] says why).
    NoCalls,
    /// The connection is unknown to the vault, or isn't `active`.
    NotCallable,
    /// A `connection_id` that is empty, too long or not printable: not
    /// sent.
    BadConnectionId,
    /// An offer that rule 6 or its signatures refuse, or a contact whose
    /// key changed before the answer. It is not used.
    Refused,
    /// What the vault sent doesn't check out.
    Malformed,
    /// The vault is held (`owner_check_required`, §3.6.3). The [`Access`]
    /// passed in has learned it already.
    Held,
    /// The vault answered with an error: one of a few known codes, or
    /// "other".
    Vault(&'static str),
    /// A call is placed or answered here already.
    Busy,
    /// No access session: no call is placed (§6.8).
    NoSession,
    /// This side's own arguments are not valid (a `call_id` that is no
    /// ULID or was used, an empty or too long SDP): nothing was sent.
    Invalid,
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Session(e) => write!(f, "call: {e}"),
            Self::NoCalls => f.write_str("call: the vault offers no calls this device can make"),
            Self::NotCallable => f.write_str("call: the connection can't take part in a call"),
            Self::BadConnectionId => f.write_str("call: invalid connection id"),
            Self::Refused => f.write_str("call: the offer doesn't match the connection"),
            Self::Malformed => f.write_str("call: the vault's message doesn't check out"),
            Self::Held => f.write_str("call: the vault is held"),
            Self::Vault(code) => write!(f, "call: the vault answered {code}"),
            Self::Busy => f.write_str("call: a call is in progress"),
            Self::NoSession => f.write_str("call: no access session"),
            Self::Invalid => f.write_str("call: invalid call arguments"),
        }
    }
}

impl std::error::Error for CallError {}

impl From<SessionError> for CallError {
    fn from(e: SessionError) -> Self {
        Self::Session(e)
    }
}

/// An error answer's code as [`CallError::Vault`] keeps it.
fn vault_code(code: &str) -> CallError {
    CallError::Vault(KNOWN_CODES.iter().copied().find(|k| *k == code).unwrap_or("other"))
}

/// Whether `id` may be sent as, or accepted as, a `connection_id`.
pub fn valid_connection_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_CONNECTION_ID && id.bytes().all(|c| c.is_ascii_graphic())
}

/// The vault's call level, from its `call.list` answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallLevel {
    /// No calls with this vault: it has no calls, or a level this build
    /// doesn't know.
    None,
    /// A vault that still needs form 1 (no `v`, or `v: 2`): no calls, and
    /// the member is told the vault needs a newer release (CALLS-PLAN
    /// §14.2).
    NeedsNewerVault,
    /// Form 2 with key confirmation (`v: 3`).
    Form2,
}

/// A `call.list` answer's level. `unsupported_type` is no calls; any
/// other error is the vault's (not a level: nothing is kept). Only `v` is
/// read: the rest of the body is the call list's, not this module's.
fn parse_level(answer: &Inner) -> Result<CallLevel, CallError> {
    status(answer)?;
    let o = strict_json::parse_object(answer.body.as_bytes()).map_err(|_| CallError::Malformed)?;
    match o.opt_uint("v", 0, u64::from(u32::MAX)).map_err(|_| CallError::Malformed)? {
        Some(3) => Ok(CallLevel::Form2),
        None | Some(2) => Ok(CallLevel::NeedsNewerVault),
        Some(_) => Ok(CallLevel::None),
    }
}

/// An answer's status: Ok, or the error it is. `unsupported_type` comes
/// back as `Vault("unsupported_type")`.
fn status(answer: &Inner) -> Result<(), CallError> {
    match answer.response.as_ref().map(|r| &r.status) {
        Some(Status::Ok) => Ok(()),
        Some(Status::Error { code, .. }) if code == OWNER_CHECK_REQUIRED => Err(CallError::Held),
        Some(Status::Error { code, .. }) => Err(vault_code(code)),
        None => Err(CallError::Malformed),
    }
}

/// The body of the `call.list` that reads the level.
pub const LEVEL_LIST: &str = r#"{"limit":1}"#;

/// A read of the level under way ([`CallLevels::ask`]): the `unlock_id`
/// it was asked under.
#[derive(Debug)]
pub struct LevelAsk {
    unlock_id: Option<String>,
}

/// The level, kept under the `unlock_id` it was read in. `Debug` shows the
/// level only.
#[derive(Default)]
pub struct CallLevels {
    under: Option<(String, CallLevel)>,
}

impl std::fmt::Debug for CallLevels {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallLevels").field("level", &self.under.as_ref().map(|(_, l)| l)).finish()
    }
}

impl CallLevels {
    pub fn new() -> Self {
        Self::default()
    }

    /// The level read since the vault's current unlock, while the vault is
    /// known to be open. `None` when it isn't, when no `unlock_id` is known,
    /// or when the one known is not the one it was read under: read it
    /// again. The app applies lock notices it holds before asking.
    pub fn known(&self, access: &Access) -> Option<CallLevel> {
        if !matches!(access.vault(), VaultState::Open { .. }) {
            return None;
        }
        match (&self.under, access.unlock_id()) {
            (Some((id, level)), Some(now)) if id == now => Some(*level),
            _ => None,
        }
    }

    /// To read the level ([`CallLevels::known`] has none): the one kept is
    /// forgotten, and the `unlock_id` known now is noted with the ask. The
    /// caller sends [`LEVEL_LIST`] as a `call.list` and passes its answer
    /// to [`CallLevels::answered`] with this ask.
    pub fn ask(&mut self, access: &Access) -> LevelAsk {
        self.under = None;
        LevelAsk { unlock_id: access.unlock_id().map(str::to_owned) }
    }

    /// The level from the `call.list` answer to `ask`. It is kept only
    /// under the `unlock_id` known when it was asked; without one it is
    /// used once and not kept. A held vault's answer is learned by
    /// `access`.
    pub fn answered(&mut self, ask: LevelAsk, access: &mut Access, answer: &Inner) -> Result<CallLevel, CallError> {
        access.learn_held_answer(answer);
        let level = match parse_level(answer) {
            Err(CallError::Vault("unsupported_type")) => CallLevel::None,
            other => other?,
        };
        if let Some(id) = ask.unlock_id {
            self.under = Some((id, level));
        }
        Ok(level)
    }

    /// Forget the level (the app calls it at a lock, an unlock or a new
    /// session; [`CallLevels::known`] already refuses another unlock).
    pub fn forget(&mut self) {
        self.under = None;
    }
}

/// A connection as this device's vault has it on record, `active`, with a
/// valid `ik`. Never kept: one reading per use.
#[derive(Clone, PartialEq, Eq)]
struct Peer {
    connection_id: String,
    ik: [u8; IK_SIZE],
}

impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Peer { .. }")
    }
}

/// A `connection.get` answer for `connection_id`, as a peer: the
/// connection's `id` is the one asked for, its `state` is `active`, and
/// its `ik` is a valid Ed25519 key of full order. `not_found` (an unknown
/// or removed connection) and any other state are
/// [`CallError::NotCallable`]. Other members are the connection record's,
/// not this module's.
fn parse_connection(answer: &Inner, connection_id: &str) -> Result<Peer, CallError> {
    match status(answer) {
        Err(CallError::Vault("not_found")) => return Err(CallError::NotCallable),
        r => r?,
    }
    let o = strict_json::parse_object(answer.body.as_bytes()).map_err(|_| CallError::Malformed)?;
    let id = o.string("id").map_err(|_| CallError::Malformed)?;
    let state = o.string("state").map_err(|_| CallError::Malformed)?;
    let ik: [u8; IK_SIZE] = o.base64("ik", Some(IK_SIZE)).map_err(|_| CallError::Malformed)?.try_into().map_err(|_| CallError::Malformed)?;
    if id != connection_id {
        return Err(CallError::Malformed);
    }
    if state != "active" {
        return Err(CallError::NotCallable);
    }
    if VerifyingKey::from_bytes(&ik).map_err(|_| CallError::Malformed)?.is_weak() {
        return Err(CallError::Malformed);
    }
    Ok(Peer { connection_id: id, ik })
}

/// A `connection.get` to send: made only by this module's checks before
/// a read ([`Outgoing::ask`], [`Outgoing::ask_again`], [`Incoming::ask`],
/// [`Incoming::confirm_ask`]), so its `connection_id` is valid and, for a
/// call placed or an offer, the level is form 2. The caller sends
/// [`PeerAsk::body`] and passes the answer back with it.
#[derive(Debug)]
pub struct PeerAsk {
    connection_id: String,
}

impl PeerAsk {
    fn new(connection_id: &str) -> Result<Self, CallError> {
        if !valid_connection_id(connection_id) {
            return Err(CallError::BadConnectionId);
        }
        Ok(PeerAsk { connection_id: connection_id.to_owned() })
    }

    pub fn connection_id(&self) -> &str {
        &self.connection_id
    }

    /// The `connection.get` body.
    pub fn body(&self) -> String {
        Builder::new().string("connection_id", &self.connection_id).finish()
    }
}

/// The connection from the `connection.get` answer to a read of
/// `connection_id`; a held vault's answer is learned by `access`.
fn peer_from(access: &mut Access, answer: &Inner, connection_id: &str) -> Result<Peer, CallError> {
    access.learn_held_answer(answer);
    parse_connection(answer, connection_id)
}

/// A call this device places: the connection, and the parties (its own
/// vault's `ik` as caller, the connection's on record as callee). `Debug`
/// shows neither.
pub struct Outgoing {
    connection_id: String,
    parties: Parties,
    /// Placed again after a refusal: not placed a third time.
    again: bool,
}

impl std::fmt::Debug for Outgoing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Outgoing { .. }")
    }
}

impl Outgoing {
    /// The read of the connection for a call to it, at the vault's
    /// `level` ([`CallLevels::known`] or [`CallLevels::answered`]): only
    /// form 2 places a call; at any other level nothing is read,
    /// [`CallError::NoCalls`].
    pub fn ask(level: CallLevel, connection_id: &str) -> Result<PeerAsk, CallError> {
        if level != CallLevel::Form2 {
            return Err(CallError::NoCalls);
        }
        PeerAsk::new(connection_id)
    }

    /// The parties of the call from the answer to `ask`: this device's own
    /// vault key as caller (the one `s` holds now), the connection's on
    /// record as callee.
    pub fn placed<T: Transport, C: Clock>(ask: &PeerAsk, access: &mut Access, s: &Session<T, C>, answer: &Inner) -> Result<Outgoing, CallError> {
        let peer = peer_from(access, answer, &ask.connection_id)?;
        Ok(Outgoing { connection_id: peer.connection_id, parties: Parties { caller: s.vault_ik(), callee: peer.ik }, again: false })
    }

    pub fn connection_id(&self) -> &str {
        &self.connection_id
    }

    pub fn parties(&self) -> &Parties {
        &self.parties
    }

    /// After this member's own vault refused this call's share
    /// (`bad_request`): the read of the connection once more, or `None`
    /// if this call was placed again already (nothing is read; it isn't
    /// placed a third time).
    pub fn ask_again(&self) -> Option<PeerAsk> {
        (!self.again).then(|| PeerAsk { connection_id: self.connection_id.clone() })
    }

    /// The answer to [`Outgoing::ask_again`]. `Some`: the parties changed
    /// (the contact's key, or, once rotations are followed, this member's
    /// own, as `s` holds it now), and the call may be placed again once,
    /// with these parties and a new `call_id` (§10.10). `None`: nothing
    /// changed, or this call was placed again already; it isn't placed
    /// again.
    pub fn after_refusal<T: Transport, C: Clock>(self, access: &mut Access, s: &Session<T, C>, answer: &Inner) -> Result<Option<Outgoing>, CallError> {
        if self.again {
            return Ok(None);
        }
        let peer = peer_from(access, answer, &self.connection_id)?;
        let parties = Parties { caller: s.vault_ik(), callee: peer.ik };
        Ok((parties != self.parties).then_some(Outgoing { connection_id: peer.connection_id, parties, again: true }))
    }
}

/// An offer that may ring: from the connection the event named, whose key
/// on record is the offer's `peer_ik` (rule 6), with both signatures over
/// the parties checked. `Debug` shows nothing of it.
pub struct Incoming {
    connection_id: String,
    peer_ik: [u8; IK_SIZE],
    offer: VerifiedOffer,
}

impl std::fmt::Debug for Incoming {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Incoming { .. }")
    }
}

impl Incoming {
    /// Rule 6 for a `call.offer` event naming `connection_id`, at the
    /// vault's `level`: the read of the connection. Only form 2 rings (any
    /// other level reads nothing, [`CallError::NoCalls`]).
    pub fn ask(level: CallLevel, connection_id: &str) -> Result<PeerAsk, CallError> {
        if level != CallLevel::Form2 {
            return Err(CallError::NoCalls);
        }
        PeerAsk::new(connection_id)
    }

    /// The offer's check with the answer to `ask`: the offer is checked
    /// with the connection's key on record as caller and this device's
    /// own vault key (the one `s` holds now) as callee. Otherwise it is not
    /// used (nothing rings).
    pub fn checked<T: Transport, C: Clock>(ask: &PeerAsk, access: &mut Access, s: &Session<T, C>, share: &OfferShare<'_>, answer: &Inner) -> Result<Incoming, CallError> {
        let peer = peer_from(access, answer, &ask.connection_id)?;
        // The one use in this crate (clippy.toml).
        #[allow(clippy::disallowed_methods)]
        let offer = check_offer(share, &peer.ik, &s.vault_ik()).map_err(|_| CallError::Refused)?;
        Ok(Incoming { connection_id: peer.connection_id, peer_ik: peer.ik, offer })
    }

    pub fn connection_id(&self) -> &str {
        &self.connection_id
    }

    pub fn call_id(&self) -> &str {
        self.offer.call_id()
    }

    pub fn media(&self) -> Media {
        self.offer.media()
    }

    /// Before answering: the read of the connection again
    /// ([`Incoming::confirmed`]).
    pub fn confirm_ask(&self) -> PeerAsk {
        PeerAsk { connection_id: self.connection_id.clone() }
    }

    /// The answer to [`Incoming::confirm_ask`], or why there is none
    /// (`Err`: it surely never went, or none came in time). The connection
    /// must still be `active` with the key it had at the offer, or the call
    /// isn't answered. The offer, and its parties, are those checked at the
    /// offer. If the reading failed in a way that may pass (the session:
    /// relay, timeout; a held vault; the vault's `internal`,
    /// `rate_limited` or `unavailable`), the offer comes back in
    /// [`NotConfirmed::again`], so the member can answer again while it
    /// rings; any other refusal ends it.
    pub fn confirmed(self, access: &mut Access, answer: Result<&Inner, CallError>) -> Result<VerifiedOffer, NotConfirmed> {
        match answer.and_then(|a| peer_from(access, a, &self.connection_id)) {
            Ok(now) if now.ik == self.peer_ik => Ok(self.offer),
            Ok(_) => Err(NotConfirmed { error: CallError::Refused, again: None }),
            Err(error @ (CallError::Session(_) | CallError::Held | CallError::Vault("internal" | "rate_limited" | "unavailable"))) => Err(NotConfirmed { error, again: Some(Box::new(self)) }),
            Err(error) => Err(NotConfirmed { error, again: None }),
        }
    }
}

/// Why [`Incoming::confirmed`] didn't confirm the caller, and, when only the
/// reading failed, the offer to try again with.
#[derive(Debug)]
pub struct NotConfirmed {
    pub error: CallError,
    /// The offer, if the member may answer again.
    pub again: Option<Box<Incoming>>,
}

pub mod driver;
pub mod engine;

#[cfg(test)]
mod tests;
