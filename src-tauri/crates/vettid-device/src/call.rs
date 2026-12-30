//! The parties of a call (VAULT-MESSAGING §10.10 "Form 2 names both
//! members", "Rules for a device" rule 6, "Mixed releases"; CALLS-PLAN
//! §14.4 DC1): what a device needs from its own vault before it can place,
//! ring for or answer a call. The wire crypto is `vettid_vms::call`; the
//! call engine that uses this follows.
//!
//! - **The vault's level** ([`CallLevels`]): one `call.list` after each
//!   unlock. `v: 2` or `v: 3` is form 2 with key confirmation; anything
//!   else is no calls: `unsupported_type`, no `v` (a vault from before C2,
//!   which knows only form 1, which this desktop doesn't build; Ground
//!   Control #37507, #37508), or a `v` this build doesn't know. Nothing is
//!   kept across an unlock: the level is kept under the vault's
//!   `unlock_id`, and read again under another one or none.
//! - **The peer** ([`CallPeer`]): the connection's `ik` from
//!   `connection.get`, for an `active` connection only (rule 6: one that
//!   is unknown, pending, stale or blocked takes no part in a call).
//! - **The parties** ([`CallPeer::calling_parties`],
//!   [`CallPeer::called_parties`]): both members' vault keys, from those
//!   records only, never from a message. This device's own is the vault
//!   `ik` it was paired with ([`Session::vault_ik`]).
//! - **Rule 6 for an offer** ([`CallPeer::check_offer_event`]): the event's
//!   `connection_id` is the peer's, and its `peer_ik` is the key on record.
//!   An answer carries no `connection_id`: it is bound to the call placed,
//!   whose parties were fixed when it was placed (`PendingCall::accept`
//!   compares `peer_ik` with them).
//!
//! **When the vault's `ik` changes** (an `identity.rotate`, §3.4): this
//! device doesn't follow rotations yet (session.rs, "Not yet done"; its own
//! card), so its copy stays the paired key, and the refresh after a
//! `bad_request` that §10.10 describes has nothing to refresh from. Every
//! case fails closed:
//! - a call being placed: the vault refuses a share signed over its old
//!   key (`bad_request`), and the call ends with an internal reason; it is
//!   not placed again;
//! - an offer or answer the peer's device signed under the new key, or a
//!   configuration the vault signed under it: the signatures don't verify
//!   under the old key, so the offer doesn't ring, the answer is refused
//!   (`not_encrypted`) and the servers aren't used;
//! - a call already set up keeps its key: `k_call` and the parties were
//!   fixed at its offer and answer, and nothing in a rotation changes
//!   them. Its later `call.update`s are vouched under the new key, so they
//!   fail their check and the call stays as it was (the engine's part).
//!
//! A refreshed key, once rotations are followed, will count only when it
//! comes from this device's own vault through the session, never from a
//! call message.

use ed25519_dalek::VerifyingKey;
use vettid_vms::call::{Parties, IK_SIZE};
use vettid_vms::envelope::{Inner, Status};
use vettid_vms::strict_json::{self, Builder};

use crate::access::Access;
use crate::pairing::Clock;
use crate::session::{Session, SessionError, REQUEST_TIMEOUT};
use crate::store::Persist;
use crate::transport::Transport;

pub const TYPE_CALL_LIST: &str = "call.list";
pub const TYPE_CONNECTION_GET: &str = "connection.get";
/// The longest `connection_id` this device sends or accepts.
pub const MAX_CONNECTION_ID: usize = 64;

/// Why a call can't go ahead. Carries no secret; `Debug` filters the
/// vault's code as `Display` does.
#[derive(Clone, PartialEq, Eq)]
pub enum CallError {
    /// The session engine failed (relay, store, refused, timed out).
    Session(SessionError),
    /// The vault's level gives no calls.
    NoCalls,
    /// The connection is unknown to the vault, or isn't `active`.
    NotCallable,
    /// A `connection_id` that is empty, too long or not printable: not
    /// sent.
    BadConnectionId,
    /// An event that rule 6 refuses: another connection, or another key
    /// than the one on record. It is not used.
    Refused,
    /// What the vault sent doesn't check out.
    Malformed,
    /// The vault answered with an error `code`.
    Vault(String),
    /// A call is placed or answered here already.
    Busy,
    /// No access session: no call is placed (§6.8).
    NoSession,
    /// This side's own arguments are not valid (a `call_id` that is no
    /// ULID or was used, an empty or too long SDP): nothing was sent.
    Invalid,
}

fn printable(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_graphic()).take(64).collect()
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Session(e) => write!(f, "call: {e}"),
            Self::NoCalls => f.write_str("call: the vault offers no calls this device can make"),
            Self::NotCallable => f.write_str("call: the connection can't take part in a call"),
            Self::BadConnectionId => f.write_str("call: invalid connection id"),
            Self::Refused => f.write_str("call: the event doesn't match the connection"),
            Self::Malformed => f.write_str("call: the vault's message doesn't check out"),
            Self::Vault(code) => write!(f, "call: the vault answered {}", printable(code)),
            Self::Busy => f.write_str("call: a call is in progress"),
            Self::NoSession => f.write_str("call: no access session"),
            Self::Invalid => f.write_str("call: invalid call arguments"),
        }
    }
}

impl std::fmt::Debug for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Session(e) => f.debug_tuple("Session").field(e).finish(),
            Self::NoCalls => f.write_str("NoCalls"),
            Self::NotCallable => f.write_str("NotCallable"),
            Self::BadConnectionId => f.write_str("BadConnectionId"),
            Self::Refused => f.write_str("Refused"),
            Self::Malformed => f.write_str("Malformed"),
            Self::Vault(code) => f.debug_tuple("Vault").field(&printable(code)).finish(),
            Self::Busy => f.write_str("Busy"),
            Self::NoSession => f.write_str("NoSession"),
            Self::Invalid => f.write_str("Invalid"),
        }
    }
}

impl std::error::Error for CallError {}

impl From<SessionError> for CallError {
    fn from(e: SessionError) -> Self {
        Self::Session(e)
    }
}

/// Whether `id` may be sent as, or accepted as, a `connection_id`.
pub fn valid_connection_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_CONNECTION_ID && id.bytes().all(|c| c.is_ascii_graphic())
}

/// The vault's call level, from its `call.list` answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallLevel {
    /// No calls with this vault.
    None,
    /// Form 2 with key confirmation (`v: 2`, or `v: 3` once the vault has
    /// retired form 1: the same for this device, which builds only form 2).
    Form2,
}

/// A `call.list` answer's level. `unsupported_type` is no calls; any
/// other error is the vault's (not a level: nothing is kept). Only `v` is
/// read: the rest of the body is the call list's, not this module's.
pub fn parse_level(answer: &Inner) -> Result<CallLevel, CallError> {
    match answer.response.as_ref().map(|r| &r.status) {
        Some(Status::Ok) => {}
        Some(Status::Error { code, .. }) if code == "unsupported_type" => return Ok(CallLevel::None),
        Some(Status::Error { code, .. }) => return Err(CallError::Vault(code.clone())),
        None => return Err(CallError::Malformed),
    }
    let o = strict_json::parse_object(answer.body.as_bytes()).map_err(|_| CallError::Malformed)?;
    match o.opt_uint("v", 0, u64::from(u32::MAX)).map_err(|_| CallError::Malformed)? {
        Some(2) | Some(3) => Ok(CallLevel::Form2),
        _ => Ok(CallLevel::None),
    }
}

/// The level, kept under the `unlock_id` it was read in.
#[derive(Debug, Default)]
pub struct CallLevels {
    under: Option<(String, CallLevel)>,
}

impl CallLevels {
    pub fn new() -> Self {
        Self::default()
    }

    /// The level read since the vault's current unlock, if any. `None`
    /// when no `unlock_id` is known, or the one known is not the one it was
    /// read under: read it again.
    pub fn known(&self, access: &Access) -> Option<CallLevel> {
        match (&self.under, access.unlock_id()) {
            (Some((id, level)), Some(now)) if id == now => Some(*level),
            _ => None,
        }
    }

    /// The level: the one read since this unlock, or one `call.list` now.
    /// What is read is kept only under an `unlock_id` known when it was
    /// asked; without one it is used once and not kept.
    pub async fn level<T: Transport, C: Clock>(&mut self, access: &Access, s: &mut Session<T, C>, store: &mut impl Persist) -> Result<CallLevel, CallError> {
        if let Some(level) = self.known(access) {
            return Ok(level);
        }
        let unlock_id = access.unlock_id().map(str::to_owned);
        self.under = None;
        let answer = s.request(store, TYPE_CALL_LIST, r#"{"limit":1}"#, REQUEST_TIMEOUT).await?;
        let level = parse_level(&answer)?;
        if let Some(id) = unlock_id {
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

/// A connection that may take part in a call, with its `ik` as this
/// device's vault has it on record.
#[derive(Clone, PartialEq, Eq)]
pub struct CallPeer {
    connection_id: String,
    ik: [u8; IK_SIZE],
}

impl std::fmt::Debug for CallPeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallPeer").field("connection_id", &crate::store::short_id(&self.connection_id)).finish_non_exhaustive()
    }
}

/// A `connection.get` answer for `connection_id`, as a peer: the
/// connection's `id` is the one asked for, its `state` is `active`, and
/// its `ik` is a valid Ed25519 key. `not_found` (an unknown or removed
/// connection) and any other state are [`CallError::NotCallable`]. Other
/// members are the connection record's, not this module's.
pub fn parse_connection(answer: &Inner, connection_id: &str) -> Result<CallPeer, CallError> {
    match answer.response.as_ref().map(|r| &r.status) {
        Some(Status::Ok) => {}
        Some(Status::Error { code, .. }) if code == "not_found" => return Err(CallError::NotCallable),
        Some(Status::Error { code, .. }) => return Err(CallError::Vault(code.clone())),
        None => return Err(CallError::Malformed),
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
    VerifyingKey::from_bytes(&ik).map_err(|_| CallError::Malformed)?;
    Ok(CallPeer { connection_id: id, ik })
}

impl CallPeer {
    /// Read the connection from this device's vault (`connection.get`).
    pub async fn get<T: Transport, C: Clock>(s: &mut Session<T, C>, store: &mut impl Persist, connection_id: &str) -> Result<CallPeer, CallError> {
        if !valid_connection_id(connection_id) {
            return Err(CallError::BadConnectionId);
        }
        let body = Builder::new().string("connection_id", connection_id).finish();
        let answer = s.request(store, TYPE_CONNECTION_GET, &body, REQUEST_TIMEOUT).await?;
        parse_connection(&answer, connection_id)
    }

    pub fn connection_id(&self) -> &str {
        &self.connection_id
    }

    /// The connection's `ik` on record.
    pub fn ik(&self) -> &[u8; IK_SIZE] {
        &self.ik
    }

    /// The parties of a call this device places to the peer: its own
    /// vault's `ik` as caller, the peer's on record as callee.
    pub fn calling_parties(&self, own_vault_ik: &[u8; IK_SIZE]) -> Parties {
        Parties { caller: *own_vault_ik, callee: self.ik }
    }

    /// The parties of a call from the peer: its `ik` on record as caller,
    /// this device's own vault's as callee. (The offer's `peer_ik` has
    /// passed [`CallPeer::check_offer_event`], so it is the same key.)
    pub fn called_parties(&self, own_vault_ik: &[u8; IK_SIZE]) -> Parties {
        Parties { caller: self.ik, callee: *own_vault_ik }
    }

    /// Rule 6 for a `call.offer` event: it names this connection, and its
    /// `peer_ik` is the key on record. Otherwise it is not used (nothing
    /// rings).
    pub fn check_offer_event(&self, connection_id: &str, peer_ik: &[u8]) -> Result<(), CallError> {
        if connection_id != self.connection_id || peer_ik != self.ik {
            return Err(CallError::Refused);
        }
        Ok(())
    }
}

pub mod engine;

#[cfg(test)]
mod tests;
