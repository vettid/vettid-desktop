//! The call engine, without media (CALLS-PLAN §14.4 DC1, part 3a;
//! VAULT-MESSAGING §10.10 "Placing a call", "Ringing", "Answering",
//! "Ending", "Key confirmation", "A lost `call.start` answer").
//!
//! The engine is sans-IO: it is fed what [`Session::poll`](crate::session::Session::poll) returns
//! ([`CallEngine::on_message`], and [`CallEngine::on_offer`] once the
//! offer is checked), the member's choices ([`CallEngine::place`],
//! [`CallEngine::answer`], [`CallEngine::decline`],
//! [`CallEngine::hang_up`]) and the time ([`CallEngine::tick`]), all by the
//! session's clock. It returns [`Action`]s for the driver to carry out.
//! Form 2 only, as a `v: 3` vault has it ([`super::CallLevel::Form2`]): the
//! driver places no call and rings for none at any other level, and the
//! desktop sends no form 1 and takes none.
//!
//! The parties come only from [`super::Outgoing::place`] and
//! [`super::Incoming::check_offer`], which read the connection from this
//! device's vault; the engine takes them, never keys of its own choosing.
//! - **Placing:** `Outgoing::place`, then [`CallEngine::place`].
//! - **An offer:** [`offer_fields`], `Incoming::check_offer` with its
//!   connection and share, then [`CallEngine::on_offer`] with the same
//!   event (which must be the one checked).
//! - **Answering:** [`CallEngine::take_ringing`], `Incoming::confirm` (the
//!   connection read again: still `active`, with the offer's key), then
//!   [`CallEngine::answer`]; if it doesn't confirm,
//!   [`CallEngine::not_confirmed`] ends the call `not_encrypted`, unless
//!   only the reading failed and the offer came back: then
//!   [`CallEngine::ring_again`]. `Outgoing::place` and
//!   `Incoming::check_offer` take the vault's level: below form 2 there is
//!   nothing to place and nothing rings.
//!
//! - **Placing.** `call.start` goes as a request, from memory only (its
//!   SDP is never stored); with no answer it is sent again under the same
//!   `id` 10 s and 20 s after the first (once however late the tick), and
//!   30 s after the first (or after [`CallEngine::place`], if the driver
//!   never reports it sent) the call ends with `call.end{hangup}` (could
//!   not be placed). Once placed, it rings at the peer until the start
//!   answer's `exp` (minus its `ts`, at most 90 s), then ends with
//!   `call.end{timeout}`, the caller's side of the ring timer. The answer's ICE
//!   configuration must verify under this device's vault `ik`, for this
//!   call, before its `exp`; otherwise the call ends `hangup`, as for an
//!   answer that does not verify. A vault's refusal ends it with the
//!   vault's code and nothing more: in particular `bad_request` (which
//!   after a rotation of the vault's key it would be) does not place it
//!   again.
//! - **Before the start answer.** A `call.end` for the call ends it at
//!   once (nothing is sent, and a later answer to the `call.start` matches
//!   nothing). The first `call.answer`, and the `call.ice` and
//!   `call.ringing` (at most 32), are kept, at most 30 s, and used once
//!   that answer has come, the `call.answer` last.
//! - **The answer.** [`vettid_vms::call::PendingCall::accept`]: any failure
//!   ends the call `not_encrypted`. The caller gets its key and the peer's
//!   SDP only from [`Action::Connected`], after `confirm` has verified.
//! - **Ringing.** An offer rings only if rule 6 holds, both signatures
//!   verify, a suite is in common (chosen before it rings), and its ICE
//!   configuration verifies; otherwise nothing is sent. It rings for the
//!   offer's `exp` minus its `ts` (both the vault's clock), at most 90 s.
//!   An offer for a call that ended here, rings already, or is in
//!   progress here, is ignored. The caller's `call.ice` while it rings is
//!   kept (at most 32), unused, and passed on after the answer.
//! - **The SDP.** The check of the peer's SDP ([`SdpCheck`], exactly one
//!   Opus audio section) comes with DC3's SDP code. Until then the only
//!   one outside tests, [`no_sdp_yet`], refuses every SDP: no call rings
//!   and no answer is used. It runs after the signatures and the suite,
//!   before a call rings or an answer's key is used; a refusal sends
//!   nothing for an offer and `call.end{not_encrypted}` for an answer.
//! - **Answering.** The callee's key ([`vettid_vms::call::AnswerKey`]) and
//!   the caller's SDP come with [`Action::Connected`]; if the answer can't
//!   be made, the device sends `call.end{not_encrypted}` instead.
//!
//! The ending's cause ([`Cause`]) is internal: what the member reads comes
//! with DC3, for the owner's approval. The keep-alive, the session rules
//! and `call.update` are part 3b.

use std::collections::VecDeque;

use chrono::{DateTime, TimeDelta, Utc};
use ed25519_dalek::SigningKey;
use vettid_vms::call::{self as wire, AnswerKey, AnswerShare, CallKey, Media, OfferShare, PendingCall, SuiteList, VerifiedOffer};
use vettid_vms::envelope::{valid_ulid, Inner, Status};
use vettid_vms::strict_json::{self, Builder, Object};
use vettid_vms::suite::{ENC_SIZE, EK_SIZE};
use zeroize::Zeroizing;

use super::{CallError, Incoming as Checked, Outgoing as Placed, IK_SIZE};

pub const TYPE_START: &str = "call.start";
pub const TYPE_OFFER: &str = "call.offer";
pub const TYPE_ANSWER: &str = "call.answer";
pub const TYPE_ICE: &str = "call.ice";
pub const TYPE_END: &str = "call.end";
pub const TYPE_RINGING: &str = "call.ringing";

/// The suites this desktop supports, the preferred first.
pub const SUPPORTED: &[u16] = &[1];
/// `call.start` is sent again this long after it was first sent.
pub const RETRY_AT: [TimeDelta; 2] = [TimeDelta::seconds(10), TimeDelta::seconds(20)];
/// With no answer this long after it was first sent, the call ends.
pub const START_GIVE_UP: TimeDelta = TimeDelta::seconds(30);
/// A message for the call that comes before the `call.start` answer is
/// kept this long.
pub const EARLY_KEEP: TimeDelta = TimeDelta::seconds(30);
/// At most this many such messages are kept.
pub const EARLY_CAP: usize = 32;
/// A device rings at most this long (a vault drops an offer whose `exp` is
/// further ahead).
pub const MAX_RING: TimeDelta = TimeDelta::seconds(90);
/// At most this many incoming calls ring at once; another offer then
/// doesn't ring.
pub const MAX_RINGING: usize = 4;
/// The calls ended here that a later offer or message for them is ignored
/// for (the newest).
pub const ENDED_KEEP: usize = 64;
/// `sdp` is 1 byte to 32 KiB.
pub const MAX_SDP: usize = 32 * 1024;

/// The check of a peer's SDP that §10.10 asks before a call rings or an
/// answer is used: exactly one Opus audio section, with the media the
/// call names ("What a callee's device does with an offer it cannot
/// use"). `true`: the SDP may be used. It comes with the SDP code of DC3;
/// [`CallEngine::new`] can't be called without one.
pub type SdpCheck = fn(media: Media, sdp: &str) -> bool;

/// The only [`SdpCheck`] outside tests until DC3 brings the real one: it
/// refuses every SDP, so no call rings and no answer is used. A missing
/// check means "doesn't ring", never "rings unchecked".
pub fn no_sdp_yet(_media: Media, _sdp: &str) -> bool {
    false
}

/// A `call.end` reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Hangup,
    Decline,
    Busy,
    Timeout,
    AnsweredElsewhere,
    Unavailable,
    Failed,
    NotEncrypted,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hangup => "hangup",
            Self::Decline => "decline",
            Self::Busy => "busy",
            Self::Timeout => "timeout",
            Self::AnsweredElsewhere => "answered_elsewhere",
            Self::Unavailable => "unavailable",
            Self::Failed => "failed",
            Self::NotEncrypted => "not_encrypted",
        }
    }

    pub fn parse(s: &str) -> Option<Reason> {
        [Self::Hangup, Self::Decline, Self::Busy, Self::Timeout, Self::AnsweredElsewhere, Self::Unavailable, Self::Failed, Self::NotEncrypted]
            .into_iter()
            .find(|r| r.as_str() == s)
    }
}

/// Why a call ended, as this device knows it (internal; the member's text
/// comes with DC3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    /// This device ended it, with this reason.
    Local(Reason),
    /// A `call.end` from the vault or the peer. An unknown reason is
    /// `Failed`.
    Peer(Reason),
    /// `call.start` had no answer in 30 s: the call could not be placed.
    NotPlaced,
    /// The vault refused `call.start` with this code.
    Refused(String),
    /// The `call.start` answer didn't check out (its ICE configuration
    /// included): the call was ended `hangup`.
    BadStartAnswer,
    /// The call could not be encrypted: this device sent
    /// `call.end{not_encrypted}`.
    NotEncrypted,
    /// An incoming call stopped ringing at its `exp` with no answer here.
    RingEnded,
}

/// The key of a call that is set up, and the peer's SDP.
pub enum Established {
    /// This device placed the call: the key is confirmed.
    Caller { key: CallKey, suite: u16, peer_device_ik: [u8; IK_SIZE], peer_sdp: Zeroizing<String> },
    /// This device answered: the caller hasn't confirmed the key yet, so
    /// nothing is sent under it before a frame from the caller decrypts.
    /// `ice`: this side's ICE configuration, from the offer.
    Callee { key: AnswerKey, suite: u16, peer_device_ik: [u8; IK_SIZE], peer_sdp: Zeroizing<String>, ice: wire::IceConfig },
}

/// What the driver does.
pub enum Action {
    /// Send `call.start` as a request, from memory only, and report its
    /// inner id with [`CallEngine::started`].
    Start { call_id: String, body: Zeroizing<String> },
    /// Send `call.start` again under its first `id` (an application retry).
    Retransmit { id: String, body: Zeroizing<String> },
    /// Send an event: `call.end` (durable), or `call.answer` (from memory
    /// only: it carries the SDP).
    Send { kind: &'static str, body: Zeroizing<String> },
    /// Ring for this incoming call until `until` (this device's clock).
    Ring { call_id: String, media: Media, until: DateTime<Utc> },
    /// Stop ringing for it.
    StopRinging { call_id: String },
    /// The vault placed the call: it rings at the peer. Its ICE
    /// configuration; `withheld`: the vault's cached copy, with no TURN
    /// server.
    Placed { call_id: String, ice: wire::IceConfig, withheld: bool },
    /// The peer's device says it rings.
    PeerRinging { call_id: String },
    /// The call is set up: its key and the peer's SDP, for the media (DC3).
    Connected { call_id: String, established: Established },
    /// The peer's candidates, for the media (DC3).
    Candidates { call_id: String, body: Zeroizing<String> },
    /// The call ended.
    Ended { call_id: String, cause: Cause },
}

impl std::fmt::Debug for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Bodies, keys and configurations print nothing.
        match self {
            Self::Start { call_id, .. } => write!(f, "Start({call_id})"),
            Self::Retransmit { .. } => f.write_str("Retransmit"),
            Self::Send { kind, .. } => write!(f, "Send({kind})"),
            Self::Ring { call_id, media, until } => write!(f, "Ring({call_id}, {media:?}, {until})"),
            Self::StopRinging { call_id } => write!(f, "StopRinging({call_id})"),
            Self::Placed { call_id, withheld, .. } => write!(f, "Placed({call_id}, withheld: {withheld})"),
            Self::PeerRinging { call_id } => write!(f, "PeerRinging({call_id})"),
            Self::Connected { call_id, .. } => write!(f, "Connected({call_id})"),
            Self::Candidates { call_id, .. } => write!(f, "Candidates({call_id})"),
            Self::Ended { call_id, cause } => write!(f, "Ended({call_id}, {cause:?})"),
        }
    }
}

enum OutState {
    /// `call.start` sent (or about to be), unanswered.
    Starting,
    /// The vault placed it; waiting for the answer until `until` (the
    /// start answer's `exp`, by the vault's clock).
    Ringing { until: DateTime<Utc> },
}

struct Outgoing {
    call_id: String,
    media: Media,
    pending: PendingCall,
    state: OutState,
    body: Zeroizing<String>,
    /// When [`CallEngine::place`] made it: the 30 s run from here until
    /// the driver reports the request sent.
    placed_at: DateTime<Utc>,
    /// The request's inner id and when it was first sent.
    request: Option<(String, DateTime<Utc>)>,
    retries: usize,
    /// The first `call.answer` that came before the `call.start` answer.
    early_answer: Option<(DateTime<Utc>, Inner)>,
    /// The `call.ice` and `call.ringing` that came before it (at most
    /// [`EARLY_CAP`]).
    early: Vec<(DateTime<Utc>, Inner)>,
}

struct Incoming {
    call_id: String,
    media: Media,
    connection_id: String,
    peer_ik: [u8; IK_SIZE],
    /// The checked offer; out while the driver reads the connection again
    /// before answering ([`CallEngine::take_ringing`]).
    offer: Option<VerifiedOffer>,
    until: DateTime<Utc>,
    ice: wire::IceConfig,
    peer_sdp: Zeroizing<String>,
    peer_device_ik: [u8; IK_SIZE],
    /// The caller's `call.ice` while it rings, unused until the member
    /// answers (at most [`EARLY_CAP`]).
    candidates: Vec<Inner>,
}

/// The calls of one device: at most one placed or set up here
/// (`outgoing` or `active`), and the incoming ones that ring.
pub struct CallEngine {
    sdp_ok: SdpCheck,
    outgoing: Option<Outgoing>,
    /// The call that is set up here, placed or answered: its `call_id`.
    active: Option<String>,
    incoming: Vec<Incoming>,
    ended: VecDeque<String>,
}

impl std::fmt::Debug for CallEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallEngine")
            .field("outgoing", &self.outgoing.is_some())
            .field("active", &self.active)
            .field("incoming", &self.incoming.len())
            .finish_non_exhaustive()
    }
}

fn end_body(call_id: &str, reason: Reason) -> Zeroizing<String> {
    Zeroizing::new(Builder::new().string("call_id", call_id).string("reason", reason.as_str()).finish())
}

fn send_end(call_id: &str, reason: Reason) -> Action {
    Action::Send { kind: TYPE_END, body: end_body(call_id, reason) }
}

fn valid_sdp(sdp: &str) -> bool {
    !sdp.is_empty() && sdp.len() <= MAX_SDP
}

fn suite_list(o: &Object<'_>, name: &str) -> Option<Vec<u64>> {
    o.array(name).ok()?.into_iter().map(|n| strict_json::as_uint(n, 1, 65_535).ok()).collect()
}

/// What a `call.offer` event carries for its check: the connection it
/// names, and the offer's share. The driver passes [`OfferFields::share`]
/// to [`super::Incoming::check_offer`] with [`OfferFields::connection_id`],
/// then the result to [`CallEngine::on_offer`] with the same event.
pub struct OfferFields {
    connection_id: String,
    call_id: String,
    media: String,
    suites: Vec<u64>,
    ek: Vec<u8>,
    device_ik: Vec<u8>,
    device_sig2: Vec<u8>,
    vault_sig2: Vec<u8>,
    peer_ik: Vec<u8>,
}

impl std::fmt::Debug for OfferFields {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OfferFields { .. }")
    }
}

impl OfferFields {
    pub fn connection_id(&self) -> &str {
        &self.connection_id
    }

    pub fn share(&self) -> OfferShare<'_> {
        OfferShare {
            call_id: &self.call_id,
            media: &self.media,
            suites: &self.suites,
            ek: &self.ek,
            device_ik: &self.device_ik,
            device_sig2: &self.device_sig2,
            vault_sig2: &self.vault_sig2,
            peer_ik: &self.peer_ik,
        }
    }
}

/// A `call.offer` event's fields, if it is one and they are well formed.
/// Form 2 only: an offer without `suites` gives none.
pub fn offer_fields(m: &Inner) -> Option<OfferFields> {
    if m.kind != TYPE_OFFER || m.response.is_some() {
        return None;
    }
    let b = strict_json::parse_object(m.body.as_bytes()).ok()?;
    Some(OfferFields {
        connection_id: b.string("connection_id").ok()?,
        call_id: b.string("call_id").ok()?,
        media: b.string("media").ok()?,
        suites: suite_list(&b, "suites")?,
        ek: b.base64("ek", Some(EK_SIZE)).ok()?,
        device_ik: b.base64("device_ik", Some(IK_SIZE)).ok()?,
        device_sig2: b.base64("device_sig2", Some(wire::SIG_SIZE)).ok()?,
        vault_sig2: b.base64("vault_sig2", Some(wire::SIG_SIZE)).ok()?,
        peer_ik: b.base64("peer_ik", Some(IK_SIZE)).ok()?,
    })
}

/// A vault's code as [`Cause::Refused`] keeps it: printable ASCII only,
/// at most 64 characters.
fn printable(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_graphic()).take(64).collect()
}

/// The `call_id` of an event body, if it has a valid one.
fn call_id_of(body: &str) -> Option<String> {
    let o = strict_json::parse_object(body.as_bytes()).ok()?;
    o.string("call_id").ok().filter(|id| valid_ulid(id))
}

impl CallEngine {
    /// `sdp_ok`: the check of the peer's SDP ([`no_sdp_yet`] until DC3).
    /// The engine keeps no vault key of its own: a call's ICE configuration
    /// is verified under this member's vault key in that call's parties
    /// (the caller's for a call placed, the callee's for an offer), fixed
    /// when it was placed or checked, so a rotation the session follows
    /// meanwhile applies from the next call on.
    pub fn new(sdp_ok: SdpCheck) -> Self {
        CallEngine { sdp_ok, outgoing: None, active: None, incoming: Vec::new(), ended: VecDeque::new() }
    }

    fn remember_ended(&mut self, call_id: &str) {
        if !self.ended.iter().any(|c| c == call_id) {
            self.ended.push_back(call_id.to_owned());
            while self.ended.len() > ENDED_KEEP {
                self.ended.pop_front();
            }
        }
    }

    fn is_ended(&self, call_id: &str) -> bool {
        self.ended.iter().any(|c| c == call_id)
    }

    /// Whether a call is placed or being placed.
    pub fn outgoing(&self) -> Option<&str> {
        self.outgoing.as_ref().map(|o| o.call_id.as_str())
    }

    /// The call set up here, if any.
    pub fn active(&self) -> Option<&str> {
        self.active.as_deref()
    }

    /// The incoming calls that ring.
    pub fn ringing(&self) -> impl Iterator<Item = &str> {
        self.incoming.iter().map(|c| c.call_id.as_str())
    }

    fn busy(&self) -> bool {
        self.outgoing.is_some() || self.active.is_some()
    }

    // -----------------------------------------------------------------------
    // The calling device.

    /// Place a call `to` a connection, with its parties as
    /// [`super::Outgoing::place`] read them just now, a fresh `call_id` (a
    /// ULID) and this device's `sdp`. One call at a time:
    /// [`CallError::Busy`] while one is placed or answered here.
    pub fn place(&mut self, device: &SigningKey, to: &Placed, call_id: &str, media: Media, sdp: &str, now: DateTime<Utc>) -> Result<Vec<Action>, CallError> {
        if self.busy() {
            return Err(CallError::Busy);
        }
        if !valid_ulid(call_id) || self.is_ended(call_id) || !valid_sdp(sdp) {
            return Err(CallError::Invalid);
        }
        let offered = SuiteList::new(&SUPPORTED.iter().map(|&s| u64::from(s)).collect::<Vec<_>>()).ok_or(CallError::Invalid)?;
        let suites = format!("[{}]", offered.as_slice().iter().map(u16::to_string).collect::<Vec<_>>().join(","));
        let (offer, pending) = wire::place(device, call_id, media, offered, *to.parties()).map_err(|_| CallError::Invalid)?;
        let body = Zeroizing::new(
            Builder::new()
                .string("connection_id", to.connection_id())
                .string("call_id", call_id)
                .string("media", media.as_str())
                .string("sdp", sdp)
                .base64("ek", &offer.ek[..])
                .raw("suites", &suites)
                .base64("ek_sig2", &offer.ek_sig2)
                .bool("keepalive", true)
                .finish(),
        );
        self.outgoing = Some(Outgoing {
            call_id: call_id.to_owned(),
            media,
            pending,
            state: OutState::Starting,
            body: body.clone(),
            placed_at: now,
            request: None,
            retries: 0,
            early_answer: None,
            early: Vec::new(),
        });
        Ok(vec![Action::Start { call_id: call_id.to_owned(), body }])
    }

    /// The driver sent `call.start` for `call_id` under inner `id`, at `now`.
    pub fn started(&mut self, call_id: &str, id: &str, now: DateTime<Utc>) {
        if let Some(o) = self.outgoing.as_mut().filter(|o| o.call_id == call_id && o.request.is_none()) {
            o.request = Some((id.to_owned(), now));
        }
    }

    /// The `call.start` answer.
    fn start_answer(&mut self, answer: &Inner, now: DateTime<Utc>) -> Vec<Action> {
        let Some(o) = self.outgoing.as_mut() else { return Vec::new() };
        let call_id = o.call_id.clone();
        match answer.response.as_ref().map(|r| &r.status) {
            Some(Status::Ok) => {}
            Some(Status::Error { code, .. }) => {
                self.outgoing = None;
                self.remember_ended(&call_id);
                return vec![Action::Ended { call_id, cause: Cause::Refused(printable(code)) }];
            }
            None => return Vec::new(),
        }
        let checked = (|| {
            let b = strict_json::parse_object(answer.body.as_bytes()).ok()?;
            if b.string("call_id").ok()? != call_id {
                return None;
            }
            let config = Zeroizing::new(strict_json::decode_std(&b.string("ice_config").ok()?, None).ok()?);
            let sig = b.base64("ice_sig", Some(64)).ok()?;
            let withheld = match b.get("withheld") {
                None => false,
                Some(_) => b.bool("withheld").ok()?,
            };
            let ice = wire::verify_ice(&o.pending.parties().caller, &config, &sig, &call_id, u64::try_from(now.timestamp()).ok()?).ok()?;
            // It rings at the peer until `exp`, by the vault's clock.
            let exp = vettid_vms::envelope::parse_ts(&b.string("exp").ok()?)?;
            let ring = (exp - answer.ts).min(MAX_RING);
            if ring <= TimeDelta::zero() {
                return None;
            }
            Some((ice, withheld, now + ring))
        })();
        let Some((ice, withheld, until)) = checked else {
            self.outgoing = None;
            self.remember_ended(&call_id);
            return vec![send_end(&call_id, Reason::Hangup), Action::Ended { call_id, cause: Cause::BadStartAnswer }];
        };
        let o = self.outgoing.as_mut().expect("checked above");
        o.state = OutState::Ringing { until };
        let mut early = std::mem::take(&mut o.early);
        // The answer last, after the candidates that came with it.
        early.extend(o.early_answer.take());
        let mut out = vec![Action::Placed { call_id: call_id.clone(), ice, withheld }];
        for (at, m) in early {
            if now - at > EARLY_KEEP {
                continue;
            }
            out.extend(self.outgoing_event(&m, now));
        }
        out
    }

    /// An event for the outgoing call (`call.answer`, `call.ice`,
    /// `call.end`, `call.ringing`).
    fn outgoing_event(&mut self, m: &Inner, now: DateTime<Utc>) -> Vec<Action> {
        let Some(o) = self.outgoing.as_mut() else { return Vec::new() };
        let call_id = o.call_id.clone();
        if let OutState::Starting = o.state {
            match m.kind.as_str() {
                // An end ends the pending call at once; nothing is sent,
                // and a later answer to the call.start matches nothing.
                TYPE_END => {}
                TYPE_ANSWER => {
                    if o.early_answer.is_none() {
                        o.early_answer = Some((now, m.clone()));
                    }
                    return Vec::new();
                }
                _ => {
                    if o.early.len() < EARLY_CAP {
                        o.early.push((now, m.clone()));
                    }
                    return Vec::new();
                }
            }
        }
        match m.kind.as_str() {
            TYPE_END => {
                let reason = Self::end_reason(m);
                self.outgoing = None;
                self.remember_ended(&call_id);
                vec![Action::Ended { call_id, cause: Cause::Peer(reason) }]
            }
            TYPE_RINGING => vec![Action::PeerRinging { call_id }],
            TYPE_ICE => vec![Action::Candidates { call_id, body: m.body.clone() }],
            TYPE_ANSWER => self.accept(m),
            _ => Vec::new(),
        }
    }

    fn end_reason(m: &Inner) -> Reason {
        strict_json::parse_object(m.body.as_bytes())
            .ok()
            .and_then(|o| o.string("reason").ok())
            .and_then(|r| Reason::parse(&r))
            .unwrap_or(Reason::Failed)
    }

    /// The answer to the outgoing call: everything checked, or the call
    /// ends `not_encrypted`. Only one answer is taken: the pending call is
    /// consumed by it.
    fn accept(&mut self, m: &Inner) -> Vec<Action> {
        let Some(o) = self.outgoing.take() else { return Vec::new() };
        let (call_id, media) = (o.call_id.clone(), o.media);
        self.remember_ended(&call_id);
        let accepted = (|| {
            let b = strict_json::parse_object(m.body.as_bytes()).ok()?;
            let sdp = Zeroizing::new(b.string("sdp").ok()?);
            if !valid_sdp(&sdp) {
                return None;
            }
            // Form 2 only: an answer without `suite` is form 1.
            let suite = b.uint("suite", 0, u64::MAX).ok()?;
            let offered = suite_list(&b, "offered")?;
            let confirm = b.base64("confirm", Some(wire::CONFIRM_SIZE)).ok()?;
            let enc = b.base64("enc", Some(ENC_SIZE)).ok()?;
            let device_ik = b.base64("device_ik", Some(IK_SIZE)).ok()?;
            let device_sig = b.base64("device_sig", Some(wire::SIG_SIZE)).ok()?;
            let vault_sig = b.base64("vault_sig", Some(wire::SIG_SIZE)).ok()?;
            let peer_ik = b.base64("peer_ik", Some(IK_SIZE)).ok()?;
            let share = AnswerShare { suite, offered: &offered, confirm: &confirm, enc: &enc, device_ik: &device_ik, device_sig: &device_sig, vault_sig: &vault_sig, peer_ik: &peer_ik };
            let a = o.pending.accept(&share, SUPPORTED).ok()?;
            // After every check of the share; the key is dropped if the
            // SDP can't be used.
            if !(self.sdp_ok)(media, &sdp) {
                return None;
            }
            Some(Established::Caller { key: a.key, suite: a.suite, peer_device_ik: a.peer_device_ik, peer_sdp: sdp })
        })();
        match accepted {
            Some(established) => {
                self.ended.retain(|c| *c != call_id);
                self.active = Some(call_id.clone());
                vec![Action::Connected { call_id, established }]
            }
            None => vec![send_end(&call_id, Reason::NotEncrypted), Action::Ended { call_id, cause: Cause::NotEncrypted }],
        }
    }

    // -----------------------------------------------------------------------
    // Messages and time.

    /// A message [`Session::poll`](crate::session::Session::poll) returned. `call.offer` is not handled
    /// here: check it ([`offer_fields`], then [`super::Incoming::check_offer`],
    /// which reads its connection) and pass it to [`CallEngine::on_offer`].
    pub fn on_message(&mut self, m: &Inner, now: DateTime<Utc>) -> Vec<Action> {
        if let (Some(r), Some(o)) = (&m.response, &self.outgoing) {
            if let (Some((id, _)), OutState::Starting) = (&o.request, &o.state) {
                if *id == r.re {
                    // Past its 30 s the call is given up, whether or not
                    // the tick came first: a later answer matches nothing.
                    if now - o.request.as_ref().map_or(o.placed_at, |r| r.1) >= START_GIVE_UP {
                        return self.tick(now);
                    }
                    return self.start_answer(m, now);
                }
            }
            return Vec::new();
        }
        if m.response.is_some() || !matches!(m.kind.as_str(), TYPE_ANSWER | TYPE_ICE | TYPE_END | TYPE_RINGING) {
            return Vec::new();
        }
        let Some(call_id) = call_id_of(&m.body) else { return Vec::new() };
        if self.outgoing.as_ref().is_some_and(|o| o.call_id == call_id) {
            return self.outgoing_event(m, now);
        }
        if self.active.as_deref() == Some(call_id.as_str()) {
            return match m.kind.as_str() {
                TYPE_END => {
                    self.active = None;
                    self.remember_ended(&call_id);
                    vec![Action::Ended { call_id, cause: Cause::Peer(Self::end_reason(m)) }]
                }
                TYPE_ICE => vec![Action::Candidates { call_id, body: m.body.clone() }],
                _ => Vec::new(),
            };
        }
        let Some(i) = self.incoming.iter().position(|c| c.call_id == call_id) else {
            // An end for a call that isn't ringing yet: no later offer for
            // it rings.
            if m.kind == TYPE_END {
                self.remember_ended(&call_id);
            }
            return Vec::new();
        };
        match m.kind.as_str() {
            TYPE_END => {
                self.incoming.remove(i);
                self.remember_ended(&call_id);
                vec![Action::StopRinging { call_id: call_id.clone() }, Action::Ended { call_id, cause: Cause::Peer(Self::end_reason(m)) }]
            }
            // Kept, unused, until the member answers: the callee uses
            // nothing of the caller's before that.
            TYPE_ICE => {
                let c = &mut self.incoming[i];
                if c.candidates.len() < EARLY_CAP {
                    c.candidates.push(m.clone());
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// The time passed: `call.start` sent again or given up, early messages
    /// dropped, rings ended.
    pub fn tick(&mut self, now: DateTime<Utc>) -> Vec<Action> {
        let mut out = Vec::new();
        if let Some(o) = self.outgoing.as_mut() {
            o.early.retain(|(at, _)| now - *at <= EARLY_KEEP);
            match o.state {
                OutState::Starting => {
                    let since = now - o.request.as_ref().map_or(o.placed_at, |r| r.1);
                    if since >= START_GIVE_UP {
                        let call_id = o.call_id.clone();
                        self.outgoing = None;
                        self.remember_ended(&call_id);
                        out.push(send_end(&call_id, Reason::Hangup));
                        out.push(Action::Ended { call_id, cause: Cause::NotPlaced });
                    } else if let Some((id, _)) = &o.request {
                        // One retransmission however late the tick: the
                        // times already passed count as done.
                        let due = RETRY_AT.iter().filter(|t| since >= **t).count();
                        if due > o.retries {
                            o.retries = due;
                            out.push(Action::Retransmit { id: id.clone(), body: o.body.clone() });
                        }
                    }
                }
                OutState::Ringing { until } if now >= until => {
                    // The caller's side of the ring timer (§10.10): the
                    // vault's own `call.end{timeout}` may come later.
                    let call_id = o.call_id.clone();
                    self.outgoing = None;
                    self.remember_ended(&call_id);
                    out.push(send_end(&call_id, Reason::Timeout));
                    out.push(Action::Ended { call_id, cause: Cause::Local(Reason::Timeout) });
                }
                OutState::Ringing { .. } => {}
            }
        }
        let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.incoming).into_iter().partition(|c| now >= c.until);
        self.incoming = kept;
        for c in gone {
            self.remember_ended(&c.call_id);
            out.push(Action::StopRinging { call_id: c.call_id.clone() });
            out.push(Action::Ended { call_id: c.call_id, cause: Cause::RingEnded });
        }
        out
    }

    // -----------------------------------------------------------------------
    // The called device.

    /// A `call.offer` event `m`, and the offer as
    /// [`super::Incoming::check_offer`] checked it from that event (rule 6
    /// and the signatures, against the connection read just now). It
    /// rings, or nothing happens and nothing is sent.
    pub fn on_offer(&mut self, m: &Inner, checked: Checked, now: DateTime<Utc>) -> Vec<Action> {
        if m.kind != TYPE_OFFER || m.response.is_some() || self.incoming.len() >= MAX_RINGING {
            return Vec::new();
        }
        let rung = (|| {
            let b = strict_json::parse_object(m.body.as_bytes()).ok()?;
            let call_id = b.string("call_id").ok()?;
            if !valid_ulid(&call_id) || self.is_ended(&call_id) || self.incoming.iter().any(|c| c.call_id == call_id) || self.outgoing.as_ref().is_some_and(|o| o.call_id == call_id)
                || self.active.as_deref() == Some(call_id.as_str())
            {
                return None;
            }
            // The offer checked is this event's.
            if checked.call_id() != call_id || b.string("connection_id").ok()? != checked.connection_id || b.base64("peer_ik", Some(IK_SIZE)).ok()? != checked.peer_ik {
                return None;
            }
            let sdp = Zeroizing::new(b.string("sdp").ok()?);
            if !valid_sdp(&sdp) {
                return None;
            }
            let Checked { connection_id, peer_ik, offer } = checked;
            // The suite is fixed before it rings.
            offer.choose(SUPPORTED)?;
            // The SDP last of the offer's own checks, before it rings.
            if !(self.sdp_ok)(offer.media(), &sdp) {
                return None;
            }
            let config = Zeroizing::new(strict_json::decode_std(&b.string("ice_config").ok()?, None).ok()?);
            let sig = b.base64("ice_sig", Some(64)).ok()?;
            let ice = wire::verify_ice(&offer.parties().callee, &config, &sig, &call_id, u64::try_from(now.timestamp()).ok()?).ok()?;
            let exp = vettid_vms::envelope::parse_ts(&b.string("exp").ok()?)?;
            let ring = (exp - m.ts).min(MAX_RING);
            if ring <= TimeDelta::zero() {
                return None;
            }
            let peer_device_ik = *offer.peer_device_ik();
            Some(Incoming { call_id, media: offer.media(), connection_id, peer_ik, offer: Some(offer), until: now + ring, ice, peer_sdp: sdp, peer_device_ik, candidates: Vec::new() })
        })();
        let Some(c) = rung else { return Vec::new() };
        let action = Action::Ring { call_id: c.call_id.clone(), media: c.media, until: c.until };
        self.incoming.push(c);
        vec![action]
    }

    /// The member chose to answer `call_id`: its offer, for the driver to
    /// confirm ([`super::Incoming::confirm`] reads the connection again)
    /// and then pass to [`CallEngine::answer`], or, if that fails, to end
    /// with [`CallEngine::not_confirmed`]. `None` for a call that doesn't
    /// ring here, is being confirmed already, or can't be answered now
    /// (another call is placed or set up here).
    pub fn take_ringing(&mut self, call_id: &str, now: DateTime<Utc>) -> Option<Checked> {
        if self.busy() {
            return None;
        }
        let c = self.incoming.iter_mut().find(|c| c.call_id == call_id && now < c.until)?;
        let offer = c.offer.take()?;
        Some(Checked { connection_id: c.connection_id.clone(), peer_ik: c.peer_ik, offer })
    }

    /// The reading of the connection failed, and [`super::Incoming::confirm`]
    /// gave the offer back ([`super::NotConfirmed::again`]): it rings on, and
    /// the member can answer again. Nothing for a call that no longer waits
    /// for its confirmation here (it ended meanwhile).
    pub fn ring_again(&mut self, again: Checked) {
        if let Some(c) = self.incoming.iter_mut().find(|c| c.call_id == again.call_id() && c.offer.is_none()) {
            c.offer = Some(again.offer);
        }
    }

    /// The connection read again doesn't confirm `call_id`'s caller (it was
    /// blocked or removed, or its key changed while it rang): it isn't
    /// answered, and the call ends `not_encrypted`.
    pub fn not_confirmed(&mut self, call_id: &str) -> Vec<Action> {
        let Some(i) = self.incoming.iter().position(|c| c.call_id == call_id && c.offer.is_none()) else { return Vec::new() };
        self.incoming.remove(i);
        self.remember_ended(call_id);
        vec![
            Action::StopRinging { call_id: call_id.to_owned() },
            send_end(call_id, Reason::NotEncrypted),
            Action::Ended { call_id: call_id.to_owned(), cause: Cause::NotEncrypted },
        ]
    }

    /// The member answers with this device's `sdp`, with the `offer`
    /// confirmed ([`CallEngine::take_ringing`], then
    /// [`super::Incoming::confirm`]). The answer is sent and the call set
    /// up, or, if it can't be encrypted, `call.end{not_encrypted}` is sent
    /// instead. Nothing for a call that doesn't wait for its answer here;
    /// for an SDP that isn't valid, or another call placed meanwhile,
    /// nothing either, and the offer goes back to ringing.
    pub fn answer(&mut self, device: &SigningKey, offer: VerifiedOffer, sdp: &str, now: DateTime<Utc>) -> Vec<Action> {
        let call_id = offer.call_id().to_owned();
        let call_id = call_id.as_str();
        let Some(i) = self.incoming.iter().position(|c| c.call_id == call_id && c.offer.is_none() && now < c.until) else { return Vec::new() };
        if !valid_sdp(sdp) || self.busy() {
            self.incoming[i].offer = Some(offer);
            return Vec::new();
        }
        let c = self.incoming.remove(i);
        match offer.answer(device, SUPPORTED) {
            Ok((out, key)) => {
                let offered = format!("[{}]", out.offered.as_slice().iter().map(u16::to_string).collect::<Vec<_>>().join(","));
                let body = Zeroizing::new(
                    Builder::new()
                        .string("call_id", call_id)
                        .string("sdp", sdp)
                        .base64("enc", &out.enc[..])
                        .base64("enc_sig", &out.enc_sig)
                        .bool("keepalive", true)
                        .uint("suite", u64::from(out.suite))
                        .raw("offered", &offered)
                        .base64("confirm", &out.confirm)
                        .finish(),
                );
                self.active = Some(call_id.to_owned());
                let mut actions = vec![
                    Action::StopRinging { call_id: call_id.to_owned() },
                    Action::Send { kind: TYPE_ANSWER, body },
                    Action::Connected {
                        call_id: call_id.to_owned(),
                        established: Established::Callee { key, suite: out.suite, peer_device_ik: c.peer_device_ik, peer_sdp: c.peer_sdp, ice: c.ice },
                    },
                ];
                actions.extend(c.candidates.into_iter().map(|m| Action::Candidates { call_id: call_id.to_owned(), body: m.body }));
                actions
            }
            Err(_) => {
                self.remember_ended(call_id);
                vec![
                Action::StopRinging { call_id: call_id.to_owned() },
                send_end(call_id, Reason::NotEncrypted),
                Action::Ended { call_id: call_id.to_owned(), cause: Cause::NotEncrypted },
            ]
            }
        }
    }

    /// The member declines `call_id`, which rings here.
    pub fn decline(&mut self, call_id: &str) -> Vec<Action> {
        let Some(i) = self.incoming.iter().position(|c| c.call_id == call_id) else { return Vec::new() };
        self.incoming.remove(i);
        self.remember_ended(call_id);
        vec![
            send_end(call_id, Reason::Decline),
            Action::StopRinging { call_id: call_id.to_owned() },
            Action::Ended { call_id: call_id.to_owned(), cause: Cause::Local(Reason::Decline) },
        ]
    }

    /// The member hangs up `call_id`: one this device placed (being placed
    /// or ringing at the peer) or that is set up here.
    pub fn hang_up(&mut self, call_id: &str) -> Vec<Action> {
        if self.outgoing.as_ref().is_some_and(|o| o.call_id == call_id) {
            self.outgoing = None;
        } else if self.active.as_deref() == Some(call_id) {
            self.active = None;
        } else {
            return Vec::new();
        }
        self.remember_ended(call_id);
        vec![send_end(call_id, Reason::Hangup), Action::Ended { call_id: call_id.to_owned(), cause: Cause::Local(Reason::Hangup) }]
    }
}

#[cfg(test)]
mod tests;
