//! The call engine, without media (CALLS-PLAN §14.4 DC1, part 3a;
//! VAULT-MESSAGING §10.10 "Placing a call", "Ringing", "Answering",
//! "Ending", "Glare", "Key confirmation", "A lost `call.start` answer").
//!
//! The engine is sans-IO: it is fed what [`Session::poll`](crate::session::Session::poll) returns
//! ([`CallEngine::on_message`], and [`CallEngine::on_offer`] once the
//! offer is checked), the member's choices ([`CallEngine::place`],
//! [`CallEngine::answer`], [`CallEngine::decline`],
//! [`CallEngine::hang_up`]) and the time ([`CallEngine::tick`]). It returns
//! [`Action`]s for the driver to carry out. Form 2 only, as a `v: 3` vault
//! has it ([`super::CallLevel::Form2`]): the driver places no call and
//! rings for none at any other level, and the desktop sends no form 1 and
//! takes none.
//!
//! The parties come only from [`super::Outgoing::placed`] and
//! [`super::Incoming::checked`], which check the connection read from
//! this device's vault; the engine takes them, never keys of its own choosing.
//! A call's ICE configuration is verified under the vault key the driver
//! gives with each message ([`crate::session::Session::vault_ik`], the
//! vault's current key, §10.10), so a rotation of the vault's key while a
//! call is placed doesn't fail it.
//!
//! # Time
//!
//! Every time is a [`Now`]: the wall clock and the monotonic clock read
//! together. A deadline runs on both, and the earlier wins: a wall clock
//! set back holds no call open longer, and a sleep the monotonic clock
//! doesn't count (Linux) ends it at its time. A wall clock set forward
//! ends a call early (the safe side; it can't be told from such a sleep).
//! The wall clock alone is used against the vault's times: an offer past
//! its `exp` doesn't ring, and an ICE configuration's `exp`. A time the
//! vault gives as `exp − now` (an update's window) runs on both clocks
//! from when it was received; the keep-alive's and the update timers do
//! too. The wall clock goes into what is sent (a keep-alive's `exp`).
//! The deadlines due are applied first in [`CallEngine::on_message`] and
//! [`CallEngine::on_offer`], so an answer handled after the ring is over
//! (on waking from sleep, before the tick) is not used.
//!
//! # What the engine does
//!
//! - **Placing.** `call.start` goes as a request, from memory only (its
//!   SDP is never stored); with no answer it is sent again under the same
//!   `id` 10 s and 20 s after the first (once however late the tick), and
//!   30 s after the first (or after [`CallEngine::place`], if the driver
//!   never reports it sent) the call ends with `call.end{hangup}` (could
//!   not be placed). Once placed, it rings at the peer for the start
//!   answer's `exp` minus its `ts` (at most 90 s), counted from that
//!   answer, then ends with `call.end{timeout}`, the caller's side of the
//!   ring timer. The answer's ICE configuration must verify for this
//!   call, before its `exp`; otherwise the call ends `hangup`, as for an
//!   answer that does not verify. A `withheld` copy is kept without the
//!   servers that carry a credential, as both phones do.
//! - **Before the start answer.** A `call.end` for the call ends it at
//!   once (nothing is sent, and a later answer to the `call.start` matches
//!   nothing). The first `call.answer`, and the `call.ice` and
//!   `call.ringing` (at most 32), are kept as long as the call is being
//!   placed, and used once that answer has come, the `call.answer` last.
//! - **The answer.** [`vettid_vms::call::PendingCall::accept`]: any failure
//!   ends the call `not_encrypted`. The caller gets its key and the peer's
//!   SDP only from [`Action::Connected`], after `confirm` has verified.
//!   Only one answer is taken.
//! - **Ringing.** An offer rings only if rule 6 holds, both signatures
//!   verify, a suite is in common (chosen before it rings), and its ICE
//!   configuration verifies; otherwise nothing is sent. An offer past its
//!   `exp` doesn't ring. It rings for its `exp` minus its `ts` (both the
//!   vault's clock), at most 90 s, counted from when its event was
//!   received, "whatever its own clock says" (§10.10). An offer for a call that ended here, rings already, or is
//!   in progress here, is ignored. The caller's `call.ice` while it rings
//!   is kept (at most 32), unused, and passed on after the answer.
//! - **`call.ice`.** The session checked its envelope `exp` on delivery;
//!   kept ones are passed on whatever their age (a late answer still needs
//!   them), as both phones do.
//! - **The SDP.** The check of the peer's SDP ([`SdpCheck`], exactly one
//!   Opus audio section) comes with DC3's SDP code. Until then the only
//!   one outside tests, [`no_sdp_yet`], refuses every SDP: no call rings
//!   and no answer is used. It runs after the signatures and the suite,
//!   before a call rings or an answer's key is used; a refusal sends
//!   nothing for an offer and `call.end{not_encrypted}` for an answer.
//! - **Answering.** The callee's key ([`vettid_vms::call::AnswerKey`]) and
//!   the caller's SDP come with [`Action::Connected`]; if the answer can't
//!   be made, the device sends `call.end{not_encrypted}` instead.
//! - **Glare.** A `call.end{busy}` for the call placed here with
//!   `superseded_by` (a lower `call_id`, not ended here) ends it with
//!   [`Cause::Superseded`], which names the
//!   winning call, the connection and the media: the driver answers that
//!   call unasked, with never more than this media (DC3).
//! - **Liveness.** While a call is active here, a `call.keepalive` goes at
//!   once and then every 30 s from the last (ephemeral, `exp` 30 s ahead;
//!   one however late the tick). At start, with no call here,
//!   [`CallEngine::sweep`] ends the calls the vault still holds with this
//!   device as their device (`failed` if active, `timeout` if outgoing and
//!   past `exp` by the list's `now`), except those that ended here; with a
//!   call here it is skipped and says so.
//! - **Sessions (§6.8).** Without a live access session nothing rings and
//!   no call is placed or answered; one that rings when the session ends
//!   stops at once, with nothing sent. A call placed or in progress
//!   outlives an expired session, and the driver keeps collecting while
//!   [`CallEngine::needs_collect`]. Access ended on purpose
//!   ([`CallEngine::end_access`]) ends the call first, `unavailable`
//!   (CALLS-PLAN §14.2 "Sessions").
//! - **`call.update`** (`engine/update.rs`, [`UpdateEvent`]): an ICE
//!   restart or video added or dropped, inside an active call, signed and
//!   checked under the call's own keys, with its `seq`, glare and timers.
//!   A peer's offer that comes while this device's call is still placed
//!   (its answer not yet here) is held, the latest, and checked once the
//!   call is active, its window counted from its receipt.
//!
//! # The driver's contract
//!
//! - **One at a time, in order.** The driver carries out the actions of
//!   one call in the order given, each before the next, and calls the
//!   engine from one task. An action's send that fails is reported, as
//!   below; one that may have arrived counts as sent.
//! - **`call.start`.** [`Action::Start`] is sent as a request, from memory
//!   only, with an envelope `exp` [`START_GIVE_UP`] plus
//!   [`crate::access::STATUS_EXP_MARGIN`] after it is first sent, as
//!   other requests have their margin (a retransmission keeps the first
//!   one's). Once sent (or once it
//!   may have arrived), the driver calls [`CallEngine::started`] with its
//!   inner id, before it passes the engine any later message. If the
//!   send surely never went, it calls [`CallEngine::start_failed`]: the
//!   call ends, nothing is sent. `started` for a call that ended meanwhile
//!   gives `call.end{hangup}` to send (the start may reach the vault after
//!   the end did); a second `started`, or one for another call, does
//!   nothing. [`crate::session::Session::request`] returns at once when
//!   the deposit's answer is lost, so the sends again at 10 s and 20 s
//!   ([`Action::Retransmit`]) are the driver's, under the same id
//!   ([`crate::session::Session::request_again`]). The driver passes every
//!   start answer on, however late: one after the 30 s is not used (the
//!   engine gives the call up first).
//! - **`call.answer`.** [`Action::Send`] of a `call.answer` is sent from
//!   memory only ([`crate::session::Session::send_once`]). If it surely
//!   never went, the driver calls [`CallEngine::answer_failed`]: the call
//!   ends with `call.end{failed}` (§10.10 keeps connectivity failures
//!   `failed`, as Android sends it). One that may have arrived
//!   (`MaybeSent`) counts as sent and is never sent again: a repeat has a
//!   new id, and the vault would end the call for this device
//!   (`unavailable`). [`CallEngine::answer`] says why it did nothing
//!   ([`NotAnswered`]).
//!   If the send of the `call.answer` surely never went, the driver carries
//!   out nothing after it in that list of actions (not the
//!   [`Action::Connected`], the keep-alive or the candidates): it calls
//!   [`CallEngine::answer_failed`] at once and carries out what that gives.
//! - **A refused `call.start`.** [`Cause::Held`] (`owner_check_required`):
//!   the driver passes the same answer to [`crate::access::Access`]
//!   (`learn_held_answer`) as for any other request. [`Cause::Refused`]
//!   with `bad_request`: after a rotation of either vault's key, §10.10
//!   has the device read both keys again and place the call once more;
//!   [`super::Outgoing::after_refusal`] does that, and gives the new
//!   parties or nothing (then the refusal is final). Before placing again
//!   the driver checks that the member still wants the call (it wasn't
//!   hung up meanwhile). It keeps the [`super::Outgoing`] it placed with
//!   until the start answer, and the media and its SDP, for this. Every
//!   other refusal is final.
//! - **From memory only.** `call.start` and `call.answer` carry the SDP:
//!   they are never written to the stored outbox. The session's
//!   [`crate::session::memory_only`] must cover both before any driver
//!   uses this engine.
//! - **`call.keepalive`.** [`Action::SendOnce`] is sent once, from memory,
//!   with the `exp` given ([`crate::session::Session::send_once`]). One
//!   whose send fails is not sent again and not reported: the next goes 30
//!   s after it, as usual. The vault ends a call it hears no keep-alive of
//!   for 90 s (`call.end{failed}`, which reaches the driver as any end);
//!   the engine doesn't end it for a failed send.
//! - **`call.update`.** [`Action::Update`] is sent as a request from memory
//!   only (it carries the SDP; [`crate::session::memory_only`] covers it).
//!   Once sent (or once it may have arrived), the driver reports it with
//!   [`CallEngine::update_sent`], naming its `seq` and role (an offer of
//!   this device's, from [`CallEngine::update`], or its answer, from
//!   [`CallEngine::update_answer`]) and its inner id. If the send surely
//!   never went, it calls [`CallEngine::update_failed`] with the same
//!   `seq` and role instead, so that the offer doesn't block the next one
//!   for 30 s (it is given up at once, [`UpdateFailure::NotSent`]) and an
//!   answer is rolled back ([`UpdateEvent::AnswerRolledBack`]).
//!   [`Action::RetransmitUpdate`] goes again under its id. Every response
//!   is passed on, however late.
//!   The request's envelope `exp` is how long the engine waits on it, plus
//!   the session's usual margin: 30 s for an offer
//!   (`UPDATE_NO_RESPONSE`), and for an answer the longest
//!   window of a peer offer and its grace, 95 s
//!   (`MAX_UPDATE_EXP` + [`UPDATE_GRACE`]); past it the
//!   engine has given the update up. A retransmission keeps the `exp` of
//!   the first send. One that can't go out now is sent once the network
//!   is back, while its `exp` runs (§10.10 has the answer sent once more);
//!   it is not reported: its answer is rolled back already, and a late
//!   `{}` for it asks for a restore.
//!   An ICE restart's own candidates (`call.ice`) wait until its offer is
//!   accepted ([`UpdateEvent::OfferAccepted`]) or answered
//!   ([`UpdateEvent::Answered`], which can come first), or for an answer
//!   the vault's `{}` ([`UpdateEvent::AnswerAccepted`]), as both phones
//!   do; at [`UpdateEvent::Failed`] or
//!   [`UpdateEvent::AnswerRolledBack`] they are dropped.
//!   An ICE restart, or an end of video still pending, that ends
//!   [`UpdateFailure::NotSent`], [`UpdateFailure::NoResponse`] or
//!   [`UpdateFailure::Unanswered`] is offered again by the driver once the
//!   network is back. A start of video that fails is told to the member
//!   and not offered again (§10.10). A restore the driver never offers
//!   again itself: the engine asks for that.
//! - **What the media does with an update** ([`UpdateEvent`]). A
//!   [`UpdateEvent::PeerOffer`] handed on before the call's media is up
//!   (the engine's call is active once it is set up, before the first
//!   path is found) is held by the driver and answered once the media is
//!   up, if `answer_by` (and the engine's deadline) still allow; a video
//!   offer whose `answer_by` is past is answered audio at once. A
//!   description the media fails to apply: for
//!   [`UpdateEvent::Answered`] or [`UpdateEvent::AnswerAccepted`] the
//!   media rolls it back and the driver calls
//!   [`CallEngine::update_not_applied`] (the peer applied its side, so a
//!   restoring offer follows); a [`UpdateEvent::PeerOffer`] it can't
//!   apply is left unanswered (the engine lets it go at its `exp`); an
//!   own offer it can't make is never passed to [`CallEngine::update`].
//!   [`UpdateFailure::Stale`] means the change is offered again at once,
//!   and the member is told nothing; [`UpdateFailure::Busy`] means it is
//!   offered again once [`CallEngine::update`] no longer answers `Busy`.
//! - **A restore** ([`UpdateEvent::Restore`]): the driver offers the
//!   call's current state with [`CallEngine::update`]; it always does, or
//!   reports with [`CallEngine::restore_not_made`] that the media couldn't
//!   make the description (asked for again 30 s later). If that answers
//!   [`CallError::Busy`] (a peer's offer came first, or the wait after
//!   `busy` runs), the driver drops it: the engine asks for it again once
//!   an offer can go, unless an exchange that succeeds meanwhile has made
//!   it unneeded. The offer made is the restore: if it fails (not sent,
//!   no response, unanswered, a stale `seq`, `busy`, a peer's offer, any
//!   refusal but `limit`, `not_found` and `unsupported_type`), the engine
//!   asks for it again. It asks at most once every 30 s from the last
//!   restoring offer made (`RESTORE_SPACING`).
//! - **The session.** The driver tells the engine whether this device's
//!   access session is live ([`CallEngine::set_session`]; none until it
//!   does), and ends access on purpose through [`CallEngine::end_access`]:
//!   it sends the `call.end{unavailable}` that gives before it ends access
//!   (CALLS-PLAN §14.2 "Sessions").
//! - **The sweep.** [`CallEngine::sweep`] answers `None` when it was
//!   skipped (a call is placed, rings or is active here): the driver runs
//!   it again, with a fresh `call.list`, once no call is here.
//!
//! The ending's cause ([`Cause`]) is internal: what the member reads comes
//! with DC3, for the owner's approval.

use std::collections::VecDeque;

use chrono::{DateTime, TimeDelta, Utc};
use ed25519_dalek::SigningKey;
use vettid_vms::call::{self as wire, AnswerKey, AnswerShare, CallKey, Media, OfferShare, Parties, PendingCall, Side, SuiteList, VerifiedOffer};
use vettid_vms::envelope::{valid_ulid, Inner, Status};
use vettid_vms::strict_json::{self, Builder, Object};
use vettid_vms::suite::{ENC_SIZE, EK_SIZE};
use zeroize::Zeroizing;

use super::{CallError, Incoming as Checked, NotConfirmed, Outgoing as Placed, IK_SIZE};
use crate::access::OWNER_CHECK_REQUIRED;

pub const TYPE_START: &str = "call.start";
pub const TYPE_OFFER: &str = "call.offer";
pub const TYPE_ANSWER: &str = "call.answer";
pub const TYPE_ICE: &str = "call.ice";
pub const TYPE_END: &str = "call.end";
pub const TYPE_RINGING: &str = "call.ringing";
pub const TYPE_KEEPALIVE: &str = "call.keepalive";

mod update;
pub use update::{UpdateEvent, UpdateFailure, BUSY_WAIT, MAX_SEQ_JUMP, SENDS_VIDEO, TYPE_UPDATE, UPDATE_GRACE};

/// A `call.keepalive` goes this often while a call is active here, the
/// first at once (§10.10 "Liveness"); its `exp` is as far ahead.
pub const KEEPALIVE_EVERY: TimeDelta = TimeDelta::seconds(30);

/// The suites this desktop supports, the preferred first.
pub const SUPPORTED: &[u16] = &[1];
/// `call.start` is sent again this long after it was first sent.
pub const RETRY_AT: [TimeDelta; 2] = [TimeDelta::seconds(10), TimeDelta::seconds(20)];
/// With no answer this long after it was first sent, the call ends.
pub const START_GIVE_UP: TimeDelta = TimeDelta::seconds(30);
/// At most this many messages for the call that come before the
/// `call.start` answer are kept.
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

/// The call codes a vault answers a `call.start` with (§10.10's table);
/// any other is "other", so nothing the vault wrote is kept.
const START_CODES: &[&str] = &["bad_request", "busy", "calls_off", "connection_unavailable", "exists", "internal", "not_found", "session_required"];

fn start_code(code: &str) -> &'static str {
    START_CODES.iter().copied().find(|k| *k == code).unwrap_or("other")
}

/// This device's two clocks, read together: the wall clock (the
/// session's clock) and the monotonic clock. See "Time" in the module doc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Now {
    pub wall: DateTime<Utc>,
    pub mono: tokio::time::Instant,
}

impl Now {
    /// `wall`, read just now, with the monotonic clock now.
    pub fn read(wall: DateTime<Utc>) -> Self {
        Now { wall, mono: tokio::time::Instant::now() }
    }

    /// How long since `then`, by the clock that moved on more: a deadline
    /// is due once either clock reaches it.
    fn since(self, then: Now) -> TimeDelta {
        let mono = TimeDelta::from_std(self.mono.saturating_duration_since(then.mono)).unwrap_or(TimeDelta::MAX);
        (self.wall - then.wall).max(mono)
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
    /// Glare: the vault ended the call placed here (`busy`) for the
    /// connection's own call `by`, which wins (§10.10 "Glare"). The driver
    /// answers that call unasked when its offer comes (or came), with never
    /// more than `media`.
    Superseded { by: String, connection_id: String, media: Media },
    /// `call.start` had no answer in 30 s: the call could not be placed.
    NotPlaced,
    /// The vault refused `call.start` with this code (one of
    /// §10.10's `call.start` codes, or "other").
    Refused(&'static str),
    /// The vault refused `call.start`: it is held (`owner_check_required`).
    Held,
    /// The `call.start` answer didn't check out (its ICE configuration
    /// included): the call was ended `hangup`.
    BadStartAnswer,
    /// The call could not be encrypted: this device sent
    /// `call.end{not_encrypted}`.
    NotEncrypted,
    /// An incoming call stopped ringing at its `exp` with no answer here.
    RingEnded,
    /// The access session ended while it rang here: its answer would not
    /// pass (§6.8), so it stopped ringing, and nothing was sent.
    SessionEnded,
    /// Access was ended on purpose (the member's End access, an unlink,
    /// this desktop's own End session): the call was hung up first.
    AccessEnded,
    /// At start, a call the vault still held with this device as its call
    /// device, which this device no longer has: ended with this reason
    /// (`failed` for an active call, `timeout` for an outgoing one past
    /// its `exp`).
    Stale(Reason),
}

/// Why [`CallEngine::answer`] did nothing. Except for
/// [`NotAnswered::NotWaiting`], the offer goes back to ringing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAnswered {
    /// The call doesn't wait for its answer here: it doesn't ring, or its
    /// offer wasn't taken ([`CallEngine::take_ringing`]), or it ended.
    NotWaiting,
    /// Its ring is over (it ends at the next tick).
    RingOver,
    /// Another call is placed or set up here.
    Busy,
    /// The SDP is empty or too long.
    BadSdp,
    /// No live access session (§6.8).
    NoSession,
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
    /// Send an ephemeral event once, from memory, with this `exp`
    /// ([`crate::session::Session::send_once`]): `call.keepalive`.
    SendOnce { kind: &'static str, body: Zeroizing<String>, exp: DateTime<Utc> },
    /// Ring for this incoming call until `until` (this device's wall clock;
    /// for the screen: the engine ends it, [`Action::StopRinging`]).
    Ring { call_id: String, media: Media, until: DateTime<Utc> },
    /// Stop ringing for it.
    StopRinging { call_id: String },
    /// The vault placed the call: it rings at the peer. Its ICE
    /// configuration; `withheld`: the vault's cached copy, kept here with
    /// no server that carries a credential.
    Placed { call_id: String, ice: wire::IceConfig, withheld: bool },
    /// The peer's device says it rings.
    PeerRinging { call_id: String },
    /// The call is set up: its key and the peer's SDP, for the media (DC3).
    Connected { call_id: String, established: Established },
    /// The peer's candidates, for the media (DC3).
    Candidates { call_id: String, body: Zeroizing<String> },
    /// Send `call.update` as a request, from memory only (it carries the
    /// SDP), and report its id with [`CallEngine::update_sent`].
    Update { call_id: String, body: Zeroizing<String> },
    /// Send `call.update` again under its first `id`.
    RetransmitUpdate { id: String, body: Zeroizing<String> },
    /// What the media does about an update.
    UpdateEvent { call_id: String, event: UpdateEvent },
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
            Self::SendOnce { kind, .. } => write!(f, "SendOnce({kind})"),
            Self::Ring { call_id, media, until } => write!(f, "Ring({call_id}, {media:?}, {until})"),
            Self::StopRinging { call_id } => write!(f, "StopRinging({call_id})"),
            Self::Placed { call_id, withheld, .. } => write!(f, "Placed({call_id}, withheld: {withheld})"),
            Self::PeerRinging { call_id } => write!(f, "PeerRinging({call_id})"),
            Self::Connected { call_id, .. } => write!(f, "Connected({call_id})"),
            Self::Candidates { call_id, .. } => write!(f, "Candidates({call_id})"),
            Self::Update { call_id, .. } => write!(f, "Update({call_id})"),
            Self::RetransmitUpdate { .. } => f.write_str("RetransmitUpdate"),
            Self::UpdateEvent { call_id, event } => write!(f, "UpdateEvent({call_id}, {event:?})"),
            Self::Ended { call_id, cause } => write!(f, "Ended({call_id}, {cause:?})"),
        }
    }
}

enum OutState {
    /// `call.start` sent (or about to be), unanswered.
    Starting,
    /// The vault placed it; it rings at the peer for `ring` from `from`
    /// (the start answer).
    Ringing { from: Now, ring: TimeDelta },
}

struct Outgoing {
    call_id: String,
    connection_id: String,
    media: Media,
    pending: PendingCall,
    state: OutState,
    body: Zeroizing<String>,
    /// When [`CallEngine::place`] made it: the 30 s run from here until
    /// the driver reports the request sent.
    placed_at: Now,
    /// The request's inner id and when it was first sent.
    request: Option<(String, Now)>,
    retries: usize,
    /// The first `call.answer` that came before the `call.start` answer.
    early_answer: Option<Inner>,
    /// The `call.ice` and `call.ringing` that came before it (at most
    /// [`EARLY_CAP`]).
    early: Vec<Inner>,
    /// A peer's `call.update` offer that came while the call was placed
    /// (the latest), with when it was received: checked once the call is
    /// active, its window counted from then (§10.10 "What a device does").
    held_update: Option<(Inner, Now)>,
}

struct Incoming {
    call_id: String,
    /// The parties its offer was checked with.
    parties: Parties,
    media: Media,
    connection_id: String,
    peer_ik: [u8; IK_SIZE],
    /// The checked offer; out while the driver reads the connection again
    /// before answering ([`CallEngine::take_ringing`]).
    offer: Option<VerifiedOffer>,
    /// It rings for `ring` from `from` (when its event was received),
    /// whatever this computer's clock says of the offer's `exp`.
    from: Now,
    ring: TimeDelta,
    ice: wire::IceConfig,
    peer_sdp: Zeroizing<String>,
    peer_device_ik: [u8; IK_SIZE],
    /// The caller's `call.ice` while it rings, unused until the member
    /// answers (at most [`EARLY_CAP`]).
    candidates: Vec<Inner>,
}

impl Incoming {
    fn over(&self, now: Now) -> bool {
        now.since(self.from) >= self.ring
    }
}

/// The call set up here.
struct ActiveCall {
    call_id: String,
    /// `Callee`: answered here (not placed).
    side: Side,
    parties: Parties,
    /// The peer's device `ik` that signed its offer or answer.
    peer_device_ik: [u8; IK_SIZE],
    /// When the last `call.keepalive` went.
    last_keepalive: Now,
    updates: update::Updates,
}

/// The calls of one device: at most one placed or set up here
/// (`outgoing` or `active`), and the incoming ones that ring.
pub struct CallEngine {
    sdp_ok: SdpCheck,
    /// Whether this device's access session is live (§6.8); none until
    /// the driver says so.
    session: bool,
    outgoing: Option<Outgoing>,
    active: Option<ActiveCall>,
    incoming: Vec<Incoming>,
    ended: VecDeque<String>,
    /// A call placed here that ended before the driver reported its
    /// `call.start` sent, and the reason of the `call.end` that follows
    /// that report.
    unreported: Option<(String, Reason)>,
}

impl std::fmt::Debug for CallEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallEngine")
            .field("outgoing", &self.outgoing.is_some())
            .field("active", &self.active.as_ref().map(|a| &a.call_id))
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

fn keepalive(call_id: &str, now: Now) -> Action {
    Action::SendOnce { kind: TYPE_KEEPALIVE, body: Zeroizing::new(Builder::new().string("call_id", call_id).finish()), exp: now.wall + KEEPALIVE_EVERY }
}

fn valid_sdp(sdp: &str) -> bool {
    !sdp.is_empty() && sdp.len() <= MAX_SDP
}

fn suite_list(o: &Object<'_>, name: &str) -> Option<Vec<u64>> {
    o.array(name).ok()?.into_iter().map(|n| strict_json::as_uint(n, 1, 65_535).ok()).collect()
}

/// A `call.ice` passed on.
fn candidates(call_id: &str, m: &Inner) -> Action {
    Action::Candidates { call_id: call_id.to_owned(), body: m.body.clone() }
}

/// A message's ICE configuration, verified under `vault_ik` for
/// `call_id`, before its `exp`. The configuration's text is wiped.
fn ice_of(b: &Object<'_>, vault_ik: &[u8; IK_SIZE], call_id: &str, now: Now) -> Option<wire::IceConfig> {
    let text = Zeroizing::new(b.string("ice_config").ok()?);
    let config = Zeroizing::new(strict_json::decode_std(&text, None).ok()?);
    let sig = b.base64("ice_sig", Some(64)).ok()?;
    wire::verify_ice(vault_ik, &config, &sig, call_id, u64::try_from(now.wall.timestamp()).ok()?).ok()
}

/// What a `call.offer` event carries for its check: the connection it
/// names, and the offer's share. The driver passes [`OfferFields::share`]
/// to [`super::Incoming::checked`], at the answer of the read
/// [`super::Incoming::ask`] made for [`OfferFields::connection_id`],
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

/// Whether the `call.offer` event `m`, received at `received`, is still
/// within its ring time at `now`: before its `exp`, and less than `exp`
/// minus `ts` (at most [`MAX_RING`]) since it was received.
pub fn offer_in_time(m: &Inner, received: Now, now: Now) -> bool {
    let Ok(b) = strict_json::parse_object(m.body.as_bytes()) else { return false };
    let Some(exp) = b.string("exp").ok().and_then(|e| vettid_vms::envelope::parse_ts(&e)) else { return false };
    let ring = (exp - m.ts).min(MAX_RING);
    ring > TimeDelta::zero() && now.wall < exp && now.since(received) < ring
}

/// The `call_id` of an event body, if it has a valid one.
fn call_id_of(body: &str) -> Option<String> {
    let o = strict_json::parse_object(body.as_bytes()).ok()?;
    o.string("call_id").ok().filter(|id| valid_ulid(id))
}

impl CallEngine {
    /// `sdp_ok`: the check of the peer's SDP ([`no_sdp_yet`] until DC3).
    pub fn new(sdp_ok: SdpCheck) -> Self {
        CallEngine { sdp_ok, session: false, outgoing: None, active: None, incoming: Vec::new(), ended: VecDeque::new(), unreported: None }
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

    /// The outgoing call ends: remembered, and, if its `call.start` isn't
    /// reported sent, kept for a late [`CallEngine::started`].
    fn end_outgoing(&mut self) -> Option<Outgoing> {
        let o = self.outgoing.take()?;
        self.remember_ended(&o.call_id);
        if o.request.is_none() {
            self.unreported = Some((o.call_id.clone(), Reason::Hangup));
        }
        Some(o)
    }

    /// Whether a call is placed or being placed.
    pub fn outgoing(&self) -> Option<&str> {
        self.outgoing.as_ref().map(|o| o.call_id.as_str())
    }

    /// The call set up here, if any.
    pub fn active(&self) -> Option<&str> {
        self.active.as_ref().map(|a| a.call_id.as_str())
    }

    fn is_active(&self, call_id: &str) -> bool {
        self.active.as_ref().is_some_and(|a| a.call_id == call_id)
    }

    /// Whether the driver must keep collecting whatever the session: while
    /// this device is a call's device, or places one (CALLS-PLAN §14.2
    /// "Sessions", DD5).
    pub fn needs_collect(&self) -> bool {
        self.busy()
    }

    /// The call becomes active here at `now`: the first keep-alive goes at
    /// once.
    fn activate(&mut self, call_id: &str, side: Side, parties: Parties, peer_device_ik: [u8; IK_SIZE], now: Now) -> Action {
        self.ended.retain(|c| c != call_id);
        self.active = Some(ActiveCall { call_id: call_id.to_owned(), side, parties, peer_device_ik, last_keepalive: now, updates: update::Updates::default() });
        keepalive(call_id, now)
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
    /// [`super::Outgoing::placed`] checked them just now, a fresh `call_id` (a
    /// ULID) and this device's `sdp`. One call at a time:
    /// [`CallError::Busy`] while one is placed or answered here; none
    /// without a live access session ([`CallError::NoSession`]).
    pub fn place(&mut self, device: &SigningKey, to: &Placed, call_id: &str, media: Media, sdp: &str, now: Now) -> Result<Vec<Action>, CallError> {
        if !self.session {
            return Err(CallError::NoSession);
        }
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
            connection_id: to.connection_id().to_owned(),
            media,
            pending,
            state: OutState::Starting,
            body: body.clone(),
            placed_at: now,
            request: None,
            retries: 0,
            early_answer: None,
            early: Vec::new(),
            held_update: None,
        });
        Ok(vec![Action::Start { call_id: call_id.to_owned(), body }])
    }

    /// The driver sent `call.start` for `call_id` (or it may have
    /// arrived) under inner `id`, at `now`. For a call that ended
    /// meanwhile, `call.end{hangup}` to send after it; nothing for a second
    /// report or another call.
    pub fn started(&mut self, call_id: &str, id: &str, now: Now) -> Vec<Action> {
        if let Some(o) = self.outgoing.as_mut().filter(|o| o.call_id == call_id && o.request.is_none()) {
            o.request = Some((id.to_owned(), now));
            return Vec::new();
        }
        if let Some((_, reason)) = self.unreported.take_if(|(c, _)| c == call_id) {
            return vec![send_end(call_id, reason)];
        }
        Vec::new()
    }

    /// The driver's send of `call.start` for `call_id` surely never went:
    /// the call ends (not placed), and nothing is sent.
    pub fn start_failed(&mut self, call_id: &str) -> Vec<Action> {
        if !self.outgoing.as_ref().is_some_and(|o| o.call_id == call_id && o.request.is_none()) {
            return Vec::new();
        }
        self.outgoing = None;
        self.remember_ended(call_id);
        vec![Action::Ended { call_id: call_id.to_owned(), cause: Cause::NotPlaced }]
    }

    /// The `call.start` answer.
    fn start_answer(&mut self, answer: &Inner, vault_ik: &[u8; IK_SIZE], now: Now) -> Vec<Action> {
        let Some(o) = self.outgoing.as_ref() else { return Vec::new() };
        let call_id = o.call_id.clone();
        match answer.response.as_ref().map(|r| &r.status) {
            Some(Status::Ok) => {}
            Some(Status::Error { code, .. }) => {
                let cause = if code == OWNER_CHECK_REQUIRED { Cause::Held } else { Cause::Refused(start_code(code)) };
                self.end_outgoing();
                return vec![Action::Ended { call_id, cause }];
            }
            None => return Vec::new(),
        }
        let checked = (|| {
            let b = strict_json::parse_object(answer.body.as_bytes()).ok()?;
            if b.string("call_id").ok()? != call_id {
                return None;
            }
            let withheld = match b.get("withheld") {
                None => false,
                Some(_) => b.bool("withheld").ok()?,
            };
            let ice = ice_of(&b, vault_ik, &call_id, now)?;
            // It rings at the peer until `exp`, by the vault's clock.
            let exp = vettid_vms::envelope::parse_ts(&b.string("exp").ok()?)?;
            let ring = (exp - answer.ts).min(MAX_RING);
            if ring <= TimeDelta::zero() {
                return None;
            }
            Some((if withheld { ice.without_credentials() } else { ice }, withheld, ring))
        })();
        let Some((ice, withheld, ring)) = checked else {
            self.end_outgoing();
            return vec![send_end(&call_id, Reason::Hangup), Action::Ended { call_id, cause: Cause::BadStartAnswer }];
        };
        let o = self.outgoing.as_mut().expect("checked above");
        o.state = OutState::Ringing { from: now, ring };
        let mut early = std::mem::take(&mut o.early);
        // The answer last, after the candidates that came with it.
        early.extend(o.early_answer.take());
        let mut out = vec![Action::Placed { call_id: call_id.clone(), ice, withheld }];
        for m in early {
            out.extend(self.outgoing_event(&m, now));
        }
        out
    }

    /// An event for the outgoing call (`call.answer`, `call.ice`,
    /// `call.end`, `call.ringing`).
    fn outgoing_event(&mut self, m: &Inner, now: Now) -> Vec<Action> {
        let Some(o) = self.outgoing.as_mut() else { return Vec::new() };
        let call_id = o.call_id.clone();
        if let OutState::Starting = o.state {
            match m.kind.as_str() {
                // An end ends the pending call at once; nothing is sent,
                // and a later answer to the call.start matches nothing.
                TYPE_END => {}
                TYPE_ANSWER => {
                    if o.early_answer.is_none() {
                        o.early_answer = Some(m.clone());
                    }
                    return Vec::new();
                }
                _ => {
                    if o.early.len() < EARLY_CAP {
                        o.early.push(m.clone());
                    }
                    return Vec::new();
                }
            }
        }
        match m.kind.as_str() {
            TYPE_END => {
                let reason = Self::end_reason(m);
                let o = self.end_outgoing().expect("checked above");
                // Glare only for a winner with the lower id (both vaults
                // apply that rule) that hasn't ended here.
                let by = (reason == Reason::Busy).then(|| Self::superseded_by(m)).flatten().filter(|by| *by < call_id && !self.is_ended(by));
                let cause = match by {
                    Some(by) => Cause::Superseded { by, connection_id: o.connection_id, media: o.media },
                    None => Cause::Peer(reason),
                };
                vec![Action::Ended { call_id, cause }]
            }
            TYPE_RINGING => vec![Action::PeerRinging { call_id }],
            TYPE_ICE => vec![candidates(&call_id, m)],
            TYPE_ANSWER => self.accept(m, now),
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

    /// A `call.end`'s `superseded_by`, if it is a valid `call_id`.
    fn superseded_by(m: &Inner) -> Option<String> {
        let o = strict_json::parse_object(m.body.as_bytes()).ok()?;
        o.string("superseded_by").ok().filter(|id| valid_ulid(id))
    }

    /// The answer to the outgoing call: everything checked, or the call
    /// ends `not_encrypted`. Only one answer is taken: the pending call is
    /// consumed by it.
    fn accept(&mut self, m: &Inner, now: Now) -> Vec<Action> {
        let Some(mut o) = self.outgoing.take() else { return Vec::new() };
        let held = o.held_update.take();
        let (call_id, media, parties) = (o.call_id.clone(), o.media, *o.pending.parties());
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
                let Established::Caller { peer_device_ik, .. } = &established else { unreachable!("the caller's") };
                let ka = self.activate(&call_id, Side::Caller, parties, *peer_device_ik, now);
                let mut out = vec![Action::Connected { call_id, established }, ka];
                // A peer offer held while the call was placed, checked now.
                if let Some((u, received)) = held {
                    out.extend(self.update_event(&u, received, now));
                }
                out
            }
            None => vec![send_end(&call_id, Reason::NotEncrypted), Action::Ended { call_id, cause: Cause::NotEncrypted }],
        }
    }

    // -----------------------------------------------------------------------
    // Messages and time.

    /// A message [`Session::poll`](crate::session::Session::poll) returned,
    /// with the vault's current key ([`crate::session::Session::vault_ik`]).
    /// The deadlines due are applied first. `call.offer` is not handled
    /// here: check it ([`offer_fields`], then
    /// [`super::Incoming::ask`], then [`super::Incoming::checked`] at the
    /// answer of its connection's read) and
    /// pass it to [`CallEngine::on_offer`].
    pub fn on_message(&mut self, m: &Inner, vault_ik: &[u8; IK_SIZE], now: Now) -> Vec<Action> {
        let mut out = self.tick(now);
        out.extend(self.message(m, vault_ik, now));
        out
    }

    fn message(&mut self, m: &Inner, vault_ik: &[u8; IK_SIZE], now: Now) -> Vec<Action> {
        if m.response.is_some() {
            if let Some(out) = self.update_response(m, now) {
                return out;
            }
        }
        if let Some(r) = &m.response {
            // Only the outgoing call's first start answer; a call given up
            // (the tick above) matches nothing.
            let ours = self.outgoing.as_ref().is_some_and(|o| matches!(o.state, OutState::Starting) && o.request.as_ref().is_some_and(|(id, _)| *id == r.re));
            return if ours { self.start_answer(m, vault_ik, now) } else { Vec::new() };
        }
        if !matches!(m.kind.as_str(), TYPE_ANSWER | TYPE_ICE | TYPE_END | TYPE_RINGING | TYPE_UPDATE) {
            return Vec::new();
        }
        let Some(call_id) = call_id_of(&m.body) else { return Vec::new() };
        if let Some(o) = self.outgoing.as_mut().filter(|o| o.call_id == call_id) {
            // An update comes only for an active call: a peer's offer that
            // comes while it connects (its answer not yet here) is held,
            // the latest, until it is active.
            if m.kind == TYPE_UPDATE {
                let offer = strict_json::parse_object(m.body.as_bytes()).ok().and_then(|b| b.string("role").ok()).is_some_and(|r| r == "offer");
                if offer {
                    o.held_update = Some((m.clone(), now));
                }
                return Vec::new();
            }
            return self.outgoing_event(m, now);
        }
        if self.is_active(&call_id) {
            return match m.kind.as_str() {
                TYPE_END => {
                    self.active = None;
                    self.remember_ended(&call_id);
                    vec![Action::Ended { call_id, cause: Cause::Peer(Self::end_reason(m)) }]
                }
                TYPE_ICE => vec![candidates(&call_id, m)],
                TYPE_UPDATE => self.update_event(m, now, now),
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

    /// The time passed: `call.start` sent again or given up, rings ended,
    /// the keep-alive, the update timers.
    pub fn tick(&mut self, now: Now) -> Vec<Action> {
        let mut out = Vec::new();
        if let Some(o) = self.outgoing.as_mut() {
            match o.state {
                OutState::Starting => {
                    let since = now.since(o.request.as_ref().map_or(o.placed_at, |r| r.1));
                    if since >= START_GIVE_UP {
                        let call_id = o.call_id.clone();
                        self.end_outgoing();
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
                OutState::Ringing { from, ring } if now.since(from) >= ring => {
                    // The caller's side of the ring timer (§10.10): the
                    // vault's own `call.end{timeout}` may come later.
                    let call_id = o.call_id.clone();
                    self.end_outgoing();
                    out.push(send_end(&call_id, Reason::Timeout));
                    out.push(Action::Ended { call_id, cause: Cause::Local(Reason::Timeout) });
                }
                OutState::Ringing { .. } => {}
            }
        }
        if let Some(a) = self.active.as_mut().filter(|a| now.since(a.last_keepalive) >= KEEPALIVE_EVERY) {
            // Every 30 s from the last, however late the tick: no burst.
            a.last_keepalive = now;
            out.push(keepalive(&a.call_id, now));
        }
        out.extend(self.update_tick(now));
        let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.incoming).into_iter().partition(|c| c.over(now));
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

    /// Whether the `call.offer` event `m`, received at `received`, could
    /// still ring at `now`, before the driver reads anything for it: a
    /// live session, room among the calls that ring with the `waiting`
    /// offers whose check is under way counted, a valid `call_id` that
    /// isn't ringing, placed, set up or ended here, and its ring time not
    /// over. [`CallEngine::on_offer`] checks all of it again.
    pub fn could_ring(&self, m: &Inner, waiting: usize, received: Now, now: Now) -> bool {
        if !self.session || m.kind != TYPE_OFFER || m.response.is_some() || self.incoming.len() + waiting >= MAX_RINGING {
            return false;
        }
        let Ok(b) = strict_json::parse_object(m.body.as_bytes()) else { return false };
        let Ok(call_id) = b.string("call_id") else { return false };
        if !valid_ulid(&call_id)
            || self.is_ended(&call_id)
            || self.incoming.iter().any(|c| c.call_id == call_id)
            || self.outgoing.as_ref().is_some_and(|o| o.call_id == call_id)
            || self.is_active(&call_id)
        {
            return false;
        }
        offer_in_time(m, received, now)
    }

    /// A `call.offer` event `m`, received at `received`, and the offer as
    /// [`super::Incoming::checked`] checked it from that event (rule 6
    /// and the signatures, against the connection read just now), with
    /// the vault's current key. The deadlines due are applied first; then
    /// it rings, or nothing happens and nothing is sent.
    pub fn on_offer(&mut self, m: &Inner, checked: Checked, vault_ik: &[u8; IK_SIZE], received: Now, now: Now) -> Vec<Action> {
        let mut out = self.tick(now);
        // No ring without a session (§6.8).
        if !self.session || m.kind != TYPE_OFFER || m.response.is_some() || self.incoming.len() >= MAX_RINGING {
            return out;
        }
        let rung = (|| {
            let b = strict_json::parse_object(m.body.as_bytes()).ok()?;
            let call_id = b.string("call_id").ok()?;
            if !valid_ulid(&call_id)
                || self.is_ended(&call_id)
                || self.incoming.iter().any(|c| c.call_id == call_id)
                || self.outgoing.as_ref().is_some_and(|o| o.call_id == call_id)
                || self.is_active(&call_id)
            {
                return None;
            }
            // The offer checked is this event's.
            if checked.call_id() != call_id || b.string("connection_id").ok()? != checked.connection_id || b.base64("peer_ik", Some(IK_SIZE)).ok()? != checked.peer_ik {
                return None;
            }
            // Its time: past `exp` it doesn't ring; it rings for `exp`
            // minus `ts`, from when it was received.
            let exp = vettid_vms::envelope::parse_ts(&b.string("exp").ok()?)?;
            let ring = (exp - m.ts).min(MAX_RING);
            if ring <= TimeDelta::zero() || now.wall >= exp || now.since(received) >= ring {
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
            let ice = ice_of(&b, vault_ik, &call_id, now)?;
            let peer_device_ik = *offer.peer_device_ik();
            Some(Incoming { call_id, parties: *offer.parties(), media: offer.media(), connection_id, peer_ik, offer: Some(offer), from: received, ring, ice, peer_sdp: sdp, peer_device_ik, candidates: Vec::new() })
        })();
        if let Some(c) = rung {
            out.push(Action::Ring { call_id: c.call_id.clone(), media: c.media, until: c.from.wall + c.ring });
            self.incoming.push(c);
        }
        out
    }

    /// The member chose to answer `call_id`: its offer, for the driver to
    /// confirm ([`super::Incoming::confirm_ask`] reads the connection
    /// again, [`super::Incoming::confirmed`] checks its answer)
    /// and then pass to [`CallEngine::answer`], or, if that fails, to
    /// [`CallEngine::not_confirmed`]. `None` for a call that doesn't ring
    /// here, whose ring is over, is being confirmed already, or can't be
    /// answered now (another call is placed or set up here, or there is no
    /// live access session).
    pub fn take_ringing(&mut self, call_id: &str, now: Now) -> Option<Checked> {
        if !self.session || self.busy() {
            return None;
        }
        let c = self.incoming.iter_mut().find(|c| c.call_id == call_id && !c.over(now))?;
        let offer = c.offer.take()?;
        Some(Checked { connection_id: c.connection_id.clone(), peer_ik: c.peer_ik, offer })
    }

    /// The offer back to ringing, if `call_id` still waits for it here.
    fn ring_again(&mut self, again: Checked) {
        if let Some(c) = self.incoming.iter_mut().find(|c| c.call_id == again.call_id() && c.offer.is_none()) {
            c.offer = Some(again.offer);
        }
    }

    /// [`super::Incoming::confirmed`] didn't confirm `call_id`'s caller.
    /// When the reading may pass ([`NotConfirmed::again`]), it rings on
    /// and the member can answer again. Otherwise it ends: a contact whose
    /// key changed ([`CallError::Refused`]) can't be encrypted to
    /// (`not_encrypted`); any other reason ends it `failed`.
    pub fn not_confirmed(&mut self, call_id: &str, why: NotConfirmed) -> Vec<Action> {
        if !self.incoming.iter().any(|c| c.call_id == call_id && c.offer.is_none()) {
            return Vec::new();
        }
        if let Some(again) = why.again {
            if again.call_id() == call_id {
                self.ring_again(*again);
                return Vec::new();
            }
        }
        let i = self.incoming.iter().position(|c| c.call_id == call_id).expect("checked above");
        self.incoming.remove(i);
        self.remember_ended(call_id);
        let (reason, cause) = match why.error {
            CallError::Refused => (Reason::NotEncrypted, Cause::NotEncrypted),
            _ => (Reason::Failed, Cause::Local(Reason::Failed)),
        };
        vec![Action::StopRinging { call_id: call_id.to_owned() }, send_end(call_id, reason), Action::Ended { call_id: call_id.to_owned(), cause }]
    }

    /// The member answers with this device's `sdp`, with the `offer`
    /// confirmed ([`CallEngine::take_ringing`], then
    /// [`super::Incoming::confirmed`]). The answer is sent and the call set
    /// up, or, if it can't be encrypted, `call.end{not_encrypted}` is sent
    /// instead. [`NotAnswered`] says why nothing was done.
    pub fn answer(&mut self, device: &SigningKey, offer: VerifiedOffer, sdp: &str, now: Now) -> Result<Vec<Action>, NotAnswered> {
        let call_id = offer.call_id().to_owned();
        let call_id = call_id.as_str();
        let Some(i) = self.incoming.iter().position(|c| c.call_id == call_id && c.offer.is_none()) else { return Err(NotAnswered::NotWaiting) };
        let not = if self.incoming[i].over(now) {
            Some(NotAnswered::RingOver)
        } else if !self.session {
            Some(NotAnswered::NoSession)
        } else if self.busy() {
            Some(NotAnswered::Busy)
        } else if !valid_sdp(sdp) {
            Some(NotAnswered::BadSdp)
        } else {
            None
        };
        if let Some(not) = not {
            self.incoming[i].offer = Some(offer);
            return Err(not);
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
                let ka = self.activate(call_id, Side::Callee, c.parties, c.peer_device_ik, now);
                let mut actions = vec![
                    Action::StopRinging { call_id: call_id.to_owned() },
                    Action::Send { kind: TYPE_ANSWER, body },
                    Action::Connected {
                        call_id: call_id.to_owned(),
                        established: Established::Callee { key, suite: out.suite, peer_device_ik: c.peer_device_ik, peer_sdp: c.peer_sdp, ice: c.ice },
                    },
                    ka,
                ];
                actions.extend(c.candidates.iter().map(|m| candidates(call_id, m)));
                Ok(actions)
            }
            Err(_) => {
                self.remember_ended(call_id);
                Ok(vec![
                    Action::StopRinging { call_id: call_id.to_owned() },
                    send_end(call_id, Reason::NotEncrypted),
                    Action::Ended { call_id: call_id.to_owned(), cause: Cause::NotEncrypted },
                ])
            }
        }
    }

    /// The driver's send of the `call.answer` for `call_id` surely never
    /// went: the call ends `failed`.
    pub fn answer_failed(&mut self, call_id: &str) -> Vec<Action> {
        if !self.active.as_ref().is_some_and(|a| a.call_id == call_id && a.side == Side::Callee) {
            return Vec::new();
        }
        self.active = None;
        self.remember_ended(call_id);
        vec![send_end(call_id, Reason::Failed), Action::Ended { call_id: call_id.to_owned(), cause: Cause::Local(Reason::Failed) }]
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
            self.end_outgoing();
        } else if self.is_active(call_id) {
            self.active = None;
            self.remember_ended(call_id);
        } else {
            return Vec::new();
        }
        vec![send_end(call_id, Reason::Hangup), Action::Ended { call_id: call_id.to_owned(), cause: Cause::Local(Reason::Hangup) }]
    }

    // -----------------------------------------------------------------------
    // Sessions and liveness.

    /// This device's access session became live or ended (§6.8). Without
    /// one, nothing rings and no call is placed or answered. A call in
    /// progress outlives an expired session (its messages still pass);
    /// one that rings here stops at once, with nothing sent: its answer
    /// would not pass, and the vault's `call.end` for it may not come.
    pub fn set_session(&mut self, live: bool) -> Vec<Action> {
        self.session = live;
        if live {
            return Vec::new();
        }
        let mut out = Vec::new();
        for c in std::mem::take(&mut self.incoming) {
            self.remember_ended(&c.call_id);
            out.push(Action::StopRinging { call_id: c.call_id.clone() });
            out.push(Action::Ended { call_id: c.call_id, cause: Cause::SessionEnded });
        }
        out
    }

    /// Access is ended on purpose (the member's End access, an unlink, or
    /// this desktop's own End session, which warns first): the call placed
    /// or in progress here is ended `unavailable` before that ends
    /// (CALLS-PLAN §14.2 "Sessions"), and nothing rings any more.
    pub fn end_access(&mut self) -> Vec<Action> {
        let mut out = Vec::new();
        let call = match self.end_outgoing() {
            Some(o) => Some(o.call_id),
            None => self.active.take().map(|a| a.call_id),
        };
        if let Some(call_id) = call {
            self.remember_ended(&call_id);
            // A start not yet reported sent: its end follows the report.
            if let Some((c, reason)) = self.unreported.as_mut() {
                if *c == call_id {
                    *reason = Reason::Unavailable;
                }
            }
            out.push(send_end(&call_id, Reason::Unavailable));
            out.push(Action::Ended { call_id, cause: Cause::AccessEnded });
        }
        out.extend(self.set_session(false));
        out
    }

    /// The sweep of stale calls at start (§10.10 "Liveness"): with no call
    /// in progress here, the `call.list` answer `body`, and this device's
    /// `device_id`. A live call whose `device_id` is this device's is
    /// ended: `failed` if active, `timeout` if it is this device's
    /// outgoing call still ringing past its `exp` by the list's `now` (the
    /// vault's clock, never this device's). Other devices' calls are left
    /// alone, and so are calls that ended here already (their end was
    /// sent). `None`: skipped, since a call is placed, rings or is active
    /// here; the driver runs it again, with a fresh `call.list`, once none
    /// is.
    pub fn sweep(&mut self, body: &str, own_device_id: &str) -> Option<Vec<Action>> {
        if self.busy() || !self.incoming.is_empty() {
            return None;
        }
        Some(self.sweep_list(body, own_device_id))
    }

    fn sweep_list(&mut self, body: &str, own_device_id: &str) -> Vec<Action> {
        if own_device_id.is_empty() {
            return Vec::new();
        }
        let Ok(o) = strict_json::parse_object(body.as_bytes()) else { return Vec::new() };
        let Some(now) = o.string("now").ok().and_then(|n| vettid_vms::envelope::parse_ts(&n)) else { return Vec::new() };
        let Ok(calls) = o.array("calls") else { return Vec::new() };
        let mut out = Vec::new();
        for raw in calls {
            let Ok(c) = strict_json::as_object(raw, 1) else { continue };
            let (Ok(call_id), Ok(state)) = (c.string("call_id"), c.string("state")) else { continue };
            if !valid_ulid(&call_id) || self.is_ended(&call_id) || c.opt_string("device_id").ok().flatten().as_deref() != Some(own_device_id) {
                continue;
            }
            let reason = match state.as_str() {
                "active" => Reason::Failed,
                "ringing"
                    if c.string("direction").ok().as_deref() == Some("out")
                        && c.string("exp").ok().and_then(|e| vettid_vms::envelope::parse_ts(&e)).is_some_and(|exp| exp <= now) =>
                {
                    Reason::Timeout
                }
                _ => continue,
            };
            self.remember_ended(&call_id);
            out.push(send_end(&call_id, reason));
            out.push(Action::Ended { call_id, cause: Cause::Stale(reason) });
        }
        out
    }
}

#[cfg(test)]
mod tests;
