//! `call.update` in a call that is active here (VAULT-MESSAGING §10.10
//! "Changing a call"): an ICE restart, or video added or dropped. The
//! call's keys, suite and parties stay those of the call; an update
//! carries an SDP and nothing else. The engine checks, signs and times
//! it; what the SDP does is the media's (DC3), told by
//! [`Action::UpdateEvent`].
//!
//! - **Sending an offer** ([`CallEngine::update`]): only with no offer of
//!   this device's open or unanswered and none of the peer's unanswered;
//!   after `busy`, the caller waits 30 s, the callee until it has handled
//!   a peer offer, or 30 s. Its `seq` is one more than the highest seen,
//!   and never more than 16 above the highest its vault confirmed (the
//!   vault's `{exp, now}` or `{highest}`, a verified peer offer). The
//!   vault's `{exp, now}` starts the wait for the answer: `exp − now + 5 s`
//!   from its receipt, by the vault's clock. Until DC5 this desktop offers
//!   no video, and answers none.
//! - **A peer's offer** rings nothing: it is checked (its `device_ik` the
//!   call's peer device, its `peer_ik` the call's peer vault, both
//!   signatures under the call's parties, a `seq` above every peer offer
//!   seen, no share fields, the SDP check) and handed on with its deadline
//!   (`exp − now − 5 s` for the member's prompt). A vault forwards no peer
//!   offer while its own device's is open (it drops a glare the caller
//!   wins), and no second while the first is open: so an offer that comes
//!   replaces the one held, and rolls back this device's own, whichever
//!   side placed the call.
//! - **Answering** ([`CallEngine::update_answer`]): `seq` the peer offer's,
//!   before its deadline; an answer never adds video to an audio offer.
//!   The answer is applied only after the vault's `{}`; with no response
//!   by the deadline it is rolled back and sent once more under the same
//!   id, and a late `{}` then asks for a restoring offer.
//! - **A restoring offer** ([`UpdateEvent::Restore`]): when the peer may
//!   have applied what this device rolled back (an answer to an own offer
//!   given up, or one it can't use; a late `{}` to an answer rolled back;
//!   a description the media failed to apply). It is asked for once
//!   nothing else is in hand, and not while the wait after `busy` runs; an
//!   exchange that succeeds meanwhile makes it unneeded. The offer made
//!   for it knows it is the restore: unless it succeeds or is refused for
//!   good (`limit`, `not_found`, `unsupported_type`), the restore is owed
//!   again. A restore is asked for at most once every 30 s from the last
//!   restoring offer made, so that answers that never apply can't use up
//!   the vault's cap of 10 offers in 10 minutes.
//! - **A refused, dropped or unanswered update changes nothing**; the
//!   call goes on.
//!
//! Every timer here runs on both clocks ([`Now`], "Time" in the engine's
//! doc): a window the vault gives as `exp − now` (its own clock) is
//! counted from when its message was received here.

use chrono::{DateTime, TimeDelta, Utc};
use ed25519_dalek::SigningKey;
use vettid_vms::call::{self as wire, Media, Side, UpdateRole};
use vettid_vms::envelope::{parse_ts, Inner, Status};
use vettid_vms::strict_json::{self, Builder, Object};
use zeroize::Zeroizing;

use super::{valid_sdp, Action, CallEngine, Now, IK_SIZE};
use crate::call::CallError;

pub const TYPE_UPDATE: &str = "call.update";

/// The codes a vault answers a `call.update` with (§10.10 "Changing a
/// call", `connection_unavailable` as for other call messages, and
/// `unsupported_type` from a vault without it); any other is "other", so
/// nothing the vault wrote is kept.
const UPDATE_CODES: &[&str] = &["bad_request", "busy", "connection_unavailable", "internal", "limit", "not_found", "unsupported_type"];

fn update_code(code: &str) -> &'static str {
    UPDATE_CODES.iter().copied().find(|k| *k == code).unwrap_or("other")
}

/// An offer's `exp` is kept this much longer for its answer (the grace);
/// the member's prompt ends this much before `exp`.
pub const UPDATE_GRACE: TimeDelta = TimeDelta::seconds(5);
/// After `busy`, the caller sends no offer for this long; the callee
/// waits as long, or until it has handled a peer offer.
pub const BUSY_WAIT: TimeDelta = TimeDelta::seconds(30);
/// Without the vault's response to an offer this long after it was sent,
/// it is given up.
pub const UPDATE_NO_RESPONSE: TimeDelta = TimeDelta::seconds(30);
/// A V→D offer whose `exp` is further ahead than this (by its `now`) is
/// not taken.
pub const MAX_UPDATE_EXP: TimeDelta = TimeDelta::seconds(90);
/// A vault takes an offer's `seq` at most this far above its highest: an
/// offer is never sent further above the highest it confirmed.
pub const MAX_SEQ_JUMP: u64 = 16;
/// Until DC5 this desktop sends no video (CALLS-PLAN §14.2 "Audio only
/// until DC5"): [`CallEngine::update`] and [`CallEngine::update_answer`]
/// refuse `media: "video"`.
pub const SENDS_VIDEO: bool = false;
/// At most this many own offers rolled back that may yet be answered, and
/// answers rolled back that may yet be accepted, are kept (the newest).
const MAX_KEPT: usize = 4;
/// A restore is asked for no sooner than this after the last restoring
/// offer was made.
pub const RESTORE_SPACING: TimeDelta = TimeDelta::seconds(30);
/// Refusals of an offer that end a restore for good: the call is gone
/// (`not_found`), the cap is used up (`limit`), or the vault has no
/// `call.update` (`unsupported_type`). Any other failure owes it again.
const FINAL_FOR_A_RESTORE: &[&str] = &["limit", "not_found", "unsupported_type"];

/// Why an update of this device's didn't happen. The call goes on as it
/// was; the member is told only for a change they asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateFailure {
    /// The vault refused the offer with this code (one of the update
    /// codes, `unsupported_type` included, or "other").
    Refused(&'static str),
    /// Another offer was open: the change goes again once an offer can
    /// ([`CallEngine::update`] says `Busy` until then).
    Busy,
    /// The `seq` was stale: caught up from the vault's `{highest}`. The
    /// driver sends the change again at once, and tells the member nothing.
    Stale,
    /// No response from the vault 30 s after it was sent.
    NoResponse,
    /// The driver's send surely never went ([`CallEngine::update_failed`]).
    NotSent,
    /// No answer from the peer by `exp` + 5 s.
    Unanswered,
    /// The peer answered in a way this device can't use (video to an audio
    /// offer, or an SDP that fails the check): not used; a restoring offer
    /// follows.
    Unusable,
    /// A peer's offer came, which its vault accepted: this one is rolled
    /// back; its change is the driver's to offer again.
    LostGlare,
}

/// What the media does about an update.
pub enum UpdateEvent {
    /// The vault accepted this device's offer; the answer is awaited.
    OfferAccepted { seq: u64 },
    /// The peer's answer to it: apply its SDP (if it can't be applied:
    /// [`CallEngine::update_not_applied`]).
    Answered { seq: u64, media: Media, sdp: Zeroizing<String> },
    /// This device's offer didn't happen: roll back its local description.
    Failed { seq: u64, failure: UpdateFailure },
    /// A peer's offer, checked: answer it ([`CallEngine::update_answer`])
    /// by `answer_by`, this device's wall clock, for the screen (a video
    /// prompt that times out answers audio; one already past is answered
    /// audio at once; the engine's own deadline runs on both clocks).
    PeerOffer { seq: u64, media: Media, sdp: Zeroizing<String>, answer_by: DateTime<Utc> },
    /// The vault accepted this device's answer: apply it now (if it can't
    /// be applied: [`CallEngine::update_not_applied`]).
    AnswerAccepted { seq: u64 },
    /// The vault refused it, or didn't respond by the offer's `exp`, or
    /// it was never sent, or a newer peer offer replaced the offer: roll it
    /// back.
    AnswerRolledBack { seq: u64 },
    /// The peer's offer is over with no answer made (its `exp` passed, or
    /// a newer one replaced it): drop it.
    PeerOfferExpired { seq: u64 },
    /// The peer and this device may disagree: send a fresh offer that
    /// restores the current state ([`CallEngine::update`]).
    Restore,
}

impl std::fmt::Debug for UpdateEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The SDP prints nothing.
        match self {
            Self::OfferAccepted { seq } => write!(f, "OfferAccepted({seq})"),
            Self::Answered { seq, media, .. } => write!(f, "Answered({seq}, {media:?})"),
            Self::Failed { seq, failure } => write!(f, "Failed({seq}, {failure:?})"),
            Self::PeerOffer { seq, media, answer_by, .. } => write!(f, "PeerOffer({seq}, {media:?}, {answer_by})"),
            Self::AnswerAccepted { seq } => write!(f, "AnswerAccepted({seq})"),
            Self::AnswerRolledBack { seq } => write!(f, "AnswerRolledBack({seq})"),
            Self::PeerOfferExpired { seq } => write!(f, "PeerOfferExpired({seq})"),
            Self::Restore => f.write_str("Restore"),
        }
    }
}

pub(super) struct OwnOffer {
    seq: u64,
    media: Media,
    /// When [`CallEngine::update`] made it: given up 30 s after this if
    /// the driver never reports it sent.
    made: Now,
    /// The request's id once the driver sent it, and when.
    sent: Option<(String, Now)>,
    /// From the vault's `{exp, now}`: the answer is given up this long
    /// after the response was received (its window plus the grace).
    deadline: Option<(Now, TimeDelta)>,
    /// Made while a restore was owed: it is the restore, owed again if it
    /// fails.
    restoring: bool,
}

pub(super) struct PeerOffer {
    seq: u64,
    media: Media,
    /// The offer's window (`exp − now`, the vault's clock), from when it
    /// was received.
    from: Now,
    left: TimeDelta,
    /// This device's answer, once made: its body (for the one
    /// retransmission) and, once the driver sent it, its request id.
    answer: Option<(Zeroizing<String>, Option<String>)>,
}

impl PeerOffer {
    fn expired(&self, now: Now) -> bool {
        now.since(self.from) >= self.left
    }
}

/// Whether a restoring offer is owed.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Restore {
    #[default]
    No,
    /// Owed, not yet asked for: asked once nothing else is in hand.
    Due,
    /// Asked for ([`UpdateEvent::Restore`]); the next own offer is it.
    Told,
}

/// The update state of an active call.
#[derive(Default)]
pub(super) struct Updates {
    /// The highest `seq` seen, either side, offers without a response
    /// included.
    highest: u64,
    /// The highest `seq` the vault is known to have: its `{exp, now}` or
    /// `{highest}`, a verified peer offer, an answer to an own offer.
    confirmed: u64,
    /// The highest `seq` of the peer's offers seen.
    peer_highest: u64,
    own: Option<OwnOffer>,
    /// Own offers sent and rolled back (by the timer or by a peer's offer)
    /// that the vault may have accepted: an answer at one's `seq` proves
    /// the peer applied it, unless an exchange succeeded since (`false`).
    /// Their `seq`, request id (a late response still says what became of
    /// it, `busy` included) and that flag.
    maybe_accepted: Vec<(u64, String, bool)>,
    peer: Option<PeerOffer>,
    /// Answers rolled back without a response: a late `{}` for one asks
    /// for a restoring offer. Their request ids.
    rolled_back_answers: Vec<String>,
    restore: Restore,
    /// The `seq` of the last exchange that succeeded here (an answer
    /// handed on, or this device's answer accepted), until the media
    /// applies it.
    applied: Option<u64>,
    /// When the vault last answered an offer `busy`.
    busy_at: Option<Now>,
    /// A peer offer was handled (answered, or over) since this device's
    /// last offer was made: a callee's wait after `busy` is over then.
    peer_handled: bool,
    /// When the last restoring offer was made ([`RESTORE_SPACING`]).
    last_restore: Option<Now>,
}

impl Updates {
    /// One more than the highest seen, at most 16 above the highest the
    /// vault confirmed.
    fn next_seq(&self) -> u64 {
        (self.highest + 1).min(self.confirmed + MAX_SEQ_JUMP)
    }

    fn confirm(&mut self, seq: u64) {
        self.confirmed = self.confirmed.max(seq);
        self.highest = self.highest.max(seq);
    }

    /// The vault's `{highest}`: taken as it is, also below what was seen
    /// (never below a peer offer seen).
    fn set_highest(&mut self, h: u64) {
        let h = h.max(self.peer_highest);
        self.highest = h;
        self.confirmed = h;
    }

    fn waiting_after_busy(&self, now: Now) -> bool {
        self.busy_at.is_some_and(|at| now.since(at) < BUSY_WAIT)
    }

    /// `busy` for an own offer: the caller waits 30 s; the callee too,
    /// unless it handled a peer offer since its offer was made.
    fn busy(&mut self, side: Side, now: Now) {
        self.busy_at = if side == Side::Callee && self.peer_handled { None } else { Some(now) };
    }

    /// A peer offer was handled: the callee's wait after `busy` is over.
    fn peer_done(&mut self, side: Side) {
        self.peer_handled = true;
        if side == Side::Callee {
            self.busy_at = None;
        }
    }

    fn keep_maybe(&mut self, seq: u64, id: String) {
        if !self.maybe_accepted.iter().any(|(s, ..)| *s == seq) {
            self.maybe_accepted.push((seq, id, true));
            if self.maybe_accepted.len() > MAX_KEPT {
                self.maybe_accepted.remove(0);
            }
        }
    }

    fn keep_rolled_back(&mut self, id: String) {
        if !self.rolled_back_answers.contains(&id) {
            self.rolled_back_answers.push(id);
            if self.rolled_back_answers.len() > MAX_KEPT {
                self.rolled_back_answers.remove(0);
            }
        }
    }

    /// An exchange at `seq` succeeded: both sides agree, so no restore is
    /// owed and nothing older asks for one.
    fn succeeded(&mut self, seq: u64) {
        self.restore = Restore::No;
        for m in &mut self.maybe_accepted {
            m.2 = false;
        }
        self.rolled_back_answers.clear();
        self.applied = Some(seq);
    }

    /// The own offer is rolled back with `failure`; one that was sent may
    /// have been accepted.
    fn roll_back_own(&mut self, call_id: &str, failure: UpdateFailure, out: &mut Vec<Action>) {
        let Some(o) = self.own.take() else { return };
        self.own_over(o.restoring, &failure);
        if let Some((id, _)) = o.sent {
            // The vault may have counted it: the next seq is above it
            // (within the 16 above the confirmed one).
            self.highest = self.highest.max(o.seq);
            self.keep_maybe(o.seq, id);
        }
        out.push(ev(call_id, UpdateEvent::Failed { seq: o.seq, failure }));
    }

    /// An own offer failed: if it was the restore, the restore is owed
    /// again, unless the vault refused it for good.
    fn own_over(&mut self, restoring: bool, failure: &UpdateFailure) {
        if restoring && !matches!(failure, UpdateFailure::Refused(code) if FINAL_FOR_A_RESTORE.contains(code)) {
            self.owe_restore();
        }
    }

    /// The peer's offer is over (its `exp` passed, or a newer one came).
    fn peer_over(&mut self, call_id: &str, side: Side, out: &mut Vec<Action>) {
        let Some(p) = self.peer.take() else { return };
        match p.answer {
            // Answered, with no response: rolled back, and sent once more
            // under the same id; a late `{}` asks to restore.
            Some((body, Some(id))) => {
                out.push(ev(call_id, UpdateEvent::AnswerRolledBack { seq: p.seq }));
                out.push(Action::RetransmitUpdate { id: id.clone(), body });
                self.keep_rolled_back(id);
            }
            // Answered but never sent: rolled back.
            Some((_, None)) => out.push(ev(call_id, UpdateEvent::AnswerRolledBack { seq: p.seq })),
            // Unanswered: gone.
            None => out.push(ev(call_id, UpdateEvent::PeerOfferExpired { seq: p.seq })),
        }
        self.peer_done(side);
    }

    /// A restoring offer is owed (once: one asked for and not yet made
    /// is not asked for twice).
    fn owe_restore(&mut self) {
        if self.restore == Restore::No {
            self.restore = Restore::Due;
        }
    }

    /// The restoring offer, if one is owed and nothing stands in its way:
    /// no offer of either side in hand, no wait after `busy`, and none
    /// made in the last 30 s.
    fn restore_if_due(&mut self, call_id: &str, now: Now) -> Option<Action> {
        if self.restore != Restore::Due
            || self.own.is_some()
            || self.peer.is_some()
            || self.waiting_after_busy(now)
            || self.last_restore.is_some_and(|at| now.since(at) < RESTORE_SPACING)
        {
            return None;
        }
        self.restore = Restore::Told;
        Some(ev(call_id, UpdateEvent::Restore))
    }
}

fn ev(call_id: &str, event: UpdateEvent) -> Action {
    Action::UpdateEvent { call_id: call_id.to_owned(), event }
}

/// An offer response's `{exp, now}`, if `exp` is after `now`.
fn window(b: Option<&Object<'_>>) -> Option<TimeDelta> {
    let b = b?;
    let (exp, vnow) = (parse_ts(&b.string("exp").ok()?)?, parse_ts(&b.string("now").ok()?)?);
    (exp > vnow).then(|| exp - vnow)
}

/// A refusal's `{highest}` (only with `bad_request`).
fn highest_of(code: &str, b: Option<&Object<'_>>) -> Option<u64> {
    (code == "bad_request").then(|| b?.uint("highest", 0, wire::MAX_UPDATE_SEQ).ok()).flatten()
}

impl CallEngine {
    /// Offer an update of the call active here: `media` the call has if it
    /// is accepted (audio only until DC5), `sdp` this device's new offer.
    /// The body to send as a request (from memory: it carries the SDP);
    /// report it with [`CallEngine::update_sent`], or
    /// [`CallEngine::update_failed`] if it surely never went.
    /// [`CallError::Busy`] while an offer of either side is in hand, or
    /// during the wait after `busy`.
    pub fn update(&mut self, device: &SigningKey, call_id: &str, media: Media, sdp: &str, now: Now) -> Result<Vec<Action>, CallError> {
        let Some(a) = self.active.as_mut().filter(|a| a.call_id == call_id) else { return Err(CallError::Invalid) };
        let u = &mut a.updates;
        if !valid_sdp(sdp) || (!SENDS_VIDEO && media == Media::Video) {
            return Err(CallError::Invalid);
        }
        if u.own.is_some() || u.peer.is_some() || u.waiting_after_busy(now) {
            // A restore asked for and not made is asked for again once
            // an offer can go.
            if u.restore == Restore::Told {
                u.restore = Restore::Due;
            }
            return Err(CallError::Busy);
        }
        let seq = u.next_seq();
        let sig = wire::sign_update(device, UpdateRole::Offer, call_id, seq, media, &a.parties).map_err(|_| CallError::Invalid)?;
        let body = Zeroizing::new(
            Builder::new()
                .string("call_id", call_id)
                .uint("seq", seq)
                .string("role", "offer")
                .string("media", media.as_str())
                .string("sdp", sdp)
                .base64("update_sig", &sig)
                .finish(),
        );
        // This offer carries the current state: if one is owed, it is the
        // restore (owed again if it fails).
        let restoring = u.restore != Restore::No;
        if restoring {
            u.last_restore = Some(now);
        }
        u.own = Some(OwnOffer { seq, media, made: now, sent: None, deadline: None, restoring });
        u.restore = Restore::No;
        u.peer_handled = false;
        Ok(vec![Action::Update { call_id: call_id.to_owned(), body }])
    }

    /// The driver sent this device's update `seq` with `role` (its offer,
    /// or its answer to the peer's offer) for `call_id` under request id
    /// `id`, at `now` (or it may have arrived). A report for an update that
    /// is over, or reported already, does nothing.
    pub fn update_sent(&mut self, call_id: &str, seq: u64, role: UpdateRole, id: &str, now: Now) {
        let Some(a) = self.active.as_mut().filter(|a| a.call_id == call_id) else { return };
        let u = &mut a.updates;
        match role {
            UpdateRole::Offer => {
                if let Some(o) = u.own.as_mut().filter(|o| o.seq == seq && o.sent.is_none()) {
                    o.sent = Some((id.to_owned(), now));
                }
            }
            UpdateRole::Answer => {
                if let Some((_, rid @ None)) = u.peer.as_mut().filter(|p| p.seq == seq).and_then(|p| p.answer.as_mut()) {
                    *rid = Some(id.to_owned());
                }
            }
        }
    }

    /// The driver's send of this device's update `seq` with `role` surely
    /// never went: an offer is given up at once (its `seq` counted
    /// nowhere), an answer rolled back. Nothing for an update that is over
    /// or was reported sent.
    pub fn update_failed(&mut self, call_id: &str, seq: u64, role: UpdateRole, now: Now) -> Vec<Action> {
        let Some(a) = self.active.as_mut().filter(|a| a.call_id == call_id) else { return Vec::new() };
        let side = a.side;
        let u = &mut a.updates;
        let mut out = Vec::new();
        match role {
            UpdateRole::Offer => {
                if u.own.as_ref().is_some_and(|o| o.seq == seq && o.sent.is_none()) {
                    // Never sent: not kept as maybe accepted.
                    u.roll_back_own(call_id, UpdateFailure::NotSent, &mut out);
                }
            }
            UpdateRole::Answer => {
                if u.peer.as_ref().is_some_and(|p| p.seq == seq && matches!(p.answer, Some((_, None)))) {
                    u.peer = None;
                    out.push(ev(call_id, UpdateEvent::AnswerRolledBack { seq }));
                    u.peer_done(side);
                }
            }
        }
        out.extend(u.restore_if_due(call_id, now));
        out
    }

    /// The driver could not make the restoring offer asked for
    /// ([`UpdateEvent::Restore`]): the media couldn't make the
    /// description. It is asked for again 30 s later.
    pub fn restore_not_made(&mut self, call_id: &str, now: Now) {
        let Some(a) = self.active.as_mut().filter(|a| a.call_id == call_id) else { return };
        let u = &mut a.updates;
        if u.restore == Restore::Told {
            u.restore = Restore::Due;
            u.last_restore = Some(now);
        }
    }

    /// The media could not apply the exchange `seq` it was handed
    /// ([`UpdateEvent::Answered`] or [`UpdateEvent::AnswerAccepted`]) and
    /// rolled it back: the peer has applied its side, so a restoring offer
    /// follows. Nothing for any other `seq`.
    pub fn update_not_applied(&mut self, call_id: &str, seq: u64, now: Now) -> Vec<Action> {
        let Some(a) = self.active.as_mut().filter(|a| a.call_id == call_id) else { return Vec::new() };
        let u = &mut a.updates;
        if u.applied != Some(seq) {
            return Vec::new();
        }
        u.applied = None;
        u.owe_restore();
        u.restore_if_due(call_id, now).into_iter().collect()
    }

    /// Answer the peer's open offer `seq` with this device's `sdp`, with
    /// `media` the media it accepts (never video to an audio offer; audio
    /// only until DC5). The body to send as a request; report it with
    /// [`CallEngine::update_sent`] or [`CallEngine::update_failed`]. Apply
    /// it only at [`UpdateEvent::AnswerAccepted`].
    pub fn update_answer(&mut self, device: &SigningKey, call_id: &str, seq: u64, media: Media, sdp: &str, now: Now) -> Result<Vec<Action>, CallError> {
        let Some(a) = self.active.as_mut().filter(|a| a.call_id == call_id) else { return Err(CallError::Invalid) };
        let Some(p) = a.updates.peer.as_mut().filter(|p| p.seq == seq && p.answer.is_none() && !p.expired(now)) else { return Err(CallError::Invalid) };
        if !valid_sdp(sdp) || (p.media == Media::Audio && media == Media::Video) || (!SENDS_VIDEO && media == Media::Video) {
            return Err(CallError::Invalid);
        }
        let sig = wire::sign_update(device, UpdateRole::Answer, call_id, seq, media, &a.parties).map_err(|_| CallError::Invalid)?;
        let body = Zeroizing::new(
            Builder::new()
                .string("call_id", call_id)
                .uint("seq", seq)
                .string("role", "answer")
                .string("media", media.as_str())
                .string("sdp", sdp)
                .base64("update_sig", &sig)
                .finish(),
        );
        p.answer = Some((body.clone(), None));
        Ok(vec![Action::Update { call_id: call_id.to_owned(), body }])
    }

    /// A response for the active call's update requests, if it is one.
    pub(super) fn update_response(&mut self, m: &Inner, now: Now) -> Option<Vec<Action>> {
        let r = m.response.as_ref()?;
        let a = self.active.as_mut()?;
        let (call_id, side) = (a.call_id.clone(), a.side);
        let u = &mut a.updates;
        let b = strict_json::parse_object(m.body.as_bytes()).ok();
        let mut out = Vec::new();
        if let Some(seq) = u.own.as_ref().filter(|o| o.sent.as_ref().is_some_and(|(id, _)| *id == r.re)).map(|o| o.seq) {
            match &r.status {
                Status::Ok => match window(b.as_ref()) {
                    Some(w) => {
                        u.confirm(seq);
                        let o = u.own.as_mut().expect("matched");
                        // A repeated `{exp, now}` doesn't move the deadline.
                        if o.deadline.is_none() {
                            // At most 90 s, whatever the vault says, from
                            // its receipt here.
                            o.deadline = Some((now, w.min(MAX_UPDATE_EXP) + UPDATE_GRACE));
                            out.push(ev(&call_id, UpdateEvent::OfferAccepted { seq }));
                        }
                    }
                    // A response that can't be timed: given up, as if
                    // unanswered (the vault counts its seq, and its answer
                    // may still come).
                    None => {
                        u.confirm(seq);
                        u.roll_back_own(&call_id, UpdateFailure::Unanswered, &mut out);
                    }
                },
                Status::Error { code, .. } => {
                    let restoring = u.own.take().is_some_and(|o| o.restoring);
                    let failure = if code == "busy" {
                        u.busy(side, now);
                        UpdateFailure::Busy
                    } else if let Some(h) = highest_of(code, b.as_ref()) {
                        u.set_highest(h);
                        // Sent again only with another seq: no loop.
                        if u.next_seq() != seq {
                            UpdateFailure::Stale
                        } else {
                            UpdateFailure::Refused("bad_request")
                        }
                    } else {
                        UpdateFailure::Refused(update_code(code))
                    };
                    u.own_over(restoring, &failure);
                    out.push(ev(&call_id, UpdateEvent::Failed { seq, failure }));
                }
            }
        } else if let Some(i) = u.maybe_accepted.iter().position(|(_, id, _)| *id == r.re) {
            // The late response to an own offer already rolled back: it
            // says only whether the vault has it.
            let seq = u.maybe_accepted[i].0;
            match &r.status {
                Status::Ok => u.confirm(seq),
                Status::Error { code, .. } => {
                    u.maybe_accepted.remove(i);
                    if code == "busy" {
                        u.busy(side, now);
                    } else if let Some(h) = highest_of(code, b.as_ref()) {
                        u.set_highest(h);
                    }
                }
            }
        } else if let Some(p) = u.peer.as_ref().filter(|p| p.answer.as_ref().is_some_and(|(_, id)| id.as_deref() == Some(r.re.as_str()))) {
            let seq = p.seq;
            u.peer = None;
            u.peer_done(side);
            match r.status {
                Status::Ok => {
                    u.succeeded(seq);
                    out.push(ev(&call_id, UpdateEvent::AnswerAccepted { seq }));
                }
                Status::Error { .. } => out.push(ev(&call_id, UpdateEvent::AnswerRolledBack { seq })),
            }
        } else {
            // An answer rolled back, or no update's response at all.
            let i = u.rolled_back_answers.iter().position(|id| *id == r.re)?;
            u.rolled_back_answers.remove(i);
            // Accepted after all: the peer applied it. A refusal: nothing.
            if matches!(r.status, Status::Ok) {
                u.owe_restore();
            }
        }
        out.extend(u.restore_if_due(&call_id, now));
        Some(out)
    }

    /// A `call.update` event for the active call, received at `received`
    /// (a peer offer held while the call was placed is checked once it is
    /// active, its window counted from its receipt).
    pub(super) fn update_event(&mut self, m: &Inner, received: Now, now: Now) -> Vec<Action> {
        let sdp_ok = self.sdp_ok;
        let Some(a) = self.active.as_mut() else { return Vec::new() };
        let (call_id, side) = (a.call_id.clone(), a.side);
        let checked = (|| {
            let b = strict_json::parse_object(m.body.as_bytes()).ok()?;
            // An update carries no share: one that names any is not used.
            if ["ek", "enc", "suites", "suite", "offered", "confirm", "ek_sig2", "enc_sig"].iter().any(|n| b.has(n)) {
                return None;
            }
            let seq = b.uint("seq", 1, wire::MAX_UPDATE_SEQ).ok()?;
            let role = match b.string("role").ok()?.as_str() {
                "offer" => UpdateRole::Offer,
                "answer" => UpdateRole::Answer,
                _ => return None,
            };
            let media = Media::parse(&b.string("media").ok()?)?;
            let sdp = Zeroizing::new(b.string("sdp").ok()?);
            if !valid_sdp(&sdp) {
                return None;
            }
            // The peer vault the call is with (rule 6), as for the call's
            // offer and answer.
            if b.base64("peer_ik", Some(IK_SIZE)).ok()? != a.parties.peer(side)[..] {
                return None;
            }
            let device_ik = b.base64("device_ik", Some(IK_SIZE)).ok()?;
            let device_sig = b.base64("device_sig", Some(wire::SIG_SIZE)).ok()?;
            let vault_sig = b.base64("vault_sig", Some(wire::SIG_SIZE)).ok()?;
            wire::verify_update(side, &a.peer_device_ik, &device_ik, role, &call_id, seq, media, &a.parties, &device_sig, &vault_sig).ok()?;
            // An offer's window, by the vault's clock, from its receipt.
            let left = match role {
                UpdateRole::Offer => {
                    let (exp, vnow) = (parse_ts(&b.string("exp").ok()?)?, parse_ts(&b.string("now").ok()?)?);
                    let left = exp - vnow;
                    if left <= TimeDelta::zero() || left > MAX_UPDATE_EXP {
                        return None;
                    }
                    Some(left)
                }
                UpdateRole::Answer => None,
            };
            Some((seq, role, media, sdp, left))
        })();
        let Some((seq, role, media, sdp, left)) = checked else { return Vec::new() };
        // The "Sections" check of the SDP, before any of it is handed on.
        let usable = sdp_ok(media, &sdp);
        let u = &mut a.updates;
        let mut out = Vec::new();
        match (role, left) {
            (UpdateRole::Answer, _) => {
                if let Some(o) = u.own.as_ref().filter(|o| o.seq == seq && o.sent.is_some()) {
                    let own_media = o.media;
                    // Answered: the vault accepted it, whether or not its
                    // response came first.
                    u.confirm(seq);
                    u.own = None;
                    if !usable || (own_media == Media::Audio && media == Media::Video) {
                        // Not used; the peer applied it, so the offerer
                        // restores its state.
                        out.push(ev(&call_id, UpdateEvent::Failed { seq, failure: UpdateFailure::Unusable }));
                        u.owe_restore();
                    } else {
                        u.succeeded(seq);
                        out.push(ev(&call_id, UpdateEvent::Answered { seq, media, sdp }));
                    }
                } else if !u.own.as_ref().is_some_and(|o| o.seq == seq) {
                    // An answer to an own offer rolled back that the vault
                    // had accepted: the peer applied it. A restore, once
                    // what is in hand is done.
                    if let Some(i) = u.maybe_accepted.iter().position(|(s, ..)| *s == seq) {
                        let (.., restorable) = u.maybe_accepted.remove(i);
                        u.confirm(seq);
                        if restorable {
                            u.owe_restore();
                        }
                    }
                }
            }
            (UpdateRole::Offer, Some(left)) => {
                if seq <= u.peer_highest {
                    return Vec::new();
                }
                // Its vault accepted it: the seq counts.
                u.peer_highest = seq;
                u.confirm(seq);
                if !usable || now.since(received) >= left {
                    // Not answered (the offerer gives it up at its exp), or
                    // over already.
                    return Vec::new();
                }
                // A vault forwards no second offer while the first is
                // open: the one held is over.
                u.peer_over(&call_id, side, &mut out);
                // Nor one while its own device's is open (the caller's
                // vault drops a glare it wins): this device's own is not
                // open there, and is rolled back first (an accepted one's
                // seq counted at its acceptance).
                u.roll_back_own(&call_id, UpdateFailure::LostGlare, &mut out);
                // A restore asked for and not yet made is asked for again
                // once this offer is over (a driver that saw it first
                // needn't call `update` to meet `Busy`).
                if u.restore == Restore::Told {
                    u.restore = Restore::Due;
                }
                u.peer = Some(PeerOffer { seq, media, from: received, left, answer: None });
                // The member's prompt ends 5 s before exp; with less left,
                // at once.
                let answer_by = received.wall + (left - UPDATE_GRACE).max(TimeDelta::zero());
                out.push(ev(&call_id, UpdateEvent::PeerOffer { seq, media, sdp, answer_by }));
            }
            (UpdateRole::Offer, None) => {}
        }
        out.extend(u.restore_if_due(&call_id, now));
        out
    }

    /// The update timers of the active call.
    pub(super) fn update_tick(&mut self, now: Now) -> Vec<Action> {
        let Some(a) = self.active.as_mut() else { return Vec::new() };
        let (call_id, side) = (a.call_id.clone(), a.side);
        let u = &mut a.updates;
        let mut out = Vec::new();
        if let Some(o) = u.own.as_ref() {
            let failure = match o.deadline {
                Some((from, wait)) if now.since(from) >= wait => Some(UpdateFailure::Unanswered),
                // No response 30 s after it was sent, or made if never sent.
                None if now.since(o.sent.as_ref().map_or(o.made, |(_, at)| *at)) >= UPDATE_NO_RESPONSE => Some(UpdateFailure::NoResponse),
                _ => None,
            };
            if let Some(failure) = failure {
                u.roll_back_own(&call_id, failure, &mut out);
            }
        }
        if u.peer.as_ref().is_some_and(|p| p.expired(now)) {
            u.peer_over(&call_id, side, &mut out);
        }
        out.extend(u.restore_if_due(&call_id, now));
        out
    }
}

#[cfg(test)]
mod tests;
