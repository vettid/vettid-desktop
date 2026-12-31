//! `call.update` in a call that is active here (VAULT-MESSAGING §10.10
//! "Changing a call"): an ICE restart, or video added or dropped. The
//! call's keys, suite and parties stay those of the call; an update
//! carries an SDP and nothing else. The engine checks, signs and times
//! it; what the SDP does is the media's (DC3), told by
//! [`Action::UpdateEvent`].
//!
//! - **Sending an offer** ([`CallEngine::update`]): only with no offer of
//!   this device's open or unanswered, none of the peer's unanswered,
//!   and not within 30 s of a `busy`; with `seq` one more than the
//!   highest seen. The vault's `{exp, now}` starts the wait for the
//!   answer: `exp − now + 5 s` from its receipt, by the vault's clock.
//! - **A peer's offer** rings nothing: it is checked (its `device_ik` the
//!   call's peer device, both signatures under the call's parties, a
//!   `seq` above every peer offer seen, no share fields) and handed on
//!   with its deadline (`exp − now − 5 s` for the member's prompt). In a
//!   glare the caller's offer wins: a caller ignores the peer's offer
//!   while its own is open (its vault drops it too), a callee rolls its
//!   own back and takes the caller's.
//! - **Answering** ([`CallEngine::update_answer`]): `seq` the peer offer's,
//!   before its deadline; an answer never adds video to an audio offer.
//!   The answer is applied only after the vault's `{}`; with no response
//!   by the deadline it is rolled back and sent once more under the same
//!   id, and a late `{}` then asks for a restoring offer.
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
use vettid_vms::strict_json::{self, Builder};
use zeroize::Zeroizing;

use super::{valid_sdp, Action, CallEngine, Now, IK_SIZE};
use crate::call::CallError;

pub const TYPE_UPDATE: &str = "call.update";

/// The codes a vault answers a `call.update` with (§10.10 "Changing a
/// call", and `unsupported_type` from a vault without it); any other is
/// "other", so nothing the vault wrote is kept.
const UPDATE_CODES: &[&str] = &["bad_request", "busy", "internal", "limit", "not_found", "unsupported_type"];

fn update_code(code: &str) -> &'static str {
    UPDATE_CODES.iter().copied().find(|k| *k == code).unwrap_or("other")
}

/// An offer's `exp` is kept this much longer for its answer (the grace).
pub const UPDATE_GRACE: TimeDelta = TimeDelta::seconds(5);
/// After `busy`, no offer is sent for this long, unless a peer offer comes
/// first.
pub const BUSY_WAIT: TimeDelta = TimeDelta::seconds(30);
/// Without the vault's response to an offer this long, it is given up.
pub const UPDATE_NO_RESPONSE: TimeDelta = TimeDelta::seconds(30);
/// A V→D offer whose `exp` is further ahead than this (by its `now`) is
/// not taken.
pub const MAX_UPDATE_EXP: TimeDelta = TimeDelta::seconds(90);

/// Why an update of this device's didn't happen. The call goes on as it
/// was; the member is told only for a change they asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateFailure {
    /// The vault refused the offer with this code (one of the update
    /// codes, `unsupported_type` included, or "other").
    Refused(&'static str),
    /// Another offer was open: sent again after 30 s or a peer offer.
    Busy,
    /// No response from the vault in 30 s.
    NoResponse,
    /// No answer from the peer by `exp` + 5 s.
    Unanswered,
    /// The peer answered with video to an audio offer: not used; a
    /// restoring offer follows.
    Unusable,
    /// The peer's offer won a glare: this one is rolled back; its change
    /// is the driver's to offer again.
    LostGlare,
}

/// What the media does about an update.
pub enum UpdateEvent {
    /// The vault accepted this device's offer; the answer is awaited.
    OfferAccepted { seq: u64 },
    /// The peer's answer to it: apply its SDP.
    Answered { seq: u64, media: Media, sdp: Zeroizing<String> },
    /// This device's offer didn't happen: roll back its local description.
    Failed { seq: u64, failure: UpdateFailure },
    /// A peer's offer, checked: answer it ([`CallEngine::update_answer`])
    /// by `answer_by`, this device's wall clock, for the screen (a video
    /// prompt that times out answers audio; the engine's own deadline runs
    /// on both clocks).
    PeerOffer { seq: u64, media: Media, sdp: Zeroizing<String>, answer_by: DateTime<Utc> },
    /// The vault accepted this device's answer: apply it now.
    AnswerAccepted { seq: u64 },
    /// The vault refused it, or didn't respond by the offer's `exp`, or
    /// it was never sent: roll it back.
    AnswerRolledBack { seq: u64 },
    /// The peer's offer passed its `exp` with no answer made: drop it.
    PeerOfferExpired { seq: u64 },
    /// The peer and this device may disagree (an answer to an offer
    /// already rolled back, or a late `{}` to an answer rolled back): send
    /// a fresh offer that restores the current state.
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
}

impl OwnOffer {
    /// Accepted by its vault and within its `exp` (the grace not counted).
    fn open(&self, now: Now) -> bool {
        self.deadline.is_some_and(|(from, wait)| now.since(from) < wait - UPDATE_GRACE)
    }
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

/// The update state of an active call.
#[derive(Default)]
pub(super) struct Updates {
    /// The highest `seq` seen, either side.
    highest: u64,
    /// The highest `seq` of the peer's offers seen.
    peer_highest: u64,
    own: Option<OwnOffer>,
    /// The `seq` of this device's last offer its vault accepted, until it
    /// is answered: a very late answer to it asks for a restore.
    own_last: u64,
    peer: Option<PeerOffer>,
    /// An answer this device rolled back without a response: a late `{}`
    /// for it asks for a restoring offer. Its request id.
    rolled_back_answer: Option<String>,
    /// When the vault last answered an offer `busy`: none is sent for
    /// [`BUSY_WAIT`] after.
    busy_at: Option<Now>,
}

fn ev(call_id: &str, event: UpdateEvent) -> Action {
    Action::UpdateEvent { call_id: call_id.to_owned(), event }
}

impl CallEngine {
    /// Offer an update of the call active here: `media` the call has if it
    /// is accepted, `sdp` this device's new offer. The body to send as a
    /// request (from memory: it carries the SDP); report its id with
    /// [`CallEngine::update_sent`].
    pub fn update(&mut self, device: &SigningKey, call_id: &str, media: Media, sdp: &str, now: Now) -> Result<Vec<Action>, CallError> {
        let Some(a) = self.active.as_mut().filter(|a| a.call_id == call_id) else { return Err(CallError::Invalid) };
        let u = &mut a.updates;
        if !valid_sdp(sdp) {
            return Err(CallError::Invalid);
        }
        if u.own.is_some() || u.peer.is_some() || u.busy_at.is_some_and(|at| now.since(at) < BUSY_WAIT) {
            return Err(CallError::Busy);
        }
        let seq = u.highest + 1;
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
        u.own = Some(OwnOffer { seq, media, made: now, sent: None, deadline: None });
        Ok(vec![Action::Update { call_id: call_id.to_owned(), body }])
    }

    /// The driver sent an update (offer or answer) for `call_id` under
    /// request id `id`, at `now`.
    pub fn update_sent(&mut self, call_id: &str, id: &str, now: Now) {
        let Some(a) = self.active.as_mut().filter(|a| a.call_id == call_id) else { return };
        let u = &mut a.updates;
        if let Some(o) = u.own.as_mut().filter(|o| o.sent.is_none()) {
            o.sent = Some((id.to_owned(), now));
        } else if let Some((_, rid @ None)) = u.peer.as_mut().and_then(|p| p.answer.as_mut()) {
            *rid = Some(id.to_owned());
        }
    }

    /// Answer the peer's open offer `seq` with this device's `sdp`, with
    /// `media` the media it accepts (never video to an audio offer). The
    /// body to send as a request; report its id with
    /// [`CallEngine::update_sent`]. Apply it only at
    /// [`UpdateEvent::AnswerAccepted`].
    pub fn update_answer(&mut self, device: &SigningKey, call_id: &str, seq: u64, media: Media, sdp: &str, now: Now) -> Result<Vec<Action>, CallError> {
        let Some(a) = self.active.as_mut().filter(|a| a.call_id == call_id) else { return Err(CallError::Invalid) };
        let Some(p) = a.updates.peer.as_mut().filter(|p| p.seq == seq && p.answer.is_none() && !p.expired(now)) else { return Err(CallError::Invalid) };
        if !valid_sdp(sdp) || (p.media == Media::Audio && media == Media::Video) {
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
        let call_id = a.call_id.clone();
        let u = &mut a.updates;
        if let Some(o) = u.own.as_ref().filter(|o| o.sent.as_ref().is_some_and(|(id, _)| *id == r.re)) {
            let seq = o.seq;
            let b = strict_json::parse_object(m.body.as_bytes()).ok();
            return Some(match &r.status {
                Status::Ok => {
                    let times = b.as_ref().and_then(|b| Some((parse_ts(&b.string("exp").ok()?)?, parse_ts(&b.string("now").ok()?)?)));
                    match times {
                        Some((exp, vnow)) if exp > vnow => {
                            u.highest = u.highest.max(seq);
                            u.own_last = seq;
                            // At most 90 s, whatever the vault says, from
                            // its receipt here.
                            u.own.as_mut().expect("matched").deadline = Some((now, (exp - vnow).min(MAX_UPDATE_EXP) + UPDATE_GRACE));
                            vec![ev(&call_id, UpdateEvent::OfferAccepted { seq })]
                        }
                        // A response that can't be timed: given up, as if
                        // unanswered (the vault counts its seq).
                        _ => {
                            u.highest = u.highest.max(seq);
                            u.own = None;
                            vec![ev(&call_id, UpdateEvent::Failed { seq, failure: UpdateFailure::Unanswered })]
                        }
                    }
                }
                Status::Error { code, .. } => {
                    u.own = None;
                    let failure = if code == "busy" {
                        u.busy_at = Some(now);
                        UpdateFailure::Busy
                    } else {
                        if let Some(h) = b.as_ref().and_then(|b| b.uint("highest", 0, wire::MAX_UPDATE_SEQ).ok()) {
                            u.highest = u.highest.max(h);
                        }
                        UpdateFailure::Refused(update_code(code))
                    };
                    vec![ev(&call_id, UpdateEvent::Failed { seq, failure })]
                }
            });
        }
        if let Some(p) = u.peer.as_ref().filter(|p| p.answer.as_ref().is_some_and(|(_, id)| id.as_deref() == Some(r.re.as_str()))) {
            let seq = p.seq;
            u.peer = None;
            return Some(match r.status {
                Status::Ok => vec![ev(&call_id, UpdateEvent::AnswerAccepted { seq })],
                Status::Error { .. } => vec![ev(&call_id, UpdateEvent::AnswerRolledBack { seq })],
            });
        }
        if u.rolled_back_answer.as_deref() == Some(r.re.as_str()) {
            u.rolled_back_answer = None;
            return Some(match r.status {
                Status::Ok => vec![ev(&call_id, UpdateEvent::Restore)],
                Status::Error { .. } => Vec::new(),
            });
        }
        None
    }

    /// A `call.update` event for the active call.
    pub(super) fn update_event(&mut self, m: &Inner, now: Now) -> Vec<Action> {
        let Some(a) = self.active.as_mut() else { return Vec::new() };
        let call_id = a.call_id.clone();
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
            let device_ik = b.base64("device_ik", Some(IK_SIZE)).ok()?;
            let device_sig = b.base64("device_sig", Some(wire::SIG_SIZE)).ok()?;
            let vault_sig = b.base64("vault_sig", Some(wire::SIG_SIZE)).ok()?;
            wire::verify_update(a.side, &a.peer_device_ik, &device_ik, role, &call_id, seq, media, &a.parties, &device_sig, &vault_sig).ok()?;
            // An offer's window, by the vault's clock, from its receipt.
            let left = match role {
                UpdateRole::Offer => {
                    let (exp, vnow) = (parse_ts(&b.string("exp").ok()?)?, parse_ts(&b.string("now").ok()?)?);
                    let left = exp - vnow;
                    if left <= UPDATE_GRACE || left > MAX_UPDATE_EXP {
                        return None;
                    }
                    Some(left)
                }
                UpdateRole::Answer => None,
            };
            Some((seq, role, media, sdp, left))
        })();
        let Some((seq, role, media, sdp, left)) = checked else { return Vec::new() };
        let side = a.side;
        let u = &mut a.updates;
        match (role, left) {
            (UpdateRole::Answer, _) => {
                if let Some(o) = u.own.as_ref().filter(|o| o.seq == seq && o.sent.is_some()) {
                    let own_media = o.media;
                    // Answered: the vault accepted it, whether or not its
                    // response came first.
                    u.highest = u.highest.max(seq);
                    u.own = None;
                    u.own_last = 0;
                    if own_media == Media::Audio && media == Media::Video {
                        // Not used; the offerer restores its state.
                        return vec![ev(&call_id, UpdateEvent::Failed { seq, failure: UpdateFailure::Unusable }), ev(&call_id, UpdateEvent::Restore)];
                    }
                    return vec![ev(&call_id, UpdateEvent::Answered { seq, media, sdp })];
                }
                // An answer to the last offer, already rolled back, with no
                // newer one since: restore.
                if u.own.is_none() && seq == u.own_last && seq >= u.highest {
                    u.own_last = 0;
                    return vec![ev(&call_id, UpdateEvent::Restore)];
                }
                Vec::new()
            }
            (UpdateRole::Offer, Some(left)) => {
                if seq <= u.peer_highest || u.peer.is_some() {
                    return Vec::new();
                }
                let mut out = Vec::new();
                if let Some(o) = u.own.as_ref() {
                    // Open: accepted by its vault and within its exp. A
                    // vault forwards no peer offer while its own device's
                    // is open, so the caller drops one only then (a glare
                    // it wins; its vault drops it too, and counts its seq).
                    if side == Side::Caller && o.open(now) {
                        u.peer_highest = seq;
                        u.highest = u.highest.max(seq);
                        return Vec::new();
                    }
                    // The callee loses the glare; or the caller's own offer
                    // is past its exp, or not accepted (the peer's reached
                    // the vault first: its own will be answered `busy`).
                    // It rolls its own back first (an accepted one's seq
                    // counted at its acceptance).
                    out.push(ev(&call_id, UpdateEvent::Failed { seq: o.seq, failure: UpdateFailure::LostGlare }));
                    u.own = None;
                }
                u.peer_highest = seq;
                u.highest = u.highest.max(seq);
                u.busy_at = None;
                u.peer = Some(PeerOffer { seq, media, from: now, left, answer: None });
                out.push(ev(&call_id, UpdateEvent::PeerOffer { seq, media, sdp, answer_by: now.wall + left - UPDATE_GRACE }));
                out
            }
            (UpdateRole::Offer, None) => Vec::new(),
        }
    }

    /// The update timers of the active call.
    pub(super) fn update_tick(&mut self, now: Now) -> Vec<Action> {
        let Some(a) = self.active.as_mut() else { return Vec::new() };
        let call_id = a.call_id.clone();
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
                // The vault may have counted it: the next seq is above it
                // (still within its 16).
                if o.sent.is_some() {
                    u.highest = u.highest.max(o.seq);
                }
                out.push(ev(&call_id, UpdateEvent::Failed { seq: o.seq, failure }));
                u.own = None;
            }
        }
        if let Some(p) = u.peer.as_mut().filter(|p| p.expired(now)) {
            let seq = p.seq;
            match p.answer.take() {
                // Answered, with no response by exp: rolled back, and sent
                // once more under the same id; a late `{}` asks to restore.
                Some((body, Some(id))) => {
                    out.push(ev(&call_id, UpdateEvent::AnswerRolledBack { seq }));
                    out.push(Action::RetransmitUpdate { id: id.clone(), body });
                    u.rolled_back_answer = Some(id);
                    u.peer = None;
                }
                // Answered but never sent: rolled back.
                Some((_, None)) => {
                    out.push(ev(&call_id, UpdateEvent::AnswerRolledBack { seq }));
                    u.peer = None;
                }
                // Unanswered by exp: gone.
                None => {
                    out.push(ev(&call_id, UpdateEvent::PeerOfferExpired { seq }));
                    u.peer = None;
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests;
