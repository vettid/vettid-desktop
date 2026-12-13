//! A desktop's step-up requests (VAULT-MESSAGING §6.8 "Approvals"):
//! `connection.remove` and (0.96.0) `block.add{connection_id}`, which the
//! vault holds until an app of the member approves or denies them.
//!
//! The vault tells the desktop `approval.waiting{approval_id, request_id,
//! exp}` and answers the request itself later: its own result once an app
//! approves it and it has run, `denied`, `approval_timeout` at `exp`, or
//! `owner_check_required` when a hold begins. That answer is matched here
//! from the collect, by the request's id: nothing waits for it under the
//! link's lock.
//!
//! The desktop shows only what the vault decides. A held request is
//! "waiting" until the vault's answer comes; it is shown done only on the
//! vault's `ok`, and not done only on an answer that says so, or on a
//! rule the vault holds itself to: an access session that the vault
//! confirms ended answers its held requests `denied`, and a hold answers
//! them `owner_check_required` (§3.6.3). One that gets no answer by its
//! `exp` (plus the clock skew) is "unknown": a read tells.

use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;
use vettid_device::access::{AccessError, AccessEvent, OWNER_CHECK_REQUIRED};
use vettid_device::pairing::Clock;
use vettid_device::session::APPROVAL_WAITING;
use vettid_device::transport::Transport;
use vettid_vms::envelope::{parse_ts, Inner, Status, MAX_CLOCK_SKEW_FUTURE};
use vettid_vms::strict_json;

use super::ops::{OpError, OP_FAILED_NOTICE, OP_NOT_FOUND_NOTICE, OP_UNCONFIRMED_EXPIRED_NOTICE};
use super::{Link, VAULT_HELD_NOTICE};

/// The types this desktop sends that the vault holds for an app (§6.8).
/// (A `block.add` naming a pending request, and either naming an outgoing
/// request, are refused at once, never held: that answer comes as usual.)
pub const STEP_UP_KINDS: &[&str] = &["connection.remove", "block.add"];

/// The most held requests the vault keeps per device (§6.8: `limit`
/// beyond it); this desktop follows no more than that.
pub const MAX_HELD: usize = 8;

/// The longest a request is held (§6.8: 5 minutes). An `exp` further
/// ahead than this plus the clock skew is taken as this.
pub const HELD_MAX: TimeDelta = TimeDelta::minutes(5);

/// How long a settled outcome is kept for the views after it settled
/// (chosen; not in the spec).
pub const SETTLED_KEEP: TimeDelta = TimeDelta::minutes(10);

/// The longest id taken from an `approval.waiting`.
pub const MAX_ID_LEN: usize = 128;

/// NEW TEXT (owner approval needed): a held request, waiting for the phone.
pub const STEP_UP_WAITING_NOTICE: &str = "Approve this on your phone.";
/// NEW TEXT (owner approval needed): the phone denied it (`denied`).
pub const STEP_UP_DENIED_NOTICE: &str = "This was declined on your phone, so it wasn't done.";
/// NEW TEXT (owner approval needed): no app decided it in time
/// (`approval_timeout`).
pub const STEP_UP_TIMEOUT_NOTICE: &str = "This wasn't approved on your phone in time, so it wasn't done.";
/// NEW TEXT (owner approval needed): the access session ended while it
/// was held, so the vault answered it `denied` (or, at the time it was
/// approved, `session_required`).
pub const STEP_UP_ENDED_NOTICE: &str = "This desktop's access ended before this was approved, so it wasn't done.";

/// Is `kind` one the vault holds for an app when this desktop sends it?
pub fn is_step_up(kind: &str) -> bool {
    STEP_UP_KINDS.contains(&kind)
}

/// An `approval.waiting` (§6.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    pub approval_id: String,
    pub request_id: String,
    /// By the vault's clock.
    pub exp: DateTime<Utc>,
}

/// Read `m` if it is an `approval.waiting`: `None` if it isn't one (a
/// response, or another type); `Some(Err)` if its body doesn't check out.
pub fn parse_waiting(m: &Inner) -> Option<Result<Waiting, ()>> {
    if m.response.is_some() || m.kind != APPROVAL_WAITING {
        return None;
    }
    Some((|| {
        let o = strict_json::parse_object(m.body.as_bytes()).map_err(|_| ())?;
        let id = |k: &str| o.string(k).ok().filter(|s| !s.is_empty() && s.len() <= MAX_ID_LEN).ok_or(());
        let exp = o.string("exp").ok().and_then(|t| parse_ts(&t)).ok_or(())?;
        Ok(Waiting { approval_id: id("approval_id")?, request_id: id("request_id")?, exp })
    })())
}

/// What became of a held request, as far as the vault has said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Held; no answer yet.
    Waiting,
    /// Approved and run: the vault answered `ok`.
    Done,
    /// `denied` by an app.
    Denied,
    /// `approval_timeout`: no app decided it in time.
    Timeout,
    /// The access session ended while it was held (`denied` by that rule,
    /// or `session_required` when it was approved).
    Ended,
    /// A hold began (`owner_check_required`, §3.6.3): not done.
    Held,
    /// Approved, and the vault's handler refused it (`not_found`, `exists`,
    /// `limit`, `bad_request`, ...): not done.
    Failed(String),
    /// No answer by its `exp` plus the clock skew: done or not, only a
    /// read tells.
    Unknown,
}

impl Outcome {
    /// What the person is told.
    pub fn notice(&self) -> &'static str {
        match self {
            Outcome::Waiting => STEP_UP_WAITING_NOTICE,
            Outcome::Done => "",
            Outcome::Denied => STEP_UP_DENIED_NOTICE,
            Outcome::Timeout => STEP_UP_TIMEOUT_NOTICE,
            Outcome::Ended => STEP_UP_ENDED_NOTICE,
            Outcome::Held => VAULT_HELD_NOTICE,
            Outcome::Failed(c) if c == "not_found" => OP_NOT_FOUND_NOTICE,
            Outcome::Failed(_) => OP_FAILED_NOTICE,
            Outcome::Unknown => OP_UNCONFIRMED_EXPIRED_NOTICE,
        }
    }

    /// A stable code for the frontend (it never matches on the text).
    pub fn code(&self) -> &'static str {
        match self {
            Outcome::Waiting => "waiting",
            Outcome::Done => "done",
            Outcome::Denied => "denied",
            Outcome::Timeout => "approval_timeout",
            Outcome::Ended => "ended",
            Outcome::Held => "held",
            Outcome::Failed(c) if c == "not_found" => "not_found",
            Outcome::Failed(_) => "vault_error",
            Outcome::Unknown => "unknown",
        }
    }

    /// The vault's answer to a held request, read as an outcome.
    fn of(status: &Status) -> Outcome {
        match status {
            Status::Ok => Outcome::Done,
            Status::Error { code, .. } => match code.as_str() {
                "denied" => Outcome::Denied,
                "approval_timeout" => Outcome::Timeout,
                "session_required" => Outcome::Ended,
                c if c == OWNER_CHECK_REQUIRED => Outcome::Held,
                c => Outcome::Failed(c.to_string()),
            },
        }
    }
}

/// A held request of this desktop's, for the views. Carries ids only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepUp {
    /// The request's inner id: what the command that sent it answered.
    pub request_id: String,
    pub kind: String,
    pub connection_id: Option<String>,
    /// Until when an answer may come, by this computer's clock: the
    /// approval's `exp` (at most [`HELD_MAX`] from when it was learned)
    /// plus the clock skew.
    pub until: DateTime<Utc>,
    pub outcome: Outcome,
    /// When it settled (not [`Outcome::Waiting`]).
    pub settled_at: Option<DateTime<Utc>>,
    /// The `ts` of the vault's `approval.waiting` (the vault's clock): an
    /// end or a hold older than it says nothing of this request.
    pub held_at: Option<DateTime<Utc>>,
    /// [`StepUp::until`] in monotonic time: a clock set back doesn't
    /// stretch the wait.
    pub deadline: Option<tokio::time::Instant>,
}

impl Serialize for StepUp {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("StepUp", 6)?;
        st.serialize_field("request_id", &self.request_id)?;
        st.serialize_field("kind", &self.kind)?;
        st.serialize_field("connection_id", &self.connection_id)?;
        st.serialize_field("until", &self.until)?;
        st.serialize_field("state", self.outcome.code())?;
        st.serialize_field("notice", self.outcome.notice())?;
        st.end()
    }
}

impl<T: Transport, C: Clock> Link<T, C> {
    /// The held requests this desktop follows, waiting or settled
    /// (settled ones for [`SETTLED_KEEP`]).
    pub fn step_ups(&self) -> Vec<StepUp> {
        self.step_ups.clone()
    }

    /// Forget a settled outcome the views have shown. A waiting one stays.
    pub fn dismiss_step_up(&mut self, request_id: &str) {
        let before = self.step_ups.len();
        self.step_ups.retain(|s| s.request_id != request_id || s.outcome == Outcome::Waiting);
        if self.step_ups.len() != before {
            self.step_ups_changed = true;
        }
    }

    /// Follow the request `request_id` of `kind` as held, on the vault's
    /// `approval.waiting` `w` for it, sent at `ts`: its answer is accepted
    /// until `w`'s `exp` plus the clock skew. Returns the error the
    /// operation answers ([`OpError::Waiting`]). A request already followed
    /// keeps what it has (its answer may have come first).
    pub(super) fn follow_held(&mut self, kind: &str, connection_id: Option<String>, w: &Waiting, ts: DateTime<Utc>) -> OpError {
        if self.step_ups.iter().any(|s| s.request_id == w.request_id) {
            return OpError::Waiting;
        }
        let now = Utc::now();
        let until = w.exp.min(now + HELD_MAX + MAX_CLOCK_SKEW_FUTURE) + MAX_CLOCK_SKEW_FUTURE;
        match self.session.extend_armed(&mut self.store, &w.request_id, until) {
            Ok(true) => {}
            // Not armed: answered already (the answer is in this batch and
            // settles it next), or past its time.
            Ok(false) => log::info!("link: a held request is no longer armed"),
            // Still armed as first sent (its exp plus the skew): an answer
            // after that is missed, and the request turns unknown.
            Err(e) => log::warn!("link: a held request's wait couldn't be stored: {}", e),
        }
        self.make_room(now);
        log::info!("link: {} is held for the phone", kind);
        let deadline = (until - now).to_std().ok().map(|d| tokio::time::Instant::now() + d);
        self.step_ups.push(StepUp {
            request_id: w.request_id.clone(),
            kind: kind.to_string(),
            connection_id,
            until,
            outcome: Outcome::Waiting,
            settled_at: None,
            held_at: Some(ts),
            deadline: Some(deadline.unwrap_or_else(tokio::time::Instant::now)),
        });
        self.step_ups_changed = true;
        OpError::Waiting
    }

    /// Keep at most [`MAX_HELD`] followed: the oldest settled goes first.
    /// With all waiting (the vault holds no more than that, so one of them
    /// is stale), the oldest is said unknown, not dropped, and kept until
    /// it goes as settled ones do.
    fn make_room(&mut self, now: DateTime<Utc>) {
        while self.step_ups.len() >= MAX_HELD {
            if let Some(i) = self.step_ups.iter().position(|s| s.outcome != Outcome::Waiting) {
                self.step_ups.remove(i);
                continue;
            }
            if let Some(s) = self.step_ups.first_mut() {
                s.outcome = Outcome::Unknown;
                s.settled_at = Some(now);
            }
            self.step_ups.remove(0);
            break;
        }
    }

    /// Take `m` if it concerns a held request: an `approval.waiting` for
    /// the kept change (a step-up whose wait was cut off before it came),
    /// or the answer to a held request. `true` if it was taken (it isn't
    /// for the views).
    pub(super) fn note_step_up(&mut self, m: &Inner) -> bool {
        if let Some(w) = parse_waiting(m) {
            match w {
                Ok(w) => {
                    let kept = self.unconfirmed.as_ref().filter(|p| p.id == w.request_id && is_step_up(&p.kind)).cloned();
                    if let Some(p) = kept {
                        self.unconfirmed = None;
                        self.follow_held(&p.kind, p.connection_id.clone(), &w, m.ts);
                    } else if !self.step_ups.iter().any(|s| s.request_id == w.request_id) {
                        log::info!("link: an approval.waiting for a request this desktop doesn't follow");
                    }
                }
                Err(()) => log::warn!("link: an approval.waiting that doesn't check out ({} bytes)", m.body.len()),
            }
            return true;
        }
        let Some(r) = m.response.as_ref() else { return false };
        if let Some(s) = self.step_ups.iter_mut().find(|s| s.request_id == r.re) {
            if s.outcome == Outcome::Waiting {
                s.outcome = Outcome::of(&r.status);
                s.settled_at = Some(Utc::now());
                log::info!("link: a held {} settled: {}", s.kind, s.outcome.code());
                self.step_ups_changed = true;
            }
            return true;
        }
        // The kept change's answer, when its approval.waiting was missed.
        let kept = self.unconfirmed.as_ref().filter(|p| p.id == r.re && is_step_up(&p.kind)).cloned();
        if let Some(p) = kept {
            self.unconfirmed = None;
            let now = Utc::now();
            let outcome = Outcome::of(&r.status);
            log::info!("link: a kept {} settled: {}", p.kind, outcome.code());
            self.make_room(now);
            self.step_ups.push(StepUp { request_id: p.id, kind: p.kind, connection_id: p.connection_id, until: now, outcome, settled_at: Some(now), held_at: None, deadline: None });
            self.step_ups_changed = true;
            return true;
        }
        false
    }

    /// Settle waiting requests as `outcome`: what the vault has answered
    /// them by its own rule (an end it confirmed, a hold). With `at` (the
    /// `ts` of the vault message that says so), only those held at or
    /// before it: messages arrive in no order (§8.4), and an older end or
    /// hold says nothing of a request held since.
    pub(super) fn settle_waiting(&mut self, outcome: Outcome, at: Option<DateTime<Utc>>) {
        let now = Utc::now();
        let applies = |s: &StepUp| match (at, s.held_at) {
            (Some(t), Some(h)) => t >= h,
            _ => true,
        };
        for s in self.step_ups.iter_mut().filter(|s| s.outcome == Outcome::Waiting && applies(s)) {
            log::info!("link: a held {} settled: {}", s.kind, outcome.code());
            s.outcome = outcome.clone();
            s.settled_at = Some(now);
            self.step_ups_changed = true;
        }
    }

    /// What a vault message's session event says of held requests: an
    /// app ended the session (`denied`, §6.8), or a hold began
    /// (`owner_check_required`, §3.6.3); for those held before it.
    pub(super) fn settle_on_event(&mut self, e: &Result<Option<AccessEvent>, AccessError>, m: &Inner) {
        match e {
            Ok(Some(AccessEvent::Ended)) => self.settle_waiting(Outcome::Ended, Some(m.ts)),
            Ok(Some(AccessEvent::Held)) => self.settle_waiting(Outcome::Held, Some(m.ts)),
            _ => {}
        }
    }

    /// On every link tick: a request still waiting past its time (by the
    /// wall clock or the monotonic one) is unknown; a refused or removed
    /// device's were ended with it (§7.4); settled ones go after
    /// [`SETTLED_KEEP`].
    pub(super) fn tend_step_ups(&mut self, now: DateTime<Utc>) {
        if self.step_ups.is_empty() {
            return;
        }
        if self.refused() {
            self.settle_waiting(Outcome::Ended, None);
        }
        let mono = tokio::time::Instant::now();
        for s in self.step_ups.iter_mut().filter(|s| s.outcome == Outcome::Waiting && (now >= s.until || s.deadline.is_some_and(|d| mono >= d))) {
            log::info!("link: a held {} got no answer in time", s.kind);
            s.outcome = Outcome::Unknown;
            s.settled_at = Some(now);
            self.step_ups_changed = true;
        }
        let before = self.step_ups.len();
        self.step_ups.retain(|s| s.settled_at.is_none_or(|t| now - t < SETTLED_KEEP));
        if self.step_ups.len() != before {
            self.step_ups_changed = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vettid_vms::envelope::{format_ts, Response};
    use zeroize::Zeroizing;

    fn inner(kind: &str, response: Option<Response>, body: &str) -> Inner {
        Inner { id: "m1".into(), kind: kind.into(), ts: Utc::now(), seq: None, response, exp: None, body: Zeroizing::new(body.into()) }
    }

    #[test]
    fn an_approval_waiting_reads() {
        let exp = Utc::now() + TimeDelta::minutes(5);
        let body = format!("{{\"approval_id\":\"a1\",\"request_id\":\"r1\",\"exp\":\"{}\"}}", format_ts(exp));
        let w = parse_waiting(&inner(APPROVAL_WAITING, None, &body)).expect("ours").expect("reads");
        assert_eq!((w.approval_id.as_str(), w.request_id.as_str()), ("a1", "r1"));
        assert_eq!(w.exp.timestamp_millis(), exp.timestamp_millis());
    }

    #[test]
    fn an_approval_waiting_that_doesnt_check_out_is_ours_and_unreadable() {
        for body in ["{}", "{\"approval_id\":\"a1\",\"request_id\":\"\",\"exp\":\"2026-12-03T10:00:00Z\"}", "{\"approval_id\":\"a1\",\"request_id\":\"r1\",\"exp\":\"soon\"}", "{\"approval_id\":1,\"request_id\":\"r1\",\"exp\":\"2026-12-03T10:00:00Z\"}"] {
            assert_eq!(parse_waiting(&inner(APPROVAL_WAITING, None, body)), Some(Err(())), "{}", body);
        }
    }

    #[test]
    fn other_messages_arent_an_approval_waiting() {
        assert_eq!(parse_waiting(&inner("sync.event", None, "{}")), None);
        let r = Some(Response { re: "x".into(), status: Status::Ok });
        assert_eq!(parse_waiting(&inner(APPROVAL_WAITING, r, "{}")), None, "a response is never one");
    }

    #[test]
    fn the_vaults_answers_read_as_outcomes() {
        let e = |c: &str| Status::Error { code: c.into(), message: None };
        assert_eq!(Outcome::of(&Status::Ok), Outcome::Done);
        assert_eq!(Outcome::of(&e("denied")), Outcome::Denied);
        assert_eq!(Outcome::of(&e("approval_timeout")), Outcome::Timeout);
        assert_eq!(Outcome::of(&e("session_required")), Outcome::Ended);
        assert_eq!(Outcome::of(&e(OWNER_CHECK_REQUIRED)), Outcome::Held);
        assert_eq!(Outcome::of(&e("not_found")), Outcome::Failed("not_found".into()));
        assert_eq!(Outcome::of(&e("not_found")).code(), "not_found");
        assert_eq!(Outcome::of(&e("exists")).code(), "vault_error");
    }

    #[test]
    fn only_the_two_step_up_types_are_followed() {
        assert!(is_step_up("block.add") && is_step_up("connection.remove"));
        assert!(!is_step_up("block.remove") && !is_step_up("message.send"));
    }
}
