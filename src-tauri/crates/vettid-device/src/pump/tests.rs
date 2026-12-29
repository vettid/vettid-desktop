//! The pump against a fake relay with leases (RELAY-PROTOCOL §6.3: 60 s, a
//! deposit wakes a parked long-poll, at most four parked per mailbox), on
//! tokio's paused clock unless a test says otherwise.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{TimeDelta, Utc};
use tokio::sync::Notify;
use tokio::time::Instant;
use vettid_relay::client::{DepositError, Message, PairCodeSalt, RedeemedClaim, Registration, RelayError};
use vettid_relay::token::Token;
use zeroize::Zeroizing;

use super::*;

const BASE: &str = "https://relay.vettid.org";
const LEASE: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Box_ {
    /// Each message, and the end of its lease.
    msgs: Vec<(Message, Option<Instant>)>,
    next: u64,
    acks: Vec<String>,
    /// Collects seen, collects in flight now, the most in flight at once.
    collects: u64,
    now_in: u64,
    most_in: u64,
    /// When each collect started, and its wait.
    starts: Vec<(Instant, u64)>,
    /// Answers for the next collects (`None`: a normal one).
    faults: VecDeque<Option<RelayError>>,
    /// The next collect never answers (a connection gone during a sleep).
    hang_next: bool,
    /// The next collect panics.
    panic_next: bool,
    /// The next this many collects answer at once with nothing (a relay
    /// that drains).
    instant_empty: u64,
    /// Between leasing and answering, this long (the answer on its way).
    lease_delay: Duration,
    /// Collects refused as the relay does past four parked per mailbox.
    refused: u64,
    /// A deposit goes to the oldest parked collect only.
    oldest_wins: bool,
    parked: Vec<u64>,
    /// How long an ack takes.
    ack_takes: Duration,
    /// `drop_connections` calls.
    drops: u64,
    /// The connections epoch: up by one at each drop, and at a deposit
    /// or an ack with `renew_on_call` (a second attempt that opened new
    /// connections).
    epoch: u64,
    renew_on_call: bool,
}

#[derive(Clone, Default)]
struct LeaseRelay {
    b: Arc<Mutex<Box_>>,
    woke: Arc<Notify>,
}

impl LeaseRelay {
    fn deposit_now(&self, text: &str) -> String {
        let mut b = self.b.lock().unwrap();
        b.next += 1;
        let id = format!("01J{:023}", b.next);
        b.msgs.push((Message { msg_id: id.clone(), deposited_at: "t".into(), sender: "s".into(), jti: None, payload: text.as_bytes().to_vec() }, None));
        drop(b);
        self.woke.notify_waiters();
        id
    }
    fn held(&self) -> usize {
        self.b.lock().unwrap().msgs.len()
    }
    fn collects(&self) -> u64 {
        self.b.lock().unwrap().collects
    }
    fn lease(&self, max: u32) -> Vec<Message> {
        let mut b = self.b.lock().unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        for (m, until) in b.msgs.iter_mut() {
            if out.len() as u32 >= max {
                break;
            }
            if until.is_none_or(|u| u <= now) {
                *until = Some(now + LEASE);
                out.push(m.clone());
            }
        }
        out
    }
}

struct InFlight(Arc<Mutex<Box_>>, u64);
impl Drop for InFlight {
    fn drop(&mut self) {
        let mut b = self.0.lock().unwrap();
        b.now_in -= 1;
        b.parked.retain(|id| *id != self.1);
    }
}

fn retry_429(s: u64) -> RelayError {
    RelayError::Relay { status: 429, code: "rate_limited".into(), retry_after: Some(s), quota: None }
}

impl Transport for LeaseRelay {
    async fn register(&self, _: &str) -> Result<Registration, RelayError> {
        unimplemented!()
    }
    async fn deposit(&self, _: &str, _: &str, _: &Token, _: &[u8]) -> Result<String, DepositError> {
        let mut b = self.b.lock().unwrap();
        if b.renew_on_call {
            b.epoch += 1;
        }
        Ok("01JDEPOSITED0000000000000A".into())
    }
    async fn collect(&self, _: &str, wait: u64, max: u32) -> Result<Vec<Message>, RelayError> {
        let (fault, hang, me, panic, instant, delay) = {
            let mut b = self.b.lock().unwrap();
            b.collects += 1;
            // A short collect is the only kind a second attempt goes for.
            if b.renew_on_call && wait == 0 {
                b.epoch += 1;
            }
            if b.now_in >= 4 {
                b.refused += 1;
                return Err(RelayError::Relay { status: 429, code: "rate_limited".into(), retry_after: Some(1), quota: None });
            }
            b.now_in += 1;
            b.most_in = b.most_in.max(b.now_in);
            b.starts.push((Instant::now(), wait));
            let hang = std::mem::take(&mut b.hang_next);
            let panic = std::mem::take(&mut b.panic_next);
            let instant = b.instant_empty > 0;
            if instant {
                b.instant_empty -= 1;
            }
            let me = b.collects;
            b.parked.push(me);
            (b.faults.pop_front().flatten(), hang, me, panic, instant, b.lease_delay)
        };
        let _g = InFlight(self.b.clone(), me);
        if panic {
            panic!("collect panics");
        }
        if hang {
            std::future::pending::<()>().await;
        }
        if let Some(e) = fault {
            return Err(e);
        }
        if instant {
            return Ok(Vec::new());
        }
        let deadline = Instant::now() + Duration::from_secs(wait);
        loop {
            let n = self.woke.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            let first = {
                let b = self.b.lock().unwrap();
                !b.oldest_wins || b.parked.first() == Some(&me)
            };
            let got = if first { self.lease(max) } else { Vec::new() };
            if !got.is_empty() {
                // Leased: an answer on its way (a dropped request holds
                // the lease all the same).
                tokio::time::sleep(delay).await;
                return Ok(got);
            }
            if Instant::now() >= deadline {
                return Ok(Vec::new());
            }
            let step = (Instant::now() + Duration::from_secs(1)).min(deadline);
            let _ = tokio::time::timeout_at(step, n).await;
        }
    }
    async fn collect_since(&self, b: &str, w: u64, m: u32) -> Result<(Vec<Message>, Option<crate::order::Stamp>), RelayError> {
        crate::transport::collect_at_call(self.collect(b, w, m)).await
    }
    async fn ack(&self, _: &str, msg_id: &str) -> Result<(), RelayError> {
        let takes = self.b.lock().unwrap().ack_takes;
        tokio::time::sleep(takes).await;
        let mut b = self.b.lock().unwrap();
        if b.renew_on_call {
            b.epoch += 1;
        }
        b.acks.push(msg_id.to_string());
        b.msgs.retain(|(m, _)| m.msg_id != msg_id);
        Ok(())
    }
    async fn get_claim(&self, _: &str, _: &str) -> Result<Vec<u8>, RelayError> {
        unimplemented!()
    }
    async fn pair_code_salts(&self, _: &str) -> Result<Vec<PairCodeSalt>, RelayError> {
        unimplemented!()
    }
    async fn pair_code_redeem(&self, _: &str, _: &[(String, Zeroizing<[u8; 32]>)]) -> Result<RedeemedClaim, RelayError> {
        unimplemented!()
    }
    fn drop_connections(&self) {
        let mut b = self.b.lock().unwrap();
        b.drops += 1;
        b.epoch += 1;
    }
    fn connections_epoch(&self) -> u64 {
        self.b.lock().unwrap().epoch
    }
}

/// A wall clock a test can step: the system's, plus an offset.
#[derive(Clone, Default)]
struct Shift(Arc<AtomicI64>);
impl Shift {
    fn wall(&self) -> Wall {
        let s = self.0.clone();
        Arc::new(move || Utc::now() + TimeDelta::seconds(s.load(Ordering::SeqCst)))
    }
    fn step(&self, secs: i64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }
}

fn pumped() -> (LeaseRelay, Pumped<LeaseRelay>, PumpHandle) {
    let r = LeaseRelay::default();
    let p = Pumped::new(r.clone());
    let h = p.handle();
    (r, p, h)
}

/// Let the tasks run (paused clock: time moves only when all are idle).
async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

/// Start the task with the parked collect, and let the first wait=0
/// call's probe end.
async fn live(p: &Pumped<LeaseRelay>, h: &PumpHandle) {
    h.set_background(true);
    let _ = p.collect_since(BASE, 0, 32).await;
    settle().await;
}

fn starts(r: &LeaseRelay) -> Vec<Instant> {
    r.b.lock().unwrap().starts.iter().map(|(t, _)| *t).collect()
}

// ---- one parked collect, waiters, evidence ----

/// A waiting request parks nothing: it is woken by what the one parked
/// collect brings, in the same instant as the deposit.
#[tokio::test(start_paused = true)]
async fn a_waiting_request_is_woken_by_the_parked_collect() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let r2 = r.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        r2.deposit_now("answer");
    });
    let before = r.collects();
    let t0 = Instant::now();
    let (got, _) = p.collect_since(BASE, 25, 32).await.unwrap();
    assert_eq!(got[0].payload, b"answer");
    assert_eq!(Instant::now() - t0, Duration::from_secs(5), "woken as the deposit landed");
    settle().await;
    assert_eq!(r.collects(), before + 1, "the parked collect issued again, nothing of the waiter's own");
    assert_eq!(r.b.lock().unwrap().now_in, 1, "one parked collect");
}

/// Requests in a row, each cut short, never park more than the one
/// collect and a probe, and nothing is refused, also when the relay hands
/// a deposit to the oldest parked collect.
#[tokio::test(start_paused = true)]
async fn requests_in_a_row_park_one_collect() {
    let (r, p, h) = pumped();
    r.b.lock().unwrap().oldest_wins = true;
    live(&p, &h).await;
    let mut answered = 0;
    for i in 0..24 {
        if i % 3 == 0 {
            let r2 = r.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                r2.deposit_now("answer");
            });
        }
        if let Ok(Ok((got, _))) = tokio::time::timeout(Duration::from_millis(300), p.collect_since(BASE, 25, 32)).await {
            answered += got.len();
        }
    }
    tokio::time::sleep(Duration::from_secs(30)).await;
    while let Ok((got, _)) = p.collect_since(BASE, 0, 32).await {
        if got.is_empty() {
            break;
        }
        answered += got.len();
    }
    let b = r.b.lock().unwrap();
    assert!(b.most_in <= 2, "{} at once", b.most_in);
    assert_eq!(b.refused, 0);
    assert_eq!(answered, 8, "every answer reached a waiter or the queue");
}

/// A waiter returns at the end of its own wait, not later: a 6 s wait
/// takes 6 s, with the parked collect started before it or with none.
#[tokio::test(start_paused = true)]
async fn a_waiter_returns_at_the_end_of_its_own_wait() {
    for bg in [true, false] {
        let (_r, p, h) = pumped();
        if bg {
            live(&p, &h).await;
        }
        let t0 = Instant::now();
        let got = p.collect_since(BASE, 6, 32).await;
        assert!(got.unwrap().0.is_empty());
        assert_eq!(Instant::now() - t0, Duration::from_secs(6), "background {bg}");
    }
}

/// The evidence for a waiter: with the parked collect started before its
/// call, a probe near the end of its wait, so its answer comes from a
/// collect that started after the call.
#[tokio::test(start_paused = true)]
async fn an_unanswered_waiter_gets_a_collect_started_after_its_call() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mark = order::next();
    let before = r.collects();
    let (got, since) = p.collect_since(BASE, 6, 32).await.unwrap();
    assert!(got.is_empty());
    assert!(since.is_some_and(|s| s.n > mark), "{since:?} after {mark}");
    assert_eq!(r.collects(), before + 1, "one probe");
    assert_eq!(r.b.lock().unwrap().starts.last().unwrap().1, 0, "a wait=0 probe");
}

/// With no live session, the waiter's own long-poll is the one parked
/// collect, and it ends in time to be the evidence: one collect.
#[tokio::test(start_paused = true)]
async fn with_no_session_a_waiters_own_long_poll_is_the_one_collect() {
    let (r, p, _h) = pumped();
    let mark = order::next();
    let (_, since) = p.collect_since(BASE, 6, 32).await.unwrap();
    assert!(since.is_some_and(|s| s.n > mark));
    assert_eq!(r.collects(), 1);
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(r.collects(), 1, "nothing in the background");
}

/// An answer taken from the queue carries the number of the collect that
/// brought it, which started before the call: it confirms nothing sent
/// after that.
#[tokio::test(start_paused = true)]
async fn queued_answers_carry_the_number_of_their_collect() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    r.deposit_now("m");
    settle().await;
    let mark = order::next();
    let (got, since) = p.collect_since(BASE, 25, 32).await.unwrap();
    assert_eq!(got.len(), 1);
    assert!(since.is_some_and(|s| s.n < mark), "{since:?} before {mark}");
}

/// After a failure, an answer from the queue (collected before it) gives
/// no evidence.
#[tokio::test(start_paused = true)]
async fn a_queued_answer_after_a_failure_gives_no_since() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    // The parked collect brings a message; the ones after it fail.
    r.b.lock().unwrap().faults.extend((0..50).map(|_| Some(RelayError::Transport)));
    r.deposit_now("m");
    settle().await;
    assert!(h.failing());
    let got = p.p.lock().take(32).unwrap();
    assert_eq!(got.0.len(), 1);
    assert_eq!(got.1, None, "a failure came after the collect that brought it");
}

/// A call with no wait always makes a collect of its own (or takes one
/// started after it): no call returns empty at once without one.
#[tokio::test(start_paused = true)]
async fn a_call_with_no_wait_always_collects() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    let before = r.collects();
    for _ in 0..5 {
        let mark = order::next();
        let (_, since) = p.collect_since(BASE, 0, 32).await.unwrap();
        assert!(since.is_some_and(|s| s.n > mark));
    }
    assert_eq!(r.collects(), before + 5);
}

// ---- pacing, errors ----

/// The first retry after a cut is at once, then a jittered backoff, and
/// a 429 waits its retry_after.
#[tokio::test(start_paused = true)]
async fn retries_are_at_once_then_backed_off_and_a_429_waits_its_retry_after() {
    let (r, p, h) = pumped();
    r.b.lock().unwrap().faults.extend([Some(RelayError::Transport), Some(RelayError::Transport), Some(retry_429(5))]);
    h.set_background(true);
    let p = Arc::new(p);
    let p2 = p.clone();
    tokio::spawn(async move {
        let _ = p2.collect_since(BASE, 25, 32).await;
    });
    tokio::time::sleep(Duration::from_secs(20)).await;
    let s = starts(&r);
    assert!(s.len() >= 4, "{s:?}");
    assert_eq!(s[1] - s[0], Duration::ZERO, "the first retry at once");
    let second = s[2] - s[1];
    assert!(second >= Duration::from_millis(500) && second <= Duration::from_secs(1), "{second:?}");
    assert!(s[3] - s[2] >= Duration::from_secs(5), "the 429's retry_after");
}

/// After a failure the retry answers at once (`wait=0`: evidence the
/// relay is back), and the collect after it parks again.
#[tokio::test(start_paused = true)]
async fn the_retry_after_a_failure_answers_at_once() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    r.b.lock().unwrap().faults.push_back(Some(RelayError::Transport));
    tokio::time::sleep(Duration::from_secs(26)).await;
    let w: Vec<u64> = r.b.lock().unwrap().starts.iter().map(|(_, w)| *w).collect();
    let n = w.len();
    assert!(n >= 4, "{w:?}");
    assert_eq!(&w[n - 3..], &[25, 0, 25], "failed, then a retry with no wait, then parked: {w:?}");
    assert!(h.since().is_some());
}

/// The parked collect and a probe that fail from one cut count as one
/// failure: the retry is still at once.
#[tokio::test(start_paused = true)]
async fn one_cut_failing_two_collects_is_one_failure() {
    let (r, p, h) = pumped();
    r.b.lock().unwrap().faults.extend([Some(RelayError::Transport), Some(RelayError::Transport)]);
    h.set_background(true);
    // The probe and the parked collect start together; both fail.
    let _ = p.collect_since(BASE, 0, 32).await;
    settle().await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    let s = starts(&r);
    assert!(s.len() >= 3, "{s:?}");
    assert_eq!(s[1], s[0], "together");
    assert_eq!(s[2] - s[1], Duration::ZERO, "the retry at once, though two failed");
}

/// A relay that answers at once with nothing (draining) is paced like a
/// failure, not asked again at once.
#[tokio::test(start_paused = true)]
async fn an_empty_answer_at_once_is_paced() {
    let (r, p, h) = pumped();
    r.b.lock().unwrap().instant_empty = 10_000;
    live(&p, &h).await;
    let before = r.collects();
    tokio::time::sleep(Duration::from_secs(30)).await;
    let n = r.collects() - before;
    assert!(n <= 8, "{n} collects in 30 s");
}

/// A 429 with retry_after 0, again and again, is paced too.
#[tokio::test(start_paused = true)]
async fn a_429_with_retry_after_zero_is_paced() {
    let (r, p, h) = pumped();
    r.b.lock().unwrap().faults.extend((0..500).map(|_| Some(retry_429(0))));
    live(&p, &h).await;
    let before = r.collects();
    tokio::time::sleep(Duration::from_secs(30)).await;
    let n = r.collects() - before;
    assert!(n <= 8, "{n} collects in 30 s");
}

/// During a hold a call with no wait gets the hold's error within 1 s, and
/// no collect goes out.
#[tokio::test(start_paused = true)]
async fn a_call_with_no_wait_during_a_hold_gets_its_error_within_a_second() {
    let (r, p, h) = pumped();
    r.b.lock().unwrap().faults.push_back(Some(retry_429(30)));
    h.set_background(true);
    let _ = p.collect_since(BASE, 0, 32).await;
    settle().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = r.collects();
    let t0 = Instant::now();
    let e = p.collect_since(BASE, 0, 32).await.unwrap_err();
    assert_eq!(e, retry_429(30));
    assert!(Instant::now() - t0 <= Duration::from_secs(1));
    assert_eq!(r.collects(), before, "nothing during the hold");
    tokio::time::sleep(Duration::from_secs(31)).await;
    assert!(r.collects() > before, "again after it");
}

/// No busy loop: a caller that calls again at once after every error,
/// against a relay that fails every collect, in real time. Each call takes
/// its pause, so the calls and collects stay few.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_relay_makes_no_busy_loop() {
    let (r, p, h) = pumped();
    r.b.lock().unwrap().faults.extend((0..100_000).map(|_| Some(RelayError::Transport)));
    h.set_background(true);
    let t0 = Instant::now();
    let mut calls = 0;
    while t0.elapsed() < Duration::from_secs(3) {
        let _ = p.collect_since(BASE, 0, 32).await;
        calls += 1;
    }
    let n = r.collects();
    assert!(calls <= 10, "{calls} calls in 3 s");
    assert!(n <= 12, "{n} collects in 3 s");
}

/// A waiter gets an error only if it came after its call.
#[tokio::test(start_paused = true)]
async fn a_waiter_never_gets_an_error_from_before_its_call() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    tokio::time::sleep(Duration::from_secs(26)).await;
    // The parked collect fails once; its retry (at once) parks, good.
    r.b.lock().unwrap().faults.push_back(Some(RelayError::Transport));
    tokio::time::sleep(Duration::from_secs(25)).await;
    let got = p.collect_since(BASE, 6, 32).await;
    assert!(got.is_ok(), "{got:?}");
}

/// A collect that panics frees its slot, counts as a failure, and the
/// collecting goes on.
#[tokio::test(start_paused = true)]
async fn a_collect_that_panics_doesnt_stop_the_collecting() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    // The next parked collect (after this one's 25 s) panics.
    r.b.lock().unwrap().panic_next = true;
    let n = r.collects();
    tokio::time::sleep(Duration::from_secs(25) + Duration::from_millis(10)).await;
    assert!(p.p.lock().fail_n.is_some(), "counted as a failure");
    assert!(r.collects() >= n + 2, "the parked slot was freed: a new one went out");
    assert_eq!(r.b.lock().unwrap().now_in, 1);
    tokio::time::sleep(Duration::from_secs(5)).await;
    r.deposit_now("lock notice");
    let got = p.collect_since(BASE, 10, 32).await.unwrap();
    assert_eq!(got.0.len(), 1, "collected after the panic");
}

// ---- wakes, holds, clock steps ----

/// A wake drops the parked collect (its connection gone), collects at
/// once, and drops the evidence from before.
#[tokio::test(start_paused = true)]
async fn a_wake_drops_the_hung_collect_and_the_evidence() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    // The next parked collect (after this one's 25 s) hangs.
    r.b.lock().unwrap().hang_next = true;
    tokio::time::sleep(Duration::from_secs(26)).await;
    let before = r.collects();
    tokio::time::sleep(Duration::from_secs(100)).await;
    assert_eq!(r.collects(), before, "hung");
    assert!(p.p.lock().since().is_some());
    h.restart();
    assert_eq!(p.p.lock().since(), None, "no evidence from before the wake");
    settle().await;
    assert_eq!(r.collects(), before + 1, "a new collect at once");
    assert_eq!(r.b.lock().unwrap().now_in, 1, "the hung one is gone");
    r.deposit_now("after the wake");
    let (got, _) = p.collect_since(BASE, 5, 32).await.unwrap();
    assert_eq!(got.len(), 1);
}

/// The link's resume right after the task's own wake keeps the fresh
/// collect.
#[tokio::test(start_paused = true)]
async fn a_second_restart_after_the_same_wake_does_nothing() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    h.restart();
    settle().await;
    let n = r.collects();
    tokio::time::sleep(Duration::from_secs(2)).await;
    h.restart();
    settle().await;
    assert_eq!(h.restarts(), 1);
    assert_eq!(r.collects(), n);
}

/// A step of the wall clock, either way, counts as a wake.
#[tokio::test(start_paused = true)]
async fn a_step_of_the_wall_clock_either_way_is_a_wake() {
    let r = LeaseRelay::default();
    let shift = Shift::default();
    let p = Pumped::with_wall(r.clone(), shift.wall());
    let h = p.handle();
    live(&p, &h).await;
    shift.step(600);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(h.restarts(), 1, "ahead");
    shift.step(-1200);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(h.restarts(), 2, "back");
}

/// A turn of the task far longer than its tick (Windows: `Instant` counts
/// the time asleep, so the wall clock and the timer agree) is a wake.
/// Real time: the runtime's only thread is blocked for 13 s.
#[tokio::test(flavor = "current_thread")]
async fn a_turn_far_longer_than_its_tick_is_a_wake() {
    let (_r, p, h) = pumped();
    h.set_background(true);
    let _ = p.collect_since(BASE, 0, 32).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    std::thread::sleep(Duration::from_secs(13));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(h.restarts(), 1);
}

/// A hold the relay asked for keeps what is left of it over a wake; the
/// backoff after a cut doesn't.
#[tokio::test(start_paused = true)]
async fn a_wake_keeps_what_is_left_of_a_relay_hold() {
    let r = LeaseRelay::default();
    let shift = Shift::default();
    let p = Pumped::with_wall(r.clone(), shift.wall());
    let h = p.handle();
    r.b.lock().unwrap().faults.push_back(Some(retry_429(60)));
    h.set_background(true);
    let _ = p.collect_since(BASE, 0, 32).await;
    settle().await;
    let before = r.collects();
    // 10 s later by the wall clock, a wake: 50 s of the hold are left.
    shift.step(10);
    h.restart();
    tokio::time::sleep(Duration::from_secs(45)).await;
    assert_eq!(r.collects(), before, "still held after the wake");
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(r.collects() > before, "after what was left of it");
    // A cut's backoff isn't kept.
    let r = LeaseRelay::default();
    let p = Pumped::new(r.clone());
    let h = p.handle();
    r.b.lock().unwrap().faults.extend([Some(RelayError::Transport), Some(RelayError::Transport), Some(RelayError::Transport)]);
    h.set_background(true);
    let _ = p.collect_since(BASE, 0, 32).await;
    settle().await;
    let before = r.collects();
    h.restart();
    settle().await;
    assert!(r.collects() > before, "at once after the wake");
}

/// The live window: the parked collect isn't issued again after the
/// session's end.
#[tokio::test(start_paused = true)]
async fn the_parked_collect_ends_with_the_live_window() {
    let r = LeaseRelay::default();
    let shift = Shift::default();
    let p = Pumped::with_wall(r.clone(), shift.wall());
    let h = p.handle();
    h.set_live_until(Some(Utc::now() + TimeDelta::seconds(30)));
    let _ = p.collect_since(BASE, 0, 32).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    let n = r.collects();
    // The wall clock doesn't move with the paused timer: step it past the
    // end (a step, so the task also counts a wake).
    shift.step(40);
    tokio::time::sleep(Duration::from_secs(60)).await;
    let m = r.collects();
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(n >= 3, "{n}");
    assert_eq!(r.collects(), m, "nothing after the window");
}

// ---- storing, acks, drop, leases ----

/// What arrives after a waiter gave up stays queued, unacked, for the
/// next collect.
#[tokio::test(start_paused = true)]
async fn what_arrives_after_a_waiter_gives_up_is_kept_for_the_next() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    let _ = p.collect_since(BASE, 2, 32).await.unwrap();
    r.deposit_now("late");
    settle().await;
    assert!(h.wait_queued(Duration::from_secs(1)).await);
    assert!(r.b.lock().unwrap().acks.is_empty(), "nothing acked by the pump");
    let (got, _) = p.collect_since(BASE, 0, 32).await.unwrap();
    assert_eq!(got.len(), 1);
}

/// Dropping the pump aborts its collects (nothing is left parked at the
/// relay) and leaves what it queued unacked: it comes again after its
/// lease.
#[tokio::test(start_paused = true)]
async fn a_dropped_pump_aborts_its_collects_and_leaves_its_messages() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    r.deposit_now("one");
    settle().await;
    assert!(h.has_queued());
    settle().await;
    assert_eq!(r.b.lock().unwrap().now_in, 1);
    drop(p);
    settle().await;
    assert_eq!(r.b.lock().unwrap().now_in, 0, "the parked collect is aborted");
    assert_eq!(r.held(), 1, "nothing acked");
    tokio::time::sleep(LEASE).await;
    let p2 = Pumped::new(r.clone());
    let (got, _) = p2.collect_since(BASE, 5, 32).await.unwrap();
    assert_eq!(got.len(), 1);
}

/// A collect aborted after the relay leased to it (its answer on the way
/// when a wake drops it) holds that lease: the message comes again after
/// it, and isn't lost.
#[tokio::test(start_paused = true)]
async fn a_message_leased_to_an_aborted_collect_comes_after_its_lease() {
    let (r, p, h) = pumped();
    r.b.lock().unwrap().lease_delay = Duration::from_secs(5);
    live(&p, &h).await;
    r.deposit_now("m");
    settle().await;
    h.restart();
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(!h.has_queued(), "leased to the aborted collect");
    tokio::time::sleep(LEASE).await;
    let (got, _) = p.collect_since(BASE, 10, 32).await.unwrap();
    assert_eq!(got.len(), 1, "after the lease");
}

/// A batch that waits past its lease is queued once.
#[tokio::test(start_paused = true)]
async fn a_batch_waiting_past_its_lease_is_queued_once() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    r.deposit_now("a");
    // Queued and not taken: its lease ends again and again, and the
    // parked collect brings it each time.
    tokio::time::sleep(LEASE * 3 + Duration::from_secs(1)).await;
    let leased = r.b.lock().unwrap().starts.len();
    assert!(leased >= 4, "it came again: {leased} collects");
    assert_eq!(p.p.lock().queue.len(), 1, "one copy queued");
}

/// Acks go to one worker, each id once, and return at once.
#[tokio::test(start_paused = true)]
async fn acks_go_once_each_without_waiting() {
    let (r, p, _h) = pumped();
    r.b.lock().unwrap().ack_takes = Duration::from_secs(1);
    let id = r.deposit_now("m");
    let t0 = Instant::now();
    p.ack(BASE, &id).await.unwrap();
    p.ack(BASE, &id).await.unwrap();
    assert_eq!(Instant::now(), t0, "no wait");
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(r.b.lock().unwrap().acks, vec![id]);
}

/// The ack queue is bounded; past it acks are left to the lease, and none
/// goes out after the pump is dropped.
#[tokio::test(start_paused = true)]
async fn the_ack_queue_is_bounded_and_ends_with_the_pump() {
    let (r, p, _h) = pumped();
    r.b.lock().unwrap().ack_takes = Duration::from_secs(1);
    for i in 0..(ACK_QUEUE + 50) {
        p.ack(BASE, &format!("id{i}")).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(10_500)).await;
    let sent = r.b.lock().unwrap().acks.len();
    assert!((9..=11).contains(&sent), "{sent} in 10.5 s, one at a time");
    drop(p);
    tokio::time::sleep(Duration::from_secs(1000)).await;
    let after = r.b.lock().unwrap().acks.len();
    assert!(after <= sent + 1, "{sent} then {after}");
}

/// A waiter that is dropped (its caller cancelled) leaves no demand:
/// here one dropped in the instant it asked, before the task started its
/// long-poll.
#[tokio::test(start_paused = true)]
async fn a_dropped_waiter_leaves_no_demand() {
    let (r, p, _h) = pumped();
    let n = r.collects();
    // Polled once, then dropped.
    let _ = tokio::time::timeout(Duration::ZERO, p.collect_since(BASE, 25, 32)).await;
    assert!(p.p.lock().demand.is_none(), "left behind");
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(r.collects(), n, "collected for nobody");
}

// ---- load ----

/// At rest: one collect per 25 s (today: one per 5 s).
#[tokio::test(start_paused = true)]
async fn at_rest_one_collect_per_long_poll() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    let before = r.collects();
    tokio::time::sleep(Duration::from_secs(600)).await;
    let n = r.collects() - before;
    assert!((23..=25).contains(&n), "{n} collects in 10 minutes");
}

/// A full queue holds the parked collect until the engine takes some.
#[tokio::test(start_paused = true)]
async fn a_full_queue_holds_the_parked_collect() {
    let (r, p, h) = pumped();
    for i in 0..(QUEUE_CAP + 40) {
        r.deposit_now(&format!("m{i}"));
    }
    h.set_background(true);
    let first = p.collect_since(BASE, 0, 32).await.unwrap().0.len();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let collects = r.collects();
    tokio::time::sleep(Duration::from_secs(50)).await;
    assert_eq!(r.collects(), collects, "held while full");
    let mut total = first;
    for _ in 0..20 {
        let (got, _) = p.collect_since(BASE, 1, 32).await.unwrap();
        total += got.len();
    }
    assert!(total >= QUEUE_CAP, "{total}");
}

#[test]
fn the_backoff_stays_within_its_bounds() {
    for level in 1..20 {
        let d = backoff(level);
        assert!(d <= BACKOFF_MAX, "{level}: {d:?}");
        assert!(d >= BACKOFF_FIRST / 2);
    }
}

// ---- no live session: the waiter's own long-poll, one deadline ----

/// With no live session, a waiter's long-poll cut at once is asked again
/// (the first retry at once): an answer 100 ms later still reaches it, not
/// after its whole wait.
#[tokio::test(start_paused = true)]
async fn with_no_session_a_cut_long_poll_is_asked_again() {
    let (r, p, _h) = pumped();
    r.b.lock().unwrap().faults.push_back(Some(RelayError::Transport));
    let r2 = r.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        r2.deposit_now("answer");
    });
    let t0 = Instant::now();
    let (got, _) = p.collect_since(BASE, 25, 32).await.unwrap();
    assert_eq!(got.len(), 1);
    assert!(Instant::now() - t0 <= Duration::from_millis(200), "{:?}", Instant::now() - t0);
}

/// An answer near the end of the wait (22.5 s of 25) is still collected:
/// the waiter's long-poll runs until a second before its deadline.
#[tokio::test(start_paused = true)]
async fn with_no_session_an_answer_near_the_end_of_the_wait_is_collected() {
    let (r, p, _h) = pumped();
    let r2 = r.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(22_500)).await;
        r2.deposit_now("late answer");
    });
    let (got, _) = p.collect_since(BASE, 25, 32).await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(r.collects(), 1, "one long-poll");
}

/// A refused clock can't be mended by waiting: the waiter gets it at once,
/// not at the end of its wait.
#[tokio::test(start_paused = true)]
async fn a_refused_clock_reaches_the_waiter_at_once() {
    let (r, p, _h) = pumped();
    r.b.lock().unwrap().faults.extend((0..10).map(|_| Some(RelayError::ClockSkew { server_date: None })));
    let t0 = Instant::now();
    let e = p.collect_since(BASE, 25, 32).await.unwrap_err();
    assert!(matches!(e, RelayError::ClockSkew { .. }));
    assert!(Instant::now() - t0 < Duration::from_secs(1));
}

/// A waiter never gets an error from before its call: here the relay
/// failed before it, and the waiter's own long-poll hangs (nothing
/// newer).
#[tokio::test(start_paused = true)]
async fn an_error_from_before_the_call_isnt_returned() {
    let (r, p, _h) = pumped();
    r.b.lock().unwrap().faults.push_back(Some(RelayError::Transport));
    assert!(p.collect_since(BASE, 0, 32).await.is_err());
    r.b.lock().unwrap().hang_next = true;
    assert!(p.p.lock().failing());
    let got = p.collect_since(BASE, 6, 32).await;
    assert!(got.is_ok(), "{got:?}");
}

// ---- pacing and holds ----

/// A long-poll that fails at once while `wait=0` gets through, forever:
/// paced (a `wait=0` that got through doesn't reset the level).
#[tokio::test(start_paused = true)]
async fn a_long_poll_failing_at_once_with_wait0_working_is_paced() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    r.b.lock().unwrap().faults.extend((0..2000).flat_map(|_| [Some(RelayError::Transport), None]));
    // The parked collect out now ends within 25 s; the pattern starts
    // then, so it runs 60 to 85 s here. Each backoff is drawn from half its
    // step to all of it: at the shortest draws, the failures come at 0, 0.5,
    // 1.5, 3.5, 7.5, 15.5, 30.5, 45.5, 60.5 and 75.5 s, each with one
    // `wait=0` that gets through: 20 collects, plus the parked one. Reset by
    // each `wait=0`, every failure would wait at most 1 s: over 80.
    tokio::time::sleep(Duration::from_secs(85)).await;
    let used = 4000 - r.b.lock().unwrap().faults.len();
    assert!(used <= 22, "{used} collects in up to 85 s");
}

/// The wall clock set back a day during a 5 s hold: the hold isn't
/// stretched (never longer than its timer had left).
#[tokio::test(start_paused = true)]
async fn a_clock_set_back_doesnt_stretch_a_hold() {
    let r = LeaseRelay::default();
    let shift = Shift::default();
    let p = Pumped::with_wall(r.clone(), shift.wall());
    let h = p.handle();
    r.b.lock().unwrap().faults.push_back(Some(RelayError::Relay { status: 503, code: "internal".into(), retry_after: Some(5), quota: None }));
    h.set_background(true);
    let _ = p.collect_since(BASE, 0, 32).await;
    settle().await;
    let n = r.collects();
    shift.step(-86_400);
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(r.collects() > n, "no collect after the hold");
}

/// A wake keeps a 429's hold with its error: a call with no wait still
/// gets the 429, not an empty success.
#[tokio::test(start_paused = true)]
async fn a_wake_keeps_the_429_error_with_its_hold() {
    let (r, p, h) = pumped();
    r.b.lock().unwrap().faults.push_back(Some(retry_429(60)));
    h.set_background(true);
    let _ = p.collect_since(BASE, 0, 32).await;
    settle().await;
    h.restart();
    assert_eq!(p.collect_since(BASE, 0, 32).await.unwrap_err(), retry_429(60));
}

/// A `retry_after` past 15 minutes is taken as 15 minutes (a choice).
#[tokio::test(start_paused = true)]
async fn a_retry_after_is_capped_at_15_minutes() {
    let (r, p, h) = pumped();
    r.b.lock().unwrap().faults.push_back(Some(retry_429(3600)));
    h.set_background(true);
    let _ = p.collect_since(BASE, 0, 32).await;
    settle().await;
    let n = r.collects();
    tokio::time::sleep(Duration::from_secs(15 * 60 - 1)).await;
    assert_eq!(r.collects(), n, "held");
    tokio::time::sleep(Duration::from_secs(70)).await;
    assert!(r.collects() > n, "asked again after 15 min");
}

/// While the live window is off, what a parked collect still brings
/// isn't offered to the collect loop (it would find no session).
#[tokio::test(start_paused = true)]
async fn the_loop_isnt_offered_a_queue_without_a_live_window() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    h.set_background(false);
    r.deposit_now("after the end");
    settle().await;
    assert!(h.has_queued());
    assert!(!h.wait_queued(Duration::from_secs(5)).await);
    h.set_background(true);
    assert!(h.wait_queued(Duration::from_millis(1)).await, "offered again with the next session");
}

/// With no live session, a waiter whose long-poll met a short hold asks
/// again when the hold ends, not at its probe's time.
#[tokio::test(start_paused = true)]
async fn a_waiter_asks_again_when_a_hold_ends() {
    let (r, p, _h) = pumped();
    r.b.lock().unwrap().faults.push_back(Some(RelayError::Relay { status: 503, code: "internal".into(), retry_after: Some(3), quota: None }));
    let r2 = r.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(1)).await;
        r2.deposit_now("answer");
    });
    let t0 = Instant::now();
    let (got, _) = p.collect_since(BASE, 25, 32).await.unwrap();
    assert_eq!(got.len(), 1);
    assert!(Instant::now() - t0 <= Duration::from_secs(4), "{:?}", Instant::now() - t0);
}

// ---- the stamp, the probe with a live window, short waits ----

/// After a step of the wall clock, the pump hands on no evidence signed
/// before it: none, or a stamp that holds (a collect signed after it).
#[tokio::test(start_paused = true)]
async fn after_a_step_no_stamp_from_before_it_is_handed_on() {
    for step in [-600i64, -30, 600] {
        let r = LeaseRelay::default();
        let shift = Shift::default();
        let p = Pumped::with_wall(r.clone(), shift.wall());
        let h = p.handle();
        live(&p, &h).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        shift.step(step);
        r.deposit_now("after the step");
        let (_, since) = p.collect_since(BASE, 10, 32).await.unwrap();
        assert!(since.is_none_or(|s| s.holds((shift.wall())())), "step {step}: {since:?}");
        assert!(h.since().is_none_or(|s| s.holds((shift.wall())())), "step {step}");
    }
}

/// With a live session, a waiter's probe isn't given up for the parked
/// collect issued again after the call: that one may not end in time.
#[tokio::test(start_paused = true)]
async fn the_live_collect_issued_again_late_doesnt_cancel_the_probe() {
    for (lat, at) in [(0u64, 23u64), (700, 23)] {
        let (r, p, h) = pumped();
        r.b.lock().unwrap().lease_delay = Duration::from_millis(lat);
        live(&p, &h).await;
        tokio::time::sleep(Duration::from_secs(at)).await;
        let dep = crate::order::next();
        let (_, since) = p.collect_since(BASE, 5, 32).await.unwrap();
        assert!(since.is_some_and(|s| s.n > dep), "latency {lat} at {at}: no evidence from after the call");
    }
}

/// A `wait=1` long-poll answered at once is early, and paced.
#[tokio::test(start_paused = true)]
async fn a_short_long_poll_answered_at_once_is_paced() {
    let (r, p, _h) = pumped();
    r.b.lock().unwrap().instant_empty = 3000;
    let n = r.collects();
    let _ = p.collect_since(BASE, 3, 32).await;
    let used = r.collects() - n;
    assert!(used <= 6, "{used} collects in a 3 s wait");
}

/// A hold that outlasts the wait (a 429's `retry_after` past it): the
/// waiter gets its error at once, not at its wait's end.
#[tokio::test(start_paused = true)]
async fn a_hold_past_the_wait_is_returned_at_once() {
    let (r, p, _h) = pumped();
    r.b.lock().unwrap().faults.push_back(Some(retry_429(60)));
    let t0 = Instant::now();
    let e = p.collect_since(BASE, 10, 32).await;
    assert!(e.is_err(), "{e:?}");
    assert!(Instant::now() - t0 < Duration::from_secs(2), "{:?}", Instant::now() - t0);
}

/// Past the ack queue's bound, acks are left to the lease: no more than
/// the queue holds go out.
#[tokio::test(start_paused = true)]
async fn acks_past_the_queue_are_left_to_the_lease() {
    let (r, p, _h) = pumped();
    r.b.lock().unwrap().ack_takes = Duration::from_millis(100);
    for i in 0..(ACK_QUEUE + 50) {
        p.ack(BASE, &format!("id{i}")).await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(600)).await;
    let sent = r.b.lock().unwrap().acks.len();
    assert!((ACK_QUEUE..=ACK_QUEUE + 1).contains(&sent), "{sent}");
}

/// The pump stamps a collect as it signs it: a step of the wall clock
/// while it is out, too small for a wake but past the tolerance, shows in
/// its answer's stamp.
#[tokio::test(start_paused = true)]
async fn a_small_step_during_the_long_poll_shows_in_its_stamp() {
    let r = LeaseRelay::default();
    let shift = Shift::default();
    let p = Pumped::with_wall(r.clone(), shift.wall());
    let h = p.handle();
    live(&p, &h).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    shift.step(-5);
    r.deposit_now("after the step");
    let (_, since) = p.collect_since(BASE, 10, 32).await.unwrap();
    let s = since.expect("no wake: the evidence stands");
    assert!(!s.holds((shift.wall())()), "signed before the step");
}

/// The kept connections are dropped after a wake and after a failure of
/// the connection, not after a relay's answer.
#[tokio::test(start_paused = true)]
async fn kept_connections_are_dropped_after_a_wake_or_a_cut() {
    let (r, p, h) = pumped();
    r.b.lock().unwrap().faults.push_back(Some(retry_429(1)));
    let _ = p.collect_since(BASE, 0, 32).await;
    assert_eq!(r.b.lock().unwrap().drops, 0, "a 429 is the relay's answer");
    tokio::time::sleep(Duration::from_secs(2)).await;
    r.b.lock().unwrap().faults.push_back(Some(RelayError::Transport));
    let _ = p.collect_since(BASE, 0, 32).await;
    assert_eq!(r.b.lock().unwrap().drops, 1, "a cut");
    h.set_background(true);
    settle().await;
    h.restart();
    assert_eq!(r.b.lock().unwrap().drops, 2, "a wake");
}

/// A deposit whose second attempt opened new connections: the parked
/// collect, out on the old ones, is dropped and started again at once on
/// the new ones. No wake: the evidence stays.
#[tokio::test(start_paused = true)]
async fn the_parked_collect_follows_new_connections_after_a_deposit() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    let (before, since) = (r.collects(), h.since());
    assert!(since.is_some());
    assert_eq!(r.b.lock().unwrap().now_in, 1, "parked");
    r.b.lock().unwrap().renew_on_call = true;
    p.deposit(BASE, "m", &Token::from_received("x".into()), b"x").await.unwrap();
    settle().await;
    assert_eq!(r.collects(), before + 1, "started again");
    assert_eq!(r.b.lock().unwrap().now_in, 1, "the old one dropped");
    assert_eq!((h.renewed(), h.restarts()), (1, 0));
    assert_eq!(h.since(), since, "the evidence stays");
    // The new one collects.
    r.deposit_now("hello");
    settle().await;
    assert!(h.has_queued());
}

/// The same after an ack (the worker's calls).
#[tokio::test(start_paused = true)]
async fn the_parked_collect_follows_new_connections_after_an_ack() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    let before = r.collects();
    r.b.lock().unwrap().renew_on_call = true;
    p.ack(BASE, "01J00000000000000000000001").await.unwrap();
    settle().await;
    assert_eq!(r.collects(), before + 1);
    assert_eq!(h.renewed(), 1);
}

/// A deposit on the same connections leaves the parked collect alone.
#[tokio::test(start_paused = true)]
async fn a_deposit_on_the_same_connections_leaves_the_parked_collect() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    let before = r.collects();
    p.deposit(BASE, "m", &Token::from_received("x".into()), b"x").await.unwrap();
    settle().await;
    assert_eq!(r.collects(), before);
    assert_eq!(h.renewed(), 0);
}

/// The same after a probe (a `wait=0` collect) that opened new
/// connections: the parked collect started on the old ones goes.
#[tokio::test(start_paused = true)]
async fn the_parked_collect_follows_new_connections_after_a_probe() {
    let (r, p, h) = pumped();
    live(&p, &h).await;
    r.b.lock().unwrap().renew_on_call = true;
    let before = r.collects();
    let _ = p.collect_since(BASE, 0, 32).await;
    settle().await;
    assert_eq!(h.renewed(), 1);
    assert_eq!(r.collects(), before + 2, "the probe, and the parked collect again");
    assert_eq!(r.b.lock().unwrap().now_in, 1);
}
