//! The pump against a relay with leases (RELAY-PROTOCOL §6.3: 60 s, a
//! deposit wakes a parked long-poll), on tokio's paused clock.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
    /// When each collect started.
    starts: Vec<Instant>,
    /// Answers for the next collects (`None`: a normal one).
    faults: VecDeque<Option<RelayError>>,
    /// The next collect never answers (a connection gone during a sleep).
    hang_next: bool,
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

struct InFlight(Arc<Mutex<Box_>>);
impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.lock().unwrap().now_in -= 1;
    }
}

impl Transport for LeaseRelay {
    async fn register(&self, _: &str) -> Result<Registration, RelayError> {
        unimplemented!()
    }
    async fn deposit(&self, _: &str, _: &str, _: &Token, _: &[u8]) -> Result<String, DepositError> {
        unimplemented!()
    }
    async fn collect(&self, _: &str, wait: u64, max: u32) -> Result<Vec<Message>, RelayError> {
        let (fault, hang) = {
            let mut b = self.b.lock().unwrap();
            b.collects += 1;
            b.now_in += 1;
            b.most_in = b.most_in.max(b.now_in);
            b.starts.push(Instant::now());
            let hang = std::mem::take(&mut b.hang_next);
            (b.faults.pop_front().flatten(), hang)
        };
        let _g = InFlight(self.b.clone());
        if hang {
            std::future::pending::<()>().await;
        }
        if let Some(e) = fault {
            return Err(e);
        }
        let deadline = Instant::now() + Duration::from_secs(wait);
        loop {
            let n = self.woke.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            let got = self.lease(max);
            if !got.is_empty() {
                return Ok(got);
            }
            // A lease may end meanwhile: look again at least every second.
            let step = (Instant::now() + Duration::from_secs(1)).min(deadline);
            if Instant::now() >= deadline {
                return Ok(Vec::new());
            }
            let _ = tokio::time::timeout_at(step, n).await;
        }
    }
    async fn collect_since(&self, b: &str, w: u64, m: u32) -> Result<(Vec<Message>, Option<Instant>), RelayError> {
        crate::transport::collect_at_call(self.collect(b, w, m)).await
    }
    async fn ack(&self, _: &str, msg_id: &str) -> Result<(), RelayError> {
        let mut b = self.b.lock().unwrap();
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
}

fn pumped() -> (LeaseRelay, Pumped<LeaseRelay>, PumpHandle) {
    let r = LeaseRelay::default();
    let p = Pumped::new(r.clone());
    let h = p.handle();
    (r, p, h)
}

/// Let the task run (paused clock: time moves only when all are idle).
async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

fn retry_429(s: u64) -> RelayError {
    RelayError::Relay { status: 429, code: "rate_limited".into(), retry_after: Some(s), quota: None }
}

/// One collector: with the background long-poll parked, a request waiting
/// for its answer is woken by the answer that long-poll takes, within the
/// same instant; at most two collects are ever parked.
#[tokio::test(start_paused = true)]
async fn a_waiting_request_is_woken_by_the_background_collect() {
    let (r, p, h) = pumped();
    h.set_background(true);
    // The first collect starts the task.
    assert!(p.collect_since(BASE, 0, 32).await.unwrap().0.is_empty());
    settle().await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let r2 = r.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        r2.deposit_now("answer");
    });
    let t0 = Instant::now();
    let (got, _) = p.collect_since(BASE, 25, 32).await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].payload, b"answer");
    assert_eq!(Instant::now() - t0, Duration::from_secs(5), "woken as the deposit landed");
    assert!(r.b.lock().unwrap().most_in <= 2, "at most the background and one demand parked");
}

/// A waiter that gives up leaves what comes later queued, unacked, for the
/// next collect; nothing was cancelled.
#[tokio::test(start_paused = true)]
async fn what_arrives_after_a_waiter_gives_up_is_kept_for_the_next() {
    let (r, p, h) = pumped();
    h.set_background(true);
    let (got, _) = p.collect_since(BASE, 2, 32).await.unwrap();
    assert!(got.is_empty());
    r.deposit_now("late");
    settle().await;
    assert!(h.wait_queued(Duration::from_secs(1)).await, "queued by the background collect");
    assert!(r.b.lock().unwrap().acks.is_empty(), "nothing acked by the pump");
    let (got, _) = p.collect_since(BASE, 0, 32).await.unwrap();
    assert_eq!(got.len(), 1);
}

/// The evidence: an answer taken from the queue says when the collect that
/// brought it started (before the call), never the call's own time.
#[tokio::test(start_paused = true)]
async fn queued_answers_carry_the_start_of_their_collect() {
    let (r, p, h) = pumped();
    h.set_background(true);
    assert!(p.collect_since(BASE, 0, 32).await.unwrap().0.is_empty());
    settle().await;
    let bg_start = *r.b.lock().unwrap().starts.last().unwrap();
    tokio::time::sleep(Duration::from_secs(4)).await;
    r.deposit_now("m");
    settle().await;
    let marker = Instant::now();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (got, since) = p.collect_since(BASE, 25, 32).await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(since, Some(bg_start));
    assert!(since.unwrap() < marker, "a request deposited at the marker is not confirmed by it");
}

/// No `since` before any collect got through.
#[tokio::test(start_paused = true)]
async fn no_since_before_a_collect_got_through() {
    let (r, p, _h) = pumped();
    r.b.lock().unwrap().faults.extend([Some(RelayError::Transport), Some(RelayError::Transport)]);
    assert_eq!(p.collect_since(BASE, 5, 32).await.unwrap_err(), RelayError::Transport);
}

/// Dropping the pump (the app closes, an unlink, a log-out) drops what it
/// queued unacked: the relay delivers it again after its lease.
#[tokio::test(start_paused = true)]
async fn a_dropped_pump_leaves_its_messages_at_the_relay() {
    let (r, p, h) = pumped();
    h.set_background(true);
    r.deposit_now("one");
    assert!(p.collect_since(BASE, 0, 32).await.unwrap().0.len() <= 1);
    r.deposit_now("two");
    settle().await;
    drop(p);
    assert_eq!(r.held(), 2, "nothing was acked");
    tokio::time::sleep(LEASE).await;
    let p2 = Pumped::new(r.clone());
    let (got, _) = p2.collect_since(BASE, 5, 32).await.unwrap();
    assert_eq!(got.len(), 2, "both come again once their lease ended");
}

/// A batch that waits past its lease is leased again to the background
/// collect: the queue keeps one copy of each msg_id.
#[tokio::test(start_paused = true)]
async fn a_batch_waiting_past_its_lease_is_queued_once() {
    let (r, p, h) = pumped();
    h.set_background(true);
    r.deposit_now("a");
    let _ = p.collect_since(BASE, 0, 32).await.unwrap();
    // Taken (by the call above or the task): lease it again and take again.
    tokio::time::sleep(LEASE * 3).await;
    settle().await;
    let (got, _) = p.collect_since(BASE, 0, 32).await.unwrap();
    assert!(got.len() <= 1, "one copy at most: {}", got.len());
    assert!(r.b.lock().unwrap().collects >= 3, "the lease ended and it came again");
}

/// Errors: the first retry after a failure is at once; the next waits a
/// backoff; a 429 waits its retry_after, and a waiter meanwhile gets it.
#[tokio::test(start_paused = true)]
async fn retries_are_at_once_then_backed_off_and_a_429_waits_its_retry_after() {
    let (r, p, h) = pumped();
    r.b.lock().unwrap().faults.extend([Some(RelayError::Transport), Some(RelayError::Transport), Some(retry_429(5))]);
    h.set_background(true);
    let _ = p.collect_since(BASE, 0, 32).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    let s = r.b.lock().unwrap().starts.clone();
    assert!(s.len() >= 4, "{s:?}");
    assert_eq!(s[1] - s[0], Duration::ZERO, "the first retry at once");
    let second = s[2] - s[1];
    assert!(second >= Duration::from_millis(500) && second <= Duration::from_secs(1), "{second:?}");
    assert!(s[3] - s[2] >= Duration::from_secs(5), "the 429's retry_after");
}

#[tokio::test(start_paused = true)]
async fn a_waiter_during_a_429_hold_gets_the_429() {
    let (r, p, h) = pumped();
    r.b.lock().unwrap().faults.push_back(Some(retry_429(30)));
    h.set_background(true);
    let e = p.collect_since(BASE, 0, 32).await;
    settle().await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let before = r.b.lock().unwrap().collects;
    let e2 = p.collect_since(BASE, 10, 32).await.unwrap_err();
    assert_eq!(e2, retry_429(30), "{e:?}");
    assert_eq!(r.b.lock().unwrap().collects, before, "no collect during the hold");
    // After the hold the background long-poll starts again.
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(r.b.lock().unwrap().collects > before);
}

/// A wake from sleep: the parked collect (its connection gone) is dropped
/// and a new one starts at once.
#[tokio::test(start_paused = true)]
async fn a_restart_drops_the_hung_collect_and_collects_at_once() {
    let (r, p, h) = pumped();
    // The background long-poll, started first, hangs.
    r.b.lock().unwrap().hang_next = true;
    h.set_background(true);
    let _ = p.collect_since(BASE, 0, 32).await;
    settle().await;
    let before = r.b.lock().unwrap().collects;
    tokio::time::sleep(Duration::from_secs(100)).await;
    assert_eq!(r.b.lock().unwrap().collects, before, "hung: no new background collect");
    h.restart();
    settle().await;
    assert_eq!(r.b.lock().unwrap().collects, before + 1, "a new collect at once");
    r.deposit_now("after the wake");
    let (got, _) = p.collect_since(BASE, 5, 32).await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(h.restarts(), 1);
}

/// `wait=0` (the collect loop) with a long-poll parked and healthy asks
/// the relay for nothing more.
#[tokio::test(start_paused = true)]
async fn a_wait_zero_collect_with_a_parked_long_poll_sends_nothing() {
    let (r, p, h) = pumped();
    h.set_background(true);
    let _ = p.collect_since(BASE, 0, 32).await;
    settle().await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let before = r.b.lock().unwrap().collects;
    for _ in 0..10 {
        let _ = p.collect_since(BASE, 0, 32).await.unwrap();
    }
    assert_eq!(r.b.lock().unwrap().collects, before);
}

/// Load at rest: one collect per 25 s (today: one per 5 s).
#[tokio::test(start_paused = true)]
async fn at_rest_one_collect_per_long_poll() {
    let (r, p, h) = pumped();
    h.set_background(true);
    let _ = p.collect_since(BASE, 0, 32).await;
    tokio::time::sleep(Duration::from_secs(600)).await;
    let n = r.b.lock().unwrap().collects;
    assert!((24..=26).contains(&n), "{n} collects in 10 minutes");
    assert_eq!(h.requests(), n);
}

/// Off: the task collects only for a waiter.
#[tokio::test(start_paused = true)]
async fn with_the_background_off_only_waiters_collect() {
    let (r, p, _h) = pumped();
    let _ = p.collect_since(BASE, 1, 32).await;
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(r.b.lock().unwrap().collects, 1);
}

/// The queue's cap holds the background collect back until the engine
/// takes some.
#[tokio::test(start_paused = true)]
async fn a_full_queue_holds_the_background_collect() {
    let (r, p, h) = pumped();
    for i in 0..(QUEUE_CAP + 40) {
        r.deposit_now(&format!("m{i}"));
    }
    h.set_background(true);
    let first = p.collect_since(BASE, 0, 32).await.unwrap().0.len();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let collects = r.b.lock().unwrap().collects;
    tokio::time::sleep(Duration::from_secs(50)).await;
    assert_eq!(r.b.lock().unwrap().collects, collects, "held while full");
    let mut total = first;
    for _ in 0..20 {
        let (got, _) = p.collect_since(BASE, 1, 32).await.unwrap();
        total += got.len();
    }
    assert!(total >= QUEUE_CAP, "{total}");
}

#[test]
fn hold_after_follows_the_rules() {
    assert_eq!(hold_after(&RelayError::Transport, 1), Duration::ZERO);
    for f in 2..20 {
        let d = hold_after(&RelayError::Transport, f);
        assert!(d <= BACKOFF_MAX, "{f}: {d:?}");
    }
    assert_eq!(hold_after(&retry_429(7), 1), Duration::from_secs(7));
    assert_eq!(hold_after(&retry_429(99_999), 3), RETRY_AFTER_MAX);
}

/// An ack returns at once and reaches the relay on its own task.
#[tokio::test(start_paused = true)]
async fn an_ack_doesnt_wait_for_the_relay() {
    let (r, p, _h) = pumped();
    let id = r.deposit_now("m");
    p.ack(BASE, &id).await.unwrap();
    settle().await;
    assert_eq!(r.b.lock().unwrap().acks, vec![id]);
    assert_eq!(r.held(), 0);
}
