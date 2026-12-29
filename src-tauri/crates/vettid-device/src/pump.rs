//! One collector for this device's mailbox (CALLS-PLAN §14.4 DD5, DC2:
//! the long-poll, run without the link's lock).
//!
//! [`Pumped`] wraps a [`Transport`]. Its `collect` doesn't go to the
//! relay: a task of its own does, and it is the only one that collects
//! this mailbox. While the app wants it ([`PumpHandle::set_background`],
//! a live session) it keeps one 25 s long-poll parked at the relay,
//! re-issued at once after each answer, so a deposit reaches this desktop
//! about one round trip after the relay took it. Whoever collects through
//! `Pumped` (the engine, under the link's lock: the collect loop's
//! [`crate::session::Session::poll_now`] and a request waiting for its
//! answer in `Session::request`) takes from what the task collected.
//!
//! **One collector.** A request waiting under the lock asks for a collect
//! that starts no earlier than its call (a *demand*); the task makes one
//! unless one in flight already does, and every answer goes to the same
//! queue, so an answer the background long-poll took wakes the waiting
//! request as soon as it lands. A demand already in flight serves every
//! later waiter whose wait it fits (it may have started before them: the
//! evidence below doesn't need a collect per call), so there is at most
//! one. A waiter that gives up (its wait ends)
//! leaves the collect running: what it brings stays queued for the next
//! collect, and nothing is cancelled. Cancelling a parked long-poll could
//! strand what the relay leased to it until the lease ends (RELAY-PROTOCOL
//! §6.3); only a wake from sleep does that, when the connection is gone
//! anyway. So at most two of the task's collects are parked at once (the
//! background one and one demand), against the relay's four per mailbox.
//!
//! **Nothing is acked here.** The queue is memory only and unacked: the
//! engine stores a batch before it acks it (§8.3), as before. If the app
//! closes, the session ends or the device is unlinked between a collect
//! and the store, the queue goes with the [`Pumped`] (its tasks are
//! aborted when it is dropped) and the relay delivers those messages
//! again when their lease ends. A message taken from the queue leaves it
//! for good, so one whose store failed comes again from the relay, as the
//! engine expects.
//!
//! **Acks** go out on tasks of their own ([`Pumped`]'s `ack`), still only
//! after the engine stored the batch, so they don't hold the link's lock.
//!
//! **Leases.** A batch can wait in the queue longer than its lease (the
//! lock held past it): the relay may then hand the same messages to a
//! later collect, and they are queued again (the queue holds one copy of
//! each `msg_id`; a copy the engine already took is recognized by its
//! `seen` dedupe and acked again). An ack is by `msg_id` and always `204`
//! (§6.5), whatever lease the message is under: nothing reads success
//! into it, and correctness rests on store-before-ack and the dedupe.
//!
//! **Evidence.** [`Transport::collect_since`] says when the collect behind
//! an answer started: the start of the newest collect that got through,
//! which can be before the call. The engine counts a request as followed
//! by a collect only when such a start is after the request's deposit
//! (`Session::last_request_reached`, VAULT-LOCK-PLAN §3.1): an answer from
//! the queue never confirms what was sent after it was collected.
//! That start is given only for a collect after the last wake (or step of
//! the wall clock) with no failure since: otherwise `None`, and the
//! engine takes nothing from the answer about the relay or its clock
//! (#107 M2; `Session::relay_failed` stays as it was).
//!
//! **Errors** (each collect's): the first retry after a failure is at
//! once (a cut connection; collects that were parked with it and fail
//! from the same cut count once); after that a backoff with full jitter, 1 s
//! doubling to 30 s; a `429` waits its `retry_after` (at most
//! [`RETRY_AFTER_MAX`]). Waiters during a hold get the error that caused
//! it, as the engine got it before. A wake from sleep (the wall clock ran
//! on while the task's timer didn't, it was stepped, or
//! [`PumpHandle::restart`]) drops the collects in flight and collects
//! again at once; a restart within [`SLEEP_GAP`] of the last one, with
//! every collect in flight started after it, does nothing. A waiter whose
//! wait ends with its own collect overdue gets `Transport`, and that
//! counts as the last error.

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use rand::Rng;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use vettid_relay::client::{DepositError, Message, PairCodeSalt, RedeemedClaim, Registration, RelayError};
use vettid_relay::token::Token;
use zeroize::Zeroizing;

use crate::transport::Transport;

/// The background long-poll's wait (RELAY-PROTOCOL §6.3, the cap).
pub const LONG_POLL_SECS: u64 = 25;
/// The most messages one collect asks for.
pub const COLLECT_MAX: u32 = 32;
/// The most messages queued: past it the background long-poll waits until
/// the engine takes some (a demand still collects).
pub const QUEUE_CAP: usize = 128;
/// The backoff after the second failure in a row, doubling to
/// [`BACKOFF_MAX`].
pub const BACKOFF_FIRST: Duration = Duration::from_secs(1);
pub const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// The longest `retry_after` waited out (a longer one is cut to it).
pub const RETRY_AFTER_MAX: Duration = Duration::from_secs(15 * 60);
/// How long past its wait a waiter waits for its collect before it takes
/// the collect as failed: longer than the relay client's own margin
/// (15 s), so the client's error comes first.
pub const WAIT_GUARD: Duration = Duration::from_secs(20);
/// The relay client's margin past a long-poll's wait.
const CLIENT_MARGIN: Duration = Duration::from_secs(15);
/// The task's tick, and how far the wall clock may run ahead of it before
/// that counts as a sleep.
const TICK: Duration = Duration::from_secs(2);
const SLEEP_GAP: Duration = Duration::from_secs(10);

/// One collect in flight.
struct Fetch {
    id: u64,
    started: Instant,
    /// When its long-poll ends at the latest (its start plus its wait).
    ends: Instant,
    background: bool,
    task: Option<JoinHandle<()>>,
}

#[derive(Default)]
struct St {
    /// The relay this mailbox is collected at (from the first collect).
    base: Option<String>,
    queue: VecDeque<Message>,
    queued: HashSet<String>,
    /// The start of the newest collect that got through.
    ok_since: Option<Instant>,
    /// The id of the collect behind `ok_since`.
    ok_id: u64,
    /// Of the collects that ended, the one that started last: its start
    /// and its outcome.
    newest_ended: Option<(Instant, u64, Result<(), RelayError>)>,
    in_flight: Vec<Fetch>,
    next_id: u64,
    background: bool,
    /// A waiter's collect: asked at `.0`, waiting at most `.1` seconds,
    /// served by a collect whose id is at least `.2`.
    demand: Option<(Instant, u64, u64)>,
    hold_until: Option<Instant>,
    /// The last failure, as the first collect id started after it (ids
    /// order the collects by start, also within one instant): only a
    /// collect from it on lifts the hold and the count, or counts again.
    fail_epoch: Option<u64>,
    failures: u32,
    last_err: Option<RelayError>,
    running: Option<JoinHandle<()>>,
    shut: bool,
    /// Collects sent to the relay (for the load figures and the tests).
    requests: u64,
    /// Wakes from sleep that dropped the collects in flight.
    restarts: u64,
    restarted_at: Option<Instant>,
}

impl St {
    /// The evidence given with an answer: the newest good collect's start,
    /// if nothing failed after it (see the module doc).
    fn since(&self) -> Option<Instant> {
        self.ok_since.filter(|_| self.fail_epoch.is_none_or(|e| self.ok_id >= e))
    }
    fn is_demand(&self, f: &Fetch) -> bool {
        !f.background
    }
}

struct Pump<T> {
    inner: Arc<T>,
    st: Mutex<St>,
    /// Something a waiter may be waiting for happened (a collect ended).
    changed: Notify,
    /// The task should look again (a demand, a setting, an end).
    kick: Notify,
}

/// A [`Transport`] whose collects come from one task of its own (see the
/// module doc). Every other call goes straight to the inner transport.
/// Dropping it ends the task and drops what it queued, unacked.
pub struct Pumped<T: Transport + Send + Sync + 'static> {
    p: Arc<Pump<T>>,
}

/// What the app may tell the collecting task, and read of it, without the
/// link's lock.
#[derive(Clone)]
pub struct PumpHandle {
    st: Arc<dyn Control + Send + Sync>,
}

trait Control {
    fn set_background(&self, on: bool);
    fn restart(&self);
    fn has_queued(&self) -> bool;
    fn changed(&self) -> &Notify;
    fn requests(&self) -> u64;
    fn restarts(&self) -> u64;
}

impl<T: Transport + Send + Sync + 'static> Control for Pump<T> {
    fn set_background(&self, on: bool) {
        let mut st = self.lock();
        if st.background != on {
            st.background = on;
            drop(st);
            self.kick.notify_one();
        }
    }
    fn restart(&self) {
        {
            let st = self.lock();
            let now = Instant::now();
            if st.restarted_at.is_some_and(|r| now - r < SLEEP_GAP && st.in_flight.iter().all(|f| f.started >= r)) {
                // The task saw the same wake: its fresh collect stays.
                return;
            }
        }
        self.drop_in_flight();
    }
    fn has_queued(&self) -> bool {
        !self.lock().queue.is_empty()
    }
    fn changed(&self) -> &Notify {
        &self.changed
    }
    fn requests(&self) -> u64 {
        self.lock().requests
    }
    fn restarts(&self) -> u64 {
        self.lock().restarts
    }
}

impl PumpHandle {
    /// Keep a long-poll parked (a live session), or not. Turning it off
    /// doesn't cancel the one in flight: it ends by itself.
    pub fn set_background(&self, on: bool) {
        self.st.set_background(on);
    }
    /// After a sleep: drop the collects in flight and collect again at
    /// once.
    pub fn restart(&self) {
        self.st.restart();
    }
    /// Whether something is queued for the engine.
    pub fn has_queued(&self) -> bool {
        self.st.has_queued()
    }
    /// Wait until something is queued, at most `limit`; whether it is.
    pub async fn wait_queued(&self, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            let n = self.st.changed().notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if self.st.has_queued() {
                return true;
            }
            if tokio::time::timeout_at(deadline, n).await.is_err() {
                return self.st.has_queued();
            }
        }
    }
    /// Collects sent to the relay so far.
    pub fn requests(&self) -> u64 {
        self.st.requests()
    }
    /// Wakes from sleep so far.
    pub fn restarts(&self) -> u64 {
        self.st.restarts()
    }
}

impl<T: Transport + Send + Sync + 'static> Pumped<T> {
    /// Collect through one task over `inner`. The task starts with the
    /// first collect, with the background long-poll off.
    pub fn new(inner: T) -> Self {
        Pumped { p: Arc::new(Pump { inner: Arc::new(inner), st: Mutex::new(St::default()), changed: Notify::new(), kick: Notify::new() }) }
    }

    /// The handle for the app.
    pub fn handle(&self) -> PumpHandle {
        PumpHandle { st: self.p.clone() }
    }
}

impl<T: Transport + Send + Sync + 'static> Drop for Pumped<T> {
    fn drop(&mut self) {
        let mut st = self.p.lock();
        st.shut = true;
        for f in st.in_flight.drain(..) {
            if let Some(t) = f.task {
                t.abort();
            }
        }
        if let Some(t) = st.running.take() {
            t.abort();
        }
        st.queue.clear();
        st.queued.clear();
    }
}

impl<T: Transport + Send + Sync + 'static> Pump<T> {
    fn lock(&self) -> MutexGuard<'_, St> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Start the task (once), for `base`. A different base (pairing again
    /// with another relay) starts afresh: what was queued for the old one
    /// is dropped, unacked.
    fn ensure(self: &Arc<Self>, base: &str) {
        let mut st = self.lock();
        if st.shut {
            return;
        }
        if st.base.as_deref() != Some(base) {
            if st.base.is_some() {
                for f in st.in_flight.drain(..) {
                    if let Some(t) = f.task {
                        t.abort();
                    }
                }
                st.queue.clear();
                st.queued.clear();
                st.ok_since = None;
                st.newest_ended = None;
                st.hold_until = None;
                st.failures = 0;
                st.last_err = None;
                st.fail_epoch = None;
            }
            st.base = Some(base.to_string());
        }
        if st.running.is_none() {
            let me = self.clone();
            st.running = Some(tokio::spawn(async move { me.run().await }));
        }
    }

    /// The task: start what is due, then wait for a kick, a tick or the
    /// end of a hold; and look for a sleep on every turn.
    async fn run(self: Arc<Self>) {
        let mut last = (chrono::Utc::now(), Instant::now());
        loop {
            let now = (chrono::Utc::now(), Instant::now());
            let wall_ms = (now.0 - last.0).num_milliseconds();
            let mono_ms = (now.1 - last.1).as_millis() as i64;
            last = now;
            // Ahead: a sleep the timer didn't count. Behind or far ahead
            // while awake: the clock was stepped, and the evidence from
            // before (the relay took that clock) is dropped with it.
            if (wall_ms - mono_ms).abs() > SLEEP_GAP.as_millis() as i64 {
                self.drop_in_flight();
            }
            let wake = self.start_due();
            if self.lock().shut {
                return;
            }
            let wait = wake.map_or(TICK, |w| w.saturating_duration_since(Instant::now()).min(TICK));
            tokio::select! {
                _ = self.kick.notified() => {}
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }

    /// Drop the collects in flight (their connections are gone after a
    /// sleep) and the hold, so the next turn collects at once.
    fn drop_in_flight(&self) {
        let mut st = self.lock();
        for f in st.in_flight.drain(..) {
            if let Some(t) = f.task {
                t.abort();
            }
        }
        st.hold_until = None;
        st.failures = 0;
        st.fail_epoch = None;
        st.last_err = None;
        st.ok_since = None;
        st.newest_ended = None;
        st.restarts += 1;
        st.restarted_at = Some(Instant::now());
        drop(st);
        self.kick.notify_one();
        self.changed.notify_waiters();
    }

    /// Start the collects that are due; when a hold ends, if one holds
    /// them back.
    fn start_due(self: &Arc<Self>) -> Option<Instant> {
        let mut st = self.lock();
        let base = st.base.clone()?;
        if st.shut {
            return None;
        }
        let now = Instant::now();
        if let Some(h) = st.hold_until {
            if h > now {
                return Some(h);
            }
            st.hold_until = None;
        }
        if st.background && st.queue.len() < QUEUE_CAP && !st.in_flight.iter().any(|f| f.background) {
            self.start(&mut st, &base, LONG_POLL_SECS, true);
        }
        if let Some((after, wait, floor)) = st.demand {
            let wait = wait.min(LONG_POLL_SECS);
            let limit = after + Duration::from_secs(wait) + Duration::from_secs(1);
            let covered = st.in_flight.iter().any(|f| f.id >= floor && f.ends <= limit)
                || st.newest_ended.as_ref().is_some_and(|(_, id, _)| *id >= floor);
            // One demand at most: one in flight serves the later waiters.
            let demand_in_flight = st.in_flight.iter().any(|f| st.is_demand(f));
            if !covered && !demand_in_flight && st.queue.is_empty() {
                self.start(&mut st, &base, wait, false);
            }
        }
        None
    }

    fn start(self: &Arc<Self>, st: &mut St, base: &str, wait: u64, background: bool) {
        let id = st.next_id;
        st.next_id += 1;
        st.requests += 1;
        let started = Instant::now();
        let me = self.clone();
        let base = base.to_string();
        st.in_flight.push(Fetch { id, started, ends: started + Duration::from_secs(wait), background, task: None });
        let task = tokio::spawn(async move {
            let r = me.inner.collect(&base, wait, COLLECT_MAX).await;
            me.ended(id, started, r);
        });
        if let Some(f) = st.in_flight.iter_mut().find(|f| f.id == id) {
            f.task = Some(task);
        }
    }

    /// A collect ended: queue what it brought, or hold after its failure.
    fn ended(&self, id: u64, started: Instant, r: Result<Vec<Message>, RelayError>) {
        let mut st = self.lock();
        let Some(i) = st.in_flight.iter().position(|f| f.id == id) else {
            // Dropped meanwhile (a sleep, a new base, the end): it counts
            // for nothing, and what it brought comes again after its lease.
            return;
        };
        st.in_flight.swap_remove(i);
        let outcome = match r {
            Ok(msgs) => {
                // A collect that started before the last failure (another
                // one, parked meanwhile) proves nothing about it.
                if st.fail_epoch.is_none_or(|e| id >= e) {
                    st.failures = 0;
                    st.hold_until = None;
                    st.last_err = None;
                    st.fail_epoch = None;
                }
                if st.ok_since.is_none_or(|s| started >= s) {
                    st.ok_since = Some(started);
                    st.ok_id = id;
                }
                for m in msgs {
                    if st.queued.insert(m.msg_id.clone()) {
                        st.queue.push_back(m);
                    }
                }
                Ok(())
            }
            Err(e) => {
                // Collects parked before the last failure fail from the
                // same cut: one failure, so the first retry stays at once.
                // A 429 sets its hold whatever its start.
                let new = st.fail_epoch.is_none_or(|e| id >= e);
                let is_429 = matches!(e, RelayError::Relay { status: 429, .. });
                if new || is_429 {
                    if new {
                        st.failures += 1;
                    }
                    let hold = hold_after(&e, st.failures);
                    let until = (!hold.is_zero()).then(|| Instant::now() + hold);
                    st.hold_until = st.hold_until.max(until);
                    st.fail_epoch = Some(st.next_id);
                }
                st.last_err = Some(e.clone());
                Err(e)
            }
        };
        if st.newest_ended.as_ref().is_none_or(|(_, n, _)| id >= *n) {
            st.newest_ended = Some((started, id, outcome));
        }
        drop(st);
        self.changed.notify_waiters();
        self.kick.notify_one();
    }

    /// A collect for the engine (see the module doc).
    async fn collect_since(self: &Arc<Self>, base: &str, wait: u64, max: u32) -> Result<(Vec<Message>, Option<Instant>), RelayError> {
        self.ensure(base);
        let entry = Instant::now();
        let wait = wait.min(LONG_POLL_SECS);
        let deadline = entry + Duration::from_secs(wait) + WAIT_GUARD;
        // The first collect that answers this waiter: one started after
        // the call (ids order the collects by start), or the demand it
        // joined, if that began before.
        let mut floor = self.lock().next_id;
        loop {
            let n = self.changed.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            {
                let mut st = self.lock();
                if st.shut {
                    return Err(RelayError::Transport);
                }
                if !st.queue.is_empty() {
                    let take = (max.max(1) as usize).min(st.queue.len());
                    let msgs: Vec<Message> = st.queue.drain(..take).collect();
                    for m in &msgs {
                        st.queued.remove(&m.msg_id);
                    }
                    if st.demand.is_some_and(|(a, _, _)| a == entry) {
                        st.demand = None;
                    }
                    let since = st.since();
                    drop(st);
                    self.kick.notify_one();
                    return Ok((msgs, since));
                }
                if let Some((_, id, outcome)) = &st.newest_ended {
                    if *id >= floor {
                        let r = match outcome {
                            Ok(()) => Ok((Vec::new(), st.since())),
                            Err(e) => Err(e.clone()),
                        };
                        if st.demand.is_some_and(|(a, _, _)| a == entry) {
                            st.demand = None;
                        }
                        return r;
                    }
                }
                // No wait asked for, and the background long-poll is on
                // with the last collect good: it is parked, or starts
                // again at once, and what is deposited now reaches it.
                if wait == 0 && st.background && st.last_err.is_none() && st.since().is_some() {
                    return Ok((Vec::new(), st.since()));
                }
                // Held after a failure: the waiter gets that failure.
                if st.hold_until.is_some_and(|h| h > Instant::now()) {
                    if let Some(e) = &st.last_err {
                        return Err(e.clone());
                    }
                }
                // A demand in flight that ends within this wait serves it
                // (one demand at most). One that waits longer: a call with
                // no wait gets an empty answer (it is parked, and what is
                // deposited reaches it), a longer wait waits for it.
                let limit = entry + Duration::from_secs(wait) + Duration::from_secs(1);
                let joined = st.in_flight.iter().filter(|f| st.is_demand(f)).map(|f| (f.id, f.ends)).min();
                if let Some((id, ends)) = joined {
                    if ends <= limit {
                        floor = floor.min(id);
                    } else if wait == 0 {
                        return Ok((Vec::new(), st.since()));
                    }
                }
                st.demand = Some((entry, wait, floor));
            }
            self.kick.notify_one();
            if tokio::time::timeout_at(deadline, n).await.is_err() {
                let mut st = self.lock();
                if st.demand.is_some_and(|(a, _, _)| a == entry) {
                    st.demand = None;
                }
                // A demand still within its time (a longer one this waiter
                // joined): nothing came, as from an empty long-poll.
                let now = Instant::now();
                if st.in_flight.iter().any(|f| st.is_demand(f) && now < f.ends + CLIENT_MARGIN) {
                    return Ok((Vec::new(), st.since()));
                }
                // No collect got through in time: the network is gone or
                // hangs. That is the last error (no answer reads as
                // reachable until a collect after it gets through).
                st.last_err = Some(RelayError::Transport);
                st.fail_epoch = Some(st.next_id);
                return Err(RelayError::Transport);
            }
        }
    }
}

/// How long to hold the collects after the `failures`-th failure in a row,
/// `e`: a `429`'s `retry_after`; otherwise none the first time (a cut
/// connection is retried at once), then a full-jitter backoff.
pub fn hold_after(e: &RelayError, failures: u32) -> Duration {
    if let RelayError::Relay { status: 429, retry_after: Some(s), .. } = e {
        return Duration::from_secs(*s).min(RETRY_AFTER_MAX);
    }
    if failures <= 1 {
        return Duration::ZERO;
    }
    let base = BACKOFF_FIRST.saturating_mul(1 << (failures - 2).min(10)).min(BACKOFF_MAX);
    let ms = base.as_millis() as u64;
    Duration::from_millis(rand::thread_rng().gen_range(ms / 2..=ms))
}

impl<T: Transport + Send + Sync + 'static> Transport for Pumped<T> {
    fn register(&self, base: &str) -> impl Future<Output = Result<Registration, RelayError>> + Send {
        self.p.inner.register(base)
    }
    fn deposit(&self, base: &str, mailbox: &str, token: &Token, payload: &[u8]) -> impl Future<Output = Result<String, DepositError>> + Send {
        self.p.inner.deposit(base, mailbox, token, payload)
    }
    async fn collect(&self, base: &str, wait_secs: u64, max: u32) -> Result<Vec<Message>, RelayError> {
        self.p.collect_since(base, wait_secs, max).await.map(|(m, _)| m)
    }
    async fn collect_since(&self, base: &str, wait_secs: u64, max: u32) -> Result<(Vec<Message>, Option<Instant>), RelayError> {
        self.p.collect_since(base, wait_secs, max).await
    }
    /// Sent on a task of its own, and `Ok` at once: the engine calls this
    /// only after it stored the batch, one message at a time under the
    /// link's lock, and treats every ack as best effort (one that is lost
    /// brings the message again, which its dedupe recognizes). Waiting for
    /// each here held the lock for a round trip per message (DC2's ICE
    /// measurement: about 1 s for 12 at an 80 ms round trip). The task
    /// isn't aborted with the pump: what it acks is stored.
    async fn ack(&self, base: &str, msg_id: &str) -> Result<(), RelayError> {
        let (inner, base, id) = (self.p.inner.clone(), base.to_string(), msg_id.to_string());
        tokio::spawn(async move {
            let _ = inner.ack(&base, &id).await;
        });
        Ok(())
    }
    fn get_claim(&self, base: &str, claim_id: &str) -> impl Future<Output = Result<Vec<u8>, RelayError>> + Send {
        self.p.inner.get_claim(base, claim_id)
    }
    fn pair_code_salts(&self, base: &str) -> impl Future<Output = Result<Vec<PairCodeSalt>, RelayError>> + Send {
        self.p.inner.pair_code_salts(base)
    }
    fn pair_code_redeem(&self, base: &str, tags: &[(String, Zeroizing<[u8; 32]>)]) -> impl Future<Output = Result<RedeemedClaim, RelayError>> + Send {
        self.p.inner.pair_code_redeem(base, tags)
    }
}

#[cfg(test)]
mod tests;
