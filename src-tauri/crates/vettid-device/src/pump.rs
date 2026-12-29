//! One collector for this device's mailbox (CALLS-PLAN §14.4 DD5, DC2:
//! the long-poll, run without the link's lock).
//!
//! [`Pumped`] wraps a [`Transport`]. Its `collect` doesn't go to the
//! relay: a task of its own does, and it is the only one that collects
//! this mailbox. Whoever collects through `Pumped` (the engine, under the
//! link's lock: the collect loop's [`crate::session::Session::poll_now`]
//! and a request waiting for its answer in `Session::request`) takes from
//! what the task collected.
//!
//! **One parked collect.** While the session is live
//! ([`PumpHandle::set_live_until`]) the task keeps one 25 s long-poll
//! parked at the relay, and issues it again after each answer. A deposit
//! wakes it at the relay, so it reaches this desktop about one round trip
//! after the relay took it. A waiting request parks nothing: every answer
//! goes to one queue, and the request is woken when something lands there.
//! With no live session, a waiting request's own long-poll is the one
//! parked collect. Besides it there is at most one `wait=0` collect (a
//! *probe*):
//! - a call with no wait always makes one (or takes one that started after
//!   it), so no call returns empty at once without a collect;
//! - a waiter whose wait is about to end with no collect started after its
//!   call having got through makes one, so the engine has its evidence
//!   ("a collect that started after the deposit got through").
//!
//! A waiter returns at the end of its own wait, never later: what comes
//! after stays queued for the next collect, and nothing is cancelled.
//! Cancelling a parked long-poll can strand what the relay leased to it
//! until the lease ends (RELAY-PROTOCOL §6.3); only a wake from sleep does
//! that, when the connection is gone anyway.
//!
//! **Nothing is acked before it is stored.** The queue is memory only and
//! unacked: the engine stores a batch before it acks it (§8.3), as before.
//! If the app closes, the session ends or the device is unlinked between a
//! collect and the store, the queue goes with the [`Pumped`] (its tasks are
//! aborted when it is dropped) and the relay delivers those messages again
//! when their lease ends. A message taken from the queue leaves it for
//! good, so one whose store failed comes again from the relay.
//!
//! **Acks** go to one worker per pump, each `msg_id` once, still only after
//! the engine stored the batch, so they don't hold the link's lock. What
//! doesn't fit its queue ([`ACK_QUEUE`]), or is still queued when the pump
//! is dropped, is left to its lease.
//!
//! **Leases.** A batch can wait in the queue longer than its lease (the
//! lock held past it): the relay may then hand the same messages to a
//! later collect, and they are queued again (the queue holds one copy of
//! each `msg_id`; a copy the engine already took is recognized by its
//! `seen` dedupe and acked again). An ack is by `msg_id` and always `204`
//! (§6.5), whatever lease the message is under: nothing reads success into
//! it, and correctness rests on store-before-ack and the dedupe.
//!
//! **Evidence**, by [`crate::order`]: [`Transport::collect_since`] gives
//! the number of the newest collect that got through, taken when it
//! started, and only if no failure came after it and no wake since it.
//! Otherwise it gives none, and the engine takes nothing from that answer
//! about the relay or its clock.
//!
//! **Pacing**, for the parked collect:
//! - an answer with messages: issued again at once;
//! - an empty answer at the end of its wait: again at once; one well
//!   before it (a relay that answers at once, as vettid-relay does while it
//!   drains): paced like a failure;
//! - a failure of the connection: the first retry at once (collects that
//!   fail from the same cut count once), then a backoff with full jitter,
//!   1 s doubling to 30 s;
//! - a `429` or `5xx`: the longer of its `retry_after` (at most
//!   [`RETRY_AFTER_MAX`], a choice: a longer one is cut to it) and the
//!   backoff, also with `retry_after: 0`.
//!
//! During a hold a call with no wait gets the error that set it after at
//! most 1 s (so a caller that loops can't spin), and a waiter gets it at
//! the end of its wait, if it came after its call.
//!
//! **A wake** from sleep: the wall clock and the task's timer differ by
//! more than [`SLEEP_GAP`] between its turns, a turn took that much longer
//! than its tick (on Windows `Instant` counts the time asleep), or
//! [`PumpHandle::restart`]. The collects in flight are dropped, the
//! evidence from before is dropped, and a new collect starts at once. A
//! hold the relay asked for keeps what is left of it, by the wall clock.
//! A restart within [`SLEEP_GAP`] of the last one, with every collect in
//! flight started after it, does nothing.
//!
//! **A collect that panics** frees its slot, counts as a failure and wakes
//! the waiters.

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rand::Rng;
use tokio::sync::{mpsc, Notify};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::Instant;
use vettid_relay::client::{DepositError, Message, PairCodeSalt, RedeemedClaim, Registration, RelayError, Signed};
use vettid_relay::token::Token;
use zeroize::Zeroizing;

use crate::order::{self, Stamp};
use crate::transport::Transport;

/// The parked long-poll's wait (RELAY-PROTOCOL §6.3, the cap).
pub const LONG_POLL_SECS: u64 = 25;
/// The most messages one collect asks for.
pub const COLLECT_MAX: u32 = 32;
/// The most messages queued: past it the parked long-poll waits until the
/// engine takes some (a probe still collects).
pub const QUEUE_CAP: usize = 128;
/// The first backoff, doubling to [`BACKOFF_MAX`] (each with full jitter,
/// from half of it).
pub const BACKOFF_FIRST: Duration = Duration::from_secs(1);
pub const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// The longest `retry_after` waited out (a longer one is cut to it).
pub const RETRY_AFTER_MAX: Duration = Duration::from_secs(15 * 60);
/// The most acks queued for the worker.
pub const ACK_QUEUE: usize = 256;
/// An empty answer this much before its wait ended is early.
const EARLY: Duration = Duration::from_secs(1);
/// The most a call with no wait waits out a hold before it gets its error.
const HOLD_PAUSE: Duration = Duration::from_secs(1);
/// How long a call with no wait waits for its probe: longer than the
/// relay client's own margin (15 s), so the client's error comes first.
const PROBE_GUARD: Duration = Duration::from_secs(20);
/// Before a waiter's wait ends, the time left for its evidence probe.
const PROBE_LEAD: Duration = Duration::from_secs(2);
/// The task's tick, and how far its turns may drift from it before that
/// counts as a sleep.
const TICK: Duration = Duration::from_secs(2);
pub const SLEEP_GAP: Duration = Duration::from_secs(10);

/// The wall clock the pump reads (the system's; a test's own).
/// The ack worker's queue: (relay base, msg_id).
type AckSender = mpsc::Sender<(String, String)>;

pub type Wall = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Parked,
    Probe,
}

/// A collect in flight.
struct Fetch {
    /// Its number in [`crate::order`], taken when it started.
    n: u64,
    /// The transport's connections epoch when it started: under an older
    /// one it may hang on a dead connection ([`Pump::follow_renewal`]).
    epoch: u64,
    task: AbortHandle,
}

#[derive(Default)]
struct St {
    /// The relay this mailbox is collected at (from the first collect).
    base: Option<String>,
    queue: VecDeque<Message>,
    queued: HashSet<String>,
    /// The parked collect is kept while the wall clock is at or before it.
    live_until: Option<DateTime<Utc>>,
    parked: Option<Fetch>,
    probe: Option<Fetch>,
    /// With no live session: a waiter's own long-poll to start, and its
    /// wait (cleared when it starts or the waiter leaves).
    demand: Option<(u64, u64)>,
    /// The newest collect that got through since the last wake.
    ok: Option<Stamp>,
    /// The last failure, numbered when it ended, and its error.
    fail_n: Option<u64>,
    last_err: Option<RelayError>,
    /// The newest collect that ended (by start), and how.
    newest_ended: Option<(u64, Result<(), RelayError>)>,
    /// Failures (and early empty answers) in a row, for the backoff.
    level: u32,
    hold_until: Option<Instant>,
    /// A hold the relay asked for, by the wall clock: kept over a wake.
    relay_hold_wall: Option<DateTime<Utc>>,
    restart_n: Option<u64>,
    restarted_at: Option<Instant>,
    running: Option<JoinHandle<()>>,
    acker: Option<(AckSender, JoinHandle<()>)>,
    acking: HashSet<String>,
    shut: bool,
    /// Collects sent to the relay (for the load figures and the tests).
    requests: u64,
    restarts: u64,
    /// Collects dropped for new connections ([`Pump::follow_renewal`]).
    renewed: u64,
}

impl St {
    /// The evidence given with an answer (see the module doc).
    fn since(&self) -> Option<Stamp> {
        self.ok.filter(|o| self.fail_n.is_none_or(|f| o.n > f))
    }
    /// The last collect that ended failed (no good one started after it).
    fn failing(&self) -> bool {
        self.fail_n.is_some() && self.since().is_none()
    }
    fn held(&self, now: Instant) -> bool {
        self.hold_until.is_some_and(|h| h > now)
    }
    fn live(&self, wall: DateTime<Utc>) -> bool {
        self.live_until.is_some_and(|u| wall <= u)
    }
    /// Up to `max` queued messages, with the evidence.
    fn take(&mut self, max: u32) -> Option<(Vec<Message>, Option<Stamp>)> {
        if self.queue.is_empty() {
            return None;
        }
        let n = (max.max(1) as usize).min(self.queue.len());
        let msgs: Vec<Message> = self.queue.drain(..n).collect();
        for m in &msgs {
            self.queued.remove(&m.msg_id);
        }
        Some((msgs, self.since()))
    }
}

struct Pump<T> {
    inner: Arc<T>,
    st: Mutex<St>,
    /// Something a waiter may be waiting for happened.
    changed: Notify,
    /// The task should look again.
    kick: Notify,
    wall: Wall,
}

/// A [`Transport`] whose collects come from one task of its own (see the
/// module doc). Every other call but `ack` goes straight to the inner
/// transport. Dropping it ends its tasks and drops what it queued, unacked.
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
    fn set_live_until(&self, until: Option<DateTime<Utc>>);
    fn restart(&self);
    fn has_queued(&self) -> bool;
    fn ready(&self) -> bool;
    fn changed(&self) -> &Notify;
    fn requests(&self) -> u64;
    fn restarts(&self) -> u64;
    fn renewed(&self) -> u64;
    fn failing(&self) -> bool;
    fn since(&self) -> Option<Stamp>;
}

impl<T: Transport + Send + Sync + 'static> Control for Pump<T> {
    fn set_live_until(&self, until: Option<DateTime<Utc>>) {
        let mut st = self.lock();
        if st.live_until != until {
            st.live_until = until;
            drop(st);
            self.kick.notify_one();
            self.changed.notify_waiters();
        }
    }
    fn restart(&self) {
        self.wake(false);
    }
    fn ready(&self) -> bool {
        let st = self.lock();
        !st.queue.is_empty() && st.live((self.wall)())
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
    fn renewed(&self) -> u64 {
        self.lock().renewed
    }
    fn failing(&self) -> bool {
        self.lock().failing()
    }
    fn since(&self) -> Option<Stamp> {
        self.lock().since()
    }
}

impl PumpHandle {
    /// Keep a long-poll parked while the wall clock is at or before
    /// `until` (the session's live window), or not (`None`). Ending it
    /// doesn't cancel the one in flight: it ends by itself.
    pub fn set_live_until(&self, until: Option<DateTime<Utc>>) {
        self.st.set_live_until(until);
    }
    /// On, with no end, or off.
    pub fn set_background(&self, on: bool) {
        self.st.set_live_until(on.then_some(DateTime::<Utc>::MAX_UTC));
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
    /// Whether the last collect that ended failed, with no good one
    /// started after it.
    pub fn failing(&self) -> bool {
        self.st.failing()
    }

    /// The order number of the last collect that got through since the
    /// last failure and the last wake (`crate::order`), or none: what the
    /// collects prove now, for [`crate::session::Session::tend`].
    pub fn since(&self) -> Option<Stamp> {
        self.st.since()
    }
    /// Wait until something is queued while the live window is on (see
    /// [`PumpHandle::set_live_until`]), at most `limit`; whether it is.
    /// What a parked collect brings after the window ends waits for the
    /// next window, or for its lease: the collect loop doesn't take it
    /// then.
    pub async fn wait_queued(&self, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            let n = self.st.changed().notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if self.st.ready() {
                return true;
            }
            if tokio::time::timeout_at(deadline, n).await.is_err() {
                return self.st.ready();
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
    /// Collects dropped and started again on new connections so far.
    pub fn renewed(&self) -> u64 {
        self.st.renewed()
    }
}

impl<T: Transport + Send + Sync + 'static> Pumped<T> {
    /// Collect through one task over `inner`. The task starts with the
    /// first collect, with no session live.
    pub fn new(inner: T) -> Self {
        Self::with_wall(inner, Arc::new(Utc::now))
    }

    /// The same, reading the wall clock from `wall` (for tests of a step
    /// of the clock).
    pub fn with_wall(inner: T, wall: Wall) -> Self {
        Pumped { p: Arc::new(Pump { inner: Arc::new(inner), st: Mutex::new(St::default()), changed: Notify::new(), kick: Notify::new(), wall }) }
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
        for f in [st.parked.take(), st.probe.take()].into_iter().flatten() {
            f.task.abort();
        }
        if let Some(t) = st.running.take() {
            t.abort();
        }
        if let Some((_, t)) = st.acker.take() {
            t.abort();
        }
        st.queue.clear();
        st.queued.clear();
        drop(st);
        self.p.changed.notify_waiters();
    }
}

/// Aborts a task when dropped: a collect's own task goes with the task
/// that waits for it.
struct AbortOnDrop(AbortHandle);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Clears a waiter's demand when it leaves (a cancelled caller included).
struct DemandGuard<'a, T> {
    p: &'a Pump<T>,
    n: u64,
}
impl<T> Drop for DemandGuard<'_, T> {
    fn drop(&mut self) {
        let mut st = self.p.st.lock().unwrap_or_else(|p| p.into_inner());
        if st.demand.is_some_and(|(n, _)| n == self.n) {
            st.demand = None;
        }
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
                for f in [st.parked.take(), st.probe.take()].into_iter().flatten() {
                    f.task.abort();
                }
                if let Some((_, t)) = st.acker.take() {
                    t.abort();
                }
                let (live_until, running, requests, restarts) = (st.live_until, st.running.take(), st.requests, st.restarts);
                *st = St { live_until, running, requests, restarts, ..St::default() };
            }
            st.base = Some(base.to_string());
        }
        if st.running.is_none() {
            let me = self.clone();
            st.running = Some(tokio::spawn(async move { me.run().await }));
        }
    }

    /// The task: look for a sleep, start what is due, then wait for a
    /// kick, a tick or the end of a hold.
    async fn run(self: Arc<Self>) {
        let mut last = ((self.wall)(), Instant::now());
        loop {
            let now = ((self.wall)(), Instant::now());
            let wall_ms = (now.0 - last.0).num_milliseconds();
            let mono = now.1 - last.1;
            last = now;
            let gap = SLEEP_GAP.as_millis() as i64;
            if (wall_ms - mono.as_millis() as i64).abs() > gap || mono > TICK + SLEEP_GAP {
                self.wake(true);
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

    /// A wake from sleep (by the task, or the app's `restart`).
    fn wake(&self, by_task: bool) {
        let mut st = self.lock();
        let now = Instant::now();
        if !by_task {
            let fresh = |f: &Option<Fetch>, r: u64| f.as_ref().is_none_or(|f| f.n > r);
            if let (Some(r), Some(at)) = (st.restart_n, st.restarted_at) {
                if now - at < SLEEP_GAP && fresh(&st.parked, r) && fresh(&st.probe, r) {
                    // The task saw the same wake: its fresh collect stays.
                    return;
                }
            }
        }
        for f in [st.parked.take(), st.probe.take()].into_iter().flatten() {
            f.task.abort();
        }
        st.ok = None;
        st.level = 0;
        // What the relay asked for holds on, with its error: by the wall
        // clock (time asleep counts), never longer than its timer had left
        // (a clock set back can't stretch it). A backoff after a cut
        // doesn't (the connection was gone).
        let wall = (self.wall)();
        match st.relay_hold_wall {
            Some(h) if h > wall => {
                let by_wall = (h - wall).to_std().unwrap_or_default();
                let by_timer = st.hold_until.map_or(Duration::ZERO, |u| u.saturating_duration_since(now));
                st.hold_until = Some(now + by_wall.min(by_timer));
            }
            _ => {
                st.hold_until = None;
                st.relay_hold_wall = None;
                st.last_err = None;
            }
        }
        st.restarts += 1;
        st.restart_n = Some(order::next());
        // The kept connections went with the sleep (or the network).
        self.inner.drop_connections();
        st.restarted_at = Some(now);
        drop(st);
        self.kick.notify_one();
        self.changed.notify_waiters();
    }

    /// Start the parked collect if it is due; when a hold ends, if one
    /// holds it back.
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
        if st.parked.is_none() && st.queue.len() < QUEUE_CAP {
            if st.live((self.wall)()) {
                // After a failure, the retry answers at once (evidence the
                // relay is back, for "reachable" and the outbox), and the
                // next parks.
                let wait = if st.failing() { 0 } else { LONG_POLL_SECS };
                self.start(&mut st, &base, Kind::Parked, wait);
            } else if let Some((_, w)) = st.demand.take() {
                self.start(&mut st, &base, Kind::Parked, w);
            }
        }
        None
    }

    fn start(self: &Arc<Self>, st: &mut St, base: &str, kind: Kind, wait: u64) {
        // Stamped as the call is signed (the time the relay checks).
        let stamp = Stamp::at((self.wall)());
        let n = stamp.n;
        let epoch = self.inner.connections_epoch();
        st.requests += 1;
        let started = Instant::now();
        let (me, inner, base) = (self.clone(), self.inner.clone(), base.to_string());
        let task = tokio::spawn(async move {
            let job = tokio::spawn(async move { inner.collect(&base, wait, COLLECT_MAX).await });
            let _g = AbortOnDrop(job.abort_handle());
            let r = match job.await {
                Ok(r) => r,
                // A collect that panicked counts as a failure.
                Err(e) if e.is_panic() => Err(RelayError::Transport),
                Err(_) => return,
            };
            me.ended(stamp, kind, started, wait, r);
        });
        let f = Fetch { n, epoch, task: task.abort_handle() };
        match kind {
            Kind::Parked => st.parked = Some(f),
            Kind::Probe => st.probe = Some(f),
        }
    }

    /// A collect ended: queue what it brought, pace the next, or hold
    /// after its failure.
    fn ended(&self, stamp: Stamp, kind: Kind, started: Instant, wait: u64, r: Result<Vec<Message>, RelayError>) {
        let n = stamp.n;
        let mut st = self.lock();
        let slot = match kind {
            Kind::Parked => &mut st.parked,
            Kind::Probe => &mut st.probe,
        };
        if slot.as_ref().map(|f| f.n) != Some(n) {
            // Dropped meanwhile (a wake, a new base, the end): it counts
            // for nothing, and what it brought comes again after its lease.
            return;
        }
        *slot = None;
        let now = Instant::now();
        let outcome = match r {
            Ok(msgs) => {
                // A collect from before the last failure proves nothing
                // about it.
                let after_failure = st.fail_n.is_none_or(|f| n > f);
                // (For a 1 s wait, half of it: one answered at once is early.)
                let wait_d = Duration::from_secs(wait);
                let early = kind == Kind::Parked && msgs.is_empty() && wait > 0 && (now - started) + EARLY.min(wait_d / 2) < wait_d;
                if after_failure {
                    st.last_err = None;
                    st.relay_hold_wall = None;
                    if early {
                        st.level += 1;
                        st.hold_until = Some(now + backoff(st.level));
                    } else {
                        // Only a long-poll that lasted shows the relay well:
                        // a `wait=0` that got through keeps the level, so a
                        // long-poll that fails at once again is paced.
                        if wait > 0 {
                            st.level = 0;
                        }
                        st.hold_until = None;
                    }
                }
                if st.ok.is_none_or(|o| n > o.n) && st.restart_n.is_none_or(|r| n > r) {
                    st.ok = Some(stamp);
                }
                for m in msgs {
                    if st.queued.insert(m.msg_id.clone()) {
                        st.queue.push_back(m);
                    }
                }
                Ok(())
            }
            Err(e) => {
                // A failure that may be the connection's (a network change
                // leaves the kept ones on the old route): the next collect
                // opens a new one. Not after a relay's answer.
                if !matches!(e, RelayError::Relay { .. }) {
                    self.inner.drop_connections();
                }
                // Collects that were out before the last failure fail from
                // the same cut: one failure.
                let counted = st.fail_n.is_none_or(|f| n > f);
                if counted {
                    st.level += 1;
                }
                let (hold, asked) = match &e {
                    RelayError::Relay { status, retry_after, .. } => {
                        let ra = Duration::from_secs(retry_after.unwrap_or(0)).min(RETRY_AFTER_MAX);
                        (ra.max(backoff(st.level.max(1))), *status == 429 || *status >= 500)
                    }
                    _ if st.level <= 1 => (Duration::ZERO, false),
                    _ => (backoff(st.level - 1), false),
                };
                if counted || asked {
                    if !hold.is_zero() {
                        st.hold_until = st.hold_until.max(Some(now + hold));
                    }
                    if asked {
                        let until = (self.wall)() + chrono::Duration::from_std(hold).unwrap_or_default();
                        st.relay_hold_wall = st.relay_hold_wall.max(Some(until));
                    }
                }
                st.fail_n = Some(order::next());
                st.last_err = Some(e.clone());
                Err(e)
            }
        };
        if st.newest_ended.as_ref().is_none_or(|(m, _)| n > *m) {
            st.newest_ended = Some((n, outcome));
        }
        drop(st);
        self.changed.notify_waiters();
        self.kick.notify_one();
        self.follow_renewal();
    }

    /// After a call: if the transport replaced its kept connections since
    /// a collect still out started (a second attempt found one dead, or
    /// they were dropped), that collect may hang on a dead one until its
    /// timeout: drop it and start again on the new ones. Nothing else
    /// changes (the evidence, the holds and the level stay: this is no
    /// wake). What a dropped collect was leased comes again after its
    /// lease, as after a wake.
    fn follow_renewal(&self) {
        let epoch = self.inner.connections_epoch();
        let mut guard = self.lock();
        let st = &mut *guard;
        let mut dropped = false;
        for slot in [&mut st.parked, &mut st.probe] {
            if slot.as_ref().is_some_and(|f| f.epoch < epoch) {
                if let Some(f) = slot.take() {
                    f.task.abort();
                    dropped = true;
                }
            }
        }
        if dropped {
            st.renewed += 1;
            drop(guard);
            self.kick.notify_one();
            self.changed.notify_waiters();
        }
    }

    /// A collect for the engine (see the module doc).
    async fn collect_since(self: &Arc<Self>, base: &str, wait: u64, max: u32) -> Result<(Vec<Message>, Option<Stamp>), RelayError> {
        self.ensure(base);
        let entry_n = order::next();
        let entry = Instant::now();
        let _guard = DemandGuard { p: self, n: entry_n };
        let w = wait.min(LONG_POLL_SECS);
        if w == 0 {
            return self.collect_now(base, entry_n, entry, max).await;
        }
        let deadline = entry + Duration::from_secs(w);
        let probe_at = deadline - PROBE_LEAD.min(Duration::from_secs(w) / 2);
        loop {
            let n = self.changed.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            let mut kick = false;
            let hold_end;
            {
                let mut st = self.lock();
                if st.shut {
                    return Err(RelayError::Transport);
                }
                if let Some(got) = st.take(max) {
                    drop(st);
                    self.kick.notify_one();
                    return Ok(got);
                }
                let now = Instant::now();
                // A failure since this call that waiting can't mend (it
                // can't be retried as it is, or its hold outlasts this
                // wait): now.
                if let (Some(e), Some(f)) = (&st.last_err, st.fail_n) {
                    if f > entry_n && st.failing() && (!e.retryable() || st.hold_until.is_some_and(|h| h >= deadline)) {
                        return Err(e.clone());
                    }
                }
                // No live session: this waiter's own long-poll is the one
                // parked collect, for what is left of its wait less a
                // second (so it ends in time to be the evidence). Asked
                // again whenever none is parked (one cut, or ended early),
                // as the hold allows, while a second or more is left.
                let left = deadline.saturating_duration_since(now).saturating_sub(EARLY).as_secs();
                let live = st.live((self.wall)());
                if left > 0 && !live && st.parked.is_none() && st.demand.is_none() && !st.held(now) {
                    st.demand = Some((entry_n, left));
                    kick = true;
                }
                // The probe: only if no collect started after this call
                // has got through, nor (with no live session) is out: then
                // it is this waiter's own long-poll, which ends in time.
                // The live one, issued again late, may not.
                let parked_after = !live && st.parked.as_ref().is_some_and(|f| f.n > entry_n);
                if now >= probe_at && !parked_after && !st.held(now) && st.probe.is_none() && st.ok.is_none_or(|o| o.n < entry_n) {
                    self.start(&mut st, base, Kind::Probe, 0);
                }
                hold_end = st.hold_until.filter(|h| *h > now);
                if now >= deadline {
                    // The error only if it came after this call.
                    return match (&st.last_err, st.fail_n) {
                        (Some(e), Some(f)) if f > entry_n && st.failing() => Err(e.clone()),
                        _ => Ok((Vec::new(), st.since())),
                    };
                }
            }
            if kick {
                self.kick.notify_one();
            }
            let until = if Instant::now() < probe_at { probe_at } else { deadline };
            // Also at a hold's end, to ask again.
            let until = hold_end.map_or(until, |h| h.min(until));
            let _ = tokio::time::timeout_at(until, n).await;
        }
    }

    /// A collect with no wait: a probe started after the call, or the
    /// queue; during a hold, its error after at most [`HOLD_PAUSE`].
    async fn collect_now(self: &Arc<Self>, base: &str, entry_n: u64, entry: Instant, max: u32) -> Result<(Vec<Message>, Option<Stamp>), RelayError> {
        let pause_end = entry + HOLD_PAUSE;
        let guard_end = entry + PROBE_GUARD;
        loop {
            let n = self.changed.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            let until;
            {
                let mut st = self.lock();
                if st.shut {
                    return Err(RelayError::Transport);
                }
                if let Some(got) = st.take(max) {
                    drop(st);
                    self.kick.notify_one();
                    return Ok(got);
                }
                if let Some((m, outcome)) = &st.newest_ended {
                    if *m > entry_n {
                        return match outcome {
                            Ok(()) => Ok((Vec::new(), st.since())),
                            Err(e) => Err(e.clone()),
                        };
                    }
                }
                let now = Instant::now();
                if st.held(now) {
                    let end = st.hold_until.unwrap_or(now).min(pause_end);
                    if now >= end {
                        return match &st.last_err {
                            Some(e) => Err(e.clone()),
                            None => Ok((Vec::new(), st.since())),
                        };
                    }
                    until = end;
                } else {
                    if now >= guard_end {
                        // Its probe didn't end in time: the network hangs.
                        st.fail_n = Some(order::next());
                        st.last_err = Some(RelayError::Transport);
                        return Err(RelayError::Transport);
                    }
                    // A probe from before the call ends first; then this
                    // call's own.
                    if st.probe.is_none() {
                        self.start(&mut st, base, Kind::Probe, 0);
                    }
                    until = guard_end;
                }
            }
            let _ = tokio::time::timeout_at(until, n).await;
        }
    }

    /// Queue an ack for the worker, once per `msg_id`.
    fn ack(self: &Arc<Self>, base: &str, msg_id: &str) {
        let mut st = self.lock();
        if st.shut || st.acking.contains(msg_id) {
            return;
        }
        if st.acker.is_none() {
            let (tx, mut rx) = mpsc::channel::<(String, String)>(ACK_QUEUE);
            let me = self.clone();
            let worker = tokio::spawn(async move {
                while let Some((b, id)) = rx.recv().await {
                    let _ = me.inner.ack(&b, &id).await;
                    me.lock().acking.remove(&id);
                    me.follow_renewal();
                }
            });
            st.acker = Some((tx, worker));
        }
        let Some((tx, _)) = &st.acker else { return };
        // Full: left to its lease, as a lost ack is.
        if tx.try_send((base.to_string(), msg_id.to_string())).is_ok() {
            st.acking.insert(msg_id.to_string());
        }
    }
}

/// The backoff for `level` (1 or more): 1 s doubling to 30 s, with full
/// jitter from half of it.
pub fn backoff(level: u32) -> Duration {
    let base = BACKOFF_FIRST.saturating_mul(1 << level.saturating_sub(1).min(10)).min(BACKOFF_MAX);
    let ms = base.as_millis() as u64;
    Duration::from_millis(rand::thread_rng().gen_range(ms / 2..=ms))
}

impl<T: Transport + Send + Sync + 'static> Transport for Pumped<T> {
    async fn register(&self, base: &str) -> Result<Registration, RelayError> {
        let r = self.p.inner.register(base).await;
        self.p.follow_renewal();
        r
    }
    async fn deposit(&self, base: &str, mailbox: &str, token: &Token, payload: &[u8]) -> Result<String, DepositError> {
        self.deposit_signed(base, mailbox, token, payload).await.map(|(id, _)| id)
    }
    async fn deposit_signed(&self, base: &str, mailbox: &str, token: &Token, payload: &[u8]) -> Result<(String, Option<Signed>), DepositError> {
        let r = self.p.inner.deposit_signed(base, mailbox, token, payload).await;
        self.p.follow_renewal();
        r
    }
    async fn collect(&self, base: &str, wait_secs: u64, max: u32) -> Result<Vec<Message>, RelayError> {
        self.p.collect_since(base, wait_secs, max).await.map(|(m, _)| m)
    }
    async fn collect_since(&self, base: &str, wait_secs: u64, max: u32) -> Result<(Vec<Message>, Option<Stamp>), RelayError> {
        self.p.collect_since(base, wait_secs, max).await
    }
    /// To the worker, and `Ok` at once: the engine acks only after it
    /// stored the batch, under the link's lock, and treats every ack as
    /// best effort (one that is lost brings the message again, which its
    /// dedupe recognizes). Waiting for each held the lock for a round trip
    /// per message.
    async fn ack(&self, base: &str, msg_id: &str) -> Result<(), RelayError> {
        self.p.ack(base, msg_id);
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
    fn drop_connections(&self) {
        self.p.inner.drop_connections();
    }
    fn connections_epoch(&self) -> u64 {
        self.p.inner.connections_epoch()
    }
}

#[cfg(test)]
mod tests;
