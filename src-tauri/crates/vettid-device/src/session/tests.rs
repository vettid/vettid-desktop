//! The session engine against the in-memory relay and the test vault,
//! starting from a real pairing.

use std::sync::{Arc, Mutex};

use chrono::{TimeDelta, Utc};
use ed25519_dalek::SigningKey;
use vettid_relay::token::Token;
use vettid_vms::envelope::{new_ulid, Envelope, Inner, Response, Status};
use zeroize::Zeroizing;

use super::*;
use crate::store::{MemStore, Persist, StoreError};
use crate::testutil::*;

mod confirm;
mod rotation;

const DEVICE_PAIRED: &str = "device.paired";

/// A store whose saves can be made to fail.
#[derive(Default)]
struct Flaky {
    inner: MemStore,
    fail: bool,
}

impl Persist for Flaky {
    fn save(&mut self, data: &[u8]) -> Result<(), StoreError> {
        if self.fail {
            return Err(StoreError::Io);
        }
        self.inner.save(data)
    }
    fn load(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        self.inner.load()
    }
    fn clear(&mut self) -> Result<(), StoreError> {
        self.inner.clear()
    }
}

/// A paired desktop: the relay, the vault, the faults, the store.
async fn paired() -> (Arc<Mutex<Relay>>, Vault, Arc<Mutex<Faults>>, Flaky) {
    let (relay, mut vault, faults) = setup();
    let mut store = Flaky::default();
    let pairing = handshake_done(&relay, &mut vault, &faults, &mut store, Ticking::new()).await;
    let body = vault.paired_body(&vault.device_relay_key());
    vault.send(DEVICE_PAIRED, body).await;
    pairing.wait_for_approval(&mut store).await.unwrap();
    features_sent(&mut store);
    (relay, vault, faults, store)
}

/// A session opened [`DRAIN_AFTER`] ago (a short batch proves the
/// mailbox read to its end at once, as in an app that has been running);
/// [`fresh_session`] for one just opened.
fn session(relay: &Arc<Mutex<Relay>>, faults: &Arc<Mutex<Faults>>, store: &mut impl Persist, clock: Ticking) -> Session<Mem, Ticking> {
    let mut s = fresh_session(relay, faults, store, clock);
    s.opened = tokio::time::Instant::now().checked_sub(DRAIN_AFTER).expect("a clock past DRAIN_AFTER");
    s
}

fn fresh_session(relay: &Arc<Mutex<Relay>>, faults: &Arc<Mutex<Faults>>, store: &mut impl Persist, clock: Ticking) -> Session<Mem, Ticking> {
    Session::open(store, mem(relay, faults), clock).unwrap().unwrap()
}

/// The vault's side of the session: open what the desktop sent.
async fn vault_receive(vault: &mut Vault) -> Inner {
    let m = vault.next().await;
    vault.handshake.as_mut().unwrap().1.open(&Envelope::parse(&m.payload).unwrap()).unwrap()
}

fn event(kind: &str, body: &str) -> Inner {
    Inner { id: new_ulid(Utc::now()).unwrap(), kind: kind.into(), ts: Utc::now(), seq: None, response: None, exp: None, features: None, body: Zeroizing::new(body.into()) }
}

/// Seal `inner` as the vault, and deposit it from `from` (the vault's own
/// relay key unless given).
async fn vault_deposit(vault: &mut Vault, mut inner: Inner, from: Option<&Mem>) -> Vec<u8> {
    let env = vault.handshake.as_mut().unwrap().1.seal(&mut inner).unwrap();
    let to = vault.device_mailbox();
    let by = from.unwrap_or(&vault.mem);
    by.deposit(URL, &to, &Token::from_received("x".into()), &env).await.unwrap();
    env
}

#[tokio::test]
async fn sends_and_receives() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.device_id(), Some("dev-1"));
    let id = s.send(&mut store, "test.ping", r#"{"n":1}"#, false).await.unwrap();
    let got = vault_receive(&mut vault).await;
    assert_eq!((got.id.as_str(), got.kind.as_str(), got.body.as_str()), (id.as_str(), "test.ping", r#"{"n":1}"#));
    assert_eq!(got.seq, Some(3), "after hs.fin's seq 1 and device.features' 2");
    assert_eq!(s.outbox_len(), 0);
    vault_deposit(&mut vault, event("test.event", r#"{"x":true}"#), None).await;
    let events = s.poll(&mut store).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, "test.event");
    // The stored state carries on: a reopened session continues the seq.
    let mut again = session(&relay, &faults, &mut store, Ticking::new());
    again.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(vault_receive(&mut vault).await.seq, Some(4));
}

#[tokio::test]
async fn a_request_gets_its_response() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let answer = async {
        let req = vault_receive(&mut vault).await;
        // An unrelated event first: kept for the next poll.
        vault_deposit(&mut vault, event("test.event", "{}"), None).await;
        let mut resp = event("test.ask", r#"{"answer":42}"#);
        resp.response = Some(Response { re: req.id.clone(), status: Status::Ok });
        vault_deposit(&mut vault, resp, None).await;
    };
    let (got, ()) = tokio::join!(s.request(&mut store, "test.ask", "{}", TimeDelta::seconds(30)), answer);
    let got = got.unwrap();
    assert_eq!(got.body.as_str(), r#"{"answer":42}"#);
    let later = s.poll(&mut store).await.unwrap();
    assert_eq!(later.iter().map(|i| i.kind.as_str()).collect::<Vec<_>>(), ["test.event"]);
}

/// #106: a request's wait ends after its own timeout of monotonic time,
/// whatever the wall clock does. Here the clock is frozen, as a clock that
/// keeps being set back looks to the wait: the old wall-clock deadline never
/// came, and the wait went on until something else ended it (the guard
/// below). Time is paused, so empty long-polls pass at once.
#[tokio::test(start_paused = true)]
async fn a_stalled_clock_doesnt_stretch_a_request() {
    #[derive(Clone)]
    struct Frozen(DateTime<Utc>);
    impl Clock for Frozen {
        fn now(&self) -> DateTime<Utc> {
            self.0
        }
    }
    let (relay, _vault, faults, mut store) = paired().await;
    // Empty collects wait, as a relay's long-poll does, so paused time moves.
    faults.lock().unwrap().long_poll = true;
    let mut s = Session::open(&mut store, mem(&relay, &faults), Frozen(Utc::now())).unwrap().unwrap();
    let start = tokio::time::Instant::now();
    let got = tokio::time::timeout(std::time::Duration::from_secs(600), s.request(&mut store, "test.ask", "{}", TimeDelta::seconds(30))).await;
    assert!(matches!(got, Ok(Err(SessionError::TimedOut))), "ended by its own timeout: {got:?}");
    let waited = start.elapsed();
    assert!(waited >= std::time::Duration::from_secs(30) && waited <= std::time::Duration::from_secs(60), "{waited:?}");
}

/// DD5: a collect answered from one that started before a request's
/// deposit (a pump's queue) is no evidence that the request was followed
/// by a collect (`last_request_reached`, VAULT-LOCK-PLAN §3.1); one that
/// started after it is.
#[tokio::test(start_paused = true)]
async fn only_a_collect_started_after_the_deposit_confirms_a_request_reached() {
    let (relay, _vault, faults, mut store) = paired().await;
    faults.lock().unwrap().long_poll = true;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    // Every collect answers as if made before the request.
    faults.lock().unwrap().collect_started = Some(crate::order::next());
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let got = s.request(&mut store, "test.ask", "{}", TimeDelta::seconds(5)).await;
    assert_eq!(got.unwrap_err(), SessionError::TimedOut);
    assert!(!s.relay_failed(), "collects got through");
    assert!(!s.last_request_reached(), "none of them started after the deposit");
    // A collect that starts now (after the deposit) gets through.
    faults.lock().unwrap().collect_started = None;
    s.poll_now(&mut store).await.unwrap();
    assert!(s.last_request_reached());
}

/// An answer with no `since` (from a queue, nothing known about the relay
/// now) neither clears a relay failure nor a refused clock (#107 M2).
#[tokio::test(start_paused = true)]
async fn an_answer_with_no_since_proves_nothing_about_the_relay() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().collects = 1;
    assert!(s.poll_now(&mut store).await.is_err());
    assert!(s.relay_failed());
    faults.lock().unwrap().no_since = true;
    s.poll_now(&mut store).await.unwrap();
    assert!(s.relay_failed(), "still failed: no collect known to have got through");
    faults.lock().unwrap().no_since = false;
    s.poll_now(&mut store).await.unwrap();
    assert!(!s.relay_failed());
    // A refused clock stays refused through such an answer.
    faults.lock().unwrap().clock_collects = 1;
    let _ = s.poll_now(&mut store).await;
    assert!(s.clock_refused().is_some());
    faults.lock().unwrap().no_since = true;
    let _ = s.poll_now(&mut store).await;
    assert!(s.clock_refused().is_some(), "not confirmed by an answer with no since");
    faults.lock().unwrap().no_since = false;
    s.poll_now(&mut store).await.unwrap();
    assert!(s.clock_refused().is_none());
}

/// Both dedupe layers (§8.2), and §8.1's rule for unrequested responses.
#[tokio::test]
async fn duplicates_and_strays_are_dropped() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    // One envelope deposited twice: two msg_ids, one inner id.
    let env = vault_deposit(&mut vault, event("test.event", "{}"), None).await;
    let to = vault.device_mailbox();
    vault.mem.deposit(URL, &to, &Token::from_received("x".into()), &env).await.unwrap();
    // A response to nothing this device asked.
    let mut stray = event("test.ask", "{}");
    stray.response = Some(Response { re: new_ulid(Utc::now()).unwrap(), status: Status::Ok });
    vault_deposit(&mut vault, stray, None).await;
    let events = s.poll(&mut store).await.unwrap();
    assert_eq!(events.len(), 1, "one event, once");
    // The same msg_id delivered again (a lease that ran out): dropped.
    let seen = s.state.seen.keys().next().unwrap().clone();
    relay.lock().unwrap().mailboxes.get_mut(&to).unwrap().push(vettid_relay::client::Message {
        msg_id: seen,
        deposited_at: "t".into(),
        sender: vettid_relay::auth::encode_key(&vault.mem.key.verifying_key()),
        jti: None,
        payload: env,
    });
    assert!(s.poll(&mut store).await.unwrap().is_empty());
}

/// Only the vault's relay key, fresh messages, and ephemeral ones with an
/// exp count.
#[tokio::test]
async fn senders_and_freshness_are_checked() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let stranger = Mem { relay: relay.clone(), key: SigningKey::from_bytes(&[8; 32]), name: "stranger", faults: Default::default() };
    vault_deposit(&mut vault, event("test.event", "{}"), Some(&stranger)).await;
    let mut old = event("test.event", "{}");
    old.ts = Utc::now() - TimeDelta::days(17);
    vault_deposit(&mut vault, old, None).await;
    // An ephemeral type needs exp; without it, it's refused.
    let mut no_exp = event("presence.ping", "{}");
    no_exp.exp = None;
    vault_deposit(&mut vault, no_exp, None).await;
    let mut eph = event("presence.ping", "{}");
    eph.exp = Some(Utc::now() + TimeDelta::minutes(1));
    vault_deposit(&mut vault, eph, None).await;
    let events = s.poll(&mut store).await.unwrap();
    assert_eq!(events.len(), 1, "only the fresh ephemeral one with exp, from the vault");
    assert!(events[0].exp.is_some());
    assert!(!durable("presence.ping") && durable("message.send"));
}

/// §8.3: stored before acked; a failed save acks nothing and rolls back,
/// so the batch comes again and is handled once.
#[tokio::test]
async fn store_then_ack_and_roll_back() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault_deposit(&mut vault, event("test.event", "{}"), None).await;
    store.fail = true;
    assert_eq!(s.poll(&mut store).await.unwrap_err(), SessionError::Store(StoreError::Io));
    assert_eq!(relay.lock().unwrap().mailboxes[&vault.device_mailbox()].len(), 1, "not acked");
    store.fail = false;
    relay.lock().unwrap().log.clear();
    let events = s.poll(&mut store).await.unwrap();
    assert_eq!(events.len(), 1, "handled on redelivery");
    assert!(relay.lock().unwrap().mailboxes[&vault.device_mailbox()].is_empty());
}

/// A deposit that fails for now stays in the stored outbox and goes out
/// later, also from a reopened session.
#[tokio::test]
async fn the_outbox_survives_failures_and_restarts() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().temporary = 3;
    let id = s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 1);
    drop(s); // the app stops
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.outbox_len(), 1, "stored");
    faults.lock().unwrap().temporary = 0;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.outbox_len(), 0);
    assert_eq!(vault_receive(&mut vault).await.id, id);
}

/// #107: a deposit the relay refuses for this computer's clock
/// (`timestamp_stale`) is held, not dropped; the session says the clock was
/// refused, with how far off (from the relay's `Date`); the next call the
/// relay takes clears that, and the held message goes out.
#[tokio::test]
async fn a_clock_refusal_holds_the_outbox_and_says_so() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.clock_refused(), None);
    // The relay's clock is ten minutes behind this one.
    let relay_now = Utc::now().timestamp() - 600;
    {
        let mut f = faults.lock().unwrap();
        f.clock_deposits = 1;
        f.clock_date = Some(relay_now);
    }
    let id = s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "held, not dropped");
    assert!(s.take_dropped().is_empty(), "not reported lost");
    let off = s.clock_refused().expect("refused").expect("offset known");
    // (This clock moves a second on every read.)
    assert!((off - 600).abs() <= 10, "offset {off}");
    // The clock is fixed: a collect gets through, which releases the hold.
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.clock_refused(), None, "cleared by a call the relay took");
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.outbox_len(), 0);
    assert_eq!(vault_receive(&mut vault).await.id, id);
}

/// #107 (review H1): held while this clock ran ten minutes ahead, then the
/// clock is set right. Its `ts` is now more than 5 min in the future, which
/// the vault would reject after the relay took it: it is dropped and
/// reported instead, never deposited.
#[tokio::test]
async fn a_message_held_under_a_clock_ahead_is_reported_not_sent() {
    let (relay, _vault, faults, mut store) = paired().await;
    let clock = Offset::default();
    let mut s = Session::open(&mut store, mem(&relay, &faults), clock.clone()).unwrap().unwrap();
    clock.step_to(600);
    faults.lock().unwrap().clock_deposits = 1;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "held");
    let tried = faults.lock().unwrap().deposits_seen;
    clock.step_to(0);
    s.poll(&mut store).await.unwrap();
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.outbox_len(), 0);
    assert_eq!(s.take_dropped(), vec!["test.ping".to_string()], "reported");
    assert_eq!(faults.lock().unwrap().deposits_seen, tried, "never deposited");
}

/// #107 (review A): a message queued with a right clock, then the clock goes
/// ten minutes behind (a dual-boot start before the time sync; the relay
/// refuses it). The entry looks stamped ahead, but the relay hasn't taken
/// this clock, so it is kept, neither sent nor dropped; once the clock is
/// right again it is delivered.
/// The session is reopened after the clock went behind (the dual-boot
/// restart): nothing in memory holds the outbox, and the relay hasn't taken
/// this clock, so the ahead check itself must keep the entry.
#[tokio::test]
async fn a_clock_behind_for_a_while_loses_nothing() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let clock = Ticking::new();
    let mut s = session(&relay, &faults, &mut store, clock.clone());
    faults.lock().unwrap().temporary = 1;
    let id = s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "held by an unreachable relay");
    drop(s);
    clock.ticks.store(-600, std::sync::atomic::Ordering::SeqCst);
    {
        let mut f = faults.lock().unwrap();
        f.clock_deposits = 1000;
        f.clock_collects = 1000;
    }
    let mut s = session(&relay, &faults, &mut store, clock.clone());
    let tried = faults.lock().unwrap().deposits_seen;
    assert!(s.poll(&mut store).await.unwrap_err().clock_skew().is_some());
    assert_eq!(faults.lock().unwrap().deposits_seen, tried, "the ahead check stopped it, not a hold");
    assert_eq!(s.outbox_len(), 1, "kept");
    assert!(s.take_dropped().is_empty(), "not dropped");
    clock.ticks.store(0, std::sync::atomic::Ordering::SeqCst);
    {
        let mut f = faults.lock().unwrap();
        f.clock_deposits = 0;
        f.clock_collects = 0;
    }
    s.poll(&mut store).await.unwrap();
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.outbox_len(), 0);
    assert_eq!(vault_receive(&mut vault).await.id, id);
}

/// #107 (review M2): the relay took this clock earlier in the run; then,
/// with a message held, the clock jumps ten minutes back (a sleep, a VM
/// restore). The earlier confirmation is stale: the entry is kept, not
/// dropped.
#[tokio::test(start_paused = true)]
async fn a_stale_clock_confirmation_drops_nothing() {
    let (relay, _vault, faults, mut store) = paired().await;
    let clock = Ticking::new();
    let mut s = session(&relay, &faults, &mut store, clock.clone());
    // Held by the relay's own 503 (a hold a good collect doesn't release).
    faults.lock().unwrap().server_errors = 1;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "held");
    // The relay takes this clock (a good collect) while the entry is held.
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "still held");
    clock.ticks.store(-600, std::sync::atomic::Ordering::SeqCst);
    {
        let mut f = faults.lock().unwrap();
        f.clock_deposits = 1000;
        f.clock_collects = 1000;
    }
    // Past the hold, so the flush reaches the entry.
    tokio::time::advance(std::time::Duration::from_secs(60)).await;
    let tried = faults.lock().unwrap().deposits_seen;
    assert!(s.poll(&mut store).await.unwrap_err().clock_skew().is_some());
    assert_eq!(faults.lock().unwrap().deposits_seen, tried, "not deposited");
    assert_eq!(s.outbox_len(), 1, "kept");
    assert!(s.take_dropped().is_empty(), "not dropped");
}

/// #107: a collect refused for the clock fails at once with the clock
/// error (no amount without a `Date`), and the next good one clears it.
#[tokio::test]
async fn a_clock_refused_collect_says_so() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().clock_collects = 1;
    let e = s.poll(&mut store).await.unwrap_err();
    assert_eq!(e.clock_skew(), Some(None));
    assert_eq!(s.clock_refused(), Some(None));
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.clock_refused(), None);
}

/// token_revoked: this device was unlinked; nothing more is sent.
#[tokio::test]
async fn a_revoked_device_stops_sending() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().revoked = true;
    assert_eq!(s.send(&mut store, "test.ping", "{}", false).await.unwrap_err(), SessionError::Refused);
    assert!(s.is_refused());
    assert_eq!(s.send(&mut store, "test.ping", "{}", false).await.unwrap_err(), SessionError::Refused);
    let reopened = session(&relay, &faults, &mut store, Ticking::new());
    assert!(reopened.is_refused(), "stored");
    assert_eq!(reopened.outbox_len(), 0);
}

/// §8.6: a refused device still collects, where device.unlinked waits.
#[tokio::test]
async fn a_refused_device_still_collects() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().revoked = true;
    assert_eq!(s.send(&mut store, "test.ping", "{}", false).await.unwrap_err(), SessionError::Refused);
    vault_deposit(&mut vault, event("device.unlinked", "{}"), None).await;
    let events = s.poll(&mut store).await.unwrap();
    assert_eq!(events.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["device.unlinked"]);
    assert!(s.is_refused());
    assert_eq!(s.take_dropped(), ["test.ping"], "the queued message is reported as not sent");
}

/// Messages held from inside request() survive a poll that fails.
#[tokio::test]
async fn held_messages_survive_a_failing_poll() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let answer = async {
        let req = vault_receive(&mut vault).await;
        vault_deposit(&mut vault, event("test.event", "{}"), None).await;
        let mut resp = event("test.ask", "{}");
        resp.response = Some(Response { re: req.id.clone(), status: Status::Ok });
        vault_deposit(&mut vault, resp, None).await;
    };
    let (got, ()) = tokio::join!(s.request(&mut store, "test.ask", "{}", TimeDelta::seconds(30)), answer);
    got.unwrap();
    faults.lock().unwrap().collects = 5;
    let held = s.poll(&mut store).await.unwrap();
    assert_eq!(held.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["test.event"], "returned without collecting");
    assert!(s.poll(&mut store).await.is_err(), "now the collect fails");
}

/// #105: a device clock set back after the session opened doesn't hold the
/// outbox. The hold is a span of monotonic time, not a wall-clock instant:
/// with the open time as a wall-clock hold, nothing was sent until the
/// clock caught up again (2 minutes here; an hour after an hour's
/// correction).
#[tokio::test]
async fn a_clock_set_back_doesnt_hold_the_outbox() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let clock = Ticking::new();
    let mut s = session(&relay, &faults, &mut store, clock.clone());
    clock.ticks.store(-120, std::sync::atomic::Ordering::SeqCst);
    let id = s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 0, "sent at once, not held until the clock catches up");
    assert_eq!(vault_receive(&mut vault).await.id, id);
}

/// #105: a backoff hold set before the clock is set back still ends on
/// time. It is a span of monotonic time (5 s at most here), not a wall-clock
/// instant the step would push 2 minutes away. Time is paused, so the span
/// passes at once with `advance`.
#[tokio::test(start_paused = true)]
async fn a_backoff_set_before_a_clock_step_ends_on_time() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let clock = Ticking::new();
    let mut s = session(&relay, &faults, &mut store, clock.clone());
    faults.lock().unwrap().server_errors = 1;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "the 5xx left it held");
    clock.ticks.store(-120, std::sync::atomic::Ordering::SeqCst);
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "still within its backoff");
    tokio::time::advance(std::time::Duration::from_secs(6)).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.outbox_len(), 0, "sent once the backoff passed, despite the clock");
    assert_eq!(vault_receive(&mut vault).await.kind, "test.ping");
}

/// Any 429 (a full mailbox too) keeps the entry in the outbox (§8.6), and
/// its retry_after (600 s here) holds: neither another send nor a poll
/// tries it early.
#[tokio::test]
async fn a_quota_429_keeps_the_entry() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().quota = 1;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!((s.outbox_len(), s.take_dropped().len()), (1, 0));
    let tried = faults.lock().unwrap().deposits_seen;
    s.send(&mut store, "test.two", "{}", false).await.unwrap();
    s.poll(&mut store).await.unwrap();
    assert_eq!(faults.lock().unwrap().deposits_seen, tried, "held: not tried again yet");
    assert_eq!(s.outbox_len(), 2);
    s.hold_until = None;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.outbox_len(), 0);
    assert_eq!(vault_receive(&mut vault).await.kind, "test.ping");
    assert_eq!(vault_receive(&mut vault).await.kind, "test.two");
}

/// A response must have its request's type; one of another type is
/// dropped and the request keeps waiting.
#[tokio::test]
async fn a_response_has_its_requests_type() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let id = s.send(&mut store, "test.ask", "{}", true).await.unwrap();
    vault_receive(&mut vault).await;
    let mut wrong = event("test.other", "{}");
    wrong.response = Some(Response { re: id.clone(), status: Status::Ok });
    vault_deposit(&mut vault, wrong, None).await;
    assert!(s.poll(&mut store).await.unwrap().is_empty());
    let mut right = event("test.ask", "{}");
    right.response = Some(Response { re: id.clone(), status: Status::Ok });
    vault_deposit(&mut vault, right, None).await;
    assert_eq!(s.poll(&mut store).await.unwrap().len(), 1);
}

/// Ephemeral types and vault.lock never enter the stored outbox; they go
/// once. An expired outbox entry is dropped and reported.
#[tokio::test]
async fn ephemeral_and_lock_messages_are_sent_once() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    for kind in ["presence.ping", "vault.lock"] {
        assert_eq!(s.send(&mut store, kind, "{}", false).await.unwrap_err(), SessionError::NotQueueable, "{kind}");
    }
    s.send_once(&mut store, "presence.ping", "{}", Some(Utc::now() + TimeDelta::minutes(1))).await.unwrap();
    assert_eq!(vault_receive(&mut vault).await.kind, "presence.ping");
    // The exp rules, before anything is sealed: an ephemeral type needs one
    // in the future, vault.lock one at most 60 s ahead; durable types go
    // through send().
    let soon = Some(Utc::now() + TimeDelta::seconds(30));
    for (kind, exp) in [
        ("presence.ping", None),
        ("presence.ping", Some(Utc::now() - TimeDelta::seconds(1))),
        ("vault.lock", None),
        ("vault.lock", Some(Utc::now() + TimeDelta::minutes(5))),
        ("test.ping", soon),
    ] {
        assert_eq!(s.send_once(&mut store, kind, "{}", exp).await.unwrap_err(), SessionError::BadExp, "{kind} {exp:?}");
    }
    faults.lock().unwrap().temporary = 1;
    assert!(s.send_once(&mut store, "vault.lock", "{}", soon).await.is_err(), "not delivered, and not queued");
    assert_eq!(s.outbox_len(), 0);
    // An entry past its exp is dropped unsent.
    let mut late = s.inner(None, "test.ping", "{}".into(), None, Some(Utc::now() - TimeDelta::seconds(1))).unwrap();
    late.exp = Some(Utc::now() - TimeDelta::seconds(1));
    s.queue("test.ping", late).unwrap();
    s.save(&mut store).unwrap();
    s.poll(&mut store).await.unwrap();
    assert_eq!((s.outbox_len(), s.take_dropped()), (0, vec!["test.ping".to_string()]));
}

/// send() is Ok once stored, even if an older entry is then dropped; a
/// resend keeps the id; a response after a restart still finds its
/// request.
#[tokio::test]
async fn sends_resends_and_answers_after_restart() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let next = faults.lock().unwrap().deposits_seen;
    faults.lock().unwrap().deposit = Some(next);
    let first = s.send(&mut store, "test.one", "{}", false).await.unwrap();
    assert_eq!(s.take_dropped(), ["test.one"]);
    let _ = first;
    let id = s.send(&mut store, "test.ask", "{}", true).await.unwrap();
    let req = vault_receive(&mut vault).await;
    assert_eq!(req.id, id);
    let again = s.resend(&mut store, &id, "test.ask", "{}", true).await.unwrap();
    assert_eq!(again, id, "the same inner id");
    assert_eq!(vault_receive(&mut vault).await.id, id);
    drop(s); // the app stops before the answer
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let mut resp = event("test.ask", r#"{"ok":1}"#);
    resp.response = Some(Response { re: id.clone(), status: Status::Ok });
    let env = vault_deposit(&mut vault, resp, None).await;
    let got = s.poll(&mut store).await.unwrap();
    assert_eq!(got.len(), 1, "the waiting request was stored");
    // A duplicate of an answer to a request armed again is delivered.
    s.resend(&mut store, &id, "test.ask", "{}", true).await.unwrap();
    vault_receive(&mut vault).await;
    let to = vault.device_mailbox();
    vault.mem.deposit(URL, &to, &Token::from_received("x".into()), &env).await.unwrap();
    assert_eq!(s.poll(&mut store).await.unwrap().len(), 1, "the cached answer reaches the resent request");
}

/// Past the cap the oldest entry is evicted and reported; token entries
/// replace a waiting one; the refresh path stores the vault's answer.
#[tokio::test]
async fn the_outbox_cap_and_token_entries() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().temporary = 1000;
    for _ in 0..(OUTBOX_CAP + 2) {
        s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    }
    assert_eq!(s.outbox_len(), OUTBOX_CAP);
    assert_eq!(s.take_dropped().len(), 2);
    faults.lock().unwrap().temporary = 0;
    s.state.outbox.clear();
    // The vault's token to us runs low: a refresh request goes out (once
    // per hour), and the answer's token is kept.
    s.state.vault_token_exp = Utc::now() + TimeDelta::days(2);
    s.hold_until = None;
    s.poll(&mut store).await.unwrap();
    let ask = vault_receive(&mut vault).await;
    assert_eq!(ask.kind, "relay.token.refresh");
    assert!(ask.response.is_none());
    let (fresh, exp) = crate::token::mint_for_vault(&vault.mem.key, URL, &vault.device_relay_key(), Utc::now(), 0).unwrap();
    let body = vettid_vms::strict_json::Builder::new().string("kind", "standing").string("token", fresh.as_str()).finish();
    let mut answer = event("relay.token.refresh", &body);
    answer.response = Some(Response { re: ask.id.clone(), status: Status::Ok });
    vault_deposit(&mut vault, answer, None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.state.vault_token_exp, exp);
    // Two re-issues waiting: only the newest stays.
    faults.lock().unwrap().temporary = 1000;
    s.state.issued_exp = Utc::now() + TimeDelta::days(1);
    s.poll(&mut store).await.unwrap();
    s.state.issued_exp = Utc::now() + TimeDelta::days(1);
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.state.outbox.iter().filter(|o| o.kind == "relay.token.issued").count(), 1);
}

/// §7.2: the vault's refresh request gets a fresh standing token; the
/// vault's issued token replaces a shorter one; and the device re-issues
/// its own when it runs low.
#[tokio::test]
async fn tokens_are_kept_fresh() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let ask = event("relay.token.refresh", "{}");
    let ask_id = ask.id.clone();
    vault_deposit(&mut vault, ask, None).await;
    assert!(s.poll(&mut store).await.unwrap().is_empty(), "handled by the engine");
    let reply = vault_receive(&mut vault).await;
    assert_eq!(reply.response.as_ref().map(|r| r.re.as_str()), Some(ask_id.as_str()));
    let o = vettid_vms::strict_json::parse_object(reply.body.as_bytes()).unwrap();
    let token = o.string("token").unwrap();
    let device_pk = vault.device_relay_key();
    assert!(crate::token::check_from_vault(&token, &device_pk, &vault.mem.key.verifying_key(), Utc::now()).is_ok());

    s.state.vault_token_exp = Utc::now() + TimeDelta::days(20);
    let (fresh, exp) = crate::token::mint_for_vault(&vault.mem.key, URL, &device_pk, Utc::now(), 0).unwrap();
    let body = vettid_vms::strict_json::Builder::new().string("kind", "standing").string("token", fresh.as_str()).finish();
    vault_deposit(&mut vault, event("relay.token.issued", &body), None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!((s.state.vault_token.as_str(), s.state.vault_token_exp), (fresh.as_str(), exp));

    s.state.issued_exp = Utc::now() + TimeDelta::days(5);
    s.poll(&mut store).await.unwrap();
    let issued = vault_receive(&mut vault).await;
    assert_eq!(issued.kind, "relay.token.issued");
    assert!(s.state.issued_exp > Utc::now() + TimeDelta::days(29));
}

#[tokio::test]
async fn unknown_requests_get_unsupported_type() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault_deposit(&mut vault, event("future.thing", "{}"), None).await;
    let events = s.poll(&mut store).await.unwrap();
    s.reply_unsupported(&mut store, &events[0]).await.unwrap();
    let got = vault_receive(&mut vault).await;
    let r = got.response.unwrap();
    assert_eq!(r.re, events[0].id);
    assert_eq!(r.status, Status::Error { code: "unsupported_type".into(), message: None });
}

#[test]
fn a_store_with_nothing_paired_has_no_session() {
    let mut store = MemStore::default();
    let relay = Arc::new(Mutex::new(Relay::default()));
    let faults = Arc::default();
    assert!(Session::open(&mut store, mem(&relay, &faults), Ticking::new()).unwrap().is_none());
}

/// Poll up to `n` times; every event the desktop gets.
async fn poll_all(s: &mut Session<Mem, Ticking>, store: &mut impl Persist, n: usize) -> Vec<Inner> {
    let mut all = Vec::new();
    for _ in 0..n {
        all.extend(s.poll(store).await.unwrap());
    }
    all
}

/// The vault rekeys (§6.5): the desktop answers once; the vault's first
/// message of the new epoch, deposited before hs.fin, stays unacked (and
/// unseen) until hs.fin establishes the epoch, then arrives once. Both
/// sides then use the new epoch, and a late message of the old one still
/// opens.
#[tokio::test]
async fn a_vault_rekey_and_its_early_message() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let old_id = s.keys.current().id();
    vault.start_rekey().await;
    assert!(s.poll(&mut store).await.unwrap().is_empty());
    assert_eq!(vault.waiting(), 1, "one hs.resp");
    assert_eq!(s.awaiting.len(), 1);
    let fin = vault.finish_rekey().await;

    // The early message, before hs.fin.
    vault.send("test.early", r#"{"n":1}"#.into()).await;
    for _ in 0..3 {
        assert!(s.poll(&mut store).await.unwrap().is_empty());
    }
    assert_eq!(vault.device_waiting(), 1, "left unacked");
    let early_id = relay.lock().unwrap().mailboxes[&vault.device_mailbox()][0].msg_id.clone();
    assert!(!s.state.seen.contains_key(&early_id), "not marked seen");
    assert_eq!(s.keys.current().id(), old_id, "not established yet");

    vault.deposit_raw(&fin).await;
    let got = poll_all(&mut s, &mut store, 3).await;
    assert_eq!(got.iter().filter(|e| e.kind == "test.early").count(), 1, "delivered once, after hs.fin");
    assert_eq!(got.len(), 1);
    assert_eq!(vault.device_waiting(), 0);
    assert!(s.awaiting.is_empty());
    assert_ne!(s.keys.current().id(), old_id, "the new epoch is current");
    assert_eq!(s.keys.snapshot().retired.len(), 1);

    // The desktop sends in the new epoch: first its hs.confirm and
    // device.features (§6.3.1, §10.2), queued at hs.fin.
    s.send(&mut store, "test.after", "{}", false).await.unwrap();
    let m = vault_receive(&mut vault).await;
    assert_eq!((m.kind.as_str(), m.seq), ("test.after", Some(3)));
    assert_eq!(vault.take_upkeep(), [HS_CONFIRM, DEVICE_FEATURES]);

    // A late message of the old epoch still opens.
    let mut late = event("test.late", "{}");
    let env = vault.old.as_mut().unwrap().seal(&mut late).unwrap();
    vault.deposit_raw(&env).await;
    let got = s.poll(&mut store).await.unwrap();
    assert_eq!(got.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["test.late"]);

    // hs.fin deposited again: ignored, and acked.
    vault.deposit_raw(&fin).await;
    assert!(s.poll(&mut store).await.unwrap().is_empty());
    assert_eq!(vault.device_waiting(), 0);
    assert_eq!(s.keys.snapshot().retired.len(), 1, "no second activation");
}

/// A message of the new epoch that came before its hs.fin is kept in
/// memory, unacked, and handled with the batch that brings hs.fin: it
/// doesn't wait for its lease to come again (here the relay keeps it
/// leased: it is taken out of the mailbox after the first poll). At most
/// DEFERRED_KEEP are kept; one past that is left to its lease.
#[tokio::test]
async fn early_messages_of_a_new_epoch_wait_in_memory_for_its_fin() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault.start_rekey().await;
    assert!(s.poll(&mut store).await.unwrap().is_empty());
    let fin = vault.finish_rekey().await;
    let acked = relay.lock().unwrap().log.iter().filter(|l| *l == "desktop ack").count();
    for n in 0..(DEFERRED_KEEP + 1) {
        vault.send("test.early", format!(r#"{{"n":{n}}}"#)).await;
    }
    assert!(s.poll(&mut store).await.unwrap().is_empty());
    assert_eq!(s.deferred.len(), DEFERRED_KEEP, "one past the cap is left to its lease");
    assert_eq!(relay.lock().unwrap().log.iter().filter(|l| *l == "desktop ack").count(), acked, "none acked");
    assert_eq!(vault.device_waiting(), DEFERRED_KEEP + 1, "all still at the relay");
    // Leased elsewhere: gone from the mailbox for now.
    let mb = vault.device_mailbox();
    relay.lock().unwrap().mailboxes.get_mut(&mb).unwrap().clear();
    vault.deposit_raw(&fin).await;
    let got = s.poll(&mut store).await.unwrap();
    assert_eq!(got.iter().filter(|e| e.kind == "test.early").count(), DEFERRED_KEEP, "handled with the hs.fin");
    assert!(s.deferred.is_empty());
}

/// tend does a poll's own work with no collect: an outbox entry that is
/// due goes out, and a token near its end gets its refresh request, with
/// nothing coming in.
#[tokio::test]
async fn tend_sends_the_due_outbox_and_the_token_refresh_without_a_collect() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().temporary = 1;
    let id = s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "held");
    s.hold_until = None;
    s.tend(&mut store, None).await.unwrap();
    assert_eq!(s.outbox_len(), 0, "sent by tend");
    assert_eq!(vault_receive(&mut vault).await.id, id);

    s.state.vault_token_exp = Utc::now() + TimeDelta::days(2);
    s.tend(&mut store, None).await.unwrap();
    assert_eq!(vault_receive(&mut vault).await.kind, "relay.token.refresh");
}

/// A restart between hs.resp and hs.fin: the waiting rekey is stored, and
/// the reopened session takes hs.fin and the new epoch's messages.
#[tokio::test]
async fn a_rekey_survives_a_restart() {
    let (relay, mut vault, faults, mut store) = paired().await;
    {
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        vault.start_rekey().await;
        s.poll(&mut store).await.unwrap();
    }
    let fin = vault.finish_rekey().await;
    vault.send("test.early", "{}".into()).await;
    vault.deposit_raw(&fin).await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.awaiting.len(), 1, "restored");
    let got = poll_all(&mut s, &mut store, 3).await;
    assert_eq!(got.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["test.early"]);
    // The established keyring is stored too.
    drop(s);
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    assert!(s.awaiting.is_empty());
    s.send(&mut store, "test.after", "{}", false).await.unwrap();
    assert_eq!(vault_receive(&mut vault).await.kind, "test.after");
}

/// One hs.resp per hs.init (§6.3): a retransmission is skipped while the
/// answer waits in the outbox, and after it went out.
#[tokio::test]
async fn a_retransmitted_init_is_answered_once() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let init = vault.start_rekey().await;
    faults.lock().unwrap().temporary = 1;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "hs.resp queued");
    let init_id = s.state.outbox[0].re.clone().expect("tagged with its hs.init");
    assert!(!s.state.seen_inner.contains_key(&init_id), "not handled until the relay takes hs.resp");
    vault.deposit_raw(&init).await;
    s.hold_until = None;
    s.poll(&mut store).await.unwrap();
    assert_eq!((s.outbox_len(), vault.waiting(), s.awaiting.len()), (0, 1, 1), "the queued answer went, once");
    assert!(s.state.seen_inner.contains_key(&init_id));
    vault.deposit_raw(&init).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!((vault.waiting(), s.awaiting.len()), (1, 1), "after it went: skipped");
    // And the one answer finishes the rekey.
    let fin = vault.finish_rekey().await;
    vault.deposit_raw(&fin).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.awaiting.is_empty());
}

/// An hs.resp the relay refuses for good leaves its hs.init unhandled, so
/// the vault's retransmission is answered.
#[tokio::test]
async fn a_dropped_resp_lets_the_init_be_answered_again() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let init = vault.start_rekey().await;
    let next = faults.lock().unwrap().deposits_seen;
    faults.lock().unwrap().deposit = Some(next);
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.take_dropped(), ["hs.resp"]);
    assert_eq!((vault.waiting(), s.awaiting.len()), (0, 0), "it can't finish: it stops waiting");
    vault.deposit_raw(&init).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!((vault.waiting(), s.awaiting.len()), (1, 1), "answered this time");
}

/// If the batch can't be stored, nothing of the rekey happens: no ack, no
/// hs.resp, no waiting responder; it's answered when storing works again.
#[tokio::test]
async fn a_rekey_batch_rolls_back() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault.start_rekey().await;
    store.fail = true;
    assert!(matches!(s.poll(&mut store).await, Err(SessionError::Store(_))));
    assert_eq!((vault.device_waiting(), vault.waiting(), s.awaiting.len(), s.outbox_len()), (1, 0, 0, 0));
    store.fail = false;
    s.poll(&mut store).await.unwrap();
    assert_eq!((vault.device_waiting(), vault.waiting(), s.awaiting.len()), (0, 1, 1));
}

/// The waiting rekeys are capped; the oldest is aborted. A rekey under a
/// retired epoch isn't answered.
#[tokio::test]
async fn waiting_rekeys_are_capped() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    for _ in 0..MAX_AWAITING + 2 {
        vault.start_rekey().await;
    }
    poll_all(&mut s, &mut store, 2).await;
    assert_eq!(s.awaiting.len(), MAX_AWAITING);
    // The two oldest were aborted in the same batch, before their answers
    // went out: those don't go at all.
    assert_eq!((vault.waiting(), s.outbox_len()), (MAX_AWAITING, 0));
}

/// Finishing one rekey ends the others answered under the old epoch:
/// they stop waiting.
#[tokio::test]
async fn an_established_rekey_ends_the_others() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    vault.next().await; // the vault abandons that one
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.awaiting.len(), 2);
    let fin = vault.finish_rekey().await;
    vault.deposit_raw(&fin).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.awaiting.is_empty());
    s.send(&mut store, "test.after", "{}", false).await.unwrap();
    assert_eq!(vault_receive(&mut vault).await.kind, "test.after");
}

/// A clock that goes back (it was fast at the rekey) leaves the stored
/// state readable; an hs.fin that is ahead of the slow clock stays unacked
/// like the new epoch's messages, and both are handled once the clock is
/// right.
#[tokio::test]
async fn a_clock_that_goes_back() {
    let (relay, mut vault, faults, mut store) = paired().await;
    {
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        vault.start_rekey().await;
        s.poll(&mut store).await.unwrap();
    }
    let fin = vault.finish_rekey().await;
    vault.send("test.early", "{}".into()).await;
    vault.deposit_raw(&fin).await;
    {
        let mut s = session(&relay, &faults, &mut store, Ticking::offset(-7200));
        assert_eq!(s.awaiting.len(), 1, "opened, not refused");
        assert!(poll_all(&mut s, &mut store, 2).await.is_empty());
        assert_eq!(vault.device_waiting(), 2, "hs.fin and the early message wait");
        assert_eq!(s.awaiting.len(), 1);
    }
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let got = poll_all(&mut s, &mut store, 3).await;
    assert_eq!(got.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["test.early"]);
    assert!(s.awaiting.is_empty());
    drop(s);
    // With a retired epoch stored, a slow clock still opens the state.
    let mut s = session(&relay, &faults, &mut store, Ticking::offset(-7200));
    assert_eq!(s.keys.snapshot().retired.len(), 1);
    s.send(&mut store, "test.after", "{}", false).await.unwrap();
}

/// A batch whose hs.fin activated the epoch, but couldn't be stored, rolls
/// back to waiting; hs.fin comes again and establishes it.
#[tokio::test]
async fn an_activation_rolls_back() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let old_id = s.keys.current().id();
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    let fin = vault.finish_rekey().await;
    vault.deposit_raw(&fin).await;
    store.fail = true;
    assert!(s.poll(&mut store).await.is_err());
    assert_eq!((s.keys.current().id(), s.awaiting.len(), vault.device_waiting()), (old_id, 1, 1));
    store.fail = false;
    s.poll(&mut store).await.unwrap();
    assert_ne!(s.keys.current().id(), old_id);
    assert!(s.awaiting.is_empty());
}

/// Junk addressed to the waiting rekey's keys (a tampered hs.fin) is acked
/// and changes nothing; the real hs.fin still finishes it.
#[tokio::test]
async fn junk_for_a_waiting_rekey() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    let fin = vault.finish_rekey().await;
    let mut junk = fin.clone();
    let n = junk.len();
    junk[n - 1] ^= 1;
    vault.deposit_raw(&junk).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!((vault.device_waiting(), s.awaiting.len()), (0, 1));
    vault.deposit_raw(&fin).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.awaiting.is_empty());
}

/// After 16 days a waiting rekey is dropped, and its epoch's message is
/// acked instead of waiting for ever.
#[tokio::test]
async fn a_rekey_that_never_finishes() {
    let (relay, mut vault, faults, mut store) = paired().await;
    {
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        vault.start_rekey().await;
        s.poll(&mut store).await.unwrap();
    }
    vault.finish_rekey().await;
    vault.send("test.early", "{}".into()).await;
    let mut s = session(&relay, &faults, &mut store, Ticking::offset(17 * 24 * 3600));
    assert!(s.poll(&mut store).await.unwrap().is_empty());
    assert_eq!((vault.device_waiting(), s.awaiting.len()), (0, 0));
}

/// A refused device answers no rekey.
#[tokio::test]
async fn a_refused_device_answers_no_rekey() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().revoked = true;
    assert_eq!(s.send(&mut store, "test.ping", "{}", false).await.unwrap_err(), SessionError::Refused);
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!((vault.waiting(), s.awaiting.len(), s.outbox_len()), (0, 0, 0));
}

/// A state stored before rekeys (no retired epochs, waiting rekeys or
/// outbox `re`) still opens.
#[tokio::test]
async fn a_state_from_before_rekeys_opens() {
    let (relay, mut vault, faults, mut store) = paired().await;
    {
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        faults.lock().unwrap().temporary = 1;
        s.send(&mut store, "test.ping", "{}", false).await.unwrap();
        assert_eq!(s.outbox_len(), 1);
    }
    let data = store.inner.data.clone().unwrap();
    let mut v: serde_json::Value = serde_json::from_slice(&data).unwrap();
    let o = v.as_object_mut().unwrap();
    assert!(o.remove("retired").is_some() && o.remove("awaiting").is_some());
    o["outbox"][0].as_object_mut().unwrap().remove("re");
    store.inner.data = Some(Zeroizing::new(serde_json::to_vec(&v).unwrap()));
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!((s.outbox_len(), s.awaiting.len()), (1, 0));
    s.poll(&mut store).await.unwrap();
    assert_eq!(vault_receive(&mut vault).await.kind, "test.ping");
}

/// A rekey hs.init sealed under the old epoch after the new one is up:
/// not answered (only the current epoch may be rekeyed).
#[tokio::test]
async fn no_rekey_from_a_retired_epoch() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    let fin = vault.finish_rekey().await;
    vault.deposit_raw(&fin).await;
    s.poll(&mut store).await.unwrap();
    // The vault uses the new epoch: it is confirmed, and the old one
    // retired (§6.3.1).
    vault.send("test.event", "{}".into()).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.keys.current_confirmed() && s.keys.confirmed().is_none());
    // The vault's old epoch starts another rekey.
    let current = vault.handshake.as_mut().unwrap().1.snapshot();
    let old = vault.old.take().unwrap();
    vault.handshake.as_mut().unwrap().1 = old;
    vault.start_rekey().await;
    vault.handshake.as_mut().unwrap().1 = vettid_vms::handshake::Epoch::restore(current);
    s.poll(&mut store).await.unwrap();
    assert_eq!((vault.waiting(), s.awaiting.len()), (0, 0));
    assert_eq!(vault.device_waiting(), 0, "acked and dropped");
}

/// An hs.resp evicted from a full outbox ends its rekey (it can't be
/// finished).
#[tokio::test]
async fn an_evicted_resp_ends_its_rekey() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().temporary = 1000;
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!((s.awaiting.len(), s.outbox_len()), (1, 1));
    for _ in 0..OUTBOX_CAP {
        s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    }
    assert_eq!((s.awaiting.len(), s.outbox_len()), (0, OUTBOX_CAP));
    assert_eq!(s.take_dropped(), ["hs.resp"]);
}

/// A stored state with more than MAX_AWAITING waiting rekeys opens with the
/// newest, and the others' queued hs.resp don't go out.
#[tokio::test]
async fn open_trims_the_waiting_rekeys() {
    let (relay, mut vault, faults, mut store) = paired().await;
    {
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        faults.lock().unwrap().temporary = 1000;
        for _ in 0..MAX_AWAITING {
            vault.start_rekey().await;
        }
        s.poll(&mut store).await.unwrap();
        assert_eq!((s.awaiting.len(), s.outbox_len()), (MAX_AWAITING, MAX_AWAITING));
    }
    // One more, older than the rest, with its queued answer.
    let mut v: serde_json::Value = serde_json::from_slice(&store.inner.data.clone().unwrap()).unwrap();
    let mut extra = v["awaiting"][0].clone();
    extra["init"] = serde_json::json!("01JB2Z6V9K3M4N5P6Q7R8S9T0Z");
    v["awaiting"].as_array_mut().unwrap().insert(0, extra);
    let mut resp = v["outbox"][0].clone();
    resp["re"] = serde_json::json!("01JB2Z6V9K3M4N5P6Q7R8S9T0Z");
    v["outbox"].as_array_mut().unwrap().push(resp);
    store.inner.data = Some(Zeroizing::new(serde_json::to_vec(&v).unwrap()));
    let s = session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.awaiting.len(), MAX_AWAITING);
    assert!(s.awaiting.iter().all(|w| w.init != "01JB2Z6V9K3M4N5P6Q7R8S9T0Z"));
    assert_eq!(s.outbox_len(), MAX_AWAITING, "its answer is out of the outbox");
}

/// `device.unlinked` (§7.4): stored before its ack, returned again after a
/// restart until handled, and the device is refused from then on, with
/// the reason. Nothing is erased by the engine.
#[tokio::test]
async fn unlinked_is_kept_until_handled() {
    let (relay, mut vault, faults, mut store) = paired().await;
    {
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        faults.lock().unwrap().temporary = 1;
        s.send(&mut store, "test.ping", "{}", false).await.unwrap();
        assert_eq!(s.outbox_len(), 1);
        vault_deposit(&mut vault, event("device.unlinked", r#"{"reason":"removed"}"#), None).await;
        let got = s.poll(&mut store).await.unwrap();
        assert_eq!(got.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["device.unlinked"]);
        assert_eq!(vault.device_waiting(), 0, "acked once stored");
        assert!(s.is_refused());
        assert_eq!(s.unlinked(), Some("removed"));
        assert_eq!((s.outbox_len(), s.take_dropped()), (0, vec!["test.ping".to_string()]));
        assert!(s.poll(&mut store).await.unwrap().is_empty(), "returned once per session");
        assert_eq!(s.send(&mut store, "test.ping", "{}", false).await.unwrap_err(), SessionError::Refused);
    }
    // A crash before the app acted: it comes again.
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.unlinked(), Some("removed"));
    let got = s.poll(&mut store).await.unwrap();
    assert_eq!(got.len(), 1);
    s.handled(&mut store, &got[0].id).unwrap();
    assert!(store.inner.data.is_some(), "not erased by the engine");
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    assert!(s.poll(&mut store).await.unwrap().is_empty());
    assert_eq!((s.unlinked(), s.is_refused()), (Some("removed"), true), "still removed");
}

/// If the batch can't be stored, `device.unlinked` isn't acked and nothing
/// changes; a failed `handled` keeps the event.
#[tokio::test]
async fn unlinked_rolls_back() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault_deposit(&mut vault, event("device.unlinked", "{}"), None).await;
    store.fail = true;
    assert!(s.poll(&mut store).await.is_err());
    assert_eq!((vault.device_waiting(), s.is_refused(), s.unlinked()), (1, false, None));
    store.fail = false;
    let got = s.poll(&mut store).await.unwrap();
    assert_eq!(s.unlinked(), Some(""), "no reason given");
    store.fail = true;
    assert!(s.handled(&mut store, &got[0].id).is_err());
    store.fail = false;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.poll(&mut store).await.unwrap().len(), 1, "still in the inbox");
}

/// The inbox holds at most INBOX_CAP events: one more is left unacked
/// (not dropped), and taken once the app has handled one.
#[tokio::test]
async fn the_inbox_is_capped() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    for n in 0..INBOX_CAP + 1 {
        vault_deposit(&mut vault, event("test.inbox", &format!(r#"{{"n":{n}}}"#)), None).await;
    }
    let mut got = Vec::new();
    for _ in 0..4 {
        got.extend(s.poll(&mut store).await.unwrap());
    }
    assert_eq!((got.len(), s.state.inbox.len(), vault.device_waiting()), (INBOX_CAP, INBOX_CAP, 1));
    assert!(!s.is_refused(), "an inbox event doesn't refuse");
    s.handled(&mut store, &got[0].id).unwrap();
    let more = s.poll(&mut store).await.unwrap();
    assert_eq!((more.len(), vault.device_waiting()), (1, 0));
    assert_eq!(more[0].body.as_str(), format!(r#"{{"n":{}}}"#, INBOX_CAP));
}

/// `device.unlinked` isn't held back by a full inbox; a repeat (the same
/// notice again) and a later one add nothing; one as a response doesn't
/// unlink.
#[tokio::test]
async fn unlinked_edge_cases() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    // As a response to nothing asked: dropped, not an unlink.
    let mut as_response = event("device.unlinked", "{}");
    as_response.response = Some(Response { re: "01JB2Z6V9K3M4N5P6Q7R8S9T0V".into(), status: Status::Ok });
    vault_deposit(&mut vault, as_response, None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.unlinked(), None);
    for n in 0..INBOX_CAP {
        vault_deposit(&mut vault, event("test.inbox", &format!(r#"{{"n":{n}}}"#)), None).await;
    }
    poll_all(&mut s, &mut store, 3).await;
    assert_eq!(s.state.inbox.len(), INBOX_CAP);
    let env = vault_deposit(&mut vault, event("device.unlinked", r#"{"reason":"removed"}"#), None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!((s.unlinked(), vault.device_waiting(), s.state.inbox.len()), (Some("removed"), 0, 1), "the waiting rotations are dropped");
    vault.deposit_raw(&env).await;
    vault_deposit(&mut vault, event("device.unlinked", r#"{"reason":"other"}"#), None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!((s.unlinked(), vault.device_waiting(), s.state.inbox.len()), (Some("removed"), 0, 1), "the waiting rotations are dropped");
}

/// Unlinking ends a waiting rekey and takes its queued answer out; a
/// request in progress returns Refused, and the notice waits for the next
/// poll.
#[tokio::test]
async fn unlinked_ends_rekeys_and_requests() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().temporary = 1;
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!((s.awaiting.len(), s.outbox_len()), (1, 1));
    s.hold_until = None;
    faults.lock().unwrap().temporary = 1000;
    vault_deposit(&mut vault, event("device.unlinked", "{}"), None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!((s.awaiting.len(), s.outbox_len()), (0, 0));
    // A request: refused at once now.
    assert_eq!(s.request(&mut store, "test.ask", "{}", REQUEST_TIMEOUT).await.unwrap_err(), SessionError::Refused);
}

#[tokio::test]
async fn a_request_interrupted_by_an_unlink() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault_deposit(&mut vault, event("device.unlinked", r#"{"reason":"removed"}"#), None).await;
    assert_eq!(s.request(&mut store, "test.ask", "{}", REQUEST_TIMEOUT).await.unwrap_err(), SessionError::Refused);
    let got = s.poll(&mut store).await.unwrap();
    assert_eq!(got.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["device.unlinked"]);
}

/// After a restart with the relay out of reach, the stored inbox is still
/// returned.
#[tokio::test]
async fn the_inbox_without_the_relay() {
    let (relay, mut vault, faults, mut store) = paired().await;
    {
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        vault_deposit(&mut vault, event("device.unlinked", "{}"), None).await;
        s.poll(&mut store).await.unwrap();
    }
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().collects = 2;
    assert_eq!(s.poll(&mut store).await.unwrap().len(), 1);
    assert!(s.poll(&mut store).await.is_err(), "nothing more to return: the relay error");
}

/// Inbox events come first in a poll's result.
#[tokio::test]
async fn inbox_events_come_first() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault_deposit(&mut vault, event("test.before", "{}"), None).await;
    vault_deposit(&mut vault, event("test.inbox", "{}"), None).await;
    let got = s.poll(&mut store).await.unwrap();
    assert_eq!(got.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["test.inbox", "test.before"]);
}

/// A deeply nested inbox body doesn't make the stored state unreadable.
#[tokio::test]
async fn a_deep_inbox_body_still_loads() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let depth = 29;
    let body = format!("{}{}", r#"{"a":"#.repeat(depth), "1".to_string() + &"}".repeat(depth));
    {
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        vault_deposit(&mut vault, event("test.inbox", &body), None).await;
        assert_eq!(s.poll(&mut store).await.unwrap().len(), 1);
    }
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let got = s.poll(&mut store).await.unwrap();
    assert_eq!(got[0].body.as_str(), body);
}

/// A state stored before the inbox opens.
#[tokio::test]
async fn a_state_from_before_the_inbox_opens() {
    let (relay, _vault, faults, mut store) = paired().await;
    drop(session(&relay, &faults, &mut store, Ticking::new()));
    let mut v: serde_json::Value = serde_json::from_slice(&store.inner.data.clone().unwrap()).unwrap();
    let o = v.as_object_mut().unwrap();
    assert!(o.remove("inbox").is_some());
    assert!(o.remove("unlinked").is_none(), "absent while linked");
    store.inner.data = Some(Zeroizing::new(serde_json::to_vec(&v).unwrap()));
    let s = session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!((s.unlinked(), s.state.inbox.len()), (None, 0));
}

/// Once unlinked, other inbox events are acked and dropped; a body over
/// INBOX_MAX_BODY is left unacked, except a removal, which unlinks and is
/// kept with its reason only; a raw reason out of bounds is kept empty;
/// pending_inbox lists what waits.
#[tokio::test]
async fn inbox_limits_and_a_removed_device() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let big = format!(r#"{{"pad":"{}"}}"#, "x".repeat(INBOX_MAX_BODY));
    vault_deposit(&mut vault, event("test.inbox", &big), None).await;
    vault_deposit(&mut vault, event("test.inbox", "{}"), None).await;
    let got = s.poll(&mut store).await.unwrap();
    assert_eq!((got.len(), vault.device_waiting()), (1, 1), "the large one waits at the relay");
    assert_eq!(s.pending_inbox().len(), 1);
    // A removal with a large body and an odd reason: unlinks.
    let odd = format!(r#"{{"reason":"{}","pad":"{}"}}"#, "r".repeat(100), "x".repeat(INBOX_MAX_BODY));
    vault_deposit(&mut vault, event("device.unlinked", &odd), None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.unlinked(), Some(""), "a reason out of bounds is kept empty");
    // It came first in that batch (still linked then); the next takes it.
    s.poll(&mut store).await.unwrap();
    assert_eq!(vault.device_waiting(), 0, "the large rotation is acked and dropped once removed");
    let kinds: Vec<_> = s.pending_inbox().iter().map(|e| (e.kind.as_str(), e.body.as_str())).collect();
    assert_eq!(kinds, [("device.unlinked", r#"{"reason":""}"#)]);
    vault_deposit(&mut vault, event("test.inbox", "{}"), None).await;
    assert!(s.poll(&mut store).await.unwrap().is_empty());
    assert_eq!((vault.device_waiting(), s.pending_inbox().len()), (0, 1));
}

/// An inbox entry that no longer parses is dropped on load, and the keys
/// are kept.
#[tokio::test]
async fn a_broken_inbox_entry_is_dropped_on_load() {
    let (relay, mut vault, faults, mut store) = paired().await;
    {
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        vault_deposit(&mut vault, event("test.inbox", "{}"), None).await;
        vault_deposit(&mut vault, event("test.inbox", r#"{"n":2}"#), None).await;
        s.poll(&mut store).await.unwrap();
        assert_eq!(s.pending_inbox().len(), 2);
    }
    let mut v: serde_json::Value = serde_json::from_slice(&store.inner.data.clone().unwrap()).unwrap();
    v["inbox"][0]["inner"] = serde_json::json!("not an inner");
    store.inner.data = Some(Zeroizing::new(serde_json::to_vec(&v).unwrap()));
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.pending_inbox().len(), 1);
    assert_eq!(s.pending_inbox()[0].body.as_str(), r#"{"n":2}"#);
    s.send(&mut store, "test.after", "{}", false).await.unwrap();
    assert_eq!(vault_receive(&mut vault).await.kind, "test.after", "the keys survived");
}

/// #81: a failed collect makes the next poll wait (full jitter, doubling
/// to the cap), and a collect that works resets it. Time is paused, so the
/// waits pass at once.
#[tokio::test(start_paused = true)]
async fn failed_collects_back_off_and_a_good_one_resets() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().collects = 6;
    let start = tokio::time::Instant::now();
    for _ in 0..6 {
        assert!(s.poll(&mut store).await.is_err());
    }
    assert_eq!(s.collect_backoff, COLLECT_MAX_BACKOFF, "1, 2, 4, 8, 16, then the 30 s cap");
    assert!(start.elapsed() <= std::time::Duration::from_secs(1 + 2 + 4 + 8 + 16 + 25), "each wait within its cap");
    assert!(start.elapsed() > std::time::Duration::ZERO, "the polls did wait");
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.collect_backoff, COLLECT_MAX_BACKOFF, "a good probe alone doesn't reset it");
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.collect_backoff, COLLECT_BACKOFF, "a good long-poll does");
}

/// #86: deposits held only by this session's own backoff after transport
/// failures go out as soon as a collect works again, not minutes later.
#[tokio::test]
async fn an_outbox_held_after_transport_failures_goes_out_when_the_relay_answers() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    s.outbox_backoff = TimeDelta::minutes(5);
    faults.lock().unwrap().temporary = 1;
    let id = s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "held for minutes by the backoff");
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.outbox_len(), 0, "the relay answered: sent at once");
    assert_eq!(s.outbox_backoff, OUTBOX_BACKOFF);
    assert_eq!(vault_receive(&mut vault).await.id, id);
}

/// #81 review: a hold from the relay's own answer (a 5xx, a 429 with no
/// retry_after) is kept after a good collect: the outbox backoff still
/// spaces those out; only an unreachable relay's hold is released.
#[tokio::test]
async fn a_hold_from_the_relays_own_answer_survives_a_good_collect() {
    for (server, limited) in [(1, 0), (0, 1)] {
        let (relay, mut vault, faults, mut store) = paired().await;
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        s.outbox_backoff = TimeDelta::minutes(5);
        {
            let mut f = faults.lock().unwrap();
            f.server_errors = server;
            f.rate_limited = limited;
        }
        s.send(&mut store, "test.ping", "{}", false).await.unwrap();
        let tried = faults.lock().unwrap().deposits_seen;
        s.poll(&mut store).await.unwrap();
        assert_eq!(faults.lock().unwrap().deposits_seen, tried, "held: not tried again on the good collect");
        assert_eq!(s.outbox_len(), 1);
        s.hold_until = None;
        s.poll(&mut store).await.unwrap();
        assert_eq!(s.outbox_len(), 0);
        assert_eq!(vault_receive(&mut vault).await.kind, "test.ping");
    }
}

/// #81 review: the wait after a failed collect stays within its cap, keeps
/// to what the relay asked for, and leaves out the time already spent.
#[test]
fn the_collect_wait_is_bounded() {
    use std::time::Duration as D;
    for _ in 0..200 {
        let w = collect_wait(D::from_secs(8), D::ZERO, D::ZERO);
        assert!(w <= D::from_secs(8));
    }
    assert_eq!(collect_wait(D::from_secs(8), D::from_secs(8), D::ZERO), D::from_secs(8), "the relay's retry_after");
    assert_eq!(collect_wait(D::from_secs(8), D::from_secs(8), D::from_secs(3)), D::from_secs(5), "less the time spent");
    assert_eq!(collect_wait(D::from_secs(8), D::from_secs(8), D::from_secs(20)), D::ZERO);
    let seen: std::collections::HashSet<_> = (0..50).map(|_| collect_wait(D::from_secs(8), D::ZERO, D::ZERO)).collect();
    assert!(seen.len() > 1, "jittered");
}

/// #86 (lead review): after the relay was out of reach, the first collect
/// that works doesn't long-poll, so a held deposit goes out at once, not a
/// long-poll (25 s) later. The fake relay long-polls here, in paused time.
#[tokio::test(start_paused = true)]
async fn after_a_failed_collect_the_next_one_is_a_probe() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    {
        let mut f = faults.lock().unwrap();
        f.temporary = 1;
        f.collects = 1;
        f.long_poll = true;
    }
    let id = s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "held");
    assert!(s.poll(&mut store).await.is_err(), "the relay still out of reach");
    let back = tokio::time::Instant::now();
    s.poll(&mut store).await.unwrap();
    assert!(back.elapsed() < std::time::Duration::from_secs(5), "no long-poll before the deposit");
    assert_eq!(s.outbox_len(), 0, "sent on the first good collect");
    assert_eq!(vault_receive(&mut vault).await.id, id);
    assert!(!s.probe_next, "long-polls again from here");
}

/// Every save, as `device.enc` would hold it.
struct Recording<'a> {
    inner: &'a mut Flaky,
    saves: Vec<Vec<u8>>,
}

impl Persist for Recording<'_> {
    fn save(&mut self, data: &[u8]) -> Result<(), StoreError> {
        self.saves.push(data.to_vec());
        self.inner.save(data)
    }
    fn load(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        self.inner.load()
    }
    fn clear(&mut self) -> Result<(), StoreError> {
        self.inner.clear()
    }
}

const SENT_TEXT: &str = "zebra-umbrella-41 sent";
const NEW_TEXT: &str = "quartz-lantern-77 new";
const LISTED_TEXT: &str = "maple-orbit-13 listed";

/// Message plaintext never reaches the store (DESKTOP-REWORK-PLAN 5.1): a
/// `message.send` is never in the stored outbox, and neither its text, nor
/// a `message.new` that arrives while it waits, nor a `message.list`
/// answer is in any state saved.
#[tokio::test]
async fn message_plaintext_never_reaches_the_store() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let mut rec = Recording { inner: &mut store, saves: Vec::new() };
    assert!(!outbox_allowed("message.send") && memory_only("message.send"));
    assert_eq!(s.send(&mut rec, "message.send", "{}", false).await.unwrap_err(), SessionError::NotQueueable, "only as a request");
    let body = format!(r#"{{"connection_id":"c-1","text":"{SENT_TEXT}"}}"#);
    let answer = async {
        let req = vault_receive(&mut vault).await;
        assert_eq!(req.kind, "message.send");
        assert!(req.body.contains(SENT_TEXT), "the vault gets the text");
        vault_deposit(&mut vault, event("message.new", &format!(r#"{{"connection_id":"c-1","text":"{NEW_TEXT}"}}"#)), None).await;
        let mut resp = event("message.send", r#"{"message_id":"m-1","sent_at":"2026-11-25T10:00:00Z"}"#);
        resp.response = Some(Response { re: req.id.clone(), status: Status::Ok });
        vault_deposit(&mut vault, resp, None).await;
        req.id
    };
    let (got, id) = tokio::join!(s.request(&mut rec, "message.send", &body, TimeDelta::seconds(30)), answer);
    assert_eq!(got.unwrap().response.unwrap().re, id);
    assert_eq!(s.last_request_id(), Some(id.as_str()));
    let answer = async {
        let req = vault_receive(&mut vault).await;
        let mut resp = event("message.list", &format!(r#"{{"messages":[{{"text":"{LISTED_TEXT}"}}]}}"#));
        resp.response = Some(Response { re: req.id.clone(), status: Status::Ok });
        vault_deposit(&mut vault, resp, None).await;
    };
    let (got, ()) = tokio::join!(s.request(&mut rec, "message.list", r#"{"connection_id":"c-1"}"#, TimeDelta::seconds(30)), answer);
    assert!(got.unwrap().body.contains(LISTED_TEXT));
    let held = s.poll(&mut rec).await.unwrap();
    assert!(held.iter().any(|m| m.kind == "message.new"), "the event is handed on, from memory");
    assert!(rec.saves.len() >= 3, "the sends and the batches were stored: {}", rec.saves.len());
    for (i, bytes) in rec.saves.iter().enumerate() {
        let text = String::from_utf8_lossy(bytes);
        for t in [SENT_TEXT, NEW_TEXT, LISTED_TEXT] {
            assert!(!text.contains(t), "save {i} holds {t}");
        }
        let state = crate::store::DeviceState::from_json(bytes).unwrap();
        assert!(state.outbox.iter().all(|o| o.kind != "message.send"), "save {i}: a message.send in the stored outbox");
        assert!(state.inbox.iter().all(|m| m.kind != "message.new"));
    }
    assert_eq!(s.outbox_len(), 0);
}

const START_SDP: &str = "v=0 o=- start-sdp-61";
const ANSWER_SDP: &str = "v=0 o=- answer-sdp-62";
const UPDATE_SDP: &str = "v=0 o=- update-sdp-63";

/// A call's SDP never reaches the store: `call.start` goes only as a
/// request from memory, `call.answer` only by `send_once`, and neither is
/// in any state saved.
#[tokio::test]
async fn a_calls_sdp_never_reaches_the_store() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let mut rec = Recording { inner: &mut store, saves: Vec::new() };
    for kind in ["call.start", "call.update", "call.answer"] {
        assert!(!outbox_allowed(kind) && memory_only(kind), "{kind}");
        assert_eq!(s.send(&mut rec, kind, "{}", false).await.unwrap_err(), SessionError::NotQueueable, "{kind}");
    }
    assert_eq!(s.send(&mut rec, "call.answer", "{}", true).await.unwrap_err(), SessionError::NotQueueable, "an event");
    assert_eq!(s.send_once(&mut rec, "call.start", "{}", None).await.unwrap_err(), SessionError::BadExp, "a request");
    assert_eq!(s.send_once(&mut rec, "call.answer", "{}", Some(Utc::now() - TimeDelta::seconds(1))).await.unwrap_err(), SessionError::BadExp, "past");
    let start = format!(r#"{{"call_id":"c-1","sdp":"{START_SDP}"}}"#);
    let answer = async {
        let req = vault_receive(&mut vault).await;
        assert_eq!(req.kind, "call.start");
        assert!(req.body.contains(START_SDP), "the vault gets the SDP");
        let mut resp = event("call.start", r#"{"call_id":"c-1"}"#);
        resp.response = Some(Response { re: req.id.clone(), status: Status::Ok });
        vault_deposit(&mut vault, resp, None).await;
        req.id
    };
    let (got, id) = tokio::join!(s.request(&mut rec, "call.start", &start, TimeDelta::seconds(30)), answer);
    assert_eq!(got.unwrap().response.unwrap().re, id);
    let update = format!(r#"{{"call_id":"c-1","seq":1,"sdp":"{UPDATE_SDP}"}}"#);
    let answer = async {
        let req = vault_receive(&mut vault).await;
        assert!(req.kind == "call.update" && req.body.contains(UPDATE_SDP));
        let mut resp = event("call.update", "{}");
        resp.response = Some(Response { re: req.id.clone(), status: Status::Ok });
        vault_deposit(&mut vault, resp, None).await;
    };
    let (got, ()) = tokio::join!(s.request(&mut rec, "call.update", &update, TimeDelta::seconds(30)), answer);
    got.unwrap();
    // call.answer with no exp, and with one in the future.
    for exp in [None, Some(Utc::now() + TimeDelta::minutes(1))] {
        s.send_once(&mut rec, "call.answer", &format!(r#"{{"call_id":"c-2","sdp":"{ANSWER_SDP}"}}"#), exp).await.unwrap();
        let got = vault_receive(&mut vault).await;
        assert!(got.kind == "call.answer" && got.body.contains(ANSWER_SDP), "{exp:?}");
        assert_eq!(got.exp.map(|e| e.timestamp_millis()), exp.map(|e| e.timestamp_millis()), "{exp:?}");
    }
    assert!(!rec.saves.is_empty());
    for (i, bytes) in rec.saves.iter().enumerate() {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains(START_SDP) && !text.contains(ANSWER_SDP) && !text.contains(UPDATE_SDP), "save {i}");
        let state = crate::store::DeviceState::from_json(bytes).unwrap();
        assert!(state.outbox.iter().all(|o| !memory_only(&o.kind)), "save {i}");
    }
    assert_eq!(s.outbox_len(), 0);
}

/// A response to a memory-only type (here `reply_unsupported` to a
/// `call.answer` sent as a request) goes as usual: it carries no SDP.
#[tokio::test]
async fn a_reply_to_a_memory_only_type_goes() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let to = event("call.answer", "{}");
    s.reply_unsupported(&mut store, &to).await.unwrap();
    let got = vault_receive(&mut vault).await;
    assert_eq!(got.kind, "call.answer");
    assert!(matches!(got.response, Some(Response { ref re, status: Status::Error { ref code, .. } }) if *re == to.id && code == "unsupported_type"), "{got:?}");
}

/// A send the relay certainly didn't take leaves nothing: not stored, not
/// the last request (nothing to retry under its id), and the vault never
/// sees it.
#[tokio::test]
async fn a_send_not_taken_leaves_nothing() {
    let (relay, vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().temporary = 1;
    let r = s.request(&mut store, "message.send", r#"{"connection_id":"c-1","text":"hi"}"#, TimeDelta::seconds(5)).await;
    assert_eq!(r.unwrap_err(), SessionError::Relay(RelayError::Connect));
    assert_eq!((s.last_request_id(), s.outbox_len()), (None, 0));
    assert!(vault.mem.collect(URL, 0, 10).await.unwrap().is_empty(), "nothing reached the vault");
}

/// A send the relay may have taken (its answer lost) is still the last
/// request: retried under its id, the vault gets the same inner id again
/// and acts once (§8.2), and the answer is taken.
#[tokio::test]
async fn a_send_whose_deposit_answer_was_lost_is_retried_under_its_id() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().lost_answers = 1;
    let body = r#"{"connection_id":"c-1","text":"hi"}"#;
    let r = s.request(&mut store, "message.send", body, TimeDelta::seconds(5)).await;
    assert_eq!(r.unwrap_err(), SessionError::Relay(RelayError::Transport));
    let id = s.last_request_id().expect("may have been taken: kept by its id").to_string();
    assert_eq!(s.outbox_len(), 0);
    let first = vault_receive(&mut vault).await;
    assert_eq!(first.id, id);
    let answer = async {
        let again = vault_receive(&mut vault).await;
        let mut resp = event("message.send", r#"{"message_id":"m-1","sent_at":"2026-11-25T10:00:00Z"}"#);
        resp.response = Some(Response { re: again.id.clone(), status: Status::Ok });
        vault_deposit(&mut vault, resp, None).await;
        again.id
    };
    let (got, again) = tokio::join!(s.request_again(&mut store, &id, "message.send", body, TimeDelta::seconds(30)), answer);
    assert_eq!(again, id, "the same inner id: the vault acts once");
    assert_eq!(got.unwrap().response.unwrap().re, id);
}

// ---- evidence by order (`crate::order`) ----

/// The outbox hold after the relay was out of reach lifts only through a
/// collect started after the hold: not by an answer that proves nothing
/// (no `since`), nor by one from an older collect.
#[tokio::test]
async fn the_outbox_hold_lifts_only_by_a_collect_after_it() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let older = crate::order::next();
    faults.lock().unwrap().temporary = 1;
    let id = s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert!(s.awaits_relay(), "held until a collect gets through");
    faults.lock().unwrap().no_since = true;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "no evidence: still held");
    faults.lock().unwrap().no_since = false;
    faults.lock().unwrap().collect_started = Some(older);
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "evidence from before the hold: still held");
    faults.lock().unwrap().collect_started = Some(crate::order::next());
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.outbox_len(), 0, "a collect after the hold lifts it");
    assert_eq!(vault_receive(&mut vault).await.id, id);
}

/// A refused clock is cleared only through a collect started after the
/// refusal.
#[tokio::test]
async fn a_refused_clock_clears_only_by_a_collect_after_it() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let older = crate::order::next();
    {
        let mut f = faults.lock().unwrap();
        f.clock_deposits = 1;
        f.clock_date = Some(Utc::now().timestamp() - 600);
    }
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert!(s.clock_refused().is_some());
    faults.lock().unwrap().collect_started = Some(older);
    s.poll(&mut store).await.unwrap();
    assert!(s.clock_refused().is_some(), "a collect from before the refusal");
    faults.lock().unwrap().collect_started = Some(crate::order::next());
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.clock_refused(), None);
}

/// An answer from a collect older than the last failure doesn't clear the
/// failure.
#[tokio::test]
async fn an_older_success_doesnt_stand_over_a_newer_failure() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let older = crate::order::next();
    faults.lock().unwrap().collects = 1;
    assert!(s.poll_now(&mut store).await.is_err());
    assert!(s.relay_failed());
    faults.lock().unwrap().collect_started = Some(older);
    s.poll_now(&mut store).await.unwrap();
    assert!(s.relay_failed(), "an older collect proves nothing about now");
    faults.lock().unwrap().collect_started = None;
    s.poll_now(&mut store).await.unwrap();
    assert!(!s.relay_failed());
}

/// In one batch `[m1, hs.fin, m2]`, m1 (of the new epoch, before its
/// hs.fin) is handled right after the hs.fin, before m2.
#[tokio::test]
async fn an_early_message_is_handled_in_order_after_its_fin() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault.start_rekey().await;
    assert!(s.poll(&mut store).await.unwrap().is_empty());
    let fin = vault.finish_rekey().await;
    vault.send("test.first", "{}".into()).await;
    vault.deposit_raw(&fin).await;
    vault.send("test.second", "{}".into()).await;
    let got = s.poll(&mut store).await.unwrap();
    assert_eq!(got.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["test.first", "test.second"]);
    assert!(s.deferred.is_empty());
}

/// tend hands on what a poll would without a batch: the events a request
/// held.
#[tokio::test(start_paused = true)]
async fn tend_hands_on_the_events_a_request_held() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let answer = async {
        let req = vault_receive(&mut vault).await;
        vault_deposit(&mut vault, event("test.other", "{}"), None).await;
        let mut r = event("test.ask", "{}");
        r.response = Some(Response { re: req.id.clone(), status: Status::Ok });
        vault_deposit(&mut vault, r, None).await;
    };
    let (got, ()) = tokio::join!(s.request(&mut store, "test.ask", "{}", TimeDelta::seconds(30)), answer);
    got.unwrap();
    let out = s.tend(&mut store, None).await.unwrap();
    assert_eq!(out.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["test.other"]);
}

/// tend takes the collecting task's evidence by the same rules: a refused
/// clock is cleared by a collect after the refusal, not by an older one.
#[tokio::test]
async fn tend_takes_the_evidence_by_order() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let older = crate::order::next();
    {
        let mut f = faults.lock().unwrap();
        f.clock_deposits = 1;
        f.clock_date = Some(Utc::now().timestamp() - 600);
    }
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert!(s.clock_refused().is_some());
    s.tend(&mut store, Some(crate::order::Stamp { n: older, ..crate::order::Stamp::at(Utc::now()) })).await.unwrap();
    assert!(s.clock_refused().is_some(), "older evidence");
    s.tend(&mut store, None).await.unwrap();
    assert!(s.clock_refused().is_some(), "no evidence");
    s.tend(&mut store, Some(crate::order::Stamp::at(Utc::now()))).await.unwrap();
    assert_eq!(s.clock_refused(), None);
}

/// A request's wait ends at its deadline: a collect still out then (its
/// wait rounded up to a whole second) is dropped, not waited for.
#[tokio::test(start_paused = true)]
async fn a_request_ends_at_its_deadline_not_at_its_collects() {
    #[derive(Clone)]
    struct Frozen(DateTime<Utc>);
    impl Clock for Frozen {
        fn now(&self) -> DateTime<Utc> {
            self.0
        }
    }
    let (relay, _vault, faults, mut store) = paired().await;
    // A frozen wall clock: the monotonic deadline ends it.
    let mut s = Session::open(&mut store, mem(&relay, &faults), Frozen(Utc::now())).unwrap().unwrap();
    faults.lock().unwrap().long_poll = true;
    let t0 = tokio::time::Instant::now();
    let got = s.request(&mut store, "test.ask", "{}", TimeDelta::milliseconds(1500)).await;
    assert!(matches!(got, Err(SessionError::TimedOut)), "{got:?}");
    assert_eq!(t0.elapsed(), std::time::Duration::from_millis(1500));
}

// ---- the clock's confirmation: a stamp that must still hold ----

/// A session on a steppable clock, whose collects are stamped with it.
fn session_at(relay: &Arc<Mutex<Relay>>, faults: &Arc<Mutex<Faults>>, store: &mut impl Persist, clock: &Offset) -> Session<Mem, Offset> {
    faults.lock().unwrap().stamp_clock = Some(clock.clone());
    Session::open(store, mem(relay, faults), clock.clone()).unwrap().unwrap()
}

/// Codex's sequence: a queued message outlives a 503, the wall clock steps
/// back, and the same collect's stamp comes again: it doesn't confirm the
/// stepped clock, so the message (now ahead of it) waits, neither sent nor
/// dropped. A collect after the step confirms it, and only then is the
/// message given up.
#[tokio::test(start_paused = true)]
async fn the_same_stamp_after_a_step_doesnt_confirm_the_clock() {
    let (relay, _vault, faults, mut store) = paired().await;
    let clock = Offset::default();
    let mut s = session_at(&relay, &faults, &mut store, &clock);
    let seen = crate::order::Stamp::at(clock.now());
    faults.lock().unwrap().server_errors = 1;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "held by the 503");
    s.tend(&mut store, Some(seen)).await.unwrap();
    // Back 1,000 s, then 400 s on: the entry is 10 min ahead.
    clock.step_to(-1000);
    tokio::time::sleep(std::time::Duration::from_secs(400)).await;
    let tried = faults.lock().unwrap().deposits_seen;
    s.tend(&mut store, Some(seen)).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "the old stamp doesn't confirm the stepped clock");
    assert!(s.take_dropped().is_empty());
    assert_eq!(faults.lock().unwrap().deposits_seen, tried, "not sent ahead of the clock either");
    s.tend(&mut store, Some(crate::order::Stamp::at(clock.now()))).await.unwrap();
    assert_eq!(s.take_dropped(), vec!["test.ping".to_string()], "a stamp after the step confirms it");
}

/// The stamp is the collect's signing time: a step while the long-poll is
/// out ends it, so its answer doesn't confirm the stepped clock.
#[tokio::test(start_paused = true)]
async fn a_step_during_the_long_poll_doesnt_confirm_the_clock() {
    let (relay, _vault, faults, mut store) = paired().await;
    let clock = Offset::default();
    let mut s = session_at(&relay, &faults, &mut store, &clock);
    faults.lock().unwrap().temporary = 1;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "held");
    faults.lock().unwrap().long_poll = true;
    let step = async {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        clock.step_to(-600);
    };
    let (got, ()) = tokio::join!(s.poll(&mut store), step);
    got.unwrap();
    assert_eq!(s.outbox_len(), 1, "kept: the clock isn't confirmed");
    assert!(s.take_dropped().is_empty());
}

/// A deposit's stamp confirms the clock only as it was then: a step
/// between two flushes ends it.
#[tokio::test(start_paused = true)]
async fn a_step_between_two_flushes_ends_a_deposits_confirmation() {
    let (relay, _vault, faults, mut store) = paired().await;
    let clock = Offset::default();
    let mut s = session_at(&relay, &faults, &mut store, &clock);
    s.send(&mut store, "test.first", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 0, "taken: the clock is confirmed");
    faults.lock().unwrap().temporary = 1;
    s.send(&mut store, "test.second", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "held");
    // Back 1,000 s, then 400 s on: the entry is 10 min ahead.
    clock.step_to(-1000);
    tokio::time::sleep(std::time::Duration::from_secs(400)).await;
    s.tend(&mut store, None).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "kept: the first deposit's stamp no longer holds");
    assert!(s.take_dropped().is_empty());
}

/// With the clock confirmed, an entry is given up only when it is more
/// than 5 min plus the confirmation's tolerance ahead; between the two it
/// waits.
#[tokio::test(start_paused = true)]
async fn an_entry_is_given_up_only_past_five_minutes_and_the_tolerance() {
    for (ahead, dropped) in [(301i64, false), (303, true)] {
        let (relay, _vault, faults, mut store) = paired().await;
        let clock = Offset::default();
        let mut s = session_at(&relay, &faults, &mut store, &clock);
        faults.lock().unwrap().temporary = 1;
        s.send(&mut store, "test.ping", "{}", false).await.unwrap();
        clock.step_to(-ahead);
        let tried = faults.lock().unwrap().deposits_seen;
        // A collect after the step: it confirms the clock, and lifts the
        // hold.
        s.poll(&mut store).await.unwrap();
        assert_eq!(s.take_dropped().len(), usize::from(dropped), "{ahead} s ahead");
        assert_eq!(s.outbox_len(), usize::from(!dropped), "{ahead} s ahead");
        assert_eq!(faults.lock().unwrap().deposits_seen, tried, "{ahead} s ahead: not sent");
    }
}

/// tend hands on the stored inbox events not yet returned in this run: an
/// An inbox event stored before a restart comes again with no collect.
#[tokio::test]
async fn tend_hands_on_stored_inbox_events_after_a_restart() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault_deposit(&mut vault, event("test.inbox", "{}"), None).await;
    assert_eq!(s.poll(&mut store).await.unwrap().len(), 1);
    drop(s);
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().collects = 100;
    let got = s.tend(&mut store, None).await.unwrap();
    assert_eq!(got.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["test.inbox"]);
    assert!(s.tend(&mut store, None).await.unwrap().is_empty(), "once per run");
}

/// The kept messages of a new epoch stay within their bound across
/// batches: the ones kept from before and a later batch's together.
#[tokio::test]
async fn kept_messages_stay_bounded_across_batches() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault.start_rekey().await;
    assert!(s.poll(&mut store).await.unwrap().is_empty());
    let _fin = vault.finish_rekey().await;
    for n in 0..DEFERRED_KEEP {
        vault.send("test.early", format!(r#"{{"n":{n}}}"#)).await;
    }
    assert!(s.poll(&mut store).await.unwrap().is_empty());
    assert_eq!(s.deferred.len(), DEFERRED_KEEP);
    let mb = vault.device_mailbox();
    relay.lock().unwrap().mailboxes.get_mut(&mb).unwrap().clear();
    for n in 0..5 {
        vault.send("test.later", format!(r#"{{"n":{n}}}"#)).await;
    }
    assert!(s.poll(&mut store).await.unwrap().is_empty());
    assert_eq!(s.deferred.len(), DEFERRED_KEEP, "the bound holds over both");
}

/// A request whose collects all fail ends at its deadline: the pause after
/// a failed collect is cut to it.
#[tokio::test(start_paused = true)]
async fn the_pause_after_a_failed_collect_ends_at_the_deadline() {
    #[derive(Clone)]
    struct Frozen(DateTime<Utc>);
    impl Clock for Frozen {
        fn now(&self) -> DateTime<Utc> {
            self.0
        }
    }
    for ms in [150i64, 1500] {
        let mut most = std::time::Duration::ZERO;
        for _ in 0..20 {
            let (relay, _vault, faults, mut store) = paired().await;
            let mut s = Session::open(&mut store, mem(&relay, &faults), Frozen(Utc::now())).unwrap().unwrap();
            faults.lock().unwrap().collects = 1000;
            let t0 = tokio::time::Instant::now();
            let _ = s.request(&mut store, "test.ask", "{}", TimeDelta::milliseconds(ms)).await;
            most = most.max(t0.elapsed());
        }
        assert!(most <= std::time::Duration::from_millis(ms as u64), "a {ms} ms request took up to {most:?}");
    }
}

/// A refusal ends the confirmation at once: a flush before the next call
/// the relay takes doesn't give up on an entry ahead of the clock.
#[tokio::test(start_paused = true)]
async fn a_refusal_ends_the_confirmation_at_once() {
    let (relay, _vault, faults, mut store) = paired().await;
    let clock = Offset::default();
    let mut s = session_at(&relay, &faults, &mut store, &clock);
    faults.lock().unwrap().temporary = 1;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "held");
    // Back 1,000 s (400 s pass below): the entry is 10 min ahead.
    clock.step_to(-1000);
    faults.lock().unwrap().collects = 1000;
    // A deposit the relay takes after the step (not held by the outbox):
    // it confirms the clock.
    let exp = Some(clock.now() + TimeDelta::minutes(1));
    s.send_once(&mut store, "presence.ping", "{}", exp).await.unwrap();
    assert!(s.clock_confirmed());
    // Then one refused for the clock.
    faults.lock().unwrap().clock_deposits = 1;
    assert!(s.send_once(&mut store, "presence.ping", "{}", exp).await.is_err());
    assert!(s.clock_refused().is_some());
    tokio::time::sleep(std::time::Duration::from_secs(400)).await;
    s.tend(&mut store, None).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "kept: the refusal ended the confirmation");
    assert!(s.take_dropped().is_empty());
}

/// Codex's sequence: each entry is judged at its own turn. B is 303 s
/// ahead when the flush starts; A's deposit takes 4 s, so at B's turn it is
/// 299 s ahead, inside the window: sent, not given up.
#[tokio::test(start_paused = true)]
async fn each_entry_is_judged_at_its_own_turn() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let clock = Offset::default();
    let mut s = session_at(&relay, &faults, &mut store, &clock);
    faults.lock().unwrap().temporary = 1;
    let a = s.send(&mut store, "test.a", "{}", false).await.unwrap();
    clock.step_to(303);
    let b = s.send(&mut store, "test.b", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 2, "both held");
    clock.step_to(0);
    faults.lock().unwrap().deposit_takes = Some(std::time::Duration::from_secs(4));
    // A collect after the step confirms the clock and lifts the hold.
    s.poll(&mut store).await.unwrap();
    assert!(s.take_dropped().is_empty(), "B given up on the flush's first reading");
    assert_eq!(s.outbox_len(), 0);
    assert_eq!(vault_receive(&mut vault).await.id, a);
    assert_eq!(vault_receive(&mut vault).await.id, b);
}

/// A deposit is stamped as it is signed: a step while it is out ends its
/// confirmation.
#[tokio::test(start_paused = true)]
async fn a_step_during_a_deposit_ends_its_confirmation() {
    let (relay, _vault, faults, mut store) = paired().await;
    let clock = Offset::default();
    let mut s = session_at(&relay, &faults, &mut store, &clock);
    faults.lock().unwrap().deposit_takes = Some(std::time::Duration::from_secs(3));
    let step = async {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        clock.step_to(-600);
    };
    let (sent, ()) = tokio::join!(s.send(&mut store, "test.ping", "{}", false), step);
    sent.unwrap();
    assert_eq!(s.outbox_len(), 0, "taken");
    assert!(!s.clock_confirmed(), "signed before the step");
}

/// A deposit in a flush confirms the clock for the entries after it in the
/// same flush: B, 10 min ahead, is given up right after A goes.
#[tokio::test(start_paused = true)]
async fn a_flush_deposit_confirms_the_clock_for_the_next_entry() {
    let (relay, _vault, faults, mut store) = paired().await;
    let clock = Offset::default();
    let mut s = session_at(&relay, &faults, &mut store, &clock);
    faults.lock().unwrap().temporary = 1;
    s.send(&mut store, "test.a", "{}", false).await.unwrap();
    clock.step_to(1000);
    s.send(&mut store, "test.b", "{}", false).await.unwrap();
    clock.step_to(0);
    tokio::time::sleep(std::time::Duration::from_secs(400)).await;
    let before = faults.lock().unwrap().deposits_seen;
    s.tend(&mut store, None).await.unwrap();
    assert_eq!(faults.lock().unwrap().deposits_seen, before + 1, "A only");
    assert_eq!(s.take_dropped(), vec!["test.b".to_string()], "given up in the same flush");
    assert_eq!(s.outbox_len(), 0);
}

/// A deposit whose answered attempt (a retry) was signed after a step of
/// the clock: the confirmation
/// takes that attempt's stamp, so it holds.
#[tokio::test(start_paused = true)]
async fn the_confirmation_takes_the_answered_attempts_stamp() {
    let (relay, _vault, faults, mut store) = paired().await;
    let clock = Offset::default();
    let mut s = session_at(&relay, &faults, &mut store, &clock);
    {
        let mut f = faults.lock().unwrap();
        f.stamp_clock = Some(clock.clone());
        f.answer_signed_after = Some(std::time::Duration::from_secs(3));
    }
    let step = async {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        clock.step_to(-600);
    };
    let (sent, ()) = tokio::join!(s.send(&mut store, "test.ping", "{}", false), step);
    sent.unwrap();
    assert_eq!(s.outbox_len(), 0, "taken");
    assert!(s.clock_confirmed(), "the answered attempt signed after the step");
}

/// A copy that lands twice (a retry whose first attempt was stored too:
/// two `msg_id`s, one inner `id`, VM §8.2 layer 2) is acted on once, whether the copies come
/// in one batch with another message between them, or in two batches,
/// before or after that message.
#[tokio::test]
async fn a_copy_landing_twice_is_acted_on_once() {
    for order in 0..3 {
        let (relay, mut vault, faults, mut store) = paired().await;
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        let env = vault.seal("test.event", "{}".into());
        let mut events = Vec::new();
        match order {
            0 => {
                vault.deposit_raw(&env).await;
                vault.send("test.other", "{}".into()).await;
                vault.deposit_raw(&env).await;
                events.extend(s.poll(&mut store).await.unwrap());
            }
            1 => {
                vault.deposit_raw(&env).await;
                events.extend(s.poll(&mut store).await.unwrap());
                vault.send("test.other", "{}".into()).await;
                vault.deposit_raw(&env).await;
                events.extend(s.poll(&mut store).await.unwrap());
            }
            _ => {
                vault.deposit_raw(&env).await;
                vault.send("test.other", "{}".into()).await;
                events.extend(s.poll(&mut store).await.unwrap());
                vault.deposit_raw(&env).await;
                events.extend(s.poll(&mut store).await.unwrap());
            }
        }
        let kinds: Vec<&str> = events.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(kinds.iter().filter(|k| **k == "test.event").count(), 1, "order {order}: {kinds:?}");
        assert_eq!(kinds.iter().filter(|k| **k == "test.other").count(), 1, "order {order}");
    }
}

/// token_revoked on a retry whose first attempt may have been stored: the
/// entry being sent may have arrived ("may have been sent"); only the
/// entries behind it, untouched, are reported as not sent.
#[tokio::test(start_paused = true)]
async fn a_refusal_after_a_retry_that_may_have_stored_is_reported_maybe_sent() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().temporary = 2;
    s.send(&mut store, "test.first", "{}", false).await.unwrap();
    s.send(&mut store, "test.second", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 2, "both held");
    {
        let mut f = faults.lock().unwrap();
        f.revoked = true;
        f.revoked_after_retry = true;
    }
    tokio::time::sleep(std::time::Duration::from_secs(120)).await;
    let _ = s.tend(&mut store, None).await;
    assert!(s.is_refused());
    assert_eq!(s.outbox_len(), 0);
    assert_eq!(s.take_maybe_sent(), ["test.first"], "may have arrived");
    assert_eq!(s.take_dropped(), ["test.second"], "never tried");
}

/// A deposit cut off after it was sent may have been stored: its entry
/// stays queued, and when it later leaves unsent (here refused
/// `token_revoked`, a refusal that is certain this time), it is "may have
/// been sent", also after a restart in between.
#[tokio::test(start_paused = true)]
async fn an_entry_that_may_have_been_stored_stays_so_when_refused_later() {
    for restart in [false, true] {
        let (relay, _vault, faults, mut store) = paired().await;
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        faults.lock().unwrap().cut = 1;
        s.send(&mut store, "test.ping", "{}", false).await.unwrap();
        assert_eq!(s.outbox_len(), 1, "kept for another try");
        assert!(s.take_maybe_sent().is_empty() && s.take_dropped().is_empty());
        if restart {
            s = session(&relay, &faults, &mut store, Ticking::new());
        }
        faults.lock().unwrap().revoked = true;
        tokio::time::sleep(std::time::Duration::from_secs(120)).await;
        let _ = s.tend(&mut store, None).await;
        assert!(s.is_refused());
        assert_eq!(s.take_maybe_sent(), ["test.ping"], "restart {restart}");
        assert!(s.take_dropped().is_empty(), "restart {restart}");
    }
}

/// The same when the entry is withdrawn, or the device is unlinked.
#[tokio::test(start_paused = true)]
async fn an_entry_that_may_have_been_stored_stays_so_when_withdrawn_or_unlinked() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().cut = 1;
    s.send(&mut store, "test.ask", "{}", true).await.unwrap();
    assert_eq!(s.withdraw_held(&mut store, "test.ask").unwrap(), 1);
    assert_eq!(s.take_maybe_sent(), ["test.ask"]);
    assert!(s.take_dropped().is_empty());
    // Past the outbox's pause after the cut.
    tokio::time::sleep(std::time::Duration::from_secs(120)).await;
    faults.lock().unwrap().cut = 1;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(faults.lock().unwrap().cut, 0, "deposited, and cut off");
    // From here every deposit fails before it is sent.
    faults.lock().unwrap().temporary = 100;
    s.send(&mut store, "test.other", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 2);
    vault_deposit(&mut vault, event("device.unlinked", "{}"), None).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.is_refused());
    assert_eq!(s.take_maybe_sent(), ["test.ping"]);
    assert_eq!(s.take_dropped(), ["test.other"], "never sent");
}

/// `send_once`: a deposit that may have been stored is `MaybeSent`, never
/// `Ok`; `token_revoked` is `Refused`, and the session is refused and its
/// outbox reported, as in a flush.
#[tokio::test(start_paused = true)]
async fn send_once_says_maybe_sent_and_refused() {
    let exp = || Some(Utc::now() + TimeDelta::minutes(1));
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().cut = 1;
    assert_eq!(s.send_once(&mut store, "presence.ping", "{}", exp()).await.unwrap_err(), SessionError::MaybeSent(RelayError::Transport));
    // A queued entry, then the refusal: after a retry that may have stored it.
    faults.lock().unwrap().temporary = 1;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    {
        let mut f = faults.lock().unwrap();
        f.revoked = true;
        f.revoked_after_retry = true;
    }
    assert_eq!(s.send_once(&mut store, "presence.ping", "{}", exp()).await.unwrap_err(), SessionError::Refused);
    assert!(s.is_refused());
    assert_eq!(s.outbox_len(), 0);
    assert_eq!(s.take_dropped(), ["test.ping"], "never sent");
    assert_eq!(s.take_maybe_sent(), ["presence.ping"]);
    let reopened = session(&relay, &faults, &mut store, Ticking::new());
    assert!(reopened.is_refused(), "stored");
}

/// Four entries queued while the relay is held off: the first was tried
/// once and certainly not stored, the rest never tried.
async fn four_queued() -> (Arc<Mutex<Relay>>, Arc<Mutex<Faults>>, Flaky, Session<Mem, Ticking>) {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().temporary = 1;
    for k in ["test.a", "test.b", "test.c", "test.d"] {
        s.send(&mut store, k, "{}", false).await.unwrap();
    }
    assert_eq!(s.outbox_len(), 4);
    // Past the outbox's hold.
    tokio::time::sleep(std::time::Duration::from_secs(120)).await;
    (relay, faults, store, s)
}

/// The stored queue's kinds, and which are marked as maybe stored.
fn stored_queue(store: &mut Flaky) -> Vec<(String, bool)> {
    let state = crate::store::DeviceState::load_paired(store).unwrap().unwrap();
    state.outbox.iter().map(|e| (e.kind.clone(), e.maybe_stored)).collect()
}

/// Killed while the third of four entries is in flight: the two the relay
/// took are gone from the stored queue (each was saved once taken), the
/// third is its head; reopened, only that head may have been stored.
#[tokio::test(start_paused = true)]
async fn killed_mid_flush_only_the_head_is_uncertain() {
    let (relay, faults, mut store, mut s) = four_queued().await;
    {
        let mut f = faults.lock().unwrap();
        f.hang_at = Some(f.deposits_seen + 2);
    }
    let killed = tokio::time::timeout(std::time::Duration::from_secs(5), s.tend(&mut store, None)).await;
    assert!(killed.is_err(), "still in flight");
    // The kill: this session is gone without another save.
    drop(s);
    let q = stored_queue(&mut store);
    assert_eq!(q.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["test.c", "test.d"], "the taken ones are gone");
    assert!(!q[1].1, "an entry behind the head was never in flight");
    faults.lock().unwrap().hang_at = None;
    faults.lock().unwrap().revoked = true;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let _ = s.tend(&mut store, None).await;
    assert!(s.is_refused());
    assert_eq!(s.take_maybe_sent(), ["test.c"]);
    assert_eq!(s.take_dropped(), ["test.d"]);
}

/// A flush cancelled while an entry's deposit is in flight (the link's
/// op limit, a reset): the entry keeps "may have been stored" in memory,
/// and a refusal after that reports it so.
#[tokio::test(start_paused = true)]
async fn a_cancelled_deposit_stays_uncertain() {
    let (_relay, faults, mut store, mut s) = four_queued().await;
    {
        let mut f = faults.lock().unwrap();
        f.hang_at = Some(f.deposits_seen + 1);
    }
    let canceled = tokio::time::timeout(std::time::Duration::from_secs(5), s.tend(&mut store, None)).await;
    assert!(canceled.is_err(), "still in flight");
    assert_eq!(s.outbox_len(), 3, "test.a was taken");
    faults.lock().unwrap().hang_at = None;
    faults.lock().unwrap().revoked = true;
    let _ = s.tend(&mut store, None).await;
    assert!(s.is_refused());
    assert_eq!(s.take_maybe_sent(), ["test.b"]);
    assert_eq!(s.take_dropped(), ["test.c", "test.d"]);
}

/// The save after a taken entry fails: the flush stops with the store
/// error, the step rolls back (the entry is the head again, marked as
/// maybe stored), and the entry is never reported as not sent, whether
/// this session goes on or the app is killed and reopened.
#[tokio::test(start_paused = true)]
async fn a_failed_save_after_a_taken_entry_never_reports_it_not_sent() {
    for killed in [false, true] {
        let (relay, faults, mut store, mut s) = four_queued().await;
        store.fail = true;
        assert!(matches!(s.tend(&mut store, None).await, Err(SessionError::Store(_))), "killed {killed}");
        assert_eq!(s.outbox_len(), 4, "the flush stopped at test.a, rolled back");
        store.fail = false;
        // Past the outbox's pause after the failed save.
        tokio::time::sleep(std::time::Duration::from_secs(120)).await;
        if killed {
            drop(s);
            s = session(&relay, &faults, &mut store, Ticking::new());
        }
        faults.lock().unwrap().revoked = true;
        let _ = s.tend(&mut store, None).await;
        assert!(s.is_refused());
        let maybe = s.take_maybe_sent();
        let dropped = s.take_dropped();
        assert_eq!(dropped, ["test.b", "test.c", "test.d"], "killed {killed}");
        assert_eq!(maybe, ["test.a"], "killed {killed}");
    }
}

/// An hs.resp that may have been stored, then refused for good: reported
/// as "may have been sent", and its rekey keeps waiting (the vault may be
/// finishing it), its hs.init handled.
#[tokio::test(start_paused = true)]
async fn a_resp_that_may_have_been_stored_keeps_its_rekey() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault.start_rekey().await;
    faults.lock().unwrap().cut = 1;
    s.poll(&mut store).await.unwrap();
    assert_eq!((s.outbox_len(), s.awaiting.len()), (1, 1), "cut off, kept");
    let init_id = s.state.outbox[0].re.clone().expect("tagged with its hs.init");
    assert!(!s.state.seen_inner.contains_key(&init_id));
    tokio::time::sleep(std::time::Duration::from_secs(120)).await;
    {
        let mut f = faults.lock().unwrap();
        f.deposit = Some(f.deposits_seen);
    }
    let _ = s.tend(&mut store, None).await;
    assert_eq!(s.outbox_len(), 0);
    assert_eq!(s.take_maybe_sent(), ["hs.resp"]);
    assert!(s.take_dropped().is_empty());
    assert_eq!(s.awaiting.len(), 1, "still waiting for its hs.fin");
    assert!(s.state.seen_inner.contains_key(&init_id), "its hs.init handled");
    // If the vault never took it, it starts a new rekey (a new hs.init):
    // that one is answered, and establishing it ends the old one.
    faults.lock().unwrap().deposit = None;
    assert_eq!(vault.waiting(), 0, "it never reached the vault");
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!((vault.waiting(), s.awaiting.len()), (1, 2), "the new one answered");
    let fin = vault.finish_rekey().await;
    vault.deposit_raw(&fin).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.awaiting.is_empty(), "the old one ended with it");
    s.send(&mut store, "test.after", "{}", false).await.unwrap();
    assert_eq!(vault_receive(&mut vault).await.kind, "test.after");
}

/// A save that fails never makes a report come twice: withdrawn, refused
/// in a flush, expired, unlinked in a batch. Each rolls back, reports
/// nothing, and reports once when storing works again.
#[tokio::test(start_paused = true)]
async fn a_failed_save_reports_nothing_twice() {
    // Withdrawn.
    let (_relay, faults, mut store, mut s) = four_queued().await;
    store.fail = true;
    assert!(matches!(s.withdraw_held(&mut store, "test.b"), Err(SessionError::Store(_))));
    assert_eq!((s.outbox_len(), s.take_dropped().len()), (4, 0), "rolled back");
    store.fail = false;
    assert_eq!(s.withdraw_held(&mut store, "test.b").unwrap(), 1);
    assert_eq!(s.take_dropped(), ["test.b"]);

    // Refused in a flush.
    faults.lock().unwrap().revoked = true;
    store.fail = true;
    assert!(matches!(s.tend(&mut store, None).await, Err(SessionError::Store(_))));
    assert!(!s.is_refused(), "rolled back");
    assert_eq!((s.outbox_len(), s.take_dropped().len(), s.take_maybe_sent().len()), (3, 0, 0));
    store.fail = false;
    let _ = s.tend(&mut store, None).await;
    assert!(s.is_refused());
    // test.a's deposit was in flight at the refusal: certainly not stored.
    assert_eq!(s.take_dropped(), ["test.a", "test.c", "test.d"]);
    assert!(s.take_maybe_sent().is_empty());

    // Expired (older than OUTBOX_MAX_AGE).
    let (_relay, _faults, mut store, mut s) = four_queued().await;
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    s.clock.ticks.fetch_add(OUTBOX_MAX_AGE.num_seconds() + 60, std::sync::atomic::Ordering::SeqCst);
    store.fail = true;
    assert!(matches!(s.tend(&mut store, None).await, Err(SessionError::Store(_))));
    assert_eq!((s.outbox_len(), s.take_dropped().len()), (4, 0), "rolled back");
    store.fail = false;
    let _ = s.tend(&mut store, None).await;
    assert_eq!(s.take_dropped(), ["test.a", "test.b", "test.c", "test.d"]);

    // Unlinked in a batch, with an entry that may have been stored.
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().cut = 1;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(faults.lock().unwrap().cut, 0, "deposited, and cut off");
    // From here every deposit fails before it is sent.
    faults.lock().unwrap().temporary = 100;
    vault_deposit(&mut vault, event("device.unlinked", "{}"), None).await;
    store.fail = true;
    assert!(matches!(s.poll(&mut store).await, Err(SessionError::Store(_))));
    assert!(!s.is_refused());
    assert!(s.take_maybe_sent().is_empty(), "rolled back");
    store.fail = false;
    s.poll(&mut store).await.unwrap();
    assert!(s.is_refused());
    assert_eq!(s.take_maybe_sent(), ["test.ping"], "once");
}

/// A request from memory refused (`token_revoked`) while the outbox is
/// held: the device is refused, and what waits there is reported.
#[tokio::test(start_paused = true)]
async fn a_refused_request_from_memory_reports_the_outbox() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().temporary = 1;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "held");
    faults.lock().unwrap().revoked = true;
    assert_eq!(s.send(&mut store, "message.send", "{}", true).await.unwrap_err(), SessionError::Refused);
    assert!(s.is_refused());
    assert_eq!(s.outbox_len(), 0);
    assert_eq!(s.take_dropped(), ["test.ping"]);
}

/// `send_once` refused after a retry that may have stored it, and the
/// refusal can't be stored: the caller still learns it may have been sent.
#[tokio::test(start_paused = true)]
async fn send_once_refused_unstored_is_still_maybe_sent() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    {
        let mut f = faults.lock().unwrap();
        f.revoked = true;
        f.revoked_after_retry = true;
    }
    let exp = Some(Utc::now() + TimeDelta::minutes(1));
    // The epoch's seq is stored first: let that save pass, fail the next.
    let r = {
        let mut once = FailSecond { inner: &mut store, n: 0 };
        s.send_once(&mut once, "presence.ping", "{}", exp).await
    };
    assert!(matches!(r, Err(SessionError::MaybeSent(_))), "{r:?}");
    assert!(!s.is_refused());
    assert!(s.take_maybe_sent().is_empty(), "rolled back: the caller has it");
}

/// A store whose second save fails.
struct FailSecond<'a> {
    inner: &'a mut Flaky,
    n: u32,
}

impl Persist for FailSecond<'_> {
    fn save(&mut self, data: &[u8]) -> Result<(), StoreError> {
        self.n += 1;
        if self.n == 2 {
            return Err(StoreError::Io);
        }
        self.inner.save(data)
    }
    fn load(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        self.inner.load()
    }
    fn clear(&mut self) -> Result<(), StoreError> {
        self.inner.clear()
    }
}

/// A store that keeps failing after deposits: the entry the relay took
/// goes again only after the outbox's pause, not every round.
#[tokio::test(start_paused = true)]
async fn a_store_that_keeps_failing_doesnt_send_a_copy_each_round() {
    let (_relay, faults, mut store, mut s) = four_queued().await;
    let before = faults.lock().unwrap().deposits_seen;
    store.fail = true;
    for _ in 0..30 {
        let _ = s.tend(&mut store, None).await;
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    let copies = faults.lock().unwrap().deposits_seen - before;
    // Held 5 s, then 10 s, then 20 s (each with jitter): at most 4 in 30 s.
    assert!((1..=4).contains(&copies), "{copies} deposits in 30 rounds");
    assert_eq!(s.outbox_len(), 4, "nothing recorded");
}

/// `clock_skew()` reads a clock refusal in `MaybeSent` too.
#[test]
fn clock_skew_reads_maybe_sent() {
    let skew = RelayError::ClockSkew { server_date: Some(1_700_000_000) };
    assert_eq!(SessionError::MaybeSent(skew.clone()).clock_skew(), Some(Some(1_700_000_000)));
    assert_eq!(SessionError::Relay(skew).clock_skew(), Some(Some(1_700_000_000)));
    assert_eq!(SessionError::MaybeSent(RelayError::Transport).clock_skew(), None);
}

/// What isn't stored yet is stored before anything is deposited: if that
/// fails, nothing goes (after a kill, the stored queue's head must be the
/// entry that was in flight).
#[tokio::test(start_paused = true)]
async fn nothing_is_deposited_before_the_state_is_stored() {
    let (_relay, faults, mut store, mut s) = four_queued().await;
    let before = faults.lock().unwrap().deposits_seen;
    s.dirty = true;
    store.fail = true;
    assert!(matches!(s.tend(&mut store, None).await, Err(SessionError::Store(_))));
    assert_eq!(faults.lock().unwrap().deposits_seen, before, "nothing deposited");
    store.fail = false;
    let _ = s.tend(&mut store, None).await;
    assert_eq!(s.outbox_len(), 0, "all sent once it stores");
}

// §8.6: a `token_revoked` names one token. The token is marked refused,
// the mailbox collected once, and the refused deposit goes once more under
// a token not refused, if one came; with none, or that one refused too,
// the device is refused.

/// A fresh standing token from the vault, and the event that carries it.
fn issued(vault: &Vault) -> (String, Inner) {
    let (token, _) = crate::token::mint_for_vault(&vault.mem.key, URL, &vault.device_relay_key(), Utc::now(), 0).unwrap();
    let body = vettid_vms::strict_json::Builder::new().string("kind", "standing").string("token", token.as_str()).finish();
    (token.as_str().to_string(), event("relay.token.issued", &body))
}

/// The relay refuses the token the session holds now.
fn revoke_held(faults: &Arc<Mutex<Faults>>, s: &Session<Mem, Ticking>) {
    faults.lock().unwrap().revoked_tokens.push(s.state.vault_token.to_string());
}

fn deposits(faults: &Arc<Mutex<Faults>>) -> usize {
    faults.lock().unwrap().deposits_seen
}

/// An outbox entry refused with a newer token waiting: it goes once more
/// under that one, once, and nothing is reported; stored.
#[tokio::test]
async fn a_refused_token_with_a_newer_one_waiting_sends_again_under_it() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let old = s.held_jti();
    revoke_held(&faults, &s);
    let (fresh, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    let before = deposits(&faults);
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(deposits(&faults), before + 2, "refused, then once more");
    assert_eq!(vault_receive(&mut vault).await.kind, "test.ping");
    assert!(!s.is_refused());
    assert_eq!(s.outbox_len(), 0);
    assert!(s.take_dropped().is_empty() && s.take_maybe_sent().is_empty());
    assert_eq!(s.state.vault_token.as_str(), fresh);
    assert!(s.state.refused_tokens.contains_key(&old));
    let reopened = session(&relay, &faults, &mut store, Ticking::new());
    assert!(!reopened.is_refused());
    assert_eq!(reopened.state.vault_token.as_str(), fresh, "stored");
    assert!(reopened.state.refused_tokens.contains_key(&old), "stored");
}

/// None waiting: one collect, no second deposit, and the device is
/// refused as before.
#[tokio::test]
async fn a_refused_token_with_none_waiting_refuses_the_device() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    let before = deposits(&faults);
    assert_eq!(s.send(&mut store, "test.ping", "{}", false).await.unwrap_err(), SessionError::Refused);
    assert_eq!(deposits(&faults), before + 1);
    assert!(s.is_refused());
    assert_eq!(s.take_dropped(), ["test.ping"]);
}

/// The newer token refused too: refused after exactly one more try.
#[tokio::test]
async fn a_second_refusal_in_a_row_is_final() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    let (fresh, ev) = issued(&vault);
    faults.lock().unwrap().revoked_tokens.push(fresh.clone());
    vault_deposit(&mut vault, ev, None).await;
    let before = deposits(&faults);
    assert_eq!(s.send(&mut store, "test.ping", "{}", false).await.unwrap_err(), SessionError::Refused);
    assert_eq!(deposits(&faults), before + 2);
    assert!(s.is_refused());
    assert_eq!(s.take_dropped(), ["test.ping"]);
    assert_eq!(s.state.refused_tokens.len(), 2, "both marked");
}

/// `send_once`: the same envelope once more under the newer token; and a
/// refusal on that try is final, the message reported as may have been
/// sent when a try may have stored it.
#[tokio::test]
async fn send_once_sends_again_under_a_newer_token() {
    let exp = || Some(Utc::now() + TimeDelta::minutes(5));
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    let (_, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    let id = s.send_once(&mut store, "presence.ping", "{}", exp()).await.unwrap();
    let got = vault_receive(&mut vault).await;
    assert_eq!((got.kind.as_str(), got.id.as_str()), ("presence.ping", id.as_str()));
    assert!(!s.is_refused());

    // Refused under it too, a try that may have been stored.
    revoke_held(&faults, &s);
    faults.lock().unwrap().revoked_after_retry = true;
    let (fresh, ev) = issued(&vault);
    faults.lock().unwrap().revoked_tokens.push(fresh);
    vault_deposit(&mut vault, ev, None).await;
    let before = deposits(&faults);
    assert_eq!(s.send_once(&mut store, "presence.ping", "{}", exp()).await.unwrap_err(), SessionError::Refused);
    assert_eq!(deposits(&faults), before + 2);
    assert!(s.is_refused());
    assert_eq!(s.take_maybe_sent(), ["presence.ping"]);
}

/// `send_once` whose `exp` passes during the collect: not sent again, and
/// not refused (the newer token is held).
#[tokio::test]
async fn send_once_past_its_exp_is_not_sent_again() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let clock = Ticking::new();
    let ticks = clock.ticks.clone();
    let exp = clock.start + TimeDelta::seconds(60);
    let mut s = session(&relay, &faults, &mut store, clock);
    revoke_held(&faults, &s);
    let (fresh, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    faults.lock().unwrap().collect_takes = Some((ticks, 120));
    let before = deposits(&faults);
    let e = s.send_once(&mut store, "presence.ping", "{}", Some(exp)).await.unwrap_err();
    assert!(matches!(&e, SessionError::Relay(r) if revoked(r)), "{e:?}");
    assert_eq!(deposits(&faults), before + 1, "not again");
    assert!(!s.is_refused());
    assert_eq!(s.state.vault_token.as_str(), fresh);
}

/// A memory-only request (`message.send`): the same envelope once more
/// under the newer token; its id stays armed.
#[tokio::test]
async fn a_memory_only_request_is_sent_again_under_a_newer_token() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    let (_, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    let id = s.send(&mut store, "message.send", "{}", true).await.unwrap();
    let got = vault_receive(&mut vault).await;
    assert_eq!((got.kind.as_str(), got.id.as_str()), ("message.send", id.as_str()));
    assert_eq!(s.last_request_id(), Some(id.as_str()));
    assert!(!s.is_refused());
}

/// The round's collect fails: nothing is decided, the entry stays, and
/// nothing more goes under the refused token (not at the next flush, nor
/// after a restart) until a collect gets through; then the round goes on.
#[tokio::test(start_paused = true)]
async fn a_failed_collect_decides_nothing() {
    for restart in [false, true] {
        let (relay, mut vault, faults, mut store) = paired().await;
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        let old = s.held_jti();
        revoke_held(&faults, &s);
        faults.lock().unwrap().collects = 1;
        let before = deposits(&faults);
        s.send(&mut store, "test.ping", "{}", false).await.unwrap();
        assert_eq!(deposits(&faults), before + 1);
        assert!(!s.is_refused(), "restart {restart}");
        assert_eq!(s.outbox_len(), 1);
        assert!(s.take_dropped().is_empty());
        // Again with the collects failing (a tend flushes twice): no
        // deposit under the marked token.
        faults.lock().unwrap().collects = 2;
        let _ = s.tend(&mut store, None).await;
        assert_eq!(deposits(&faults), before + 1, "nothing under the refused token");
        assert!(!s.is_refused());
        if restart {
            s = session(&relay, &faults, &mut store, Ticking::new());
            assert!(s.state.refused_tokens.contains_key(&old), "stored");
        }
        let (fresh, ev) = issued(&vault);
        vault_deposit(&mut vault, ev, None).await;
        let _ = s.tend(&mut store, None).await;
        assert_eq!(deposits(&faults), before + 2, "the round's one try");
        assert_eq!(vault_receive(&mut vault).await.kind, "test.ping");
        assert_eq!(s.state.vault_token.as_str(), fresh);
        assert!(!s.is_refused());
    }
}

/// A round left open whose next collect gets through with no newer token:
/// refused there, by the collect, with no deposit.
#[tokio::test(start_paused = true)]
async fn an_open_round_is_settled_by_the_next_collect() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    faults.lock().unwrap().collects = 1;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    let before = deposits(&faults);
    // Right after the failure a short batch proves nothing (§6.3 "A short
    // batch"): the round stays open, nothing goes.
    s.poll(&mut store).await.unwrap();
    assert!(!s.is_refused());
    tokio::time::advance(DRAIN_AFTER).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(deposits(&faults), before);
    assert!(s.is_refused());
    assert_eq!(s.take_dropped(), ["test.ping"]);
}

/// Killed between the collect that brought the newer token and the try
/// under it: after the restart the entry goes under the newer token.
#[tokio::test(start_paused = true)]
async fn killed_before_the_try_the_entry_goes_after_a_restart() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    let (fresh, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    let before = deposits(&faults);
    // The refused deposit, then the try hangs: killed there.
    faults.lock().unwrap().hang_at = Some(before + 1);
    let cut = tokio::time::timeout(std::time::Duration::from_secs(5), s.send(&mut store, "test.ping", "{}", false)).await;
    assert!(cut.is_err(), "killed in the try");
    drop(s);
    faults.lock().unwrap().hang_at = None;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.state.vault_token.as_str(), fresh, "the collect's batch was stored");
    let _ = s.tend(&mut store, None).await;
    assert_eq!(vault_receive(&mut vault).await.kind, "test.ping");
    assert!(!s.is_refused());
    assert_eq!(s.outbox_len(), 0);
}

/// A refused device takes a later token from the vault: the refusal is
/// cleared (stored), and it sends again.
#[tokio::test]
async fn a_later_token_clears_a_refusal() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    assert_eq!(s.send(&mut store, "test.ping", "{}", false).await.unwrap_err(), SessionError::Refused);
    let (fresh, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    // Taken though the refused one would last longer: it is worth nothing.
    s.state.vault_token_exp = Utc::now() + TimeDelta::days(60);
    s.poll(&mut store).await.unwrap();
    assert!(!s.is_refused());
    assert_eq!(s.state.vault_token.as_str(), fresh);
    let reopened = session(&relay, &faults, &mut store, Ticking::new());
    assert!(!reopened.is_refused(), "stored");
    s.send(&mut store, "test.after", "{}", false).await.unwrap();
    assert_eq!(vault_receive(&mut vault).await.kind, "test.after");
}

/// Never after `device.unlinked`: a token after it clears nothing.
#[tokio::test]
async fn a_token_after_device_unlinked_clears_nothing() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault_deposit(&mut vault, event("device.unlinked", "{}"), None).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.is_refused());
    // A token that outlasts the held one: taken, but the removal stays.
    s.state.vault_token_exp -= TimeDelta::days(1);
    let (fresh, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.state.vault_token.as_str(), fresh, "taken");
    assert!(s.is_refused());
    assert!(s.unlinked().is_some());
}

/// A token refused once is never taken again (a late copy of it), and
/// doesn't start a second round.
#[tokio::test]
async fn a_refused_token_handed_out_again_is_not_taken() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let held = s.state.vault_token.to_string();
    revoke_held(&faults, &s);
    let (fresh, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.state.vault_token.as_str(), fresh);
    // The refused one again, with a later exp than the held one has.
    s.state.vault_token_exp = Utc::now() + TimeDelta::days(1);
    let body = vettid_vms::strict_json::Builder::new().string("kind", "standing").string("token", &held).finish();
    vault_deposit(&mut vault, event("relay.token.issued", &body), None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.state.vault_token.as_str(), fresh, "not taken");
}

/// A refusal stored by an earlier build names no token (and that build
/// took later tokens while refused): lifted at open, so the next deposit
/// decides. A valid held token just works; a refused one starts a round.
/// `device.unlinked` stays final.
#[tokio::test]
async fn an_earlier_builds_refusal_is_decided_by_the_next_deposit() {
    for valid in [true, false] {
        let (relay, mut vault, faults, mut store) = paired().await;
        let s = session(&relay, &faults, &mut store, Ticking::new());
        if !valid {
            revoke_held(&faults, &s);
        }
        drop(s);
        let mut state = crate::store::DeviceState::load_paired(&mut store).unwrap().unwrap();
        state.refused = true;
        state.refused_tokens.clear();
        state.save(&mut store).unwrap();
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        assert!(!s.is_refused(), "lifted at open");
        assert!(s.state.refused_tokens.is_empty(), "no token named");
        let reopened = session(&relay, &faults, &mut store, Ticking::new());
        assert!(!reopened.is_refused(), "stored");
        let r = s.send(&mut store, "test.ping", "{}", false).await;
        if valid {
            r.unwrap();
            assert_eq!(vault_receive(&mut vault).await.kind, "test.ping");
        } else {
            assert_eq!(r.unwrap_err(), SessionError::Refused, "a round, none waiting");
        }
    }
    // Unlinked: final.
    let (relay, _vault, faults, mut store) = paired().await;
    let mut state = crate::store::DeviceState::load_paired(&mut store).unwrap().unwrap();
    state.refused = true;
    state.unlinked = Some(String::new());
    state.save(&mut store).unwrap();
    assert!(session(&relay, &faults, &mut store, Ticking::new()).is_refused());
}

/// The refused tokens are kept until their `exp`, at most
/// [`REFUSED_TOKENS_KEEP`], never dropping the held one, also past its own
/// `exp` (its round stays open); and stored.
#[tokio::test]
async fn refused_tokens_are_bounded() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let now = Utc::now();
    s.state.refused_tokens.insert("gone".into(), now - TimeDelta::seconds(1));
    for i in 0..REFUSED_TOKENS_KEEP + 3 {
        s.state.refused_tokens.insert(format!("t{i:02}"), now + TimeDelta::days(1 + i as i64));
    }
    s.state.vault_token_exp = now - TimeDelta::hours(1);
    s.mark_refused(&mut store).unwrap();
    assert_eq!(s.state.refused_tokens.len(), REFUSED_TOKENS_KEEP);
    assert!(s.held_refused(), "the held one kept, past its exp");
    assert!(!s.state.refused_tokens.contains_key("gone"));
    assert!(s.state.refused_tokens.contains_key(&format!("t{:02}", REFUSED_TOKENS_KEEP + 2)), "the latest kept");
    let back = crate::store::DeviceState::load_paired(&mut store).unwrap().unwrap();
    assert!(back.refused_tokens.keys().eq(s.state.refused_tokens.keys()), "stored");
}

/// A round left open by a message from memory (nothing in the outbox):
/// the next collect that gets through settles it.
#[tokio::test(start_paused = true)]
async fn an_open_round_with_an_empty_outbox_is_settled_by_a_collect() {
    let exp = || Some(Utc::now() + TimeDelta::minutes(5));
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    faults.lock().unwrap().collects = 1;
    let e = s.send_once(&mut store, "presence.ping", "{}", exp()).await.unwrap_err();
    assert_eq!(e, SessionError::Relay(RelayError::Transport), "decided nothing");
    assert!(!s.is_refused());
    assert_eq!(s.outbox_len(), 0);
    // Another from memory, the collect failing again: nothing under the
    // refused token.
    faults.lock().unwrap().collects = 1;
    let before = deposits(&faults);
    let e = s.send_once(&mut store, "presence.ping", "{}", exp()).await.unwrap_err();
    assert_eq!(e, SessionError::Relay(RelayError::Transport));
    assert_eq!(deposits(&faults), before);
    s.poll(&mut store).await.unwrap();
    assert!(!s.is_refused(), "not yet read to its end after the failure");
    tokio::time::advance(DRAIN_AFTER).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.is_refused(), "no other token came");
}

/// Refused on the round's one try: final, even if yet another token
/// comes after (one round for each token refused, never a chain); from the
/// outbox and from memory.
#[tokio::test(start_paused = true)]
async fn a_token_after_the_rounds_try_doesnt_start_another_round() {
    for once in [false, true] {
        let (relay, mut vault, faults, mut store) = paired().await;
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        revoke_held(&faults, &s);
        let (b, ev) = issued(&vault);
        faults.lock().unwrap().revoked_tokens.push(b);
        vault_deposit(&mut vault, ev, None).await;
        faults.lock().unwrap().deposit_takes = Some(std::time::Duration::from_secs(10));
        let before = deposits(&faults);
        let task = tokio::spawn(async move {
            let r = if once {
                s.send_once(&mut store, "presence.ping", "{}", Some(Utc::now() + TimeDelta::minutes(5))).await
            } else {
                s.send(&mut store, "test.ping", "{}", false).await
            };
            (r, s)
        });
        // Each deposit takes 10 s before it is counted: at 15 s the first
        // was refused, the collect brought the second token, and the try
        // under it is under way. A third token comes now.
        tokio::time::sleep(std::time::Duration::from_secs(15)).await;
        assert_eq!(deposits(&faults), before + 1, "in the try");
        let (_, ev) = issued(&vault);
        vault_deposit(&mut vault, ev, None).await;
        let (r, s) = task.await.unwrap();
        assert_eq!(r.unwrap_err(), SessionError::Refused, "once {once}");
        assert!(s.is_refused());
        assert_eq!(deposits(&faults), before + 2, "no third try");
    }
}

/// The round's one more try is kept in memory only: killed before the
/// try under the new token B, a refusal of B after the restart opens B's
/// own round, which finds a third token C (each round needs a newer token,
/// so they end).
#[tokio::test(start_paused = true)]
async fn after_a_restart_the_tried_token_has_a_round_of_its_own() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    let (b, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    let before = deposits(&faults);
    faults.lock().unwrap().hang_at = Some(before + 1);
    let cut = tokio::time::timeout(std::time::Duration::from_secs(5), s.send(&mut store, "test.ping", "{}", false)).await;
    assert!(cut.is_err(), "killed in the try");
    drop(s);
    faults.lock().unwrap().hang_at = None;
    faults.lock().unwrap().revoked_tokens.push(b);
    let (_, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    assert!(!s.held_is_round_try(), "not stored");
    let _ = s.tend(&mut store, None).await;
    assert!(!s.is_refused(), "B's own round found C");
    assert_eq!(s.outbox_len(), 0, "sent under C");
}

/// The same after a 429 on the try: the later flush's refusal is final.
#[tokio::test(start_paused = true)]
async fn the_rounds_try_is_kept_across_a_quota_hold() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    let (b, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    // The refusal of A (checked first), then a quota answer on the try
    // under B.
    faults.lock().unwrap().quota = 1;
    let before = deposits(&faults);
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "held by the quota");
    assert!(s.held_is_round_try());
    faults.lock().unwrap().revoked_tokens.push(b);
    let (_, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    let _ = s.tend(&mut store, None).await;
    assert!(s.is_refused());
    assert_eq!(deposits(&faults), before + 3, "A refused, B's 429, B refused: final");
}

/// Taken under the round's token: the round is over, and a later refusal
/// of that token starts a round of its own.
#[tokio::test]
async fn a_try_taken_ends_the_round() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    let (b, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert!(!s.held_is_round_try());
    assert!(s.round_try.is_none());
    faults.lock().unwrap().revoked_tokens.push(b);
    let (_, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    s.send(&mut store, "test.two", "{}", false).await.unwrap();
    assert!(!s.is_refused(), "its own round found the third token");
}

/// A request whose answer comes with the round's collect (an earlier try
/// reached the vault): the wait takes it from what the collect held.
#[tokio::test(start_paused = true)]
async fn an_answer_in_the_rounds_collect_ends_the_wait() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    let id = new_ulid(Utc::now()).unwrap();
    let mut answer = event("test.ask", "{}");
    answer.response = Some(Response { re: id.clone(), status: Status::Ok });
    vault_deposit(&mut vault, answer, None).await;
    let (_, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    let got = s.request_again(&mut store, &id, "test.ask", "{}", TimeDelta::seconds(5)).await.unwrap();
    assert_eq!(got.response.unwrap().re, id);
}

/// A message from memory whose `exp` passes while a round left open is
/// settled: not deposited at all.
#[tokio::test]
async fn an_exp_that_passes_while_an_open_round_settles_sends_nothing() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let clock = Ticking::new();
    let ticks = clock.ticks.clone();
    let exp = clock.start + TimeDelta::seconds(60);
    let mut s = session(&relay, &faults, &mut store, clock);
    revoke_held(&faults, &s);
    faults.lock().unwrap().collects = 1;
    let _ = s.send_once(&mut store, "presence.ping", "{}", Some(exp)).await.unwrap_err();
    let (_, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    faults.lock().unwrap().collect_takes = Some((ticks, 120));
    let before = deposits(&faults);
    assert_eq!(s.send_once(&mut store, "presence.ping", "{}", Some(exp)).await.unwrap_err(), SessionError::BadExp);
    assert_eq!(deposits(&faults), before, "nothing deposited");
}

/// A mark that can't be stored rolls back; the next deposit under the
/// token, refused again, marks it then (one more round trip).
#[tokio::test]
async fn a_mark_not_stored_is_made_at_the_next_refusal() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    s.send(&mut store, "test.ping", "{}", false).await.unwrap_err();
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    s.state.refused = false;
    s.state.refused_tokens.clear();
    store.fail = true;
    assert_eq!(s.mark_refused(&mut store).unwrap_err(), StoreError::Io);
    assert!(!s.held_refused(), "rolled back");
    store.fail = false;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap_err();
    assert!(s.held_refused(), "marked at the next refusal");
    assert!(s.is_refused());
}

/// A newer token behind a full batch (§8.6): the round reads on, at once,
/// and finds it.
#[tokio::test(start_paused = true)]
async fn the_round_reads_past_a_full_batch() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    for _ in 0..POLL_MAX {
        vault_deposit(&mut vault, event("test.n", "{}"), None).await;
    }
    let (fresh, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert!(!s.is_refused());
    assert_eq!(s.state.vault_token.as_str(), fresh);
    assert_eq!(s.outbox_len(), 0, "sent under it");
    let got = s.poll(&mut store).await.unwrap();
    assert_eq!(got.len(), POLL_MAX as usize, "the round's events, held for the poll");
}

/// Still full after [`ROUND_BATCHES`] batches: the round decides nothing
/// (the entry stays, the token marked); a later collect that reads the
/// mailbox to its end does.
#[tokio::test(start_paused = true)]
async fn a_round_still_full_at_its_cap_decides_nothing() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    for _ in 0..POLL_MAX as usize * ROUND_BATCHES {
        vault_deposit(&mut vault, event("test.n", "{}"), None).await;
    }
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert!(!s.is_refused(), "not decided");
    assert!(s.held_refused());
    assert_eq!(s.outbox_len(), 1);
    let got = s.poll(&mut store).await.unwrap();
    assert_eq!(got.len(), POLL_MAX as usize * ROUND_BATCHES);
    assert_eq!(vault.device_waiting(), 0);
    s.poll(&mut store).await.unwrap();
    assert!(s.is_refused(), "read to its end: no other token");
}

/// Only a collect the relay answered after the refusal settles a round:
/// not one with no answer (no `since`), nor one that started before it.
#[tokio::test(start_paused = true)]
async fn only_a_collect_heard_after_the_refusal_settles_a_round() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    faults.lock().unwrap().no_since = true;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert!(!s.is_refused(), "heard nothing");
    assert!(s.held_refused());
    s.poll(&mut store).await.unwrap();
    assert!(!s.is_refused());
    let before = s.round_n.expect("this process's round");
    {
        let mut f = faults.lock().unwrap();
        f.no_since = false;
        f.collect_started = Some(before - 1);
    }
    s.poll(&mut store).await.unwrap();
    assert!(!s.is_refused(), "started before the refusal");
    faults.lock().unwrap().collect_started = None;
    s.poll(&mut store).await.unwrap();
    assert!(s.is_refused());
    assert_eq!(s.outbox_len(), 0);
}

/// What a poll's flush brought by its round comes first, and the poll
/// doesn't wait for more.
#[tokio::test(start_paused = true)]
async fn a_rounds_events_come_first_and_at_once() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().temporary = 1;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "queued");
    revoke_held(&faults, &s);
    vault_deposit(&mut vault, event("test.first", "{}"), None).await;
    let (_, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    faults.lock().unwrap().long_poll = true;
    s.hold_until = None;
    let start = tokio::time::Instant::now();
    let got = s.poll(&mut store).await.unwrap();
    assert_eq!(got.first().map(|e| e.kind.as_str()), Some("test.first"));
    assert!(start.elapsed() < std::time::Duration::from_secs(1), "no wait");
    assert_eq!(s.outbox_len(), 0);
}

/// Refused, not removed: the vault's rekey hs.init and its request for a
/// token, which it doesn't send again, are left unacked and unseen (also
/// across a restart), and don't hide what is behind them; a later token
/// clears the refusal, and both are answered then.
#[tokio::test(start_paused = true)]
async fn a_refused_device_keeps_the_rekey_and_the_token_request() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    assert_eq!(s.send(&mut store, "test.ping", "{}", false).await.unwrap_err(), SessionError::Refused);
    assert!(s.is_refused());
    vault.start_rekey().await;
    let ask = event("relay.token.refresh", "{}");
    let ask_id = ask.id.clone();
    vault_deposit(&mut vault, ask, None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(vault.device_waiting(), 2, "left unacked");
    assert!(s.state.seen.is_empty() || !relay.lock().unwrap().mailboxes[&vault.device_mailbox()].iter().any(|m| s.state.seen.contains_key(&m.msg_id)), "not marked seen");
    assert_eq!((s.awaiting.len(), s.outbox_len()), (0, 0));
    drop(s);
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    s.poll(&mut store).await.unwrap();
    assert_eq!(vault.device_waiting(), 2, "again after a restart");
    // A full batch behind them, then a newer token.
    for _ in 0..POLL_MAX {
        vault_deposit(&mut vault, event("test.n", "{}"), None).await;
    }
    s.state.vault_token_exp -= TimeDelta::days(1);
    let (_, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    for _ in 0..3 {
        s.poll(&mut store).await.unwrap();
    }
    assert!(!s.is_refused(), "cleared");
    assert_eq!(vault.device_waiting(), 0, "all handled");
    assert_eq!(s.awaiting.len(), 1, "the rekey answered");
    assert!(s.state.seen_inner.contains_key(&ask_id), "the token request handled");
    assert_eq!(vault.waiting(), 2, "its answer and the hs.resp sent");
}

/// A memory-only request whose first try may have been stored, and the
/// round's try under the newer token refused too: refused, and reported
/// "may have been sent" only after such a try.
#[tokio::test(start_paused = true)]
async fn a_request_refused_after_a_try_that_may_have_been_stored_is_reported_so() {
    let body = r#"{"connection_id":"c-1","text":"hi"}"#;
    for maybe in [true, false] {
        let (relay, mut vault, faults, mut store) = paired().await;
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        revoke_held(&faults, &s);
        let (b, ev) = issued(&vault);
        vault_deposit(&mut vault, ev, None).await;
        {
            let mut f = faults.lock().unwrap();
            f.revoked_after_retry = maybe;
            f.revoked_tokens.push(b);
        }
        let r = s.request(&mut store, "message.send", body, TimeDelta::seconds(5)).await;
        assert_eq!(r.unwrap_err(), SessionError::Refused);
        assert_eq!(!s.take_maybe_sent().is_empty(), maybe, "maybe {maybe}");
    }
}

/// A round stopped by its failed collect: a request whose try may have
/// been stored stays armed under its id; one certainly not stored leaves
/// nothing to retry.
#[tokio::test(start_paused = true)]
async fn a_request_stopped_by_the_round_keeps_its_id_only_if_it_may_have_been_stored() {
    let body = r#"{"connection_id":"c-1","text":"hi"}"#;
    for maybe in [true, false] {
        let (relay, _vault, faults, mut store) = paired().await;
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        revoke_held(&faults, &s);
        {
            let mut f = faults.lock().unwrap();
            f.revoked_after_retry = maybe;
            f.collects = 1000;
        }
        let r = s.request(&mut store, "message.send", body, TimeDelta::seconds(1)).await;
        assert!(!s.is_refused(), "maybe {maybe}: nothing decided");
        assert_eq!(s.last_request_id().is_some(), maybe, "maybe {maybe}: {r:?}");
        if !maybe {
            assert_eq!(r.unwrap_err(), SessionError::Relay(RelayError::Transport));
        }
    }
}

/// A first try that may have been stored, then a temporary failure under
/// the round's token: the request stays armed (retried under its id).
#[tokio::test(start_paused = true)]
async fn a_try_that_may_have_been_stored_keeps_the_request_through_a_failed_retry() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    let (_, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    {
        let mut f = faults.lock().unwrap();
        f.revoked_after_retry = true;
        f.temporary = 1;
    }
    let body = r#"{"connection_id":"c-1","text":"hi"}"#;
    let r = s.request(&mut store, "message.send", body, TimeDelta::seconds(1)).await;
    assert_eq!(r.unwrap_err(), SessionError::Relay(RelayError::Connect));
    assert!(s.last_request_id().is_some(), "kept under its id");
}

/// A round's collect that fails with stored inbox events still to return
/// decides nothing: its error, and the events held for the next poll.
#[tokio::test(start_paused = true)]
async fn a_failed_round_collect_with_inbox_events_waiting_decides_nothing() {
    let exp = || Some(Utc::now() + TimeDelta::minutes(5));
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault_deposit(&mut vault, event("test.inbox", "{}"), None).await;
    s.poll(&mut store).await.unwrap();
    // After a restart the stored inbox event is not yet returned.
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    faults.lock().unwrap().collects = 1;
    let e = s.send_once(&mut store, "presence.ping", "{}", exp()).await.unwrap_err();
    assert_eq!(e, SessionError::Relay(RelayError::Transport));
    assert!(!s.is_refused());
    assert!(s.held_refused());
    let got = s.poll(&mut store).await.unwrap();
    assert_eq!(got.first().map(|e| e.kind.as_str()), Some("test.inbox"));
}

/// A round left open (its collect heard nothing) is settled by the next
/// collect at once, never a long-poll.
#[tokio::test(start_paused = true)]
async fn a_poll_with_a_round_open_doesnt_wait() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    {
        let mut f = faults.lock().unwrap();
        f.no_since = true;
        f.long_poll = true;
    }
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert!(s.held_refused() && !s.is_refused());
    let start = tokio::time::Instant::now();
    s.poll(&mut store).await.unwrap();
    assert!(start.elapsed() < std::time::Duration::from_secs(1), "no long-poll: {:?}", start.elapsed());
}

fn collects(faults: &Arc<Mutex<Faults>>) -> usize {
    faults.lock().unwrap().collects_seen
}

/// The vault's hs.init and its request for a token, brought by the
/// round's own collect: left unacked, not answered into an outbox the
/// round then drops; answered once a later token clears the refusal.
#[tokio::test(start_paused = true)]
async fn the_rounds_own_collect_keeps_the_rekey_and_the_token_request() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    vault.start_rekey().await;
    let ask = event("relay.token.refresh", "{}");
    let ask_id = ask.id.clone();
    vault_deposit(&mut vault, ask, None).await;
    assert_eq!(s.send(&mut store, "test.ping", "{}", false).await.unwrap_err(), SessionError::Refused);
    assert_eq!(vault.device_waiting(), 2, "kept");
    s.state.vault_token_exp -= TimeDelta::days(1);
    let (_, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    for _ in 0..3 {
        s.poll(&mut store).await.unwrap();
    }
    assert!(!s.is_refused());
    assert!(s.state.seen_inner.contains_key(&ask_id));
    assert_eq!(vault.waiting(), 2, "the hs.resp and the token request's answer reached the vault");
}

/// A refused device whose kept requests for a token fill a batch: only
/// the newest is kept (the older ones acked), and its collect reads on
/// at once to the token behind them (the relay's lease on).
#[tokio::test(start_paused = true)]
async fn kept_token_requests_dont_hide_a_later_token() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    assert_eq!(s.send(&mut store, "test.ping", "{}", false).await.unwrap_err(), SessionError::Refused);
    let mut last = String::new();
    for _ in 0..POLL_MAX + 8 {
        let ask = event("relay.token.refresh", "{}");
        last = ask.id.clone();
        vault_deposit(&mut vault, ask, None).await;
    }
    s.state.vault_token_exp -= TimeDelta::days(1);
    let (_, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    faults.lock().unwrap().lease = true;
    s.poll(&mut store).await.unwrap();
    assert!(!s.is_refused(), "read on to the token");
    assert_eq!(vault.device_waiting(), 1, "only the newest kept");
    tokio::time::advance(LEASE + std::time::Duration::from_secs(1)).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(vault.device_waiting(), 0);
    assert!(s.state.seen_inner.contains_key(&last), "the newest answered");
}

/// An operation cancelled while the round collects again keeps what the
/// round's first batch brought: held for the next poll.
#[tokio::test(start_paused = true)]
async fn a_cancelled_round_keeps_its_events() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    for _ in 0..POLL_MAX {
        vault_deposit(&mut vault, event("test.n", "{}"), None).await;
    }
    faults.lock().unwrap().hang_collect_after = Some(1);
    let cut = tokio::time::timeout(std::time::Duration::from_secs(5), s.send(&mut store, "test.ping", "{}", false)).await;
    assert!(cut.is_err(), "cut off in the round's second collect");
    faults.lock().unwrap().hang_collect_after = None;
    let got = s.poll(&mut store).await.unwrap();
    assert_eq!(got.iter().filter(|e| e.kind == "test.n").count(), POLL_MAX as usize);
}

/// A poll whose second flush runs a round returns the batch first, then
/// what the round brought, in order.
#[tokio::test(start_paused = true)]
async fn a_poll_returns_its_batch_before_its_second_flushs_round() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().temporary = 1;
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(s.outbox_len(), 1, "held by its backoff");
    revoke_held(&faults, &s);
    for n in 0..=POLL_MAX {
        vault_deposit(&mut vault, event("test.n", &format!(r#"{{"n":{n}}}"#)), None).await;
    }
    let (_, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    let got = s.poll(&mut store).await.unwrap();
    let ns: Vec<String> = got.iter().map(|e| e.body.to_string()).collect();
    let want: Vec<String> = (0..=POLL_MAX).map(|n| format!(r#"{{"n":{n}}}"#)).collect();
    assert_eq!(ns, want, "in order");
    assert_eq!(s.outbox_len(), 0, "sent under the newer token");
}

/// A waiting request whose round can't settle (nothing heard): a pause
/// between collects, not a run of them.
#[tokio::test(start_paused = true)]
async fn a_waiting_request_pauses_while_the_round_cant_settle() {
    let (relay, _vault, faults, mut store) = paired().await;
    // A wall clock that runs with tokio's: the wait lasts its 30 s.
    let mut s = Session::open(&mut store, mem(&relay, &faults), Offset::default()).unwrap().unwrap();
    faults.lock().unwrap().revoked_tokens.push(s.state.vault_token.to_string());
    faults.lock().unwrap().no_since = true;
    let before = collects(&faults);
    let r = s.request(&mut store, "test.ask", "{}", TimeDelta::seconds(30)).await;
    assert_eq!(r.unwrap_err(), SessionError::TimedOut);
    assert!(collects(&faults) - before < 100, "{} collects", collects(&faults) - before);
}

/// A round's collect that brought messages but wasn't heard after the
/// refusal (a pump's queue) collects once more; one that brought nothing
/// stops.
#[tokio::test(start_paused = true)]
async fn a_round_collect_that_brought_messages_collects_once_more() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    revoke_held(&faults, &s);
    vault_deposit(&mut vault, event("test.n", "{}"), None).await;
    faults.lock().unwrap().collect_started = Some(0);
    let before = collects(&faults);
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert!(!s.is_refused(), "nothing heard");
    assert_eq!(collects(&faults) - before, 2, "once more after the batch, then stop");
}

/// Removed (device.unlinked): a later hs.init isn't kept, it is acked.
#[tokio::test]
async fn a_removed_device_doesnt_keep_an_hs_init() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault_deposit(&mut vault, event("device.unlinked", "{}"), None).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.is_refused());
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(vault.device_waiting(), 0, "acked");
    assert_eq!(s.awaiting.len(), 0, "not answered");
}

/// A token taken outside a round ends a round's one more try.
#[tokio::test]
async fn a_token_taken_outside_a_round_ends_its_try() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    s.round_try = Some(s.held_jti());
    s.state.vault_token_exp -= TimeDelta::days(1);
    let (fresh, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.state.vault_token.as_str(), fresh);
    assert!(s.round_try.is_none());
}

/// Two kept token requests at the relay, the older one brought again
/// after the newer one was kept (its ack lost, or a restart while it was
/// leased): the newer one stays, only the older is acked.
#[tokio::test(start_paused = true)]
async fn the_kept_token_request_survives_an_older_one_brought_again() {
    for restart in [false, true] {
        let (relay, mut vault, faults, mut store) = paired().await;
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        revoke_held(&faults, &s);
        assert_eq!(s.send(&mut store, "test.ping", "{}", false).await.unwrap_err(), SessionError::Refused);
        faults.lock().unwrap().lease = true;
        vault_deposit(&mut vault, event("relay.token.refresh", "{}"), None).await;
        s.poll(&mut store).await.unwrap();
        let b = event("relay.token.refresh", "{}");
        let b_id = b.id.clone();
        vault_deposit(&mut vault, b, None).await;
        if restart {
            // A still leased: B alone comes, and is kept.
            s = session(&relay, &faults, &mut store, Ticking::new());
        } else {
            // A's ack is lost: it stays at the relay.
            faults.lock().unwrap().acks = 1;
        }
        s.poll(&mut store).await.unwrap();
        assert_eq!(vault.device_waiting(), 2, "restart {restart}");
        tokio::time::advance(LEASE + std::time::Duration::from_secs(1)).await;
        s.poll(&mut store).await.unwrap();
        assert_eq!(vault.device_waiting(), 1, "restart {restart}: the newer one kept");
        s.state.vault_token_exp -= TimeDelta::days(1);
        let (_, ev) = issued(&vault);
        vault_deposit(&mut vault, ev, None).await;
        s.poll(&mut store).await.unwrap();
        assert!(!s.is_refused());
        tokio::time::advance(LEASE + std::time::Duration::from_secs(1)).await;
        s.poll(&mut store).await.unwrap();
        assert!(s.state.seen_inner.contains_key(&b_id), "restart {restart}: answered");
    }
}

/// The newer token handed to a collect whose answer was lost, then a
/// restart (or, in a running app, a failed collect): its lease hides it,
/// and a short batch proves nothing (RELAY-PROTOCOL §6.3 "A short
/// batch"). The round stays open, nothing goes and nothing is lost; once
/// the lease ends the token clears it and the entry goes.
#[tokio::test(start_paused = true)]
async fn a_token_hidden_by_a_lost_collects_lease_isnt_missed() {
    for restart in [true, false] {
        let (relay, mut vault, faults, mut store) = paired().await;
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        faults.lock().unwrap().lease = true;
        let (fresh, ev) = issued(&vault);
        vault_deposit(&mut vault, ev, None).await;
        s.state.vault_token_exp -= TimeDelta::days(1);
        s.save(&mut store).unwrap();
        // Handed out, its answer lost.
        assert_eq!(s.transport.collect(URL, 0, POLL_MAX).await.unwrap().len(), 1);
        if restart {
            s = fresh_session(&relay, &faults, &mut store, Ticking::new());
        } else {
            faults.lock().unwrap().collects = 1;
            let _ = s.poll(&mut store).await;
        }
        revoke_held(&faults, &s);
        s.send(&mut store, "test.ping", "{}", false).await.unwrap();
        assert!(!s.is_refused(), "restart {restart}: a short batch proves nothing yet");
        assert_eq!(s.outbox_len(), 1, "restart {restart}: nothing lost");
        tokio::time::advance(LEASE + std::time::Duration::from_secs(1)).await;
        s.poll(&mut store).await.unwrap();
        assert!(!s.is_refused(), "restart {restart}");
        assert_eq!(s.state.vault_token.as_str(), fresh);
        assert_eq!(s.outbox_len(), 0, "restart {restart}: sent under it");
    }
}

/// A removed device whose app restarts every few minutes: its rounds
/// stay open (nothing goes), and it ends refused, by `device.unlinked`, or
/// by the first read that proves the mailbox read to its end.
#[tokio::test(start_paused = true)]
async fn a_removed_device_restarted_often_is_refused_in_the_end() {
    for unlinked in [true, false] {
        let (relay, mut vault, faults, mut store) = paired().await;
        let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
        revoke_held(&faults, &s);
        let before = deposits(&faults);
        for _ in 0..5 {
            let _ = s.send(&mut store, "test.ping", "{}", false).await;
            assert!(!s.is_refused());
            tokio::time::advance(std::time::Duration::from_secs(180)).await;
            s = fresh_session(&relay, &faults, &mut store, Ticking::new());
        }
        assert_eq!(deposits(&faults), before + 1, "one try, then nothing under the refused token");
        if unlinked {
            vault_deposit(&mut vault, event("device.unlinked", "{}"), None).await;
            s.poll(&mut store).await.unwrap();
            assert!(s.is_refused() && s.unlinked().is_some());
        } else {
            tokio::time::advance(DRAIN_AFTER).await;
            s.poll(&mut store).await.unwrap();
            assert!(s.is_refused(), "the mailbox read to its end");
        }
        assert_eq!(s.outbox_len(), 0);
    }
}

/// The answers to the vault's hs.init and token request, made just before
/// the refusal (the first one possibly stored): kept through it and a
/// restart, and sent once a later token clears it; `device.unlinked`
/// drops them. The member's own messages end unsent, reported.
#[tokio::test(start_paused = true)]
async fn a_refusal_keeps_the_answers_the_vault_waits_for() {
    for unlinked in [false, true] {
        let (relay, mut vault, faults, mut store) = paired().await;
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        faults.lock().unwrap().temporary = 1;
        // Held by its backoff past the poll's first flush; the collect
        // lifts the hold, so it leads the second flush.
        s.send(&mut store, "test.mine", "{}", false).await.unwrap();
        revoke_held(&faults, &s);
        faults.lock().unwrap().revoked_after_retry = true;
        vault.start_rekey().await;
        vault_deposit(&mut vault, event("relay.token.refresh", "{}"), None).await;
        let _ = s.poll(&mut store).await;
        assert!(s.is_refused());
        assert_eq!(s.outbox_len(), 2, "unlinked {unlinked}: the hs.resp and the token kept");
        assert_eq!(s.take_dropped().len() + s.take_maybe_sent().len(), 1, "the member's own message reported");
        let mut s = session(&relay, &faults, &mut store, Ticking::new());
        assert_eq!(s.outbox_len(), 2, "stored");
        if unlinked {
            vault_deposit(&mut vault, event("device.unlinked", "{}"), None).await;
            s.poll(&mut store).await.unwrap();
            assert_eq!(s.outbox_len(), 0, "dropped");
            assert_eq!(vault.waiting(), 0);
        } else {
            s.state.vault_token_exp -= TimeDelta::days(1);
            let (_, ev) = issued(&vault);
            vault_deposit(&mut vault, ev, None).await;
            s.poll(&mut store).await.unwrap();
            assert!(!s.is_refused());
            assert_eq!(s.outbox_len(), 0);
            assert_eq!(vault.waiting(), 2, "both reached the vault");
        }
    }
}

/// A refusal keeps each waiting hs.resp and the newest token for the vault
/// of each kind (issued, and an answer to its request); the rest leaves
/// unsent.
#[tokio::test]
async fn a_refusal_keeps_only_the_newest_token_for_the_vault() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let entry = |kind: &str| crate::store::OutboxEntry { kind: kind.into(), payload: vec![1], created: Utc::now(), exp: None, re: None, maybe_stored: false };
    for k in ["test.mine", "relay.token.refresh", "hs.resp", "relay.token.issued", "test.two", "relay.token.refresh", "relay.token.issued", "hs.resp"] {
        s.state.outbox.push(entry(k));
    }
    s.refuse(&mut store, None).unwrap();
    let kept: Vec<&str> = s.state.outbox.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kept, ["hs.resp", "relay.token.refresh", "relay.token.issued", "hs.resp"], "the newest of each kind, in order");
}

/// The newer token in a batch that couldn't be stored: rolled back, not
/// acked, and hidden by its lease. Until then a short batch proves
/// nothing: the round stays open; once the lease ends the token clears it.
#[tokio::test(start_paused = true)]
async fn a_batch_not_stored_hides_nothing_from_the_round() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    faults.lock().unwrap().lease = true;
    s.state.vault_token_exp -= TimeDelta::days(1);
    s.save(&mut store).unwrap();
    let (fresh, ev) = issued(&vault);
    vault_deposit(&mut vault, ev, None).await;
    store.fail = true;
    assert!(s.poll(&mut store).await.is_err(), "the batch not stored");
    store.fail = false;
    assert_ne!(s.state.vault_token.as_str(), fresh);
    revoke_held(&faults, &s);
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert!(!s.is_refused(), "a short batch proves nothing yet");
    assert_eq!(s.outbox_len(), 1);
    tokio::time::advance(LEASE + std::time::Duration::from_secs(1)).await;
    s.poll(&mut store).await.unwrap();
    assert!(!s.is_refused());
    assert_eq!(s.state.vault_token.as_str(), fresh);
    assert_eq!(s.outbox_len(), 0, "sent under it");
}
