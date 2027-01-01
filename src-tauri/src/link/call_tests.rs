//! The call driver in the link (CALLS-PLAN §14.4 DC1): a call placed here
//! outlives the access session, so the mailbox is still collected without
//! one, for the calls only; the views get nothing then. The end of access
//! ends the call first, and the sweep is asked after a collect that got
//! through. The driver waits for no answer: its reads' answers come with
//! the link's own rounds.

use base64::Engine;
use ed25519_dalek::SigningKey;
use vettid_device::call::driver::{CallDriver, CallEvent, CallWish};
use vettid_device::call::engine::{no_sdp_yet, Cause, Reason};
use vettid_vms::call::Media;
use vettid_vms::envelope::format_ts;

use super::*;
use fake::{FakeVault, FAKE_ANSWER_WAIT};

const MSG: &str = r#"{"connection_id":"c-1","message_id":"m-1","direction":"in","text":"hi","sent_at":"2026-11-25T10:00:00.000Z","delivered":true,"read":false}"#;
const CONN: &str = "01JB2Z6V9K3M4N5P6Q7R8S9T60";
const STALE: &str = "01JB2Z6V9K3M4N5P6Q7R8S9T71";

async fn live(dir: &std::path::Path) -> (FakeVault, Link<FakeVault, SystemClock>) {
    let (vault, mut link) = FakeVault::paired(dir);
    vault.set_session(Some(("s-1", Utc::now() + TimeDelta::hours(1))));
    link.read_status_in_test().await;
    assert!(link.snapshot(Utc::now()).active_at(Utc::now()));
    (vault, link)
}

/// A live link that has placed a call (its `call.start` unanswered): the
/// call's id. The level and the connection are read in the link's rounds.
async fn with_a_call(vault: &FakeVault, link: &mut Link<FakeVault, SystemClock>) -> String {
    let peer = SigningKey::from_bytes(&[0x63; 32]).verifying_key().to_bytes();
    let ik = base64::engine::general_purpose::STANDARD.encode(peer);
    vault.answer("call.list", Ok(r#"{"calls":[],"v":3}"#));
    vault.answer("connection.get", Ok(&format!(r#"{{"id":"{CONN}","state":"active","ik":"{ik}"}}"#)));
    // A round tells the calls that the session is live.
    assert_eq!(link.collect().await, Collected::Ok);
    let (device, wish) = (SigningKey::from_bytes(&[0x71; 32]), CallWish::new());
    link.calls.place(&mut link.access, &mut link.session, &mut link.store, &device, CONN, Media::Audio, "v=0 own", &wish).await.unwrap();
    for _ in 0..4 {
        assert_eq!(link.collect().await, Collected::Ok);
        if let Some(CallEvent::Placing { call_id }) = link.calls.take_events().into_iter().find(|e| matches!(e, CallEvent::Placing { .. })) {
            assert!(vault.deposited().iter().any(|k| k == "call.start"));
            assert!(link.calls.needs_collect());
            return call_id;
        }
    }
    panic!("not placed");
}

/// A stale call of this device's, as `call.list` lists it.
fn stale_list() -> String {
    let now = Utc::now();
    format!(
        r#"{{"v":3,"now":"{}","calls":[{{"call_id":"{STALE}","connection_id":"cB","direction":"in","media":"audio","state":"active","started_at":"{}","device_id":"dev-1"}}]}}"#,
        format_ts(now),
        format_ts(now - TimeDelta::minutes(5))
    )
}

/// A live link whose calls sweep (the fake's link skips the sweep).
async fn sweeping(dir: &std::path::Path) -> (FakeVault, Link<FakeVault, SystemClock>) {
    let (vault, mut link) = live(dir).await;
    link.calls = CallDriver::new(no_sdp_yet);
    link.calls.set_read_wait(FAKE_ANSWER_WAIT);
    (vault, link)
}

fn end_body(call_id: &str) -> String {
    format!(r#"{{"call_id":"{call_id}","reason":"hangup"}}"#)
}

/// The session ends while a call is placed here: the mailbox is still
/// collected (by `collect` and by `tend`), and a `call.end` reaches the
/// calls. Once no call is here, nothing is collected without a session.
#[tokio::test]
async fn a_call_held_is_collected_without_a_session() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    let call_id = with_a_call(&vault, &mut link).await;
    vault.set_session(None);
    link.read_status_in_test().await;
    assert!(!link.snapshot(Utc::now()).active_at(Utc::now()));

    let before = vault.collects();
    assert_eq!(link.tend().await, Collected::Ok, "a round for the call");
    assert!(vault.collects() > before, "collected without a session");
    vault.event("call.end", &end_body(&call_id), Utc::now());
    assert_eq!(link.collect().await, Collected::Ok);
    let ev = link.calls.take_events();
    assert!(
        ev.iter().any(|e| matches!(e, CallEvent::Ended { call_id: c, cause: Cause::Peer(Reason::Hangup) } if *c == call_id)),
        "{ev:?}"
    );
    assert!(!link.calls.needs_collect());

    let before = vault.collects();
    assert_eq!(link.collect().await, Collected::NoSession);
    assert_eq!(link.tend().await, Collected::NoSession);
    assert_eq!(vault.collects(), before, "no call, no session: nothing collected");
}

/// What comes while the mailbox is collected for a call without a session
/// goes to Access and the calls only: the views get nothing (they read
/// again once a session is live).
#[tokio::test]
async fn the_views_get_nothing_while_collecting_for_a_call() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    with_a_call(&vault, &mut link).await;
    let _ = link.take_inbound();
    vault.set_session(None);
    link.read_status_in_test().await;
    vault.event("message.new", MSG, Utc::now());
    assert_eq!(link.collect().await, Collected::Ok);
    let b = link.take_inbound();
    assert!(b.messages.is_empty(), "nothing for the views: {:?}", b.messages.len());
    assert!(b.resync, "the views read again once live");
    assert_eq!(link.take_inbound(), inbound::InboundBatch::default(), "nothing kept for later either");
}

/// End session: the call's `call.end{unavailable}` goes before the end of
/// access.
#[tokio::test]
async fn end_session_ends_the_call_first() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    let call_id = with_a_call(&vault, &mut link).await;
    link.end().await.unwrap();
    let sent = vault.deposited();
    let end = sent.iter().position(|k| k == "call.end").expect("the call's end");
    let access = sent.iter().position(|k| k == "device.session.end").expect("the access end");
    assert!(end < access, "{sent:?}");
    let ev = link.calls.take_events();
    assert!(ev.iter().any(|e| matches!(e, CallEvent::Ended { call_id: c, cause: Cause::AccessEnded } if *c == call_id)), "{ev:?}");
    assert!(!link.calls.needs_collect());
}

/// End session with the relay out of reach: access ends all the same (as
/// far as this desktop goes), and the call is over here.
#[tokio::test]
async fn end_session_doesnt_wait_for_the_calls_end() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    with_a_call(&vault, &mut link).await;
    vault.offline(true);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(30), link.end()).await.expect("no wait for the call's end");
    assert!(!link.calls.needs_collect());
    assert!(!link.snapshot(Utc::now()).active_at(Utc::now()));
}

/// End session with a slow relay, cut off as a log-out cuts it: the call's
/// end and the access end were both stored before any deposit, and go in
/// that order once the relay answers.
#[tokio::test]
async fn end_session_with_a_slow_relay_stores_both_ends_first() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    with_a_call(&vault, &mut link).await;
    let before = vault.deposited().len();
    vault.stall_deposits(Some(std::time::Duration::from_secs(20)));
    let cut = tokio::time::timeout(std::time::Duration::from_secs(2), link.end()).await;
    assert!(cut.is_err(), "the access end's own deposit waits on the relay");
    assert_eq!(vault.deposited().len(), before, "nothing deposited yet");
    assert_eq!(link.session.outbox_len(), 2, "both ends stored");
    vault.stall_deposits(None);
    let _ = link.session.poll_now(&mut link.store).await;
    let sent = vault.deposited()[before..].to_vec();
    assert_eq!(sent, ["call.end", "device.session.end"], "in order");
}

/// The sweep is asked after the first collect that got through, once, and
/// its answer taken with the next: a stale call of this device's is
/// ended.
#[tokio::test]
async fn the_sweep_runs_after_the_first_collect() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = sweeping(dir.path()).await;
    vault.answer("call.list", Ok(&stale_list()));
    assert_eq!(link.collect().await, Collected::Ok);
    assert_eq!(vault.deposited().iter().filter(|k| *k == "call.list").count(), 1, "asked");
    assert!(!link.calls.swept());
    assert_eq!(link.collect().await, Collected::Ok);
    let sent = vault.deposited();
    let lists = sent.iter().filter(|k| *k == "call.list").count();
    assert_eq!(lists, 1, "{sent:?}");
    assert!(sent.iter().position(|k| k == "call.list") < sent.iter().position(|k| k == "call.end"), "{sent:?}");
    assert!(link.calls.swept());
    let ev = link.calls.take_events();
    assert!(ev.iter().any(|e| matches!(e, CallEvent::Ended { call_id, cause: Cause::Stale(Reason::Failed) } if call_id == STALE)), "{ev:?}");
    assert_eq!(link.collect().await, Collected::Ok);
    assert_eq!(vault.deposited().iter().filter(|k| *k == "call.list").count(), 1, "once");
}

/// While a call is held here, the collect loop runs a round at least every
/// second, for the call's timers; with none, at its own pace.
#[tokio::test]
async fn a_call_held_makes_a_round_every_second() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    let _ = with_a_call(&vault, &mut link).await;
    let slot = std::sync::Arc::new(Mutex::new(Some(link)));
    let before = vault.collects();
    let task = {
        let slot = slot.clone();
        // Its own pace 3 s: rounds at 3 s, then every second (4 s, 5 s);
        // without the call's cap, the next only at 6 s.
        tokio::spawn(async move { collect_loop(&slot, std::time::Duration::from_secs(3), |_, _| {}).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(5500)).await;
    task.abort();
    let _ = task.await;
    assert!(slot.lock().await.as_ref().unwrap().calls.holds_call(), "the call is still held");
    assert!(vault.collects() >= before + 2, "rounds every second: {} in 5.5 s", vault.collects() - before);
}

/// After a failed collect the loop keeps its own wait (a relay's
/// `retry_after` stands), call or not; after one that got through, at most
/// a second while the calls need a tick.
#[test]
fn the_round_every_second_only_after_a_collect_that_got_through() {
    let s = std::time::Duration::from_secs;
    assert_eq!(round_wait(s(3), Collected::Ok, s(3), true), TICK_EVERY);
    assert_eq!(round_wait(s(3), Collected::NoSession, s(3), true), TICK_EVERY);
    assert_eq!(round_wait(s(3), Collected::Ok, s(3), false), s(3));
    let failed = Collected::Failed { retry_after: Some(30) };
    assert_eq!(round_wait(s(3), failed, s(3), true), next_collect_wait(s(3), failed));
    assert!(round_wait(s(3), failed, s(3), true) >= s(30));
    let failed = Collected::Failed { retry_after: None };
    assert_eq!(round_wait(s(3), failed, s(3), true), next_collect_wait(s(3), failed));
}

/// A vault silent on the sweep's `call.list` doesn't hold the link: the
/// collect returns at once, a message that comes meanwhile reaches the
/// views once, and the sweep is asked again only after its retry.
#[tokio::test]
async fn a_silent_sweep_doesnt_hold_the_link() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = sweeping(dir.path()).await;
    link.calls.set_read_wait(TimeDelta::seconds(30));
    vault.unanswer("call.list");
    let _ = link.take_inbound();
    let t0 = std::time::Instant::now();
    assert_eq!(link.collect().await, Collected::Ok);
    vault.event("message.new", MSG, Utc::now());
    assert_eq!(link.collect().await, Collected::Ok);
    assert!(t0.elapsed() < std::time::Duration::from_secs(5), "{:?}", t0.elapsed());
    assert_eq!(vault.deposited().iter().filter(|k| *k == "call.list").count(), 1, "asked once");
    let b = link.take_inbound();
    assert_eq!(b.messages.len(), 1, "the message, once");
    assert_eq!(link.collect().await, Collected::Ok);
    assert!(link.take_inbound().messages.is_empty(), "not twice");
    assert!(!link.calls.swept());
}

/// The sweep is asked after a tend that got through too (with the
/// collecting task's fresh evidence), and its answer taken by the next
/// round.
#[tokio::test(start_paused = true)]
async fn the_sweep_runs_from_tend() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = FakeVault::pumped(dir.path());
    vault.set_session(Some(("s-1", Utc::now() + TimeDelta::hours(1))));
    link.read_status_in_test().await;
    // The task's evidence, with the sweep still skipped.
    assert_eq!(link.collect().await, Collected::Ok);
    link.calls = CallDriver::new(no_sdp_yet);
    link.calls.set_read_wait(FAKE_ANSWER_WAIT);
    vault.answer("call.list", Ok(&stale_list()));
    assert_eq!(link.tend().await, Collected::Ok);
    assert_eq!(vault.deposited().iter().filter(|k| *k == "call.list").count(), 1, "asked");
    // Its answer, as the loop takes what the task queued.
    assert_eq!(link.collect().await, Collected::Ok);
    assert!(link.calls.swept());
    assert!(vault.deposited().iter().any(|k| k == "call.end"));
}

/// No sweep without a session, nor after a collect that failed.
#[tokio::test]
async fn no_sweep_without_a_session_or_after_a_failed_collect() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = sweeping(dir.path()).await;
    vault.answer("call.list", Ok(&stale_list()));
    vault.offline(true);
    assert!(matches!(link.collect().await, Collected::Failed { .. }));
    vault.offline(false);
    vault.set_session(None);
    link.read_status_in_test().await;
    assert_eq!(link.collect().await, Collected::NoSession);
    assert_eq!(link.tend().await, Collected::NoSession);
    assert!(!vault.deposited().iter().any(|k| k == "call.list"), "{:?}", vault.deposited());
}

/// The wait for "Start new session" runs the calls' round too: a call's
/// message that comes with the grant reaches the calls, and the grant ends
/// the wait.
#[tokio::test]
async fn the_grant_wait_takes_the_calls_messages_too() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    let call_id = with_a_call(&vault, &mut link).await;
    vault.set_session(None);
    link.read_status_in_test().await;
    vault.event("call.end", &end_body(&call_id), Utc::now());
    vault.grant_on_request(("s-2", Utc::now() + TimeDelta::hours(1)));
    link.request_access(|| {}, || false).await.expect("granted");
    let ev = link.calls.take_events();
    assert!(ev.iter().any(|e| matches!(e, CallEvent::Ended { call_id: c, cause: Cause::Peer(Reason::Hangup) } if *c == call_id)), "{ev:?}");
    assert!(link.snapshot(Utc::now()).active_at(Utc::now()));
}

/// The calls' messages an operation's wait collects are kept, not acted
/// on there (its limit, or End session, may drop it mid-wait): the next
/// round takes them, before its own batch.
#[tokio::test]
async fn an_operations_wait_keeps_the_calls_messages_for_the_next_round() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    let call_id = with_a_call(&vault, &mut link).await;
    vault.event("call.end", &end_body(&call_id), Utc::now());
    vault.event("message.new", MSG, Utc::now());
    let _ = link.take_inbound();
    link.read_status_in_test().await;
    assert_eq!(link.calls_later.len(), 1, "the call.end, kept");
    assert!(link.calls.holds_call(), "not acted on in the wait");
    assert!(link.calls.take_events().is_empty());
    assert_eq!(link.collect().await, Collected::Ok);
    assert!(link.calls_later.is_empty());
    let ev = link.calls.take_events();
    assert!(ev.iter().any(|e| matches!(e, CallEvent::Ended { call_id: c, cause: Cause::Peer(Reason::Hangup) } if *c == call_id)), "{ev:?}");
    assert_eq!(link.take_inbound().messages.len(), 1, "the message went to the views, once");
}

/// While a failed round's backoff runs, the calls get a round of their
/// own every second (a keep-alive, a ring's end, a read's limit); the
/// relay isn't asked meanwhile.
#[tokio::test]
async fn the_calls_tick_while_a_failed_round_waits() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    let _ = with_a_call(&vault, &mut link).await;
    vault.offline(true);
    let before = link.calls_rounds;
    let slot = std::sync::Arc::new(Mutex::new(Some(link)));
    let t0 = std::time::Instant::now();
    let task = {
        let slot = slot.clone();
        // A round at 3 s fails; its backoff is 6 s, so no other collect
        // before about 9 s: the calls' own rounds from about 4 s.
        tokio::spawn(async move { collect_loop(&slot, std::time::Duration::from_secs(3), |_, _| {}).await })
    };
    let rounds = until(&slot, std::time::Duration::from_millis(8500), |l| l.calls_rounds >= before + 3).await;
    task.abort();
    let _ = task.await;
    assert!(rounds, "three rounds before the backoff's end: {:?}", t0.elapsed());
    assert!(slot.lock().await.as_ref().unwrap().calls.holds_call());
}

/// Wait until `ok` holds for the link (looked at every 100 ms), for at
/// most `limit` from now: whether it did.
async fn until(slot: &Mutex<Option<Link<FakeVault, SystemClock>>>, limit: std::time::Duration, ok: impl Fn(&Link<FakeVault, SystemClock>) -> bool) -> bool {
    let end = std::time::Instant::now() + limit;
    while std::time::Instant::now() < end {
        if let Ok(l) = slot.try_lock() {
            if ok(l.as_ref().unwrap()) {
                return true;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    false
}

/// A call that begins during a failed round's backoff (here: a message an
/// operation kept for the calls, with no call before) is taken within a
/// second or so, not at the backoff's end.
#[tokio::test]
async fn a_call_that_begins_during_a_backoff_is_taken_then() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    assert_eq!(link.collect().await, Collected::Ok);
    vault.event("call.end", &end_body(STALE), Utc::now());
    link.read_status_in_test().await;
    let kept = link.calls_later.pop_front().expect("kept");
    assert!(!link.calls.needs_tick());
    vault.offline(true);
    let slot = std::sync::Arc::new(Mutex::new(Some(link)));
    let t0 = std::time::Instant::now();
    let task = {
        let slot = slot.clone();
        // A round at 3 s fails, with no call: its backoff is 6 s.
        tokio::spawn(async move { collect_loop(&slot, std::time::Duration::from_secs(3), |_, _| {}).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(4500)).await;
    let before = {
        let mut l = slot.lock().await;
        let l = l.as_mut().unwrap();
        l.calls_later.push_back(kept);
        l.calls_rounds
    };
    let taken = until(&slot, std::time::Duration::from_millis(3500), |l| l.calls_later.is_empty()).await;
    task.abort();
    let _ = task.await;
    assert!(taken, "taken during the backoff: {:?}", t0.elapsed());
    assert!(slot.lock().await.as_ref().unwrap().calls_rounds > before);
}

/// Messages an operation kept are taken in the order they came: of two
/// `call.end`s for the call, the first ends it.
#[tokio::test]
async fn kept_messages_are_taken_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    let call_id = with_a_call(&vault, &mut link).await;
    vault.event("call.end", &end_body(&call_id), Utc::now());
    vault.event("call.end", &format!(r#"{{"call_id":"{call_id}","reason":"timeout"}}"#), Utc::now());
    link.read_status_in_test().await;
    assert_eq!(link.calls_later.len(), 2);
    assert_eq!(link.collect().await, Collected::Ok);
    let ev = link.calls.take_events();
    assert!(matches!(&ev[..], [CallEvent::Ended { call_id: c, cause: Cause::Peer(Reason::Hangup) }] if *c == call_id), "the first end: {ev:?}");
}

/// A denial in a batch doesn't drop what comes after it: the batch is
/// taken whole, then the wait ends.
#[tokio::test]
async fn a_denial_takes_its_whole_batch() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = FakeVault::paired(dir.path());
    link.read_status_in_test().await;
    vault.deny_on_request();
    let deadline = format_ts(Utc::now() + TimeDelta::minutes(10));
    vault.after_request(fake::AfterRequest::Hold(format!(r#"{{"deadline":"{deadline}","waiting":{{"messages":1,"requests":0,"calls":0,"other":0}}}}"#)));
    let r = link.request_access(|| {}, || false).await;
    assert!(matches!(r, Err(RequestFailed::Denied)), "{r:?}");
    assert!(matches!(link.access.vault(), VaultState::Held { .. }), "the hold after the denial was taken");
}

/// §8.6: a refused link whose recheck finds a token from the vault and a
/// `call.end` in the same batch: the refusal clears, and the `call.end`
/// reaches the calls (it is acked with the batch, so it isn't lost).
#[tokio::test]
async fn a_call_message_with_the_token_that_clears_a_refusal_reaches_the_calls() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    link.session.opened_earlier_for_tests(vettid_device::session::DRAIN_AFTER);
    let call_id = with_a_call(&vault, &mut link).await;
    let _ = link.calls.take_events();
    vault.revoke_token("test-token");
    let _ = link.read_status().await;
    assert!(link.refused());
    vault.issue_token();
    vault.event("call.end", &end_body(&call_id), Utc::now());
    link.recheck_refused().await;
    assert!(!link.refused());
    let ev = link.calls.take_events();
    assert!(
        ev.iter().any(|e| matches!(e, CallEvent::Ended { call_id: c, cause: Cause::Peer(Reason::Hangup) } if *c == call_id)),
        "{ev:?}"
    );
}
