//! The call driver in the link (CALLS-PLAN §14.4 DC1): a call placed here
//! outlives the access session, so the mailbox is still collected without
//! one, for the calls only; the views get nothing then. The end of access
//! ends the call first, and the sweep runs after the first collect.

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
/// call's id.
async fn with_a_call(vault: &FakeVault, link: &mut Link<FakeVault, SystemClock>) -> String {
    let peer = SigningKey::from_bytes(&[0x63; 32]).verifying_key().to_bytes();
    let ik = base64::engine::general_purpose::STANDARD.encode(peer);
    vault.answer("call.list", Ok(r#"{"calls":[],"v":3}"#));
    vault.answer("connection.get", Ok(&format!(r#"{{"id":"{CONN}","state":"active","ik":"{ik}"}}"#)));
    // A round tells the calls that the session is live.
    assert_eq!(link.collect().await, Collected::Ok);
    let (device, wish) = (SigningKey::from_bytes(&[0x71; 32]), CallWish::new());
    let call_id = link.calls.place(&mut link.access, &mut link.session, &mut link.store, &device, CONN, Media::Audio, "v=0 own", &wish).await.unwrap().expect("placed");
    assert!(vault.deposited().iter().any(|k| k == "call.start"));
    assert!(link.calls.needs_collect());
    call_id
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

/// The sweep runs after the first collect that got through, once: a stale
/// call of this device's is ended.
#[tokio::test]
async fn the_sweep_runs_after_the_first_collect() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    link.calls = CallDriver::new(no_sdp_yet);
    link.calls.set_read_wait(FAKE_ANSWER_WAIT);
    let now = Utc::now();
    let list = format!(
        r#"{{"v":3,"now":"{}","calls":[{{"call_id":"{STALE}","connection_id":"cB","direction":"in","media":"audio","state":"active","started_at":"{}","device_id":"dev-1"}}]}}"#,
        format_ts(now),
        format_ts(now - TimeDelta::minutes(5))
    );
    vault.answer("call.list", Ok(&list));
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
