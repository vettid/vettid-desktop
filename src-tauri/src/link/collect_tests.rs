//! Phase 5, 5.1: the mailbox is collected while an access session runs,
//! and what the vault sent for the views reaches the frontend.

use super::inbound::{Inbound, InboundBatch};
use super::*;
use fake::FakeVault;

const MSG: &str = r#"{"connection_id":"c-1","message_id":"m-1","direction":"in","text":"hi","sent_at":"2026-11-25T10:00:00.000Z","delivered":true,"read":false}"#;
const RECEIPT: &str = r#"{"kind":"message.receipt","connection_id":"c-1","message_id":"m-0","receipt":"read"}"#;

async fn live(dir: &std::path::Path) -> (FakeVault, Link<FakeVault, SystemClock>) {
    let (vault, mut link) = FakeVault::paired(dir);
    vault.set_session(Some(("s-1", Utc::now() + TimeDelta::hours(1))));
    link.read_status_in_test().await;
    assert!(link.snapshot(Utc::now()).active_at(Utc::now()));
    (vault, link)
}

#[tokio::test]
async fn a_live_session_collects_messages_for_the_views() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    vault.event("message.new", MSG, Utc::now());
    vault.event("sync.event", RECEIPT, Utc::now());
    vault.event("sync.event", r#"{"kind":"wallet.changed","wallet_id":"w","version":1}"#, Utc::now());
    assert_eq!(link.collect().await, Collected::Ok);
    let b = link.take_inbound();
    assert!(!b.resync);
    assert_eq!(b.messages.len(), 2, "the wallet kind isn't followed");
    let Inbound::MessageNew(m) = &b.messages[0] else { panic!("{:?}", b.messages[0]) };
    assert_eq!((m.message_id.as_str(), m.text.as_str()), ("m-1", "hi"));
    assert!(matches!(&b.messages[1], Inbound::Sync(e) if e.kind == "message.receipt"));
    assert_eq!(link.take_inbound(), InboundBatch::default(), "taken once");
}

/// No session: nothing is collected (the mailbox isn't read), and nothing
/// is handed on.
#[tokio::test]
async fn no_session_no_collect() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = FakeVault::paired(dir.path());
    link.read_status_in_test().await;
    vault.event("message.new", MSG, Utc::now());
    let before = vault.collects();
    assert_eq!(link.collect().await, Collected::NoSession);
    assert_eq!(vault.collects(), before, "the mailbox was collected without a session");
    assert_eq!(link.take_inbound(), InboundBatch::default());
}

/// A message collected by another poll (a status read here) isn't
/// dropped: it waits for the next delivery.
#[tokio::test]
async fn messages_a_status_read_collected_are_kept() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    vault.event("message.new", MSG, Utc::now());
    link.read_status_in_test().await;
    assert_eq!(link.take_inbound().messages.len(), 1);
}

/// The session ends: what was queued is dropped, and the views are told to
/// read again (nothing read before is shown).
#[tokio::test]
async fn an_ended_session_drops_the_queue() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    vault.event("message.new", MSG, Utc::now());
    link.read_status_in_test().await;
    vault.set_session(None);
    vault.event("device.session.ended", "{\"reason\":\"ended\"}", Utc::now());
    link.read_status_in_test().await;
    assert!(!link.snapshot(Utc::now()).active_at(Utc::now()));
    assert_eq!(link.collect().await, Collected::NoSession);
    assert_eq!(link.take_inbound(), InboundBatch { messages: vec![], resync: true });
}

/// A hold drops the queue (§3.6.5): the hold is learned from the status
/// read, and the next collect finds no session.
#[tokio::test]
async fn a_hold_drops_the_queue() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    vault.event("message.new", MSG, Utc::now());
    assert_eq!(link.collect().await, Collected::Ok);
    vault.hold(true, "");
    link.read_status_in_test().await;
    assert_eq!(link.collect().await, Collected::NoSession);
    assert_eq!(link.take_inbound(), InboundBatch { messages: vec![], resync: true });
}

/// The loop delivers what it collected, skips empty rounds, and ends with
/// the link.
#[tokio::test(start_paused = true)]
async fn the_collect_loop_delivers_and_ends_with_the_link() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, link) = live(dir.path()).await;
    let slot = Arc::new(Mutex::new(Some(link)));
    let got = Arc::new(std::sync::Mutex::new(Vec::<InboundBatch>::new()));
    let task = {
        let (slot, got) = (slot.clone(), got.clone());
        tokio::spawn(async move { collect_loop(&slot, COLLECT_EVERY, |b, _| {
            if !b.messages.is_empty() || b.resync {
                got.lock().unwrap().push(b)
            }
        }).await })
    };
    tokio::time::sleep(COLLECT_EVERY * 2 + std::time::Duration::from_millis(10)).await;
    assert!(got.lock().unwrap().is_empty(), "empty rounds deliver nothing");
    vault.event("message.new", MSG, Utc::now());
    tokio::time::sleep(COLLECT_EVERY).await;
    assert_eq!(got.lock().unwrap().len(), 1);
    *slot.lock().await = None;
    tokio::time::sleep(COLLECT_EVERY * 2).await;
    assert!(task.is_finished(), "the loop didn't end with the link");
}

/// The collector doesn't long-poll: it holds the link's lock only for the
/// exchange (wait=0 at the relay).
#[tokio::test]
async fn a_collect_doesnt_wait_at_the_relay() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    let before = vault.waits().len();
    assert_eq!(link.collect().await, Collected::Ok);
    let waits = vault.waits();
    assert!(waits.len() > before, "no collect");
    assert!(waits[before..].iter().all(|w| *w == 0), "{waits:?}");
}

/// A lock notice collected with a message drops the message (§3.6.5).
#[tokio::test]
async fn a_lock_notice_drops_what_came_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    vault.event("message.new", MSG, Utc::now());
    vault.lock_vault(None);
    link.collect().await;
    assert_eq!(link.take_inbound(), InboundBatch { messages: vec![], resync: true });
}

/// A session replaced (a new grant) drops what was queued under the old
/// one: the views read again under the new one.
#[tokio::test]
async fn a_new_grant_drops_the_old_sessions_queue() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    vault.event("message.new", MSG, Utc::now());
    let until = vettid_vms::envelope::format_ts(Utc::now() + TimeDelta::hours(2));
    vault.event("device.session.granted", &format!("{{\"session_id\":\"s-2\",\"expires_at\":\"{until}\"}}"), Utc::now());
    link.collect().await;
    assert_eq!(link.take_inbound(), InboundBatch { messages: vec![], resync: true });
}

fn msg_batch() -> InboundBatch {
    let mut q = super::inbound::Queue::default();
    let m = vettid_vms::envelope::Inner {
        id: "01J0000000000000000000000A".into(),
        kind: "message.new".into(),
        ts: Utc::now(),
        seq: Some(1),
        response: None,
        exp: None,
        features: None,
        body: zeroize::Zeroizing::new(MSG.into()),
    };
    q.take(&m);
    q.drain()
}

/// The gate: messages reach the window only while both the screen and the
/// link are live; the link finding the session over is published.
#[test]
fn the_gate() {
    let resync = InboundBatch { messages: vec![], resync: true };
    assert_eq!(gate(msg_batch(), true, true), (Some(msg_batch()), false));
    assert_eq!(gate(InboundBatch::default(), true, true), (None, false));
    assert_eq!(gate(msg_batch(), true, false), (Some(resync.clone()), true), "the link found it over: publish");
    assert_eq!(gate(InboundBatch::default(), true, false), (None, true));
    assert_eq!(gate(msg_batch(), false, true), (Some(resync.clone()), false), "the screen isn't live");
    assert_eq!(gate(msg_batch(), false, false), (Some(resync), false));
    assert_eq!(gate(InboundBatch::default(), false, false), (None, false));
}

/// A message of ours dropped while no session is live asks for a resync.
#[tokio::test]
async fn a_dropped_message_asks_for_a_resync() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = FakeVault::paired(dir.path());
    vault.event("message.new", MSG, Utc::now());
    link.read_status_in_test().await;
    assert!(!link.snapshot(Utc::now()).active_at(Utc::now()));
    assert_eq!(link.take_inbound(), InboundBatch { messages: vec![], resync: true });
}

/// A renewal denied while the session runs on drops what was queued (the
/// session is still live, so only the clear on Denied does it).
#[tokio::test]
async fn a_denial_drops_the_queue_though_the_session_runs_on() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    vault.event("message.new", MSG, Utc::now());
    vault.event("device.session.ended", "{\"reason\":\"denied\"}", Utc::now());
    assert_eq!(link.collect().await, Collected::Ok);
    assert!(link.snapshot(Utc::now()).active_at(Utc::now()), "a denied renewal ends nothing");
    assert_eq!(link.take_inbound(), InboundBatch { messages: vec![], resync: true });
}

/// A session event that doesn't read drops the queue too (fail secure).
#[tokio::test]
async fn an_unreadable_session_event_drops_the_queue() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    vault.event("message.new", MSG, Utc::now());
    vault.event("device.session.ended", "{\"reason\":\"sideways\"}", Utc::now());
    link.collect().await;
    assert_eq!(link.take_inbound(), InboundBatch { messages: vec![], resync: true });
}

/// A collect looks for a sleep first: past a missed round, the vault's
/// state is unconfirmed, so nothing is collected.
#[tokio::test]
async fn a_collect_after_a_sleep_collects_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    vault.event("message.new", MSG, Utc::now());
    link.marks().due = Some(Utc::now() - TimeDelta::minutes(10));
    let before = vault.collects();
    assert_eq!(link.collect().await, Collected::NoSession);
    assert_eq!(link.resumes, 1);
    assert_eq!(vault.collects(), before);
}

/// A round that finds the link busy is skipped, not queued behind the
/// command: when the command ends, nothing is collected until the next
/// round.
#[tokio::test(start_paused = true)]
async fn a_busy_link_skips_the_round() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, link) = live(dir.path()).await;
    let slot = Arc::new(Mutex::new(Some(link)));
    let task = {
        let slot = slot.clone();
        tokio::spawn(async move { collect_loop(&slot, COLLECT_EVERY, |_, _| {}).await })
    };
    let held = slot.lock().await;
    let before = vault.collects();
    tokio::time::sleep(COLLECT_EVERY + COLLECT_EVERY / 2).await;
    drop(held);
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    assert_eq!(vault.collects(), before, "a round waited for the lock instead of skipping");
    tokio::time::sleep(COLLECT_EVERY).await;
    assert!(vault.collects() > before, "the next round didn't collect");
    task.abort();
}

/// A message that arrives while a renewal request waits (and lapses) is
/// kept for the views.
#[tokio::test]
async fn a_request_wait_keeps_messages_for_the_views() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    vault.request_window(TimeDelta::seconds(2));
    vault.event("message.new", MSG, Utc::now());
    let r = tokio::time::timeout(std::time::Duration::from_secs(12), link.request_access(|| {}, || false)).await.expect("lapsed");
    assert!(r.is_err(), "{r:?}");
    let b = link.take_inbound();
    assert_eq!(b.messages.len(), 1, "{b:?}");
}

/// Failed collects back off: doubling to a minute, or the relay's
/// retry_after; one that works goes back to every 5 s.
#[test]
fn collects_back_off() {
    let s = std::time::Duration::from_secs;
    assert_eq!(next_collect_wait(s(5), Collected::Ok), COLLECT_EVERY);
    assert_eq!(next_collect_wait(s(40), Collected::NoSession), COLLECT_EVERY);
    assert_eq!(next_collect_wait(s(5), Collected::Failed { retry_after: None }), s(10));
    assert_eq!(next_collect_wait(s(40), Collected::Failed { retry_after: None }), COLLECT_BACKOFF_MAX);
    assert_eq!(next_collect_wait(s(5), Collected::Failed { retry_after: Some(30) }), s(30));
    assert_eq!(next_collect_wait(s(5), Collected::Failed { retry_after: Some(1) }), COLLECT_EVERY);
    assert_eq!(next_collect_wait(s(5), Collected::Failed { retry_after: Some(900) }), s(900), "taken as given");
    assert_eq!(next_collect_wait(s(5), Collected::Failed { retry_after: Some(2000) }), COLLECT_RETRY_AFTER_MAX);
}

/// In the loop: an unreachable relay is collected less and less often.
#[tokio::test(start_paused = true)]
async fn the_loop_backs_off_while_the_relay_is_away() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, link) = live(dir.path()).await;
    let slot = Arc::new(Mutex::new(Some(link)));
    vault.offline(true);
    let rounds = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let task = {
        let (slot, rounds) = (slot.clone(), rounds.clone());
        tokio::spawn(async move {
            collect_loop(&slot, COLLECT_EVERY, |_, _| {
                rounds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            })
            .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_secs(76)).await;
    task.abort();
    // 5, 15, 35, 75 s: four, where a fixed 5 s would make fifteen.
    let n = rounds.load(std::sync::atomic::Ordering::SeqCst);
    assert!((3..=5).contains(&n), "{n} collects in 76 s");
}

/// Each of noted's clears on its own (the after-collect check is a second
/// layer, tested apart below): a queued message goes, and the views read
/// again.
#[tokio::test]
async fn noted_clears_on_every_change() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    let events: Vec<Result<Option<AccessEvent>, AccessError>> = vec![
        Ok(Some(AccessEvent::Held)),
        Ok(Some(AccessEvent::Locked)),
        Ok(Some(AccessEvent::Ended)),
        Ok(Some(AccessEvent::Denied)),
        Ok(Some(AccessEvent::ReadStatus)),
        Err(AccessError::Malformed),
    ];
    for e in events {
        vault.event("message.new", MSG, Utc::now());
        link.read_status_in_test().await;
        assert_eq!(link.take_inbound().messages.len(), 1, "queued before {e:?}");
        vault.event("message.new", MSG, Utc::now());
        link.read_status_in_test().await;
        link.noted(&e);
        assert_eq!(link.take_inbound(), InboundBatch { messages: vec![], resync: true }, "{e:?}");
    }
}

/// The after-collect check on its own: no session live as the screen
/// shows it, so the queue goes and the views read again, even when it was
/// empty.
#[tokio::test]
async fn the_after_collect_check_clears_and_asks_for_a_resync() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    vault.event("message.new", MSG, Utc::now());
    link.read_status_in_test().await;
    link.settle_inbound();
    assert_eq!(link.take_inbound().messages.len(), 1, "live: kept");
    vault.event("message.new", MSG, Utc::now());
    link.read_status_in_test().await;
    link.resumed(); // the vault's state unconfirmed: not live
    link.settle_inbound();
    assert_eq!(link.take_inbound(), InboundBatch { messages: vec![], resync: true });
    link.settle_inbound();
    assert_eq!(link.take_inbound(), InboundBatch { messages: vec![], resync: true }, "an empty queue too");
}

/// The engine's poll_now returns what a request held first.
#[tokio::test]
async fn poll_now_returns_held_messages_first() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    vault.event("message.new", MSG, Utc::now());
    link.session.request(&mut link.store, "vault.status", "{}", TimeDelta::seconds(5)).await.unwrap();
    let before = vault.collects();
    let got = link.session.poll_now(&mut link.store).await.unwrap();
    assert_eq!(vault.collects(), before, "held messages come back without a collect");
    assert!(got.iter().any(|m| m.kind == "message.new"), "{got:?}");
}

/// After a failure, the first collect that works goes back to every 5 s.
#[tokio::test(start_paused = true)]
async fn the_loop_comes_back_to_every_5_s() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, link) = live(dir.path()).await;
    let slot = Arc::new(Mutex::new(Some(link)));
    vault.offline(true);
    let rounds = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let task = {
        let (slot, rounds) = (slot.clone(), rounds.clone());
        tokio::spawn(async move {
            collect_loop(&slot, COLLECT_EVERY, |_, _| {
                rounds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            })
            .await
        })
    };
    // Rounds at 5, 15, 35 s; the next is due at 75 s.
    tokio::time::sleep(std::time::Duration::from_secs(36)).await;
    vault.offline(false);
    tokio::time::sleep(std::time::Duration::from_secs(40)).await; // the round at 75 s works
    let at_76 = rounds.load(std::sync::atomic::Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_secs(21)).await;
    task.abort();
    let more = rounds.load(std::sync::atomic::Ordering::SeqCst) - at_76;
    assert!((3..=5).contains(&more), "{more} rounds in the 21 s after a collect worked");
}

fn live_snap(t: DateTime<Utc>, seq: u64) -> Snapshot {
    Snapshot { link_open: true, live_until: Some(t + TimeDelta::hours(1)), vault: VaultView::open(t), seq, ..Default::default() }
}

/// hand_on, round by round: what reaches the window, what is published.
#[test]
fn hand_on_gates_publishes_and_owes_resyncs() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    let t = Utc::now();
    let got = std::sync::Mutex::new(Vec::<InboundBatch>::new());
    let ok = AtomicBool::new(true);
    let deliver = |b: InboundBatch| {
        got.lock().unwrap().push(b);
        ok.load(SeqCst)
    };
    let take = || std::mem::take(&mut *got.lock().unwrap());
    let resync = InboundBatch { messages: vec![], resync: true };
    let owed = AtomicBool::new(false);

    // Both live: the messages go; nothing is published.
    let published = RwLock::new(live_snap(t, 7));
    let mut publishes = Vec::new();
    hand_on(&published, msg_batch(), live_snap(t, 0), || t, |seen, _| publishes.push(seen), Some(&deliver), &owed);
    assert_eq!(take(), vec![msg_batch()]);
    assert!(publishes.is_empty());

    // The link found it over: published (over the snapshot read), and
    // only the resync goes.
    hand_on(&published, msg_batch(), Snapshot::default(), || t, |seen, _| publishes.push(seen), Some(&deliver), &owed);
    assert_eq!(publishes, vec![7]);
    assert_eq!(take(), vec![resync.clone()]);

    // The screen isn't live: only the resync, nothing published.
    let dark = RwLock::new(Snapshot::default());
    hand_on(&dark, msg_batch(), live_snap(t, 0), || t, |_, _| panic!("published"), Some(&deliver), &owed);
    assert_eq!(take(), vec![resync.clone()]);

    // Live at the gate, not by the time it is handed on: the re-check
    // under the read guard sends only the resync.
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let later = || if calls.fetch_add(1, SeqCst) < 2 { t } else { t + TimeDelta::hours(2) };
    hand_on(&published, msg_batch(), live_snap(t, 0), later, |_, _| panic!("published"), Some(&deliver), &owed);
    assert_eq!(take(), vec![resync.clone()]);

    // A batch that didn't reach the window: a resync is owed, and sent on
    // its own next round, though nothing else comes.
    ok.store(false, SeqCst);
    hand_on(&published, msg_batch(), live_snap(t, 0), || t, |_, _| {}, Some(&deliver), &owed);
    assert!(owed.load(SeqCst));
    ok.store(true, SeqCst);
    take();
    hand_on(&published, InboundBatch::default(), live_snap(t, 0), || t, |_, _| {}, Some(&deliver), &owed);
    assert_eq!(take(), vec![resync.clone()]);
    assert!(!owed.load(SeqCst), "paid");
    // With messages, the owed resync rides along.
    owed.store(true, SeqCst);
    hand_on(&published, msg_batch(), live_snap(t, 0), || t, |_, _| {}, Some(&deliver), &owed);
    assert_eq!(take(), vec![InboundBatch { resync: true, ..msg_batch() }]);
    // No window yet: owed.
    hand_on(&published, msg_batch(), live_snap(t, 0), || t, |_, _| {}, None, &owed);
    assert!(owed.load(SeqCst));
}

/// publish_if publishes only over the snapshot it was given.
#[test]
fn publish_if_doesnt_overwrite_a_newer_snapshot() {
    let t = Utc::now();
    let shared = Shared {
        link: Arc::new(Mutex::new(None)),
        snapshot: Arc::new(RwLock::new(live_snap(t, 3))),
        is_registered: Arc::default(),
        notify: Arc::default(),
        changed: Arc::default(),
        deliver: Arc::default(),
    };
    assert!(!shared.publish_if(2, Snapshot::default()), "a newer one was published since");
    assert!(shared.read().active_at(t));
    assert!(shared.publish_if(3, Snapshot::default()));
    assert!(!shared.read().active_at(t));
    assert_eq!(shared.read().seq, 4);
}

// ---------------------------------------------------------------------------
// DD5 (DC2): collecting through one task (`Pumped`), the long-poll parked
// without the link's lock.
// ---------------------------------------------------------------------------

async fn pumped_live(dir: &std::path::Path) -> (FakeVault, Link<Pumped<FakeVault>, SystemClock>) {
    let (vault, mut link) = FakeVault::pumped(dir);
    vault.set_session(Some(("s-1", Utc::now() + TimeDelta::hours(1))));
    link.read_status_in_test().await;
    assert!(link.snapshot(Utc::now()).active_at(Utc::now()));
    (vault, link)
}

/// A request waiting under the lock gets its answer as soon as it lands,
/// though the answer comes through the collecting task: not after the
/// background long-poll's 25 s.
#[tokio::test(start_paused = true)]
async fn a_request_through_the_pump_is_answered_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let (_vault, mut link) = pumped_live(dir.path()).await;
    assert_eq!(link.collect().await, Collected::Ok); // the background long-poll parked
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    let t0 = tokio::time::Instant::now();
    link.read_status_in_test().await;
    assert!(t0.elapsed() < std::time::Duration::from_secs(1), "{:?}", t0.elapsed());
}

/// VAULT-LOCK-PLAN §3.1 through the pump: an unanswered status (a vault
/// locked without a notice) counts as reached only through a collect that
/// started after its deposit: the request's own demand, since the parked
/// background long-poll started before it.
#[tokio::test(start_paused = true)]
async fn an_unanswered_request_through_the_pump_is_reached_by_its_own_collect() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = pumped_live(dir.path()).await;
    assert_eq!(link.collect().await, Collected::Ok);
    let pump = link.pump.clone().unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    vault.lock_silently();
    let before = pump.requests();
    assert!(link.read_status().await.is_err());
    assert!(pump.requests() > before, "the request collected for itself");
    assert!(!link.session.relay_failed());
    assert!(link.session.last_request_reached(), "its own collect started after the deposit and got through");
}

/// The loop hands on a message as soon as the collecting task has it: not
/// at its next 5 s round.
#[tokio::test(start_paused = true)]
async fn the_collect_loop_delivers_what_the_pump_queued_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, link) = pumped_live(dir.path()).await;
    let slot = Arc::new(Mutex::new(Some(link)));
    let got = Arc::new(std::sync::Mutex::new(Vec::<(tokio::time::Instant, InboundBatch)>::new()));
    let task = {
        let (slot, got) = (slot.clone(), got.clone());
        tokio::spawn(async move {
            collect_loop(&slot, COLLECT_EVERY, |b, _| {
                if !b.messages.is_empty() {
                    got.lock().unwrap().push((tokio::time::Instant::now(), b))
                }
            })
            .await
        })
    };
    // Two rounds: the background long-poll is parked.
    tokio::time::sleep(COLLECT_EVERY * 2 + std::time::Duration::from_millis(500)).await;
    let t0 = tokio::time::Instant::now();
    vault.event("message.new", MSG, Utc::now());
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let g = got.lock().unwrap();
    assert_eq!(g.len(), 1, "not handed on within 100 ms");
    assert!(g[0].0 - t0 < std::time::Duration::from_millis(100));
    drop(g);
    task.abort();
}

/// A batch the task queued while a command holds the lock waits for the
/// lock (it is stored and acked only under it), and is delivered as soon
/// as the command ends: no round is skipped for it.
#[tokio::test(start_paused = true)]
async fn a_queued_batch_waits_for_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, link) = pumped_live(dir.path()).await;
    let slot = Arc::new(Mutex::new(Some(link)));
    let got = Arc::new(std::sync::Mutex::new(Vec::<tokio::time::Instant>::new()));
    let task = {
        let (slot, got) = (slot.clone(), got.clone());
        tokio::spawn(async move {
            collect_loop(&slot, COLLECT_EVERY, |b, _| {
                if !b.messages.is_empty() {
                    got.lock().unwrap().push(tokio::time::Instant::now())
                }
            })
            .await
        })
    };
    tokio::time::sleep(COLLECT_EVERY * 2 + std::time::Duration::from_millis(500)).await;
    let held = slot.lock().await;
    vault.event("message.new", MSG, Utc::now());
    tokio::time::sleep(std::time::Duration::from_secs(8)).await;
    assert!(got.lock().unwrap().is_empty(), "delivered without the lock");
    let freed = tokio::time::Instant::now();
    drop(held);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let g = got.lock().unwrap();
    assert_eq!(g.len(), 1, "not delivered when the lock was freed");
    assert!(g[0] - freed < std::time::Duration::from_millis(50));
    drop(g);
    task.abort();
}

/// The background long-poll runs only while the session is live: at rest
/// one collect per 25 s (today's collect: one per 5 s), none once it ended.
#[tokio::test(start_paused = true)]
async fn the_background_collect_follows_the_session() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, link) = pumped_live(dir.path()).await;
    let pump = link.pump.clone().unwrap();
    let slot = Arc::new(Mutex::new(Some(link)));
    let task = {
        let slot = slot.clone();
        tokio::spawn(async move { collect_loop(&slot, COLLECT_EVERY, |_, _| {}).await })
    };
    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    let before = pump.requests();
    tokio::time::sleep(std::time::Duration::from_secs(300)).await;
    let at_rest = pump.requests() - before;
    assert!((11..=13).contains(&at_rest), "{at_rest} collects in 5 minutes");
    // The session ends (the vault says so at the next status read).
    vault.set_session(None);
    slot.lock().await.as_mut().unwrap().read_status_in_test().await;
    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    let ended = pump.requests();
    tokio::time::sleep(std::time::Duration::from_secs(300)).await;
    assert_eq!(pump.requests(), ended, "collected without a session");
    let _ = vault.collects();
    task.abort();
}

/// After a sleep, the parked collect is dropped and a new one starts.
#[tokio::test(start_paused = true)]
async fn a_resume_restarts_the_collect() {
    let dir = tempfile::tempdir().unwrap();
    let (_vault, mut link) = pumped_live(dir.path()).await;
    assert_eq!(link.collect().await, Collected::Ok);
    let pump = link.pump.clone().unwrap();
    let before = (pump.restarts(), pump.requests());
    link.resumed();
    tokio::task::yield_now().await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    assert_eq!(pump.restarts(), before.0 + 1);
    assert!(pump.requests() > before.1, "no new collect after the resume");
}

/// The collect loop over `slot`, handing each batch with messages on with
/// its time.
type PumpedSlot = Arc<Mutex<Option<Link<Pumped<FakeVault>, SystemClock>>>>;
type Times = Arc<std::sync::Mutex<Vec<tokio::time::Instant>>>;

fn spawn_loop(slot: &PumpedSlot) -> (tokio::task::JoinHandle<()>, Times) {
    let got = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (slot, g) = (slot.clone(), got.clone());
    let task = tokio::spawn(async move {
        collect_loop(&slot, COLLECT_EVERY, |b, _| {
            if !b.messages.is_empty() {
                g.lock().unwrap().push(tokio::time::Instant::now())
            }
        })
        .await
    });
    (task, got)
}

/// A message the vault sends right after the grant is handed on at once:
/// the long-poll parks as the session becomes live (its snapshot), not at
/// the loop's next round.
#[tokio::test(start_paused = true)]
async fn a_message_right_after_the_grant_is_handed_on_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = FakeVault::pumped(dir.path());
    link.read_status_in_test().await;
    assert!(!link.snapshot(Utc::now()).active_at(Utc::now()));
    let slot = Arc::new(Mutex::new(Some(link)));
    let (task, got) = spawn_loop(&slot);
    tokio::time::sleep(std::time::Duration::from_millis(5300)).await;
    vault.grant_on_request(("s-2", Utc::now() + TimeDelta::hours(1)));
    {
        let mut l = slot.lock().await;
        let l = l.as_mut().unwrap();
        l.request_access(|| {}, || false).await.expect("granted");
        assert!(l.snapshot(Utc::now()).active_at(Utc::now()));
    }
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let t0 = tokio::time::Instant::now();
    vault.event("message.new", MSG, Utc::now());
    tokio::time::sleep(std::time::Duration::from_millis(900)).await;
    let g = got.lock().unwrap();
    assert_eq!(g.len(), 1, "not handed on within 900 ms");
    assert!(g[0] - t0 < std::time::Duration::from_millis(100), "{:?}", g[0] - t0);
    drop(g);
    task.abort();
}

/// Out of reach for a minute, then back: "reachable" goes false while the
/// collects fail, and a message after the recovery is handed on at once,
/// not after a backoff of the loop's.
#[tokio::test(start_paused = true)]
async fn after_a_recovery_a_message_is_handed_on_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, link) = pumped_live(dir.path()).await;
    let pump = link.pump.clone().unwrap();
    let slot = Arc::new(Mutex::new(Some(link)));
    let snaps = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
    let got = Arc::new(std::sync::Mutex::new(Vec::new()));
    let task = {
        let (slot, snaps, got) = (slot.clone(), snaps.clone(), got.clone());
        tokio::spawn(async move {
            collect_loop(&slot, COLLECT_EVERY, |b, s| {
                snaps.lock().unwrap().push(s.reachable);
                if !b.messages.is_empty() {
                    got.lock().unwrap().push(tokio::time::Instant::now())
                }
            })
            .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_secs(11)).await;
    assert_eq!(snaps.lock().unwrap().last(), Some(&true));
    vault.offline(true);
    // The parked collect ends (its 25 s), and its retries fail.
    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    assert!(pump.failing());
    assert_eq!(snaps.lock().unwrap().last(), Some(&false), "shown unreachable");
    vault.offline(false);
    // The task's next retry, at most its longest backoff later.
    tokio::time::sleep(std::time::Duration::from_secs(31)).await;
    assert!(!pump.failing());
    tokio::time::sleep(COLLECT_EVERY * 2).await;
    assert_eq!(snaps.lock().unwrap().last(), Some(&true), "reachable again");
    let t0 = tokio::time::Instant::now();
    vault.event("message.new", MSG, Utc::now());
    tokio::time::sleep(std::time::Duration::from_millis(900)).await;
    let g = got.lock().unwrap();
    assert_eq!(g.len(), 1, "not handed on within 900 ms");
    assert!(g[0] - t0 < std::time::Duration::from_millis(100), "{:?}", g[0] - t0);
    drop(g);
    task.abort();
}

/// Acks go to the collecting task: a slow ack doesn't hold the round (or
/// the link's lock) back.
#[tokio::test(start_paused = true)]
async fn a_slow_ack_doesnt_hold_the_round() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, link) = pumped_live(dir.path()).await;
    vault.stall_acks(Some(std::time::Duration::from_secs(10)));
    let slot = Arc::new(Mutex::new(Some(link)));
    let (task, got) = spawn_loop(&slot);
    tokio::time::sleep(COLLECT_EVERY * 2 + std::time::Duration::from_millis(500)).await;
    let t0 = tokio::time::Instant::now();
    vault.event("message.new", MSG, Utc::now());
    tokio::time::sleep(std::time::Duration::from_millis(900)).await;
    assert_eq!(got.lock().unwrap().len(), 1, "held back by its ack");
    assert!(got.lock().unwrap()[0] - t0 < std::time::Duration::from_millis(100));
    assert!(slot.try_lock().is_ok(), "the lock is free");
    task.abort();
}

/// A deposit held while the relay was out of reach goes out from the
/// loop's rounds once it is back, with nothing coming in and nothing
/// queued: a round does the engine's work without a collect
/// (`Link::tend`), and asks the relay once for the evidence that lifts the
/// hold. One refused for now (503) goes out within a round of its hold's
/// end (at most 5 min).
#[tokio::test(start_paused = true)]
async fn a_held_deposit_goes_out_with_the_relay_silent() {
    for unreachable in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (vault, mut link) = pumped_live(dir.path()).await;
        if unreachable {
            vault.offline(true);
        } else {
            vault.fail_deposits(true);
        }
        let Link { session, store, .. } = &mut link;
        session.send(store, "test.ping", "{}", false).await.unwrap();
        assert_eq!(link.session.outbox_len(), 1, "held");
        let slot = Arc::new(Mutex::new(Some(link)));
        // The loop runs on meanwhile: its rounds try again as each hold
        // ends, and the hold doubles to its longest (5 min, at least half
        // of it fixed). Rounds that only met the task's failure keep the
        // loop's 5 s.
        let (task, _got) = spawn_loop(&slot);
        tokio::time::sleep(std::time::Duration::from_secs(8 * 301)).await;
        assert_eq!(slot.lock().await.as_ref().unwrap().session.outbox_len(), 1, "held");
        let tried = vault.deposited().len();
        vault.offline(false);
        vault.fail_deposits(false);
        // Out of reach: the task's retry (its backoff, at most 30 s), then
        // a round. Refused: its hold (at most 5 min), then a round.
        let within = if unreachable { 36 } else { 306 };
        if unreachable {
            // Not by the hold's own end: that is at least 150 s away.
            assert!(within < 150);
        }
        tokio::time::sleep(std::time::Duration::from_secs(within)).await;
        assert!(vault.deposited().len() > tried, "not sent again (out of reach: {unreachable})");
        task.abort();
    }
}

/// After the session ends, a message the still-parked collect brings
/// doesn't make the loop spin: it isn't offered while no session is live.
/// Real time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_after_the_end_doesnt_make_the_loop_spin() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = pumped_live(dir.path()).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    vault.set_session(None);
    link.read_status_in_test().await;
    assert!(!link.snapshot(Utc::now()).active_at(Utc::now()));
    let slot = Arc::new(Mutex::new(Some(link)));
    let rounds = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let task = {
        let (slot, r) = (slot.clone(), rounds.clone());
        tokio::spawn(async move {
            collect_loop(&slot, COLLECT_EVERY, |_, _| {
                r.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            })
            .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let a = rounds.load(std::sync::atomic::Ordering::SeqCst);
    vault.event("message.new", MSG, Utc::now());
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    let n = rounds.load(std::sync::atomic::Ordering::SeqCst) - a;
    assert!(n <= 2, "{n} rounds in 6 s");
    task.abort();
}

/// The loop listens to the collecting task from its start: the first
/// message is handed on at once, not after the first timed round.
#[tokio::test(start_paused = true)]
async fn the_loop_listens_from_its_start() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = pumped_live(dir.path()).await;
    // The parked collect is out (the snapshot set its window).
    let _ = link.snapshot(Utc::now());
    assert_eq!(link.collect().await, Collected::Ok);
    let slot = Arc::new(Mutex::new(Some(link)));
    let (task, got) = spawn_loop(&slot);
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let t0 = tokio::time::Instant::now();
    vault.event("message.new", MSG, Utc::now());
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let g = got.lock().unwrap();
    assert_eq!(g.len(), 1, "not handed on before the first round");
    assert!(g[0] - t0 < std::time::Duration::from_millis(100));
    drop(g);
    task.abort();
}

/// A refused clock met by the collecting task (no deposit going out)
/// reaches the screen as a refused clock, not as "unreachable" alone.
#[tokio::test(start_paused = true)]
async fn a_clock_refused_at_the_parked_collect_is_shown() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, link) = pumped_live(dir.path()).await;
    let slot = Arc::new(Mutex::new(Some(link)));
    let snaps = Arc::new(std::sync::Mutex::new(Vec::<Snapshot>::new()));
    let task = {
        let (slot, snaps) = (slot.clone(), snaps.clone());
        tokio::spawn(async move { collect_loop(&slot, COLLECT_EVERY, |_, s| snaps.lock().unwrap().push(s)).await })
    };
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    vault.refuse_clock(true);
    tokio::time::sleep(std::time::Duration::from_secs(40)).await;
    let last = snaps.lock().unwrap().last().cloned().unwrap();
    assert!(last.clock_refused.is_some(), "the clock refusal isn't shown");
    assert!(!last.reachable);
    task.abort();
}

/// A round that fails is followed by a pause, also with something queued:
/// a batch that can't be stored (the store's folder gone) doesn't make the
/// loop spin. Real time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_round_pauses_the_loop() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, link) = pumped_live(dir.path()).await;
    let slot = Arc::new(Mutex::new(Some(link)));
    let rounds = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let task = {
        let (slot, r) = (slot.clone(), rounds.clone());
        tokio::spawn(async move {
            collect_loop(&slot, COLLECT_EVERY, |_, _| {
                r.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            })
            .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    std::fs::remove_dir_all(dir.path()).unwrap();
    std::fs::write(dir.path(), b"not a folder").unwrap();
    let a = rounds.load(std::sync::atomic::Ordering::SeqCst);
    for _ in 0..20 {
        vault.event("message.new", MSG, Utc::now());
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
    let n = rounds.load(std::sync::atomic::Ordering::SeqCst) - a;
    assert!(n <= 5, "{n} rounds in 3 s");
    task.abort();
    let _ = std::fs::remove_file(dir.path());
}

/// After an operation the vault didn't answer, with the relay fine, the
/// loop shows the relay reached again on its next rounds, from the task's
/// fresh evidence: not a minute of "unreachable".
#[tokio::test(start_paused = true)]
async fn reachable_comes_back_after_an_unanswered_operation() {
    let dir = tempfile::tempdir().unwrap();
    let (_vault, link) = pumped_live(dir.path()).await;
    let slot: PumpedSlot = Arc::new(Mutex::new(Some(link)));
    let snaps = Arc::new(std::sync::Mutex::new(Vec::<(tokio::time::Instant, bool)>::new()));
    let task = {
        let (slot, snaps) = (slot.clone(), snaps.clone());
        tokio::spawn(async move { collect_loop(&slot, COLLECT_EVERY, |_, s| snaps.lock().unwrap().push((tokio::time::Instant::now(), s.reachable))).await })
    };
    tokio::time::sleep(std::time::Duration::from_secs(12)).await;
    let r = slot.lock().await.as_mut().unwrap().op("test.unknown", &serde_json::json!({}), |v| Ok(v.clone()), false).await;
    assert!(r.is_err(), "unanswered: {r:?}");
    assert!(!slot.lock().await.as_ref().unwrap().reachable, "lowered by the unanswered operation");
    let t0 = tokio::time::Instant::now();
    tokio::time::sleep(std::time::Duration::from_secs(40)).await;
    let back = snaps.lock().unwrap().iter().find(|x| x.0 >= t0 && x.1).map(|x| x.0 - t0);
    assert!(back.is_some_and(|d| d <= std::time::Duration::from_secs(12)), "reachable again after {back:?}");
    task.abort();
}

/// With no evidence from the task (just after a wake: nothing known yet),
/// a round that tends doesn't raise "reachable".
#[tokio::test(start_paused = true)]
async fn a_tend_without_fresh_evidence_doesnt_raise_reachable() {
    let dir = tempfile::tempdir().unwrap();
    let (_vault, mut link) = pumped_live(dir.path()).await;
    assert_eq!(link.collect().await, Collected::Ok);
    link.reachable = false;
    let pump = link.pump.clone().unwrap();
    pump.restart();
    assert!(pump.since().is_none());
    assert_eq!(link.tend().await, Collected::Ok);
    assert!(!link.reachable);
}

/// The loop looks at the queue again once it holds the lock: a command that
/// held the lock took what was queued, and the loop doesn't start a wait
/// under the lock for it.
#[tokio::test(start_paused = true)]
async fn a_queue_taken_while_the_loop_waited_for_the_lock_buys_no_collect() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = pumped_live(dir.path()).await;
    assert_eq!(link.collect().await, Collected::Ok);
    let slot: PumpedSlot = Arc::new(Mutex::new(Some(link)));
    let (task, _got) = spawn_loop(&slot);
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let pump = slot.lock().await.as_ref().unwrap().pump.clone().unwrap();
    let before;
    {
        let mut g = slot.lock().await;
        vault.event("message.new", MSG, Utc::now());
        // The loop is woken, and waits for the lock.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(g.as_mut().unwrap().collect().await, Collected::Ok);
        assert!(!pump.has_queued());
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        before = pump.requests();
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(pump.requests(), before, "a collect bought by an empty queue");
    let free = tokio::time::timeout(std::time::Duration::from_millis(500), slot.lock()).await;
    assert!(free.is_ok(), "the loop holds the lock in a wait");
    task.abort();
}

/// In recovery, a round reads the task's finished evidence first: a collect
/// that got through after the session's failed one clears the probe, and
/// the round makes no collect of its own.
#[tokio::test(start_paused = true)]
async fn a_recovery_round_takes_the_finished_evidence_first() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = pumped_live(dir.path()).await;
    assert_eq!(link.collect().await, Collected::Ok);
    vault.offline(true);
    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    assert!(matches!(link.collect().await, Collected::Failed { .. }));
    assert!(link.session.awaits_relay());
    vault.offline(false);
    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    let pump = link.pump.clone().unwrap();
    assert!(!pump.failing());
    let before = pump.requests();
    assert_eq!(link.tend().await, Collected::Ok);
    assert!(!link.session.awaits_relay(), "the task's evidence answered it");
    assert_eq!(pump.requests(), before, "no collect of the round's own");
}

/// The live window follows the vault's state, not only the session's end:
/// once the vault is known locked, what the still-parked collect brings
/// isn't offered to the loop.
#[tokio::test(start_paused = true)]
async fn the_live_window_ends_when_the_vault_locks() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = pumped_live(dir.path()).await;
    assert_eq!(link.collect().await, Collected::Ok);
    vault.lock_vault(None);
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let _ = link.collect().await;
    assert!(!link.snapshot(Utc::now()).active_at(Utc::now()), "known locked");
    let pump = link.pump.clone().unwrap();
    vault.event("message.new", MSG, Utc::now());
    assert!(!pump.wait_queued(std::time::Duration::from_secs(1)).await, "offered with the vault locked");
}

/// A round collects while the session still waits on the relay and the
/// task has no evidence from after it: here a deposit cut while the parked
/// collect was out. That collect lifts the hold, and the entry goes now,
/// not at the hold's end.
#[tokio::test(start_paused = true)]
async fn a_round_collects_when_the_task_has_no_evidence_from_after_the_hold() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = pumped_live(dir.path()).await;
    assert_eq!(link.collect().await, Collected::Ok);
    vault.offline(true);
    {
        let Link { session, store, .. } = &mut link;
        session.send(store, "test.ping", "{}", false).await.unwrap();
    }
    vault.offline(false);
    assert_eq!(link.session.outbox_len(), 1, "held");
    assert!(link.session.awaits_relay());
    assert!(!link.pump.as_ref().unwrap().failing(), "the parked collect is still out");
    let tried = vault.deposited().len();
    assert_eq!(link.tend().await, Collected::Ok);
    assert_eq!(link.session.outbox_len(), 0, "sent now");
    assert!(vault.deposited().len() > tried);
}

/// Held by the vault (its owner check): the session stays, but the vault
/// isn't Open, so the live window is off and what the parked collect
/// brings isn't offered to the loop.
#[tokio::test(start_paused = true)]
async fn the_live_window_is_off_while_the_vault_holds() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = pumped_live(dir.path()).await;
    assert_eq!(link.collect().await, Collected::Ok);
    vault.hold(true, "");
    let _ = link.read_status().await;
    assert!(link.access.current().is_some(), "the session stays");
    assert!(!link.snapshot(Utc::now()).active_at(Utc::now()), "held: not live");
    let pump = link.pump.clone().unwrap();
    vault.event("message.new", MSG, Utc::now());
    assert!(!pump.wait_queued(std::time::Duration::from_secs(1)).await, "offered while held");
}
