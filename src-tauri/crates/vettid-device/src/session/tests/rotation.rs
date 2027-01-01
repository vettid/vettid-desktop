//! Following the vault's identity rotation (§3.4): `identity.rotate` as it
//! arrives, a rekey's `rotations` (S8), and what is kept.

use vettid_vms::rotation::{Rotation, MAX_SEEN};
use vettid_vms::suite::kem::PrivateKey;

use super::*;

fn notice(links: &[Rotation]) -> String {
    let all: Vec<String> = links.iter().map(Rotation::marshal).collect();
    Builder::new().raw("rotation", &links.last().unwrap().marshal()).raw("rotations", &format!("[{}]", all.join(","))).finish()
}

/// A link that doesn't verify (its old key's signature broken).
fn forged(l: &Rotation) -> Rotation {
    let mut v: serde_json::Value = serde_json::from_str(&l.marshal()).unwrap();
    let mut sig = v["sig_old"].as_str().unwrap().to_string();
    sig.replace_range(0..1, if sig.starts_with('A') { "B" } else { "A" });
    v["sig_old"] = serde_json::json!(sig);
    Rotation::parse(&v.to_string()).unwrap()
}

fn ik(vault: &Vault) -> [u8; 32] {
    vault.ik.verifying_key().to_bytes()
}

/// An identity.rotate is followed as it arrives, kept across a restart,
/// and never reaches the caller.
#[tokio::test]
async fn a_notice_is_followed_and_kept() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let paired_ik = s.vault_ik();
    let a = vault.rotate(21);
    vault_deposit(&mut vault, event(IDENTITY_ROTATE, &notice(std::slice::from_ref(&a))), None).await;
    assert!(s.poll(&mut store).await.unwrap().is_empty(), "not handed to the caller");
    assert_eq!(s.vault_ik(), ik(&vault));
    assert!(s.pending_inbox().is_empty());
    assert!(s.take_rotation_refusals().is_empty());
    assert_eq!(vault.device_waiting(), 0, "acked");
    drop(s);
    let s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.vault_ik(), ik(&vault), "stored");
    assert_eq!(s.state.vault.paired_ik, paired_ik);
    assert_eq!(s.state.vault.chain.len(), 1);
}

/// A notice of 32 links, larger than the inbox's body limit, is followed.
#[tokio::test]
async fn a_notice_of_32_links() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let links: Vec<Rotation> = (0..32).map(|i| vault.rotate(40 + i)).collect();
    let body = notice(&links);
    assert!(body.len() > INBOX_MAX_BODY, "{} bytes", body.len());
    vault_deposit(&mut vault, event(IDENTITY_ROTATE, &body), None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.vault_ik(), ik(&vault));
    assert_eq!(s.state.vault.chain.len(), 32);
}

/// A rekey after a rotation this device missed carries its `rotations`:
/// it is followed, answered, and established.
#[tokio::test]
async fn a_rekey_carries_its_rotations() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let old_epoch = s.keys.current().id();
    vault.rotations = vec![vault.rotate(21), vault.rotate(22)];
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.vault_ik(), ik(&vault), "followed with the answer");
    assert_eq!(s.awaiting.len(), 1, "answered");
    let fin = vault.finish_rekey().await;
    vault.deposit_raw(&fin).await;
    s.poll(&mut store).await.unwrap();
    assert_ne!(s.keys.current().id(), old_epoch, "established under the new key");
}

/// A rekey with 32 links passes every size limit on its way.
#[tokio::test]
async fn a_rekey_with_32_links() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    vault.rotations = (0..32).map(|i| vault.rotate(40 + i)).collect();
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.awaiting.len(), 1, "answered");
    assert_eq!(s.vault_ik(), ik(&vault));
}

/// A refused rekey moves no key: links that don't verify, or links that
/// do but lead elsewhere than its `from.ik`. Seen links are kept, and the
/// clock toward "stale" starts.
#[tokio::test]
async fn a_refused_rekey_moves_no_key() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let before = s.vault_ik();
    let a = vault.rotate(21);
    vault.rotations = vec![forged(&a)];
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.vault_ik(), before);
    assert!(s.awaiting.is_empty(), "not answered");
    assert_eq!(s.take_rotation_refusals(), ["rotation.signature"]);
    assert!(s.state.vault.rekey_refused_since.is_some());
    assert!(!s.vault_keys_stale(), "not yet");

    // Good links, but its from.ik is a key past them: refused, the links
    // kept as seen.
    vault.rotations = vec![a.clone()];
    let _ = vault.rotate(22);
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.vault_ik(), before);
    assert!(s.awaiting.is_empty());
    assert_eq!(s.take_rotation_refusals(), ["rotation.identity"]);
    assert_eq!(s.state.vault.seen_links.len(), 1, "a is seen");
}

/// A rotation missed and no links: rekeys are refused for the vault's
/// identity; 24 hours on (also across a restart, once the mailbox is read
/// to its end) the keys are stale; not while a rekey's answer under the
/// vault's current identity waits; an established rekey clears it.
#[tokio::test(start_paused = true)]
async fn rekeys_refused_for_a_day_make_the_keys_stale() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let a = vault.rotate(21);
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.take_rotation_refusals(), ["rotation.identity"]);
    assert!(!s.vault_keys_stale());
    let since = s.state.vault.rekey_refused_since.unwrap();
    // A second refusal keeps the first time.
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.state.vault.rekey_refused_since, Some(since));
    drop(s);
    let s = fresh_session(&relay, &faults, &mut store, Ticking::offset(23 * 3600));
    assert!(!s.vault_keys_stale(), "23 hours");
    drop(s);
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::offset(25 * 3600));
    assert!(!s.vault_keys_stale(), "not before a collect got through");
    s.poll(&mut store).await.unwrap();
    assert!(!s.vault_keys_stale(), "a short batch so soon after the start proves nothing");
    tokio::time::advance(DRAIN_AFTER).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.vault_keys_stale(), "from the stored time");
    // Now a rekey with the link: answered, so not while it waits for its
    // hs.fin; established, and it clears.
    vault.rotations = vec![a];
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert!(s.state.vault.rekey_refused_since.is_some(), "cleared only when established");
    assert!(!s.vault_keys_stale(), "the repair is under way");
    let fin = vault.finish_rekey().await;
    vault.deposit_raw(&fin).await;
    s.poll(&mut store).await.unwrap();
    assert!(!s.vault_keys_stale());
    assert!(s.state.vault.rekey_refused_since.is_none());
}

/// A refusal time ahead of the clock (the clock set back since) is brought
/// back to now at open, and stored: it doesn't hold the message off.
#[tokio::test(start_paused = true)]
async fn a_refusal_time_ahead_of_the_clock_is_brought_back() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut state = DeviceState::load_paired(&mut store).unwrap().unwrap();
    state.vault.rekey_refused_since = Some(Utc::now() + TimeDelta::days(10));
    state.save(&mut store).unwrap();
    let s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    assert!(s.state.vault.rekey_refused_since.unwrap() <= Utc::now() + TimeDelta::seconds(5));
    assert!(!s.vault_keys_stale());
    drop(s);
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::offset(25 * 3600));
    tokio::time::advance(DRAIN_AFTER).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.vault_keys_stale(), "stored at open, so 25 hours later it is stale");
}

/// Two deliveries: the first successor is seen but not followed (its
/// notice refused for a later link), then a second successor of the same
/// key is a conflict. The first stays, nothing moves, and the conflict is
/// kept across a restart.
#[tokio::test]
async fn a_conflict_over_two_deliveries() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let before = s.vault_ik();
    let mut copy = Vault::new(&relay);
    copy.ik = vault.ik.clone();
    copy.kem = PrivateKey::from_seed(&[1; 32]).unwrap();
    let a = vault.rotate(21);
    let b = vault.rotate(22);
    vault_deposit(&mut vault, event(IDENTITY_ROTATE, &notice(&[a.clone(), forged(&b)])), None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.take_rotation_refusals(), ["rotation.signature"]);
    assert_eq!(s.vault_ik(), before, "not followed");
    assert_eq!(s.state.vault.seen_links.len(), 1, "a is seen");

    let other = copy.rotate(31);
    vault_deposit(&mut vault, event(IDENTITY_ROTATE, &notice(&[other])), None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.take_rotation_refusals(), ["rotation.conflict"]);
    assert_eq!(s.vault_ik(), before);
    let c = s.vault_conflict().unwrap().clone();
    assert_eq!((c.old_ik, c.first), (before, *a.new_ik()));
    drop(s);
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.vault_conflict(), Some(&c), "kept across a restart");
    // The first successor is still followed; the conflict stays.
    vault_deposit(&mut vault, event(IDENTITY_ROTATE, &notice(&[a, b])), None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.vault_ik(), ik(&vault));
    assert_eq!(s.vault_conflict(), Some(&c), "never clears by itself");
}

/// A crash (a failed store) between judging and writing: nothing moved,
/// nothing acked; the next poll follows it.
#[tokio::test]
async fn a_failed_store_keeps_nothing() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let before = s.vault_ik();
    vault.rotations = vec![vault.rotate(21)];
    vault.start_rekey().await;
    store.fail = true;
    assert!(matches!(s.poll(&mut store).await, Err(SessionError::Store(_))));
    assert_eq!(s.vault_ik(), before, "rolled back");
    assert!(s.state.vault.chain.is_empty());
    assert_eq!(vault.device_waiting(), 1, "not acked");
    drop(s);
    store.fail = false;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.vault_ik(), before, "nothing was stored");
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.vault_ik(), ik(&vault));
    assert_eq!(s.awaiting.len(), 1);
}

/// A notice an earlier build kept in the inbox is followed at open,
/// before anything else, and taken out.
#[tokio::test]
async fn a_stored_notice_is_followed_at_open() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let a = vault.rotate(21);
    let mut state = DeviceState::load_paired(&mut store).unwrap().unwrap();
    let mut stored = event(IDENTITY_ROTATE, &notice(&[a]));
    stored.seq = Some(1);
    state.inbox.push(stored);
    state.save(&mut store).unwrap();
    let s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.vault_ik(), ik(&vault));
    assert!(s.pending_inbox().is_empty());
    drop(s);
    let s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.vault_ik(), ik(&vault), "stored at open");
    assert!(s.state.inbox.is_empty());
}

/// A removed device follows nothing.
#[tokio::test]
async fn a_removed_device_follows_nothing() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let before = s.vault_ik();
    vault_deposit(&mut vault, event("device.unlinked", "{}"), None).await;
    s.poll(&mut store).await.unwrap();
    let a = vault.rotate(21);
    vault_deposit(&mut vault, event(IDENTITY_ROTATE, &notice(&[a])), None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.vault_ik(), before);
}

/// A stored chain that doesn't check fails open: never read as paired.
#[tokio::test]
async fn a_stored_chain_that_does_not_check_fails_open() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut state = DeviceState::load_paired(&mut store).unwrap().unwrap();
    let a = vault.rotate(21);
    let b = vault.rotate(22);
    state.vault.chain = vec![b];
    state.vault.ik = vault.ik.verifying_key();
    state.vault.kem = vault.kem.public().clone();
    let _ = a;
    state.save(&mut store).unwrap();
    assert!(matches!(Session::open(&mut store, mem(&relay, &faults), Ticking::new()), Err(SessionError::Store(StoreError::VaultKeys))));
}

/// Seal under the epoch before the vault's last rekey: what the vault
/// sends while the desktop hasn't had its `hs.fin` yet.
async fn deposit_in_old_epoch(vault: &mut Vault, inner: Inner) {
    let newer = std::mem::replace(&mut vault.handshake.as_mut().unwrap().1, vault.old.take().unwrap());
    vault_deposit(vault, inner, None).await;
    vault.old = Some(std::mem::replace(&mut vault.handshake.as_mut().unwrap().1, newer));
}

/// An hs.init from K0 is answered; then K0→K1 is followed. The hs.fin an
/// old copy of the vault signs with K0 doesn't establish: the waiting
/// answer ended when the key moved, with its queued hs.resp.
#[tokio::test]
async fn an_answer_pinned_to_a_former_key_does_not_establish() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let epoch = s.keys.current().id();
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.awaiting.len(), 1, "answered under K0");
    let fin = vault.finish_rekey().await; // signed with K0
    let a = vault.rotate(21);
    deposit_in_old_epoch(&mut vault, event(IDENTITY_ROTATE, &notice(&[a]))).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.vault_ik(), ik(&vault), "K1 followed");
    assert!(s.awaiting.is_empty(), "the answer pinned to K0 ended");
    assert!(!s.state.outbox.iter().any(|o| o.kind == TYPE_RESP));
    vault.deposit_raw(&fin).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.keys.current().id(), epoch, "not established");
    drop(s);
    let s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    assert!(s.awaiting.is_empty(), "stored so");
    assert_eq!(s.keys.current().id(), epoch);
}

/// The same across a restart: a stored answer pinned to another key than
/// the stored one ends at open.
#[tokio::test]
async fn a_stored_answer_pinned_to_a_former_key_ends_at_open() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let epoch = s.keys.current().id();
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.awaiting.len(), 1);
    drop(s);
    let fin = vault.finish_rekey().await;
    // The keys move in the store, as an earlier run's follow would leave
    // them with the answer still waiting.
    let a = vault.rotate(21);
    let mut state = DeviceState::load_paired(&mut store).unwrap().unwrap();
    assert_eq!(state.awaiting.len(), 1);
    state.vault.chain = vec![a];
    state.vault.ik = vault.ik.verifying_key();
    state.vault.kem = vault.kem.public().clone();
    state.save(&mut store).unwrap();
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    assert!(s.awaiting.is_empty(), "ended at open");
    vault.deposit_raw(&fin).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.keys.current().id(), epoch, "not established");
}

/// A rotation K0→K1 followed from a notice with `ts` = `moved` seconds from
/// now; the session and the vault, back at K0 (as a copy still there
/// would be), with the link `a`.
async fn followed_then_back_at_k0(moved: i64) -> (Arc<Mutex<Relay>>, Vault, Arc<Mutex<Faults>>, Flaky, Session<Mem, Ticking>, Rotation) {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let k0 = vault.ik.clone();
    let kem0 = std::mem::replace(&mut vault.kem, PrivateKey::from_seed(&[0; 32]).unwrap());
    let a = vault.rotate(21);
    let mut n = event(IDENTITY_ROTATE, &notice(std::slice::from_ref(&a)));
    n.ts = Utc::now() + TimeDelta::seconds(moved);
    vault_deposit(&mut vault, n, None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.vault_ik(), ik(&vault));
    assert!(s.state.vault.keys_moved_ts.is_some());
    vault.ik = k0;
    vault.kem = kem0;
    (relay, vault, faults, store, s, a)
}

/// A late hs.init under a former key of the vault's own chain (made before
/// the message that moved the keys), with no links or only ones already
/// followed, is refused without starting the clock.
#[tokio::test]
async fn a_late_rekey_under_a_former_key_starts_no_clock() {
    let (_relay, mut vault, _faults, mut store, mut s, a) = followed_then_back_at_k0(120).await;
    for links in [vec![], vec![a.clone()]] {
        vault.rotations = links;
        vault.start_rekey().await;
        s.poll(&mut store).await.unwrap();
        assert!(s.awaiting.is_empty(), "refused");
        assert!(s.take_rotation_refusals().is_empty());
        assert!(s.state.vault.rekey_refused_since.is_none(), "no clock");
    }
    // A key this device never followed: the clock starts.
    vault.ik = SigningKey::from_bytes(&[77; 32]);
    vault.rotations = vec![];
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.take_rotation_refusals(), ["rotation.identity"]);
    assert!(s.state.vault.rekey_refused_since.is_some());
    // And the vault's own key now still rekeys.
    vault.ik = SigningKey::from_bytes(&[21; 32]);
    vault.kem = PrivateKey::from_seed(&[21; 32]).unwrap();
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.awaiting.len(), 1);
}

/// One made after the message that moved the keys is a vault still at the
/// former key: refused with rotation.identity, and the clock starts. The
/// same when that time isn't stored (a store from before it).
#[tokio::test]
async fn a_newer_rekey_under_a_former_key_starts_the_clock() {
    for stored in [true, false] {
        let (_relay, mut vault, _faults, mut store, mut s, _a) = followed_then_back_at_k0(-120).await;
        if !stored {
            s.state.vault.keys_moved_ts = None;
        }
        vault.start_rekey().await;
        s.poll(&mut store).await.unwrap();
        assert!(s.awaiting.is_empty(), "refused");
        assert_eq!(s.take_rotation_refusals(), ["rotation.identity"], "stored {stored}");
        assert!(s.state.vault.rekey_refused_since.is_some(), "stored {stored}");
    }
}

/// A rekey whose rotations can't be read is refused with rotation.body,
/// and starts the clock.
#[tokio::test]
async fn a_rekey_with_unreadable_rotations_starts_the_clock() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    vault.start_rekey_edited(|b| {
        let mut v: serde_json::Value = serde_json::from_str(&b).unwrap();
        v["rotations"] = serde_json::json!([{"v": 1}]);
        v.to_string()
    })
    .await;
    s.poll(&mut store).await.unwrap();
    assert!(s.awaiting.is_empty());
    assert_eq!(s.take_rotation_refusals(), ["rotation.body"]);
    assert!(s.state.vault.rekey_refused_since.is_some());
}

/// A rekey whose from.kem isn't the KEM key its last link names is
/// refused, and moves no key.
#[tokio::test]
async fn a_rekey_with_another_kem_than_its_links_is_refused() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let before = s.vault_ik();
    vault.rotations = vec![vault.rotate(21)];
    vault.kem = PrivateKey::from_seed(&[5; 32]).unwrap();
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.vault_ik(), before);
    assert!(s.awaiting.is_empty());
    assert_eq!(s.take_rotation_refusals(), ["rotation.identity"]);
}

/// A clock set back while the app runs: a refusal time ahead of it comes
/// back to now at the next poll, not only at open.
#[tokio::test(start_paused = true)]
async fn a_refusal_time_ahead_is_brought_back_at_a_poll() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    s.state.vault.rekey_refused_since = Some(Utc::now() + TimeDelta::days(10));
    s.poll_now(&mut store).await.unwrap();
    assert!(s.state.vault.rekey_refused_since.unwrap() <= Utc::now() + TimeDelta::seconds(30));
    drop(s);
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::offset(25 * 3600));
    tokio::time::advance(DRAIN_AFTER).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.vault_keys_stale(), "stored");
}

/// The keys are judged only once the mailbox is read to its end
/// (RELAY-PROTOCOL §6.3 "A short batch"): a short batch that got through,
/// from a collect that started [`DRAIN_AFTER`] after the start and after
/// the last collect that failed; not after a full batch, behind which the
/// rekey that fixes it may wait; and not while that rekey's answer waits
/// for its `hs.fin`, unless the answer is a day old.
#[tokio::test(start_paused = true)]
async fn stale_keys_wait_for_the_mailbox_read_to_its_end() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let refused_long_ago = |store: &mut _| {
        let mut state = DeviceState::load_paired(store).unwrap().unwrap();
        state.vault.rekey_refused_since = Some(Utc::now() - TimeDelta::hours(25));
        state.save(store).unwrap();
    };
    refused_long_ago(&mut store);
    // From the start.
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    s.poll(&mut store).await.unwrap();
    assert!(!s.vault_keys_stale(), "a short batch right after the start");
    tokio::time::advance(DRAIN_AFTER).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.vault_keys_stale(), "read to its end");
    drop(s);

    // The relay out of reach at the start, then from the last failure.
    faults.lock().unwrap().collects = 3;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    tokio::time::advance(DRAIN_AFTER).await;
    for _ in 0..3 {
        assert!(s.poll(&mut store).await.is_err());
        assert!(!s.vault_keys_stale(), "nothing collected yet");
    }
    s.poll(&mut store).await.unwrap();
    assert!(!s.vault_keys_stale(), "right after a failure: its leases may hide messages");
    tokio::time::advance(DRAIN_AFTER).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.vault_keys_stale(), "read to its end");
    drop(s);

    // A transport that collects on its own (the pump): its newest collect
    // came back full, or one of its own went unanswered lately.
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    tokio::time::advance(DRAIN_AFTER).await;
    faults.lock().unwrap().newest_full = true;
    s.poll(&mut store).await.unwrap();
    assert!(!s.vault_keys_stale(), "the collect behind it was full");
    faults.lock().unwrap().newest_full = false;
    faults.lock().unwrap().failed_at = Some(tokio::time::Instant::now());
    s.poll(&mut store).await.unwrap();
    assert!(!s.vault_keys_stale(), "the pump's own collect failed just now");
    tokio::time::advance(DRAIN_AFTER).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.vault_keys_stale(), "read to its end");
    faults.lock().unwrap().failed_at = None;
    drop(s);

    // A full first batch, and the rekey behind it: not judged after the
    // first. Without the links it is still refused (stale once read to the
    // end); with every link so far it is answered, which holds the warning
    // off until it is a day old, and established it clears.
    let mut links = Vec::new();
    for fixed in [false, true] {
        refused_long_ago(&mut store);
        let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
        tokio::time::advance(DRAIN_AFTER).await;
        for i in 0..32 {
            vault_deposit(&mut vault, event("test.event", &format!(r#"{{"n":{i}}}"#)), None).await;
        }
        links.push(vault.rotate(30 + u8::from(fixed)));
        vault.rotations = if fixed { links.clone() } else { Vec::new() };
        vault.start_rekey().await;
        assert_eq!(s.poll(&mut store).await.unwrap().len(), 32, "a full batch");
        assert!(!s.vault_keys_stale(), "the rekey may wait behind it, {fixed}");
        s.poll(&mut store).await.unwrap();
        if !fixed {
            assert!(s.vault_keys_stale(), "read to the end, still refused");
            continue;
        }
        assert!(!s.vault_keys_stale(), "answered: the repair is under way");
        drop(s);
        // A day later, its hs.fin never came: stale again.
        let mut s = fresh_session(&relay, &faults, &mut store, Ticking::offset(25 * 3600));
        tokio::time::advance(DRAIN_AFTER).await;
        s.poll(&mut store).await.unwrap();
        assert!(s.vault_keys_stale(), "an answer a day old doesn't hold it off");
        drop(s);
        let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
        let fin = vault.finish_rekey().await;
        vault.deposit_raw(&fin).await;
        s.poll(&mut store).await.unwrap();
        assert!(!s.vault_keys_stale(), "established: cleared");
        assert!(s.state.vault.rekey_refused_since.is_none());
    }
}

/// A save refused at open doesn't fail it: the stored notice is followed
/// in memory, stored with the next batch, and followed again after a
/// restart before that.
#[tokio::test]
async fn a_failed_save_at_open_does_not_fail_it() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let a = vault.rotate(21);
    let mut state = DeviceState::load_paired(&mut store).unwrap().unwrap();
    let mut stored = event(IDENTITY_ROTATE, &notice(&[a]));
    stored.seq = Some(1);
    state.inbox.push(stored);
    state.save(&mut store).unwrap();
    store.fail = true;
    let s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.vault_ik(), ik(&vault));
    assert!(s.dirty);
    drop(s);
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.vault_ik(), ik(&vault), "followed again");
    store.fail = false;
    s.poll_now(&mut store).await.unwrap();
    drop(s);
    let s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    assert!(s.state.inbox.is_empty(), "stored with the next batch");
    assert_eq!(s.vault_ik(), ik(&vault));
}

/// A rekey's links are judged against the stored seen links: a second
/// successor of a key seen (not followed) is a conflict.
#[tokio::test]
async fn a_rekeys_links_are_judged_against_the_stored_seen_links() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let before = s.vault_ik();
    let k0 = vault.ik.clone();
    let a = vault.rotate(21);
    let b = vault.rotate(22);
    vault_deposit(&mut vault, event(IDENTITY_ROTATE, &notice(&[a.clone(), forged(&b)])), None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.state.vault.seen_links.len(), 1, "a seen");
    let _ = s.take_rotation_refusals();
    drop(s);
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    // A second successor of K0, carried by a rekey.
    vault.ik = k0;
    vault.rotations = vec![vault.rotate(31)];
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.take_rotation_refusals(), ["rotation.conflict"]);
    assert_eq!(s.vault_ik(), before);
    assert!(s.awaiting.is_empty());
    assert_eq!(s.vault_conflict().map(|c| c.first), Some(*a.new_ik()));
}

/// Refusal codes are kept up to a cap until taken.
#[tokio::test]
async fn refusal_codes_are_capped() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let a = vault.rotate(21);
    for _ in 0..MAX_ROTATION_REFUSALS + 5 {
        vault_deposit(&mut vault, event(IDENTITY_ROTATE, &notice(&[forged(&a)])), None).await;
    }
    while vault.device_waiting() > 0 {
        s.poll(&mut store).await.unwrap();
    }
    assert_eq!(s.take_rotation_refusals().len(), MAX_ROTATION_REFUSALS);
    assert!(s.take_rotation_refusals().is_empty());
}

/// A removed device with notices an earlier build stored: they are taken
/// out at open and not followed.
#[tokio::test]
async fn a_removed_device_does_not_follow_stored_notices() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut state = DeviceState::load_paired(&mut store).unwrap().unwrap();
    let before = state.vault.ik;
    let mut stored = event(IDENTITY_ROTATE, &notice(&[vault.rotate(21)]));
    stored.seq = Some(1);
    state.inbox.push(stored);
    state.unlinked = Some(String::new());
    state.save(&mut store).unwrap();
    let s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.state.vault.ik, before);
    assert!(!s.state.inbox.iter().any(|e| e.kind == IDENTITY_ROTATE));
}

/// An identity.rotate that is a response, not an event, is not followed.
#[tokio::test]
async fn an_identity_rotate_response_is_not_followed() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let before = s.vault_ik();
    let mut m = event(IDENTITY_ROTATE, &notice(&[vault.rotate(21)]));
    m.response = Some(Response { re: new_ulid(Utc::now()).unwrap(), status: Status::Ok });
    vault_deposit(&mut vault, m, None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.vault_ik(), before);
    assert!(s.state.vault.chain.is_empty());
}

/// A rekey refused for something other than the vault's identity (here
/// its ctx) doesn't start the clock.
#[tokio::test]
async fn another_refusal_starts_no_clock() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    vault.start_rekey_edited(|b| {
        let mut v: serde_json::Value = serde_json::from_str(&b).unwrap();
        v["ctx"] = serde_json::json!(vettid_vms::handshake::epoch_ctx(&[0; 16]));
        v.to_string()
    })
    .await;
    s.poll(&mut store).await.unwrap();
    assert!(s.awaiting.is_empty(), "refused");
    assert!(s.take_rotation_refusals().is_empty());
    assert!(s.state.vault.rekey_refused_since.is_none());
}

/// A later conflict doesn't replace the first one recorded.
#[tokio::test]
async fn a_later_conflict_keeps_the_first() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let k0 = vault.ik.clone();
    let a = vault.rotate(21);
    vault_deposit(&mut vault, event(IDENTITY_ROTATE, &notice(std::slice::from_ref(&a))), None).await;
    s.poll(&mut store).await.unwrap();
    for n in [31, 32] {
        vault.ik = k0.clone();
        let other = vault.rotate(n);
        vault_deposit(&mut vault, event(IDENTITY_ROTATE, &notice(&[other])), None).await;
        s.poll(&mut store).await.unwrap();
    }
    assert_eq!(s.take_rotation_refusals(), ["rotation.conflict", "rotation.conflict"]);
    let c = s.vault_conflict().unwrap();
    assert_eq!(c.second, SigningKey::from_bytes(&[31; 32]).verifying_key().to_bytes(), "the first stays");
    assert_eq!(c.first, *a.new_ik());
}

/// A failed store rolls the refusal codes back with the rest.
#[tokio::test]
async fn a_failed_store_rolls_back_the_refusal_codes() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let a = vault.rotate(21);
    vault_deposit(&mut vault, event(IDENTITY_ROTATE, &notice(&[forged(&a)])), None).await;
    store.fail = true;
    assert!(s.poll(&mut store).await.is_err());
    assert!(s.take_rotation_refusals().is_empty(), "rolled back");
    store.fail = false;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.take_rotation_refusals(), ["rotation.signature"], "once, when stored");
}

/// More seen links than MAX_SEEN in the store is refused as corrupt.
#[tokio::test]
async fn more_seen_links_than_the_cap_are_refused() {
    let (_relay, mut vault, _faults, mut store) = paired().await;
    let mut state = DeviceState::load_paired(&mut store).unwrap().unwrap();
    state.vault.seen_links = (0..=MAX_SEEN as u8).map(|i| vault.rotate(100 + i)).collect();
    state.save(&mut store).unwrap();
    assert_eq!(DeviceState::load_paired(&mut store).err(), Some(StoreError::Corrupt));
}

/// The pieces together, through a second session: a rotation by notice, a
/// restart, a second rotation carried by a rekey, a restart while its
/// answer waits, its hs.fin, then messages both ways in the new epoch.
#[tokio::test]
async fn a_whole_second_session() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let paired_ik = s.vault_ik();
    let old_epoch = s.keys.current().id();
    let a = vault.rotate(21);
    vault_deposit(&mut vault, event(IDENTITY_ROTATE, &notice(std::slice::from_ref(&a))), None).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.vault_ik(), ik(&vault));
    drop(s);

    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.vault_ik(), *a.new_ik(), "the first rotation stored");
    // The second rotation, carried by a rekey with the whole chain (S8).
    let b = vault.rotate(22);
    vault.rotations = vec![a.clone(), b.clone()];
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.vault_ik(), ik(&vault), "followed with the answer");
    assert_eq!(s.awaiting.len(), 1);
    assert!(s.take_rotation_refusals().is_empty());
    drop(s);

    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.awaiting.len(), 1, "the answer waits across the restart");
    assert_eq!(s.state.vault.chain.len(), 2);
    assert_eq!(s.state.vault.paired_ik, paired_ik);
    let fin = vault.finish_rekey().await;
    vault.deposit_raw(&fin).await;
    s.poll(&mut store).await.unwrap();
    assert_ne!(s.keys.current().id(), old_epoch, "established under the second key");
    assert!(s.awaiting.is_empty());

    // Both ways in the new epoch.
    s.send(&mut store, "test.after", "{}", false).await.unwrap();
    assert_eq!(vault_receive(&mut vault).await.kind, "test.after");
    vault.send("test.back", "{}".into()).await;
    let got = s.poll(&mut store).await.unwrap();
    assert_eq!(got.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["test.back"]);
    let new_epoch = s.keys.current().id();
    drop(s);
    let s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!((s.vault_ik(), s.keys.current().id()), (ik(&vault), new_epoch), "all of it stored");
    assert!(s.vault_conflict().is_none() && !s.vault_keys_stale());
}

/// A notice sealed in an epoch retired by a rekey still opens under the
/// vault's session, and is followed like any other: its links verify by
/// themselves.
#[tokio::test]
async fn a_notice_under_a_retired_epoch_is_followed() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    let fin = vault.finish_rekey().await;
    vault.deposit_raw(&fin).await;
    s.poll(&mut store).await.unwrap();
    // The vault uses the new epoch: the old one is retired (§6.3.1).
    vault.send("test.event", "{}".into()).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.keys.snapshot().retired.len(), 1);
    let a = vault.rotate(21);
    let mut late = event(IDENTITY_ROTATE, &notice(&[a]));
    let env = vault.old.as_mut().unwrap().seal(&mut late).unwrap();
    vault.deposit_raw(&env).await;
    assert!(s.poll(&mut store).await.unwrap().is_empty());
    assert_eq!(s.vault_ik(), ik(&vault));
    assert_eq!(vault.device_waiting(), 0, "acked");
}

/// "Stays dirty" survives failed saves: a change left unstored at open
/// goes with a later quiet poll, after two more failed saves.
#[tokio::test]
async fn dirty_survives_failed_saves() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let a = vault.rotate(21);
    let mut state = DeviceState::load_paired(&mut store).unwrap().unwrap();
    let mut stored = event(IDENTITY_ROTATE, &notice(&[a]));
    stored.seq = Some(1);
    state.inbox.push(stored);
    state.save(&mut store).unwrap();
    store.fail = true;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    for _ in 0..2 {
        assert!(s.poll_now(&mut store).await.is_err());
        assert!(s.dirty, "still dirty after a failed save");
    }
    store.fail = false;
    s.poll_now(&mut store).await.unwrap();
    assert!(!s.dirty);
    drop(s);
    let s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    assert!(s.state.inbox.is_empty(), "stored by the quiet poll");
    assert_eq!(s.vault_ik(), ik(&vault));
}

/// The clock is cleared when a rekey is established (its hs.fin), not
/// when it is answered.
#[tokio::test]
async fn the_clock_clears_at_the_fin_not_the_answer() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let a = vault.rotate(21);
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert!(s.state.vault.rekey_refused_since.is_some(), "refused: started");
    vault.rotations = vec![a];
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.awaiting.len(), 1, "answered");
    assert!(s.state.vault.rekey_refused_since.is_some(), "not cleared at the answer");
    let fin = vault.finish_rekey().await;
    vault.deposit_raw(&fin).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.state.vault.rekey_refused_since.is_none(), "cleared at hs.fin");
}

/// A rekey refused for its links gives their own reason: a link that
/// doesn't start at the key this device holds is rotation.chain.
#[tokio::test]
async fn a_refused_rekey_gives_its_own_reason() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let _ = vault.rotate(21);
    let b = vault.rotate(22); // K1→K2, skipping K0→K1
    vault.rotations = vec![b];
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert!(s.awaiting.is_empty());
    assert_eq!(s.take_rotation_refusals(), ["rotation.chain"]);
    assert!(s.state.vault.rekey_refused_since.is_some());
}

/// from.kem is checked when every link was followed already: it must be
/// the KEM key this device holds.
#[tokio::test]
async fn from_kem_when_the_links_were_followed_already() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let a = vault.rotate(21);
    vault_deposit(&mut vault, event(IDENTITY_ROTATE, &notice(std::slice::from_ref(&a))), None).await;
    s.poll(&mut store).await.unwrap();
    vault.rotations = vec![a];
    let right = std::mem::replace(&mut vault.kem, PrivateKey::from_seed(&[5; 32]).unwrap());
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert!(s.awaiting.is_empty(), "another kem: refused");
    assert_eq!(s.take_rotation_refusals(), ["rotation.identity"]);
    vault.kem = right;
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.awaiting.len(), 1, "the one held: answered");
}

/// A refusal lowers a refusal time ahead of the clock to its own time.
#[tokio::test]
async fn a_refusal_lowers_a_time_ahead_of_the_clock() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut s = fresh_session(&relay, &faults, &mut store, Ticking::new());
    let now = Utc::now();
    s.state.vault.rekey_refused_since = Some(now + TimeDelta::days(3));
    s.note_rekey_refused(now);
    assert_eq!(s.state.vault.rekey_refused_since, Some(now));
    // An earlier one stays.
    s.note_rekey_refused(now + TimeDelta::hours(1));
    assert_eq!(s.state.vault.rekey_refused_since, Some(now));
}
