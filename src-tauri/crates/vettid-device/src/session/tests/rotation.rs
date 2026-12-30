//! Following the vault's identity rotation (§3.4): `identity.rotate` as it
//! arrives, a rekey's `rotations` (S8), and what is kept.

use vettid_vms::rotation::Rotation;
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
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let paired_ik = s.vault_ik();
    let a = vault.rotate(21);
    vault_deposit(&mut vault, event(IDENTITY_ROTATE, &notice(std::slice::from_ref(&a))), None).await;
    assert!(s.poll(&mut store).await.unwrap().is_empty(), "not handed to the caller");
    assert_eq!(s.vault_ik(), ik(&vault));
    assert!(s.pending_inbox().is_empty());
    assert!(s.take_rotation_refusals().is_empty());
    assert_eq!(vault.device_waiting(), 0, "acked");
    drop(s);
    let s = session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.vault_ik(), ik(&vault), "stored");
    assert_eq!(s.state.vault.paired_ik, paired_ik);
    assert_eq!(s.state.vault.chain.len(), 1);
}

/// A notice of 32 links, larger than the inbox's body limit, is followed.
#[tokio::test]
async fn a_notice_of_32_links() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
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
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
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
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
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
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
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
/// identity; 24 hours on (also across a restart) the keys are stale; an
/// established rekey clears it.
#[tokio::test]
async fn rekeys_refused_for_a_day_make_the_keys_stale() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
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
    let s = session(&relay, &faults, &mut store, Ticking::offset(23 * 3600));
    assert!(!s.vault_keys_stale(), "23 hours");
    drop(s);
    let mut s = session(&relay, &faults, &mut store, Ticking::offset(25 * 3600));
    assert!(s.vault_keys_stale(), "judged at open, from the stored time");
    // Now a rekey with the link: established, and it clears.
    vault.rotations = vec![a];
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    let fin = vault.finish_rekey().await;
    vault.deposit_raw(&fin).await;
    s.poll(&mut store).await.unwrap();
    assert!(!s.vault_keys_stale());
    assert!(s.state.vault.rekey_refused_since.is_none());
}

/// A refusal time ahead of the clock (the clock set back since) is brought
/// back to now at open, and stored: it doesn't hold the message off.
#[tokio::test]
async fn a_refusal_time_ahead_of_the_clock_is_brought_back() {
    let (relay, _vault, faults, mut store) = paired().await;
    let mut state = DeviceState::load_paired(&mut store).unwrap().unwrap();
    state.vault.rekey_refused_since = Some(Utc::now() + TimeDelta::days(10));
    state.save(&mut store).unwrap();
    let s = session(&relay, &faults, &mut store, Ticking::new());
    assert!(s.state.vault.rekey_refused_since.unwrap() <= Utc::now() + TimeDelta::seconds(5));
    assert!(!s.vault_keys_stale());
    drop(s);
    let s = session(&relay, &faults, &mut store, Ticking::offset(25 * 3600));
    assert!(s.vault_keys_stale(), "stored at open, so 25 hours later it is stale");
}

/// Two deliveries: the first successor is seen but not followed (its
/// notice refused for a later link), then a second successor of the same
/// key is a conflict. The first stays, nothing moves, and the conflict is
/// kept across a restart.
#[tokio::test]
async fn a_conflict_over_two_deliveries() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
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
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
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
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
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
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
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
    let s = session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.vault_ik(), ik(&vault));
    assert!(s.pending_inbox().is_empty());
    drop(s);
    let s = session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.vault_ik(), ik(&vault), "stored at open");
    assert!(s.state.inbox.is_empty());
}

/// A removed device follows nothing.
#[tokio::test]
async fn a_removed_device_follows_nothing() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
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
