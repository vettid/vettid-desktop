//! Pairing with the short code (VAULT-MESSAGING §6.7.2) against the
//! in-memory relay and the test vault: the salts, the memory, the one
//! redeem, the blob opened, then the same handshake and SAS as a link.

use chrono::{DateTime, TimeDelta, Utc};

use super::*;
use crate::store::MemStore;
use crate::testutil::*;

const CODE: &str = "K7QM-4XPZ";

/// Each derivation takes 256 MiB: these tests take turns.
static ARGON: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The desktop's pairing and the vault's side together, bounded: when
/// the pairing fails early the vault would wait for ever, so the test
/// fails instead of hanging.
async fn joined<A, B>(a: impl std::future::Future<Output = A>, b: impl std::future::Future<Output = B>) -> (A, B) {
    tokio::time::timeout(std::time::Duration::from_secs(120), async { tokio::join!(a, b) }).await.expect("the pairing hung")
}

fn relay_error(status: u16, code: &str) -> RelayError {
    RelayError::Relay { status, code: code.into(), retry_after: None, quota: None }
}

/// The code pairs: salts read and checked, registered, one redeem with
/// one tag, the blob opened, then the handshake and the SAS as for a link.
#[tokio::test]
async fn a_code_pairs() {
    let _turn = ARGON.lock().await;
    let (relay, mut vault, faults) = setup();
    let mut store = MemStore::default();
    let code = vault.code_invite(CODE, Utc::now());
    // Typed in lower case, with spaces around it.
    let typed = format!(" {} ", code.to_lowercase());
    let (pairing, ()) = joined(start(&typed, URL, "Work laptop", mem(&relay, &faults), &mut store, Ticking::new()), vault.answer_init()).await;
    let pairing = pairing.unwrap();
    assert_eq!(pairing.sas(), vault.check_fin().await, "both sides show the same code");
    let r = relay.lock().unwrap();
    assert_eq!((r.salt_reads, r.redeems, r.fetches), (1, 1, 0), "one salt read, one redeem, no link claim");
    assert_eq!(r.redeemed_tags[0].len(), 1, "one tag for the one salt");
    assert!(r.code_claims.is_empty(), "the claim is spent");
    let first = r.log.iter().position(|l| l == "pair-code salts").unwrap();
    let redeem = r.log.iter().position(|l| l == "pair-code redeem").unwrap();
    let deposit = r.log.iter().position(|l| l == "desktop deposit").unwrap();
    assert!(first < redeem && redeem < deposit, "salts, then the redeem, then hs.init: {:?}", r.log);
}

/// A character outside the alphabet is refused before anything is read,
/// made or sent; so is a code with eight characters that aren't all
/// ASCII. Something longer is read as a link.
#[tokio::test]
async fn a_bad_code_is_refused_before_anything() {
    let _turn = ARGON.lock().await;
    let (relay, vault, faults) = setup();
    vault.code_invite(CODE, Utc::now());
    let mut store = MemStore::default();
    for bad in ["K7QM-4XP0", "k7qm 4xpl", "K7QM-4XPÉ", "not acode"] {
        assert_eq!(start(bad, URL, "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err(), PairError::CodeSymbol, "{bad}");
    }
    assert_eq!(
        start("not a pairing link", URL, "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err(),
        PairError::Code(InviteError::Qr)
    );
    let r = relay.lock().unwrap();
    assert_eq!((r.salt_reads, r.redeems), (0, 0));
    assert!(store.data.is_none());
}

/// A wrong code: one redeem, answered code_unknown, never retried; "That
/// code didn't work", and nothing kept.
#[tokio::test]
async fn a_wrong_code_did_not_work() {
    let _turn = ARGON.lock().await;
    let (relay, vault, faults) = setup();
    vault.code_invite(CODE, Utc::now());
    let mut store = MemStore::default();
    let err = start("K7QM-4XP2", URL, "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err();
    assert_eq!(err, PairError::CodeFailed);
    let r = relay.lock().unwrap();
    assert_eq!(r.redeems, 1, "once");
    assert_eq!(r.code_claims.len(), 1, "the real code's claim is untouched");
    assert!(store.data.is_none());
}

/// The redeem fails at the relay (a 5xx, a 429, a network error): "Couldn't
/// reach the relay", sent once, never retried.
#[tokio::test]
async fn a_relay_failure_at_the_redeem_is_not_retried() {
    let _turn = ARGON.lock().await;
    for e in [relay_error(503, "internal"), relay_error(429, "rate_limited"), RelayError::Transport] {
        let (relay, vault, faults) = setup();
        vault.code_invite(CODE, Utc::now());
        faults.lock().unwrap().redeem_error = Some(e.clone());
        let mut store = MemStore::default();
        let err = start(CODE, URL, "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err();
        assert_eq!(err, PairError::CodeRelay, "{e:?}");
        assert_eq!(relay.lock().unwrap().redeems, 1, "{e:?}: once");
        assert!(store.data.is_none());
    }
}

/// The salt list can't be read: a relay error is "Couldn't reach the
/// relay"; a relay that doesn't serve the route, or a malformed list, is
/// "That code didn't work". Nothing is redeemed.
#[tokio::test]
async fn the_salts_are_read_first() {
    let _turn = ARGON.lock().await;
    for (e, want) in [
        (relay_error(503, "internal"), PairError::CodeRelay),
        (RelayError::Transport, PairError::CodeRelay),
        (relay_error(404, "not_found"), PairError::CodeFailed),
        (RelayError::Malformed, PairError::CodeFailed),
    ] {
        let (relay, vault, faults) = setup();
        vault.code_invite(CODE, Utc::now());
        faults.lock().unwrap().salts_error = Some(e.clone());
        let mut store = MemStore::default();
        assert_eq!(start(CODE, URL, "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err(), want, "{e:?}");
        let r = relay.lock().unwrap();
        assert_eq!((r.salt_reads, r.registers, r.redeems), (1, 0, 0), "read before anything is registered: {e:?}");
    }
}

/// A list this computer's clock puts outside its window is the clock text;
/// any other refused list is "That code didn't work". Nothing is derived
/// or redeemed from a refused list.
#[tokio::test]
async fn a_refused_list_redeems_nothing() {
    let _turn = ARGON.lock().await;
    let (relay, vault, faults) = setup();
    vault.code_invite(CODE, Utc::now());
    let mut store = MemStore::default();
    // This computer's clock is two hours ahead of the relay's hour.
    let err = start(CODE, URL, "x", mem(&relay, &faults), &mut store, Ticking::offset(2 * 3600)).await.unwrap_err();
    assert_eq!(err, PairError::CodeClock);
    // A salt_id that doesn't recompute.
    relay.lock().unwrap().pair_salts[0].salt_id = "00000000".into();
    let err = start(CODE, URL, "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err();
    assert_eq!(err, PairError::CodeFailed);
    // No entry at all.
    relay.lock().unwrap().pair_salts.clear();
    let err = start(CODE, URL, "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err();
    assert_eq!(err, PairError::CodeFailed);
    assert_eq!(relay.lock().unwrap().redeems, 0);
    assert_eq!(relay.lock().unwrap().registers, 0, "a refused list registers nothing");
    assert!(store.data.is_none());
}

/// A relay whose registration doesn't offer codes: nothing is redeemed.
#[tokio::test]
async fn a_relay_without_codes_redeems_nothing() {
    let _turn = ARGON.lock().await;
    let (relay, vault, faults) = setup();
    vault.code_invite(CODE, Utc::now());
    relay.lock().unwrap().pair_codes = false;
    let mut store = MemStore::default();
    assert_eq!(start(CODE, URL, "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err(), PairError::CodeFailed);
    assert_eq!(relay.lock().unwrap().redeems, 0);
}

/// The code is redeemed on the environment's relay only: another relay's
/// salts don't recompute for it (2a: a vault on another relay pairs with
/// its link). A relay setting that isn't a relay URL works no code.
#[tokio::test]
async fn the_code_belongs_to_its_relay() {
    let _turn = ARGON.lock().await;
    let (relay, vault, faults) = setup();
    vault.code_invite(CODE, Utc::now());
    let mut store = MemStore::default();
    assert_eq!(
        start(CODE, "https://relay.example.org", "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err(),
        PairError::CodeFailed
    );
    assert_eq!(start(CODE, "http://relay.vettid.org", "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err(), PairError::CodeFailed);
    assert_eq!(relay.lock().unwrap().redeems, 0);
}

/// A blob that doesn't open as the redeemed claim (here, the relay hands
/// back another claim id) is "That code didn't work", and nothing is kept.
#[tokio::test]
async fn a_blob_that_does_not_open_did_not_work() {
    let _turn = ARGON.lock().await;
    let (relay, vault, faults) = setup();
    vault.code_invite(CODE, Utc::now());
    relay.lock().unwrap().code_claims[0].2.claim_id = "q4f7m2xk5n3p6r7t2v4w6y7z3e".into();
    let mut store = MemStore::default();
    assert_eq!(start(CODE, URL, "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err(), PairError::CodeFailed);
    assert_eq!(relay.lock().unwrap().redeems, 1);
    assert!(store.data.is_none());
}

/// An already paired desktop is refused before the code is read, and the
/// code is not spent.
#[tokio::test]
async fn an_already_paired_desktop_spends_no_code() {
    let _turn = ARGON.lock().await;
    let (relay, mut vault, faults) = setup();
    let mut store = MemStore::default();
    let pairing = handshake_done(&relay, &mut vault, &faults, &mut store, Ticking::new()).await;
    let body = vault.paired_body(&vault.device_relay_key());
    vault.send(DEVICE_PAIRED, body).await;
    pairing.wait_for_approval(&mut store).await.unwrap();
    vault.code_invite(CODE, Utc::now() + TimeDelta::seconds(1));
    assert_eq!(start(CODE, URL, "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err(), PairError::AlreadyPaired);
    let r = relay.lock().unwrap();
    assert_eq!((r.salt_reads, r.redeems), (0, 0));
}

/// Near the hour the relay lists two salts: a tag is derived and sent for
/// each, in one redeem, and the claim made under the second one pairs.
#[tokio::test]
async fn two_salts_near_the_hour_send_two_tags() {
    let _turn = ARGON.lock().await;
    let (relay, mut vault, faults) = setup();
    let mut store = MemStore::default();
    // 60 s before the next hour: both hours are listed.
    let next = vettid_vms::paircode::epoch(Utc::now()) + 1;
    let at = DateTime::from_timestamp(next * 3600 - 60, 0).unwrap();
    vault.code_invite_listed(CODE, at, &[next - 1, next], next);
    let clock = Ticking::offset((at - Utc::now()).num_seconds());
    let (pairing, ()) = joined(start(CODE, URL, "x", mem(&relay, &faults), &mut store, clock), vault.answer_init()).await;
    let pairing = pairing.unwrap();
    assert_eq!(pairing.sas(), vault.check_fin().await);
    let r = relay.lock().unwrap();
    assert_eq!(r.redeems, 1, "one redeem");
    let ids: Vec<&str> = r.redeemed_tags[0].iter().map(|(id, _)| id.as_str()).collect();
    let listed: Vec<&str> = r.pair_salts.iter().map(|e| e.salt_id.as_str()).collect();
    assert_eq!(ids, listed, "a tag for each listed salt, in its order");
    assert_ne!(r.redeemed_tags[0][0].1, r.redeemed_tags[0][1].1, "each tag under its own salt");
}

/// The bundle of a code carries no hint (§6.7.2): a name in one is not
/// shown.
#[tokio::test]
async fn a_hint_in_a_code_bundle_is_not_shown() {
    let _turn = ARGON.lock().await;
    let (relay, mut vault, faults) = setup();
    let mut store = MemStore::default();
    vault.code_hint = Some("Not your vault".into());
    vault.code_invite(CODE, Utc::now());
    let (pairing, ()) = joined(start(CODE, URL, "x", mem(&relay, &faults), &mut store, Ticking::new()), vault.answer_init()).await;
    let pairing = pairing.unwrap();
    assert_eq!(pairing.inviter_name(), None);
}

/// The registration took two hours (it retries): the list checked before
/// it is checked again by the clock, out of its window now, so nothing is
/// derived or redeemed.
#[tokio::test]
async fn the_list_is_checked_again_after_a_slow_registration() {
    let _turn = ARGON.lock().await;
    let (relay, vault, faults) = setup();
    vault.code_invite(CODE, Utc::now());
    let clock = Ticking::new();
    faults.lock().unwrap().register_takes = Some((clock.ticks.clone(), 2 * 3600));
    let mut store = MemStore::default();
    assert_eq!(start(CODE, URL, "x", mem(&relay, &faults), &mut store, clock).await.unwrap_err(), PairError::CodeFailed);
    let r = relay.lock().unwrap();
    assert_eq!((r.salt_reads, r.registers, r.redeems), (1, 1, 0));
    assert_eq!(r.code_claims.len(), 1, "the code is not spent");
}

/// Without the 256 MiB the code isn't redeemed: the memory text, and the
/// code is not spent.
#[tokio::test]
async fn without_the_memory_the_code_is_not_redeemed() {
    let _turn = ARGON.lock().await;
    let (relay, vault, faults) = setup();
    vault.code_invite(CODE, Utc::now());
    let mut store = MemStore::default();
    NO_MEMORY.store(true, std::sync::atomic::Ordering::SeqCst);
    let err = start(CODE, URL, "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err();
    NO_MEMORY.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(err, PairError::CodeMemory);
    let r = relay.lock().unwrap();
    assert_eq!((r.salt_reads, r.redeems), (1, 0));
    assert_eq!(r.code_claims.len(), 1, "the code is not spent");
    assert!(store.data.is_none());
}

/// The bundle's `exp` is judged by this computer's clock: 11 minutes on,
/// the 10-minute bundle has expired, after its one redeem.
#[tokio::test]
async fn an_expired_bundle_is_judged_by_this_clock() {
    let _turn = ARGON.lock().await;
    let (relay, vault, faults) = setup();
    vault.code_invite(CODE, Utc::now());
    let mut store = MemStore::default();
    let err = start(CODE, URL, "x", mem(&relay, &faults), &mut store, Ticking::offset(11 * 60)).await.unwrap_err();
    assert_eq!(err, PairError::CodeFailed);
    assert_eq!(relay.lock().unwrap().redeems, 1);
    assert!(store.data.is_none());
}
