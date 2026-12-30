//! Activation on confirmation, the responder half (§6.3.1): `hs.confirm`
//! and `device.features` at `hs.fin`, the confirmed epoch kept while the
//! current one is unconfirmed, `hs.confirm` again, and what a desktop that
//! goes quiet past `B` still reaches.

use std::sync::atomic::{AtomicI64, Ordering};

use vettid_vms::envelope::format_ts;
use vettid_vms::handshake::{Epoch, CONFIRMED_KEEP};

use super::*;

type S = Session<Mem, Ticking>;

/// A session whose clock the test moves on, and that clock's ticks.
fn timed(relay: &Arc<Mutex<Relay>>, faults: &Arc<Mutex<Faults>>, store: &mut impl Persist) -> (S, Arc<AtomicI64>) {
    let clock = Ticking::new();
    let ticks = clock.ticks.clone();
    (session(relay, faults, store, clock), ticks)
}

/// Move the desktop's clock and the vault's on by `by`.
fn move_on(ticks: &AtomicI64, vault: &mut Vault, by: TimeDelta) {
    ticks.fetch_add(by.num_seconds(), Ordering::SeqCst);
    vault.ahead += by;
}

/// The vault rekeys from its current epoch and the desktop takes the
/// `hs.fin`: the new epoch is current here, unconfirmed.
async fn rekey(s: &mut S, store: &mut impl Persist, vault: &mut Vault) {
    vault.start_rekey().await;
    s.poll(store).await.unwrap();
    let fin = vault.finish_rekey().await;
    vault.deposit_raw(&fin).await;
    s.poll(store).await.unwrap();
}

fn kinds(upkeep: &[Inner]) -> Vec<&str> {
    upkeep.iter().map(|i| i.kind.as_str()).collect()
}

/// The vault gives its current epoch up (§6.3.1 `B`) and goes back to the
/// one before it.
fn give_up(vault: &mut Vault) {
    let back = vault.old.take().expect("an epoch before");
    let gone = std::mem::replace(&mut vault.handshake.as_mut().unwrap().1, back);
    vault.given_up.push(gone);
}

fn hs_confirm_list() -> Option<Vec<String>> {
    Some(vec!["hs_confirm".to_string()])
}

/// At a verified hs.fin the desktop activates, and in the same write
/// queues hs.confirm and device.features under the new epoch; every
/// message it sends, the hs.resp too, carries its features (§10.8), so the
/// vault raises no device.update_needed. The old epoch stays the confirmed
/// one, with its rk, across a restart; hs.fin itself, delivered again,
/// confirms nothing.
#[tokio::test]
async fn at_fin_the_desktop_confirms_with_its_features() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let e0 = s.keys.current().id();
    assert!(s.keys.current_confirmed(), "a pairing's epoch is confirmed");
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    let fin = vault.finish_rekey().await;
    vault.deposit_raw(&fin).await;
    s.poll(&mut store).await.unwrap();
    // The hs.fin delivered again opens under the new epoch: it confirms
    // nothing (only a message other than hs.fin does).
    vault.deposit_raw(&fin).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(vault.resp_features, hs_confirm_list(), "the hs.resp's");
    assert_ne!(s.keys.current().id(), e0);
    assert!(!s.keys.current_confirmed());
    assert_eq!(s.keys.confirmed().map(Epoch::id), Some(e0));
    let upkeep = vault.upkeep_now().await;
    assert_eq!(kinds(&upkeep), [HS_CONFIRM, DEVICE_FEATURES], "under the new epoch, which the vault opens");
    assert_eq!(upkeep[0].body.as_str(), "{}");
    assert_eq!(upkeep[1].body.as_str(), r#"{"features":["hs_confirm"]}"#);
    assert!(upkeep.iter().all(|i| i.features == hs_confirm_list()));
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(vault_receive(&mut vault).await.features, hs_confirm_list());
    // Stored: a restart keeps the confirmed epoch, its rk, and the time.
    let stored = DeviceState::load(&mut store).unwrap().unwrap();
    assert!(!stored.epoch_confirmed && stored.confirm_queued_at.is_some());
    assert!(stored.confirmed.as_ref().is_some_and(|(e, _)| e.id == e0 && e.rk.is_some() && e.send.is_none()));
    drop(s);
    let s = session(&relay, &faults, &mut store, Ticking::new());
    assert!(!s.keys.current_confirmed());
    assert_eq!(s.keys.confirmed().map(Epoch::id), Some(e0));
}

/// A message from the vault under the new epoch confirms it: the
/// confirmed epoch before it is retired (its rk gone), stored at once. It
/// never moves back: a late message under the retired epoch changes
/// nothing, and asks for no hs.confirm.
#[tokio::test]
async fn a_vault_message_under_the_new_epoch_confirms_it() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let e0 = s.keys.current().id();
    rekey(&mut s, &mut store, &mut vault).await;
    vault.upkeep_now().await;
    vault.send("test.event", "{}".into()).await;
    assert_eq!(s.poll(&mut store).await.unwrap().len(), 1);
    assert!(s.keys.current_confirmed() && s.keys.confirmed().is_none());
    let snap = s.keys.snapshot();
    assert!(snap.retired.iter().any(|(e, _)| e.id == e0 && e.rk.is_none()));
    let stored = DeviceState::load(&mut store).unwrap().unwrap();
    assert!(stored.epoch_confirmed && stored.confirmed.is_none());
    // A late message under the retired epoch.
    let mut late = event("test.late", "{}");
    let env = vault.old.as_mut().unwrap().seal(&mut late).unwrap();
    vault.deposit_raw(&env).await;
    assert_eq!(s.poll(&mut store).await.unwrap().len(), 1, "it still opens");
    assert!(s.keys.current_confirmed() && s.keys.confirmed().is_none(), "nothing moved");
    assert!(vault.upkeep_now().await.is_empty(), "no hs.confirm for it");
}

/// While the current epoch is unconfirmed, a message under the confirmed
/// one is taken and confirms nothing; its batch queues hs.confirm again,
/// at most once a minute, and not while one waits in the outbox.
#[tokio::test(start_paused = true)]
async fn a_message_under_the_confirmed_epoch_asks_again() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    rekey(&mut s, &mut store, &mut vault).await;
    assert_eq!(vault.upkeep_now().await.len(), 2);
    let under_e0 = |vault: &mut Vault| {
        let mut m = event("test.old", "{}");
        vault.old.as_mut().unwrap().seal(&mut m).unwrap()
    };
    let env = under_e0(&mut vault);
    vault.deposit_raw(&env).await;
    assert_eq!(s.poll(&mut store).await.unwrap().len(), 1, "taken");
    assert!(!s.keys.current_confirmed(), "it confirms nothing");
    assert_eq!(kinds(&vault.upkeep_now().await), [HS_CONFIRM]);
    // Within the minute: none.
    let env = under_e0(&mut vault);
    vault.deposit_raw(&env).await;
    s.poll(&mut store).await.unwrap();
    assert!(vault.upkeep_now().await.is_empty(), "spaced");
    tokio::time::advance(CONFIRM_SPACING).await;
    // Past it, but one still waits in the outbox: none more.
    faults.lock().unwrap().temporary = 100;
    let env = under_e0(&mut vault);
    vault.deposit_raw(&env).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.state.outbox.iter().filter(|o| o.kind == HS_CONFIRM).count(), 1, "queued, held");
    tokio::time::advance(CONFIRM_SPACING).await;
    let env = under_e0(&mut vault);
    vault.deposit_raw(&env).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.state.outbox.iter().filter(|o| o.kind == HS_CONFIRM).count(), 1, "not while one waits");
}

/// While the current epoch is unconfirmed, a rekey under the confirmed one
/// is answered as if it were current (§6.3.1). Once it is established the
/// unconfirmed epoch is retired, and the confirmed one stays until the new
/// one is confirmed.
#[tokio::test]
async fn a_rekey_under_the_confirmed_epoch_is_answered() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    let e0 = s.keys.current().id();
    rekey(&mut s, &mut store, &mut vault).await;
    let e1 = s.keys.current().id();
    give_up(&mut vault);
    rekey(&mut s, &mut store, &mut vault).await;
    let e2 = s.keys.current().id();
    assert!(e2 != e1 && e2 != e0, "established from E0");
    assert!(!s.keys.current_confirmed());
    assert_eq!(s.keys.confirmed().map(Epoch::id), Some(e0), "E0 stays confirmed");
    assert!(s.keys.snapshot().retired.iter().any(|(e, _)| e.id == e1 && e.rk.is_none()), "E1 retired");
    vault.send("test.event", "{}".into()).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.keys.current_confirmed() && s.keys.confirmed().is_none());
    s.send(&mut store, "test.ping", "{}", false).await.unwrap();
    assert_eq!(vault_receive(&mut vault).await.kind, "test.ping", "under E2");
}

/// An answer from an epoch that stops being the current or the confirmed
/// one stops waiting (§6.3.1): here the desktop answers a rekey from the
/// confirmed E0, then the vault's message under E1 confirms E1, which
/// retires E0. That answer's hs.fin, arriving late, can't take the desktop
/// back: it is acked and dropped, and E1 stays current.
#[tokio::test]
async fn an_answer_from_an_epoch_given_up_never_establishes() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    rekey(&mut s, &mut store, &mut vault).await;
    let e1 = s.keys.current().id();
    // The vault, back at E0, rekeys from it: answered from the confirmed
    // epoch.
    let e1_epoch = vault.handshake.as_ref().unwrap().1.snapshot();
    give_up(&mut vault);
    vault.start_rekey().await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.awaiting.len(), 1, "answered from E0");
    // Then a message under E1 after all: E1 is confirmed, E0 retired, and
    // the answer from E0 stops waiting (also across a restart).
    let e0_epoch = std::mem::replace(&mut vault.handshake.as_mut().unwrap().1, Epoch::restore(e1_epoch));
    vault.send("test.event", "{}".into()).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.keys.current_confirmed() && s.keys.current().id() == e1);
    assert!(s.awaiting.is_empty());
    drop(s);
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    assert!(s.awaiting.is_empty(), "stored so");
    // The vault finishes the E0 rekey anyway: its hs.fin goes nowhere.
    vault.handshake.as_mut().unwrap().1 = e0_epoch;
    let fin = vault.finish_rekey().await;
    vault.deposit_raw(&fin).await;
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.keys.current().id(), e1, "not taken back");
    assert_eq!(vault.device_waiting(), 0, "acked and dropped");
}

/// The stuck case (§6.3.1, `B`): the desktop answers a rekey, its
/// hs.confirm is lost at the relay, and it goes quiet for 32 days. The
/// vault gives the new epoch up and rekeys from the old one: the desktop
/// still answers from its confirmed epoch, reaches its vault in the new
/// one, and every message it sent carries its features, so no
/// device.update_needed is raised.
#[tokio::test]
async fn silent_past_b_still_reaches_the_vault() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let (mut s, ticks) = timed(&relay, &faults, &mut store);
    rekey(&mut s, &mut store, &mut vault).await;
    let lost = vault.upkeep_now().await;
    assert_eq!(kinds(&lost), [HS_CONFIRM, DEVICE_FEATURES], "lost at the relay");
    move_on(&ticks, &mut vault, TimeDelta::days(32));
    reaches_after_b(&mut s, &mut store, &mut vault).await;
}

/// The stuck case with the desktop closed for the whole 32 days, then
/// started again.
#[tokio::test]
async fn closed_past_b_still_reaches_the_vault() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    rekey(&mut s, &mut store, &mut vault).await;
    vault.upkeep_now().await;
    drop(s);
    vault.ahead = TimeDelta::days(32);
    let mut s = session(&relay, &faults, &mut store, Ticking::offset(TimeDelta::days(32).num_seconds()));
    reaches_after_b(&mut s, &mut store, &mut vault).await;
}

/// After `B`: the vault gives the epoch up and rekeys from the one before.
async fn reaches_after_b(s: &mut S, store: &mut impl Persist, vault: &mut Vault) {
    let e0 = s.keys.confirmed().map(Epoch::id).expect("the confirmed epoch is kept");
    give_up(vault);
    vault.start_rekey().await;
    s.poll(store).await.unwrap();
    assert_eq!(s.awaiting.len(), 1, "answered from E0");
    // At its wake the desktop asked again (12 days passed): under the
    // epoch given up, which the vault drops.
    let fin = vault.finish_rekey().await;
    assert_eq!(vault.resp_features, hs_confirm_list());
    vault.deposit_raw(&fin).await;
    s.poll(store).await.unwrap();
    assert!(s.keys.current().id() != e0 && !s.keys.current_confirmed());
    vault.send("test.event", "{}".into()).await;
    assert_eq!(s.poll(store).await.unwrap().len(), 1);
    assert!(s.keys.current_confirmed());
    s.send(store, "test.ping", "{}", false).await.unwrap();
    let ping = vault_receive(vault).await;
    assert_eq!((ping.kind.as_str(), ping.features.clone()), ("test.ping", hs_confirm_list()));
    let upkeep = vault.upkeep_now().await;
    assert!(kinds(&upkeep).contains(&HS_CONFIRM) && kinds(&upkeep).contains(&DEVICE_FEATURES));
    assert!(upkeep.iter().all(|i| i.features == hs_confirm_list()), "no message without hs_confirm");
}

/// "hs.confirm again" (§6.3.1): 12 days after the last one queued while
/// the current epoch is unconfirmed, not before, not while one waits in
/// the outbox; the time is stored, and a stored time ahead of the clock (a
/// clock set back since) counts from now, so it isn't held back for good.
#[tokio::test]
async fn hs_confirm_again_after_twelve_days() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let (mut s, ticks) = timed(&relay, &faults, &mut store);
    rekey(&mut s, &mut store, &mut vault).await;
    vault.upkeep_now().await;
    move_on(&ticks, &mut vault, CONFIRM_AGAIN - TimeDelta::hours(1));
    s.poll(&mut store).await.unwrap();
    assert!(vault.upkeep_now().await.is_empty(), "not yet");
    move_on(&ticks, &mut vault, TimeDelta::hours(1));
    s.poll(&mut store).await.unwrap();
    assert_eq!(kinds(&vault.upkeep_now().await), [HS_CONFIRM]);
    // Stored (at the store's precision, milliseconds).
    let queued = format_ts(s.state.confirm_queued_at.unwrap());
    assert_eq!(DeviceState::load(&mut store).unwrap().unwrap().confirm_queued_at.map(format_ts), Some(queued), "stored");
    // Held in the outbox: none more after another 12 days.
    faults.lock().unwrap().temporary = 100;
    move_on(&ticks, &mut vault, CONFIRM_AGAIN);
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.state.outbox.iter().filter(|o| o.kind == HS_CONFIRM).count(), 1);
    move_on(&ticks, &mut vault, CONFIRM_AGAIN);
    s.poll(&mut store).await.unwrap();
    assert_eq!(s.state.outbox.iter().filter(|o| o.kind == HS_CONFIRM).count(), 1, "not while one waits");
    faults.lock().unwrap().temporary = 0;
    s.poll(&mut store).await.unwrap();
    vault.upkeep_now().await;
    // A clock set back a year since the last one: from now, not then.
    drop(s);
    let mut state = DeviceState::load(&mut store).unwrap().unwrap();
    let ahead = state.confirm_queued_at.unwrap() + TimeDelta::days(365);
    state.confirm_queued_at = Some(ahead);
    state.save(&mut store).unwrap();
    let (mut s, ticks) = timed(&relay, &faults, &mut store);
    let now = s.state.confirm_queued_at.unwrap();
    assert!(now < ahead, "brought back to now at open");
    assert_eq!(DeviceState::load(&mut store).unwrap().unwrap().confirm_queued_at.map(format_ts), Some(format_ts(now)), "and stored");
    vault.ahead = TimeDelta::zero();
    move_on(&ticks, &mut vault, CONFIRM_AGAIN);
    s.poll(&mut store).await.unwrap();
    assert_eq!(kinds(&vault.upkeep_now().await), [HS_CONFIRM], "12 days from then");
}

/// Once the current epoch is confirmed, nothing more is asked.
#[tokio::test]
async fn no_hs_confirm_once_confirmed() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let (mut s, ticks) = timed(&relay, &faults, &mut store);
    move_on(&ticks, &mut vault, CONFIRM_AGAIN * 2);
    s.poll(&mut store).await.unwrap();
    assert!(vault.upkeep_now().await.is_empty(), "a pairing's epoch is confirmed");
    rekey(&mut s, &mut store, &mut vault).await;
    vault.send("test.event", "{}".into()).await;
    s.poll(&mut store).await.unwrap();
    vault.upkeep_now().await;
    move_on(&ticks, &mut vault, CONFIRM_AGAIN * 2);
    s.poll(&mut store).await.unwrap();
    assert!(vault.upkeep_now().await.is_empty());
}

/// A store from before (version 2) opens with the current epoch
/// unconfirmed and no confirmed epoch: its first round asks once, which a
/// vault ignores if it is confirmed already, and the vault's next message
/// confirms it.
#[tokio::test]
async fn a_store_from_before_opens_unconfirmed() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let v3 = DeviceState::load(&mut store).unwrap().unwrap().to_json();
    let v2 = v3.replacen(r#""v":3"#, r#""v":2"#, 1).replacen(r#","epoch_confirmed":true"#, "", 1);
    store.save(v2.as_bytes()).unwrap();
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    assert!(!s.keys.current_confirmed() && s.keys.confirmed().is_none());
    s.poll(&mut store).await.unwrap();
    assert_eq!(kinds(&vault.upkeep_now().await), [HS_CONFIRM]);
    vault.send("test.event", "{}".into()).await;
    s.poll(&mut store).await.unwrap();
    assert!(s.keys.current_confirmed());
    assert!(DeviceState::load(&mut store).unwrap().unwrap().to_json().contains(r#""v":3"#), "written as version 3");
}

/// Owed from the key change (§3.4): the time the vault's keys moved is the
/// `ts` of the hs.init whose rotations moved them, kept across a restart,
/// and moved again by the next.
#[tokio::test]
async fn the_keys_moved_time_is_the_moving_rekeys() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    vault.rotations = vec![vault.rotate(21)];
    rekey(&mut s, &mut store, &mut vault).await;
    let first = vault_last_init_ts(&vault);
    assert_eq!(s.state.vault.keys_moved_ts, Some(first));
    drop(s);
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    assert_eq!(s.state.vault.keys_moved_ts, Some(first), "kept across a restart");
    vault.send("test.event", "{}".into()).await;
    s.poll(&mut store).await.unwrap();
    let b = vault.rotate(22);
    vault.rotations.push(b);
    rekey(&mut s, &mut store, &mut vault).await;
    let second = vault_last_init_ts(&vault);
    assert!(second > first);
    assert_eq!(s.state.vault.keys_moved_ts, Some(second), "moved again");
}

/// The `ts` of the vault's last rekey hs.init: the last session message it
/// sealed before its hs.fin (which is sealed apart, with its own time).
fn vault_last_init_ts(vault: &Vault) -> DateTime<Utc> {
    vault.init_ts.expect("a rekey started")
}

/// One batch holding a message under the confirmed epoch and then one under
/// the current epoch, which confirms it: no `hs.confirm` is queued for the
/// first, since nothing is left to confirm at the batch's end.
#[tokio::test]
async fn no_hs_confirm_for_a_batch_that_confirms() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store, Ticking::new());
    rekey(&mut s, &mut store, &mut vault).await;
    vault.upkeep_now().await;
    let mut old = event("test.old", "{}");
    let env = vault.old.as_mut().unwrap().seal(&mut old).unwrap();
    vault.deposit_raw(&env).await;
    vault.send("test.new", "{}".into()).await;
    assert_eq!(s.poll(&mut store).await.unwrap().len(), 2, "one batch");
    assert!(s.keys.current_confirmed());
    assert!(vault.upkeep_now().await.is_empty());
}

/// §6.3.1 keeps the confirmed epoch's id after its keys go (48 days): an
/// answer made from it shortly before still establishes at its `hs.fin`:
/// in the running session, after a restart (keys deleted at the restore),
/// and after a restart following a save made once they were deleted.
#[tokio::test]
async fn an_answer_outlives_the_confirmed_epochs_keys() {
    for (restart, saved) in [(false, false), (true, false), (true, true)] {
        let (relay, mut vault, faults, mut store) = paired().await;
        let (mut s, ticks) = timed(&relay, &faults, &mut store);
        rekey(&mut s, &mut store, &mut vault).await;
        vault.upkeep_now().await;
        let e0 = s.keys.confirmed().map(Epoch::id).unwrap();
        move_on(&ticks, &mut vault, CONFIRMED_KEEP - TimeDelta::days(1));
        give_up(&mut vault);
        vault.start_rekey().await;
        s.poll(&mut store).await.unwrap();
        assert_eq!(s.awaiting.len(), 1, "answered from E0, {restart}");
        move_on(&ticks, &mut vault, TimeDelta::days(2));
        if saved {
            // A message under E0 that opens no more: its keys are deleted at
            // that open, and the state saved.
            vault.send("test.late", "{}".into()).await;
            s.poll(&mut store).await.unwrap();
            let stored = DeviceState::load(&mut store).unwrap().unwrap();
            assert!(stored.confirmed.is_none() && stored.confirmed_gone == Some(e0), "stored so");
        }
        if restart {
            drop(s);
            let clock = Ticking::offset(vault.ahead.num_seconds());
            s = session(&relay, &faults, &mut store, clock);
            assert!(s.keys.confirmed().is_none(), "its keys are gone");
            assert_eq!(s.keys.confirmed_id(), Some(e0), "its id stays");
            assert_eq!(s.awaiting.len(), 1, "the answer still waits");
        }
        let fin = vault.finish_rekey().await;
        vault.deposit_raw(&fin).await;
        s.poll(&mut store).await.unwrap();
        assert!(s.keys.confirmed().is_none() && s.keys.confirmed_id() == Some(e0), "pruned, {restart}");
        assert!(s.awaiting.is_empty());
        let e2 = vault.handshake.as_ref().unwrap().1.id();
        assert_eq!(s.keys.current().id(), e2, "established, {restart}");
        vault.send("test.event", "{}".into()).await;
        assert_eq!(s.poll(&mut store).await.unwrap().len(), 1);
        assert!(s.keys.current_confirmed() && s.keys.confirmed_id().is_none());
    }
}
