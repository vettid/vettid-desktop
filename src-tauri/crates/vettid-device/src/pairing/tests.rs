//! Pairing end to end against an in-memory relay and a test vault written
//! from VAULT-MESSAGING §6.3/§6.4/§6.7 with the vault's test keys.

use chrono::{TimeDelta, Utc};
use ed25519_dalek::SigningKey;
use vettid_relay::token::Token;
use vettid_vms::envelope::{new_ulid, Envelope, Inner};
use vettid_vms::handshake::{Epoch, Role, Schedule, POLICY_VAULT_TO_DEVICE};
use vettid_vms::invite::Kind;
use vettid_vms::strict_json::Builder;
use zeroize::Zeroizing;
use std::sync::{Arc, Mutex};

use super::*;
use crate::store::MemStore;
use crate::testutil::*;

/// The whole flow: the code, the handshake, the SAS both sides agree on,
/// the owner's approval, and a stored, active, paired state, in that
/// order.
#[tokio::test]
async fn pairs_end_to_end() {
    let (relay, mut vault, faults) = setup();
    let mut store = LoggingStore { inner: MemStore::default(), relay: relay.clone() };
    let pairing = handshake_done(&relay, &mut vault, &faults, &mut store, Ticking::new()).await;
    assert_eq!(pairing.instruction(), CONFIRM_ON_PHONE);
    assert_eq!(pairing.inviter_name(), Some("Al's vault"));
    assert_eq!(relay.lock().unwrap().fetches, 1, "the claim is fetched once");
    let pending = DeviceState::load(&mut store).unwrap().unwrap();
    assert_eq!((pending.phase, pending.epoch.active), (Phase::Pending, false));

    let body = vault.paired_body(&vault.device_relay_key());
    vault.send(DEVICE_PAIRED, body).await;
    let (paired, state) = pairing.wait_for_approval(&mut store).await.unwrap();
    assert_eq!(paired, Paired { device_id: "dev-1".into(), vault_id: Some("vault-1".into()) });
    // The order: hs.init out, stored, hs.fin out; the vault's device.paired
    // in, stored.
    let log: Vec<String> = relay.lock().unwrap().log.iter().filter(|l| !l.starts_with("vault") && !l.ends_with(" ack")).cloned().collect();
    assert_eq!(log, ["desktop deposit", "save", "desktop deposit", "save"]);
    let stored = DeviceState::load_paired(&mut store).unwrap().unwrap();
    assert_eq!((stored.phase, stored.epoch.active, stored.device_id.as_deref()), (Phase::Paired, true, Some("dev-1")));
    assert_eq!(stored.vault_token.as_str(), state.vault_token.as_str());
    assert!(!format!("{stored:?}").contains("seed"));
    // The stored epoch talks to the vault.
    let mut epoch = Epoch::restore(stored.epoch);
    let mut ping = Inner { id: new_ulid(Utc::now()).unwrap(), kind: "test.ping".into(), ts: Utc::now(), seq: None, response: None, exp: None, features: None, body: Zeroizing::new("{}".into()) };
    let env = Envelope::parse(&epoch.seal(&mut ping).unwrap()).unwrap();
    assert_eq!(vault.handshake.as_mut().unwrap().1.open(&env).unwrap().kind, "test.ping");
    // Everything collected was acked.
    assert!(relay.lock().unwrap().mailboxes[&vault.device_mailbox()].is_empty());
}

#[tokio::test]
async fn a_rejection_ends_it_and_forgets_it() {
    let (relay, mut vault, faults) = setup();
    let mut store = MemStore::default();
    let pairing = handshake_done(&relay, &mut vault, &faults, &mut store, Ticking::new()).await;
    vault.send(DEVICE_PAIR_REJECTED, "{}".into()).await;
    assert_eq!(pairing.wait_for_approval(&mut store).await.unwrap_err(), PairError::Rejected);
    assert!(store.data.is_none(), "nothing kept");
}

/// Fail secure: messages that aren't the vault's answer are dropped, and
/// with no answer the window ends "not paired" with nothing kept.
#[tokio::test]
async fn only_the_vault_can_answer() {
    let (relay, mut vault, faults) = setup();
    let mut store = MemStore::default();
    let pairing = handshake_done(&relay, &mut vault, &faults, &mut store, Ticking::new()).await;
    // A properly sealed device.paired, deposited by another relay key, and
    // plain junk: both dropped.
    let body = vault.paired_body(&vault.device_relay_key());
    let sealed = vault.seal(DEVICE_PAIRED, body);
    let stranger = Mem { relay: relay.clone(), key: SigningKey::from_bytes(&[8; 32]), name: "stranger", faults: Default::default() };
    let to = vault.device_mailbox();
    stranger.deposit(URL, &to, &Token::from_received("x".into()), &sealed).await.unwrap();
    stranger.deposit(URL, &to, &Token::from_received("x".into()), b"junk").await.unwrap();
    assert_eq!(pairing.wait_for_approval(&mut store).await.unwrap_err(), PairError::TimedOut);
    assert!(store.data.is_none(), "the pending pairing is forgotten");
}

/// A device.paired from the vault that doesn't check out ends the pairing
/// at once, not paired.
#[tokio::test]
async fn a_bad_device_paired_ends_it() {
    for case in ["token for another device", "role agent", "no token"] {
        let (relay, mut vault, faults) = setup();
        let mut store = MemStore::default();
        let pairing = handshake_done(&relay, &mut vault, &faults, &mut store, Ticking::new()).await;
        let body = match case {
            "token for another device" => vault.paired_body(&SigningKey::from_bytes(&[9; 32]).verifying_key()),
            "role agent" => vault.paired_body(&vault.device_relay_key()).replace(r#""desktop""#, r#""agent""#),
            _ => Builder::new().string("device_id", "dev-1").string("role", "desktop").finish(),
        };
        vault.send(DEVICE_PAIRED, body).await;
        assert_eq!(pairing.wait_for_approval(&mut store).await.unwrap_err(), PairError::BadAnswer, "{case}");
        assert!(store.data.is_none(), "{case}: nothing kept");
    }
}

/// Temporary relay failures while waiting are retried; a failed ack after
/// the answer is stored doesn't undo the pairing.
#[tokio::test]
async fn relay_blips_do_not_end_a_pairing() {
    let (relay, mut vault, faults) = setup();
    let mut store = MemStore::default();
    let pairing = handshake_done(&relay, &mut vault, &faults, &mut store, Ticking::new()).await;
    let body = vault.paired_body(&vault.device_relay_key());
    vault.send(DEVICE_PAIRED, body).await;
    {
        let mut f = faults.lock().unwrap();
        f.collects = 2;
        f.acks = 100;
    }
    let (paired, _) = pairing.wait_for_approval(&mut store).await.unwrap();
    assert_eq!(paired.device_id, "dev-1");
    assert_eq!(DeviceState::load_paired(&mut store).unwrap().unwrap().phase, Phase::Paired);
}

/// An hs.fin that certainly wasn't delivered ends the pairing and removes
/// the pending state, keys included.
#[tokio::test]
async fn an_undelivered_hs_fin_leaves_nothing() {
    let (relay, mut vault, faults) = setup();
    faults.lock().unwrap().deposit = Some(1); // the desktop's second deposit: hs.fin
    let code = vault.invite(Kind::Desktop, Utc::now() + TimeDelta::minutes(10), None);
    let mut store = LoggingStore { inner: MemStore::default(), relay: relay.clone() };
    let (result, ()) = tokio::join!(start(&code, URL, "x", mem(&relay, &faults), &mut store, Ticking::new()), vault.answer_init());
    assert!(matches!(result.unwrap_err(), PairError::NotSent(_)));
    assert!(store.inner.data.is_none());
    assert!(relay.lock().unwrap().log.ends_with(&["save".to_string(), "clear".to_string()]));
}

/// A desktop clock 4 minutes slow still pairs (the vault backdates its
/// tokens' iat by only 60 s).
#[tokio::test]
async fn a_slow_clock_still_pairs() {
    let (relay, mut vault, faults) = setup();
    let mut store = MemStore::default();
    let pairing = handshake_done(&relay, &mut vault, &faults, &mut store, Ticking::offset(-240)).await;
    let body = vault.paired_body(&vault.device_relay_key());
    vault.send(DEVICE_PAIRED, body).await;
    assert!(pairing.wait_for_approval(&mut store).await.is_ok());
}

/// After a restart mid-pairing, a pending state is no pairing: it is
/// removed.
#[tokio::test]
async fn a_pending_state_after_restart_is_not_a_pairing() {
    let (relay, mut vault, faults) = setup();
    let mut store = MemStore::default();
    let pairing = handshake_done(&relay, &mut vault, &faults, &mut store, Ticking::new()).await;
    drop(pairing); // the app stops
    assert_eq!(DeviceState::load(&mut store).unwrap().unwrap().phase, Phase::Pending);
    assert!(DeviceState::load_paired(&mut store).unwrap().is_none());
    assert!(store.data.is_none(), "removed, keys included");
}

/// A paired desktop is never re-paired over its keys: refused before
/// anything is spent. A pending state left behind is removed, and pairing
/// proceeds.
#[tokio::test]
async fn an_already_paired_desktop_is_not_overwritten() {
    let (relay, mut vault, faults) = setup();
    let mut store = MemStore::default();
    let pairing = handshake_done(&relay, &mut vault, &faults, &mut store, Ticking::new()).await;
    let body = vault.paired_body(&vault.device_relay_key());
    vault.send(DEVICE_PAIRED, body).await;
    pairing.wait_for_approval(&mut store).await.unwrap();
    let before = store.data.clone().unwrap();
    let code = vault.invite(Kind::Desktop, Utc::now() + TimeDelta::minutes(10), None);
    let fetches = relay.lock().unwrap().fetches;
    assert_eq!(start(&code, URL, "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err(), PairError::AlreadyPaired);
    assert_eq!(relay.lock().unwrap().fetches, fetches, "no claim spent");
    assert_eq!(store.data.as_ref().map(|d| d.as_slice()), Some(before.as_slice()), "the pairing is untouched");
}

/// Cancelling a pending pairing removes it.
#[tokio::test]
async fn cancel_removes_the_pending_pairing() {
    let (relay, mut vault, faults) = setup();
    let mut store = MemStore::default();
    let pairing = handshake_done(&relay, &mut vault, &faults, &mut store, Ticking::new()).await;
    assert!(store.data.is_some());
    pairing.cancel(&mut store).unwrap();
    assert!(store.data.is_none());
}

#[tokio::test]
async fn codes_are_checked_before_anything_is_spent() {
    let (relay, vault, faults) = setup();
    let mut store = MemStore::default();
    let agent = vault.invite(Kind::Agent, Utc::now() + TimeDelta::minutes(10), None);
    assert_eq!(start(&agent, URL, "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err(), PairError::NotForDesktop);
    let expired = vault.invite(Kind::Desktop, Utc::now() - TimeDelta::seconds(5), None);
    assert_eq!(start(&expired, URL, "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err(), PairError::Expired);
    // Not 8 characters once spaces and hyphens are removed: read as a link
    // ("not a code" is 8, a short code with bad symbols: code_tests).
    assert_eq!(start("not a pairing link", URL, "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err(), PairError::Code(InviteError::Qr));
    assert_eq!(relay.lock().unwrap().fetches, 0, "no claim spent");
    assert!(store.data.is_none());
}

/// No hs.resp: the window ends, nothing is stored.
#[tokio::test]
async fn no_answer_times_out() {
    let (relay, vault, faults) = setup();
    let code = vault.invite(Kind::Desktop, Utc::now() + TimeDelta::minutes(10), None);
    let mut store = MemStore::default();
    assert_eq!(start(&code, URL, "x", mem(&relay, &faults), &mut store, Ticking::new()).await.unwrap_err(), PairError::TimedOut);
    assert!(store.data.is_none());
}

fn stored_state() -> (DeviceState, Epoch) {
    let s = Schedule::derive(&[1; 32], &[2; 32], [3; 32], [4; 32]);
    let epoch = Epoch::new(&s, Role::Initiator, 2, POLICY_VAULT_TO_DEVICE, Utc::now());
    let v = Vault::new(&Arc::new(Mutex::new(Relay::default())));
    let p = v.principal();
    let state = DeviceState {
        ik_seed: Zeroizing::new([1; 32]),
        kem_seed: Zeroizing::new([2; 32]),
        relay_seed: Zeroizing::new([3; 32]),
        relay_url: URL.into(),
        vault: VaultRecord::paired(p.ik, p.kem, p.relay),
        vault_token: Zeroizing::new("v4.public.abc".into()),
        vault_token_exp: vettid_vms::envelope::parse_ts("2026-10-31T12:00:00.000Z").unwrap(),
        issued_exp: vettid_vms::envelope::parse_ts("2026-10-31T11:59:00.000Z").unwrap(),
        phase: Phase::Pending,
        pairing_deadline: vettid_vms::envelope::parse_ts("2026-10-01T12:10:00.000Z").unwrap(),
        device_id: None,
        vault_id: Some("vault-1".into()),
        epoch: epoch.snapshot(),
        epoch_confirmed: true,
        confirmed: None,
        confirmed_gone: None,
        confirm_queued_at: None,
        retired: vec![({
            let mut old = epoch.snapshot();
            old.send = None;
            old.rk = None;
            old
        }, vettid_vms::envelope::parse_ts("2026-10-17T12:00:00.000Z").unwrap())],
        awaiting: Vec::new(),
        seen: [("01JB2Z6V9K3M4N5P6Q7R8S9T0V".to_string(), vettid_vms::envelope::parse_ts("2026-10-01T12:00:00.000Z").unwrap())].into(),
        seen_inner: Default::default(),
        outbox: vec![crate::store::OutboxEntry { kind: "test.ping".into(), payload: vec![1, 2, 3], created: vettid_vms::envelope::parse_ts("2026-10-01T12:00:00.000Z").unwrap(), exp: vettid_vms::envelope::parse_ts("2026-10-01T12:01:00.000Z"), re: Some("01JB2Z6V9K3M4N5P6Q7R8S9T0X".into()), maybe_stored: true }],
        asked: [("01JB2Z6V9K3M4N5P6Q7R8S9T0W".to_string(), vettid_vms::envelope::parse_ts("2026-10-02T12:00:00.000Z").unwrap())].into(),
        asked_kinds: [("01JB2Z6V9K3M4N5P6Q7R8S9T0W".to_string(), "test.ask".to_string())].into(),
        refused: true,
        refused_tokens: std::collections::BTreeMap::new(),
        unlinked: Some("removed".into()),
        inbox: vec![vettid_vms::envelope::Inner::parse(
            br#"{"v":1,"id":"01JB2Z6V9K3M4N5P6Q7R8S9T0Y","type":"device.unlinked","ts":"2026-10-01T12:00:00.000Z","seq":3,"body":{"reason":"removed"}}"#,
            vettid_vms::envelope::Mode::Session,
        )
        .unwrap()],
        access_end: Some(crate::store::PendingEnd { id: "01JB2Z6V9K3M4N5P6Q7R8S9T0Z".into(), session_id: Some("s-1".into()), attempts: 2 }),
        access_end_unreadable: false,
    };
    (state, epoch)
}

#[test]
fn stored_state_round_trips() {
    let (state, epoch) = stored_state();
    let json = state.to_json();
    let back = DeviceState::from_json(json.as_bytes()).unwrap();
    assert_eq!(back.to_json().as_str(), json.as_str());
    assert!(back.outbox[0].maybe_stored, "kept across a restart");
    let mut not = state.clone();
    not.outbox[0].maybe_stored = false;
    let json_not = not.to_json();
    assert!(!DeviceState::from_json(json_not.as_bytes()).unwrap().outbox[0].maybe_stored, "false is kept too");
    // An entry stored by an earlier build, without the field: it may have
    // been stored, since nothing says it wasn't.
    let before = json_not.replace(r#","maybe_stored":false"#, "");
    assert_ne!(before, json_not.as_str());
    assert!(DeviceState::from_json(before.as_bytes()).unwrap().outbox[0].maybe_stored);
    // Not a bool: refused as corrupt, not read as either.
    let bad = json_not.replace(r#""maybe_stored":false"#, r#""maybe_stored":"no""#);
    assert_eq!(DeviceState::from_json(bad.as_bytes()).unwrap_err(), StoreError::Corrupt);
    assert_eq!(Epoch::restore(back.epoch).id(), epoch.id());
    assert_eq!(DeviceState::from_json(b"{}").unwrap_err(), StoreError::Corrupt);
}

/// (§6.3.1) Version 3 stores the current epoch's confirmation, the
/// confirmed epoch, when hs.confirm was last queued, and each waiting
/// rekey's base. A version 2 store reads unconfirmed, with none of them and
/// every waiting rekey based on the current epoch; with any of them, or
/// version 3 without the confirmation, it is refused.
#[test]
fn stored_confirmation() {
    use vettid_vms::handshake::ResponderState;
    let (mut state, epoch) = stored_state();
    let mut confirmed = epoch.snapshot();
    confirmed.send = None;
    let at = |t: &str| vettid_vms::envelope::parse_ts(t).unwrap();
    state.epoch_confirmed = false;
    state.confirmed = Some((confirmed, at("2026-10-01T12:00:00.000Z")));
    state.confirm_queued_at = Some(at("2026-10-01T12:00:01.000Z"));
    let waiting = |since| ResponderState {
        pending: { let mut p = epoch.snapshot(); p.active = false; p },
        th: Zeroizing::new([5; 32]),
        verify_ik: SigningKey::from_bytes(&[6; 32]).verifying_key(),
        sender: SigningKey::from_bytes(&[7; 32]).verifying_key(),
        since,
    };
    state.awaiting = vec![(waiting(at("2026-10-01T12:00:02.000Z")), "01JB2Z6V9K3M4N5P6Q7R8S9T0V".into(), [9; 16])];
    let json = state.to_json();
    let back = DeviceState::from_json(json.as_bytes()).unwrap();
    assert_eq!(back.to_json().as_str(), json.as_str());
    assert!(!back.epoch_confirmed);
    assert_eq!(back.confirm_queued_at, state.confirm_queued_at);
    let (c, since) = back.confirmed.as_ref().unwrap();
    assert!(c.send.is_none() && c.rk.is_some() && *since == at("2026-10-01T12:00:00.000Z"));
    assert_eq!(back.awaiting[0].2, [9; 16]);
    // Version 3 without the confirmation: refused.
    let no_flag = json.replacen(r#","epoch_confirmed":false"#, "", 1);
    assert_ne!(no_flag, json.as_str());
    assert_eq!(DeviceState::from_json(no_flag.as_bytes()).unwrap_err(), StoreError::Corrupt);

    // Version 2: what an earlier build wrote.
    let (mut old, _) = stored_state();
    old.awaiting = vec![(waiting(at("2026-10-01T12:00:02.000Z")), "01JB2Z6V9K3M4N5P6Q7R8S9T0V".into(), [9; 16])];
    let v3 = v3_of(&old.to_json());
    let v2 = v3.replacen(r#""v":3"#, r#""v":2"#, 1).replacen(r#","epoch_confirmed":true"#, "", 1).replacen(&format!(r#","base":"{}""#, b64(&[9; 16])), "", 1);
    assert_eq!(v2.matches("epoch_confirmed").count() + v2.matches(r#""base""#).count(), 0);
    let read = DeviceState::from_json(v2.as_bytes()).unwrap();
    assert!(read.epoch_confirmed, "an answer waits: its hs.init, under the current epoch, confirmed it");
    assert!(read.confirmed.is_none() && read.confirm_queued_at.is_none());
    assert_eq!(read.awaiting[0].2, old.epoch.id, "based on the current epoch");
    let mut none_waiting = old.clone();
    none_waiting.awaiting.clear();
    let v2_none = v3_of(&none_waiting.to_json()).replacen(r#""v":3"#, r#""v":2"#, 1).replacen(r#","epoch_confirmed":true"#, "", 1);
    assert!(!DeviceState::from_json(v2_none.as_bytes()).unwrap().epoch_confirmed, "no answer waits: unconfirmed");
    // Version 2 with any of version 3's fields: refused.
    for with in [
        v3.replacen(r#""v":3"#, r#""v":2"#, 1),
        v3.replacen(r#""v":3"#, r#""v":2"#, 1).replacen(r#","epoch_confirmed":true"#, "", 1),
        v3_of(&json).replacen(r#""v":3"#, r#""v":2"#, 1).replacen(r#","epoch_confirmed":false"#, "", 1).replacen(&format!(r#","base":"{}""#, b64(&[9; 16])), "", 1),
    ] {
        assert_eq!(DeviceState::from_json(with.as_bytes()).unwrap_err(), StoreError::Corrupt);
    }
}

/// The vault's identity links (§3.4) are stored with it, checked as they
/// are read; a store from before them reads as freshly paired.
/// Version 4's relay fields (§3.4.1 rule U): kept, read back the same,
/// and checked as they are read; none of them in an older version.
#[test]
fn stored_relay_links() {
    use crate::store::{EarlierRelay, RelayConflict};
    use vettid_vms::handshake::RelayAddr;
    use vettid_vms::relay_link::RelayLink;
    let key = |n: u8| SigningKey::from_bytes(&[0xc0 + n; 32]);
    let link = |a: u8, b: u8| RelayLink::create(&key(a), &key(b)).unwrap();
    let (mut state, _) = stored_state();
    let pk = key(2).verifying_key();
    state.vault.relay = RelayAddr { url: state.vault.relay.url.clone(), mailbox: vettid_relay::auth::mailbox_id(&pk), pk };
    let (a, b) = ("01JB2Z6V9K3M4N5P6Q7R8S9T0A", "01JB2Z6V9K3M4N5P6Q7R8S9T0B");
    state.vault.relay_earlier = vec![EarlierRelay { link: link(0, 1), cut_off: a.into() }, EarlierRelay { link: link(1, 2), cut_off: b.into() }];
    state.vault.relay_seen = vec![link(0, 1), link(1, 2), link(1, 3)];
    state.vault.relay_conflict = Some(RelayConflict { old: [1; 32], first: [2; 32], second: [3; 32] });
    let json = state.to_json();
    assert!(json.contains(r#""v":4"#));
    let back = DeviceState::from_json(json.as_bytes()).unwrap();
    assert_eq!(back.to_json().as_str(), json.as_str());
    assert_eq!(back.vault.relay_earlier, state.vault.relay_earlier);
    assert_eq!(back.vault.relay_seen, state.vault.relay_seen);
    assert_eq!(back.vault.relay_conflict, state.vault.relay_conflict);

    // Refused as they are read: earlier links that don't end at relay.pk,
    // that don't join, cut-offs out of order or not a msg_id, a seen link
    // that doesn't verify, more than 32.
    let refused = |name: &str, f: &dyn Fn(&mut DeviceState)| {
        let mut bad = state.clone();
        f(&mut bad);
        assert_eq!(DeviceState::from_json(bad.to_json().as_bytes()).err(), Some(StoreError::Corrupt), "{name}");
    };
    refused("not ending at relay.pk", &|s| s.vault.relay_earlier.truncate(1));
    refused("not joining", &|s| s.vault.relay_earlier[0].link = link(0, 3));
    refused("cut-offs out of order", &|s| s.vault.relay_earlier[0].cut_off = "01JB2Z6V9K3M4N5P6Q7R8S9T0C".into());
    // One update that followed both links: one cut-off for both keys.
    let mut one = state.clone();
    one.vault.relay_earlier[0].cut_off = b.into();
    DeviceState::from_json(one.to_json().as_bytes()).unwrap();
    refused("a cut-off not a msg_id", &|s| s.vault.relay_earlier[1].cut_off = "not-a-msg-id".into());
    refused("more than 32 seen", &|s| s.vault.relay_seen = (0..33).map(|i| link(i, i + 1)).collect());
    let forged = json.replacen(&b64(&key(1).verifying_key().to_bytes()), &b64(&key(4).verifying_key().to_bytes()), 1);
    assert_ne!(forged, json.as_str());
    assert_eq!(DeviceState::from_json(forged.as_bytes()).unwrap_err(), StoreError::Corrupt, "a link that doesn't verify");
    // None of them: a store with no earlier key reads as before.
    let (plain, _) = stored_state();
    let back = DeviceState::from_json(plain.to_json().as_bytes()).unwrap();
    assert!(back.vault.relay_earlier.is_empty() && back.vault.relay_seen.is_empty() && back.vault.relay_conflict.is_none());

    // Version 3: none of them, read as empty; with any of them, refused.
    let v3 = v3_of(&plain.to_json());
    let read = DeviceState::from_json(v3.as_bytes()).unwrap();
    assert!(read.vault.relay_earlier.is_empty() && read.vault.relay_seen.is_empty() && read.vault.relay_conflict.is_none());
    for with in [json.replacen(r#""v":4"#, r#""v":3"#, 1), plain.to_json().replacen(r#""v":4"#, r#""v":3"#, 1)] {
        assert_eq!(DeviceState::from_json(with.as_bytes()).unwrap_err(), StoreError::Corrupt);
    }
}

#[test]
fn stored_vault_links() {
    use vettid_vms::rotation::{Conflict, Rotation, VaultKeys};
    use vettid_vms::suite::kem::PrivateKey;
    let (mut state, _) = stored_state();
    let (k1, k2, k3) = (SigningKey::from_bytes(&[11; 32]), SigningKey::from_bytes(&[12; 32]), SigningKey::from_bytes(&[13; 32]));
    let (e2, e3) = (PrivateKey::generate().unwrap(), PrivateKey::generate().unwrap());
    let a = Rotation::create(&k1, &k2, e2.public()).unwrap();
    let b = Rotation::create(&k2, &k3, e3.public()).unwrap();
    let side = Rotation::create(&k3, &SigningKey::from_bytes(&[14; 32]), e2.public()).unwrap();
    state.vault.paired_ik = k1.verifying_key().to_bytes();
    state.vault.ik = k3.verifying_key();
    state.vault.kem = e3.public().clone();
    state.vault.chain = vec![a.clone(), b.clone()];
    state.vault.seen_links = vec![side.clone()];
    state.vault.conflict = Some(Conflict { old_ik: [1; 32], first: [2; 32], second: [3; 32] });
    state.vault.rekey_refused_since = vettid_vms::envelope::parse_ts("2026-10-02T12:00:00.000Z");
    let json = state.to_json();
    let back = DeviceState::from_json(json.as_bytes()).unwrap();
    assert_eq!(back.to_json().as_str(), json.as_str());
    assert_eq!(back.vault.chain.len(), 2);
    assert_eq!(back.vault.conflict, state.vault.conflict);
    assert_eq!(back.vault.rekey_refused_since, state.vault.rekey_refused_since);
    assert_eq!(back.vault.keys().unwrap().ik(), &k3.verifying_key().to_bytes());
    let _: VaultKeys = back.vault.keys().unwrap();

    // Version 1, from before: none of the fields, read as paired at ik.
    let (old, _) = stored_state();
    let v1 = v3_of(&old.to_json()).replacen(r#""v":3"#, r#""v":1"#, 1).replacen(r#","epoch_confirmed":true"#, "", 1);
    let v1 = v1.replace(&format!(r#","paired_ik":"{}","chain":[],"seen_links":[]"#, b64(&old.vault.ik.to_bytes())), "");
    let read = DeviceState::from_json(v1.as_bytes()).unwrap();
    assert_eq!(read.vault.paired_ik, old.vault.ik.to_bytes());
    assert!(read.vault.chain.is_empty() && read.vault.seen_links.is_empty() && read.vault.conflict.is_none());
    // Version 1 with any of them: refused.
    let v1_with = v3_of(&old.to_json()).replacen(r#""v":3"#, r#""v":1"#, 1).replacen(r#","epoch_confirmed":true"#, "", 1);
    assert_eq!(DeviceState::from_json(v1_with.as_bytes()).unwrap_err(), StoreError::Corrupt);
    // A version this build doesn't know.
    let v5 = json.replacen(r#""v":4"#, r#""v":5"#, 1);
    assert_ne!(v5, json.as_str());
    assert_eq!(DeviceState::from_json(v5.as_bytes()).unwrap_err(), StoreError::Corrupt);

    // Version 2 without paired_ik: never read as paired.
    let k1b64 = b64(&k1.verifying_key().to_bytes());
    let no_paired = json.replace(&format!(r#","paired_ik":"{k1b64}""#), "");
    assert_ne!(no_paired, json.as_str());
    assert_eq!(DeviceState::from_json(no_paired.as_bytes()).unwrap_err(), StoreError::VaultKeys);
    // A chain that lost its first link, or doesn't end at ik: refused.
    let mut lost = state.clone();
    lost.vault.chain = vec![b.clone()];
    assert_eq!(DeviceState::from_json(lost.to_json().as_bytes()).unwrap_err(), StoreError::VaultKeys);
    let mut short = state.clone();
    short.vault.chain = vec![a.clone()];
    assert_eq!(DeviceState::from_json(short.to_json().as_bytes()).unwrap_err(), StoreError::VaultKeys);
    // A statement that doesn't parse.
    let bad = json.replacen(r#""chain":[{"v":1"#, r#""chain":[{"v":7"#, 1);
    assert_ne!(bad, json.as_str());
    assert_eq!(DeviceState::from_json(bad.as_bytes()).unwrap_err(), StoreError::Corrupt);
}

fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// #106: a pairing window's end passes once its time has run as monotonic
/// time, even if the wall clock was set back meanwhile; and it passes at
/// once when the wall clock reaches it (a clock set forward).
#[tokio::test(start_paused = true)]
async fn a_deadline_passes_by_either_clock() {
    let clock = Ticking::new();
    let d = Deadline::new(&clock, clock.start + TimeDelta::seconds(10));
    assert!(!d.passed(&clock));
    clock.ticks.store(-3600, std::sync::atomic::Ordering::SeqCst);
    tokio::time::advance(std::time::Duration::from_secs(11)).await;
    assert!(d.passed(&clock), "set back an hour, but 11 s passed");
    let clock = Ticking::new();
    let d = Deadline::new(&clock, clock.start + TimeDelta::seconds(10));
    clock.ticks.store(3600, std::sync::atomic::Ordering::SeqCst);
    assert!(d.passed(&clock), "set forward past the wall deadline");
}
