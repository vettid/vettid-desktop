//! The parties of a call: the level, the peer and rule 6, pure and against
//! the in-memory relay and the test vault, from a real pairing (DT7's unit
//! part).

use std::sync::{Arc, Mutex};

use base64::Engine;
use chrono::Utc;
use ed25519_dalek::SigningKey;
use vettid_relay::token::Token;
use vettid_vms::envelope::{new_ulid, Envelope, Response};
use zeroize::Zeroizing;

use super::*;
use crate::store::MemStore;
use crate::testutil::*;

type S = Session<Mem, Ticking>;

const UNLOCK_A: &str = "0123456789abcdef0123456789abcdef";
const UNLOCK_B: &str = "fedcba9876543210fedcba9876543210";

async fn paired() -> (Arc<Mutex<Relay>>, Vault, Arc<Mutex<Faults>>, MemStore) {
    let (relay, mut vault, faults) = setup();
    let mut store = MemStore::default();
    let pairing = handshake_done(&relay, &mut vault, &faults, &mut store, Ticking::new()).await;
    let body = vault.paired_body(&vault.device_relay_key());
    vault.send("device.paired", body).await;
    pairing.wait_for_approval(&mut store).await.unwrap();
    (relay, vault, faults, store)
}

fn session(relay: &Arc<Mutex<Relay>>, faults: &Arc<Mutex<Faults>>, store: &mut MemStore) -> S {
    Session::open(store, mem(relay, faults), Ticking::new()).unwrap().unwrap()
}

async fn receive(vault: &mut Vault) -> Inner {
    let m = vault.next().await;
    vault.handshake.as_mut().unwrap().1.open(&Envelope::parse(&m.payload).unwrap()).unwrap()
}

fn event(kind: &str, body: &str) -> Inner {
    Inner { id: new_ulid(Utc::now()).unwrap(), kind: kind.into(), ts: Utc::now(), seq: None, response: None, exp: None, body: Zeroizing::new(body.into()) }
}

fn response(to: &Inner, status: Status, body: &str) -> Inner {
    let mut r = event(&to.kind, body);
    r.response = Some(Response { re: to.id.clone(), status });
    r
}

fn ok_answer(kind: &str, body: &str) -> Inner {
    response(&event(kind, "{}"), Status::Ok, body)
}

fn error(code: &str) -> Status {
    Status::Error { code: code.into(), message: None }
}

fn error_answer(kind: &str, code: &str) -> Inner {
    response(&event(kind, "{}"), error(code), "{}")
}

async fn deposit(vault: &mut Vault, mut inner: Inner) {
    let env = vault.handshake.as_mut().unwrap().1.seal(&mut inner).unwrap();
    let to = vault.device_mailbox();
    vault.mem.deposit(URL, &to, &Token::from_received("x".into()), &env).await.unwrap();
}

/// Receive one message of `kind` and answer it.
async fn answer(vault: &mut Vault, kind: &str, status: Status, body: impl AsRef<str>) -> Inner {
    let req = receive(vault).await;
    assert_eq!(req.kind, kind);
    deposit(vault, response(&req, status, body.as_ref())).await;
    req
}

/// An `Access` that knows `unlock_id` from a `vault.status`.
async fn access_under(vault: &mut Vault, s: &mut S, store: &mut MemStore, unlock_id: &str) -> Access {
    let mut a = Access::new();
    let body = format!(r#"{{"vault_id":"vault-1","session":null,"unlock_id":"{unlock_id}"}}"#);
    let (st, _) = tokio::join!(a.read_status(s, store), answer(vault, crate::access::TYPE_STATUS, Status::Ok, body));
    st.unwrap();
    assert_eq!(a.unlock_id(), Some(unlock_id));
    a
}

fn key(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes()
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn connection(id: &str, state: &str, ik: &[u8]) -> String {
    format!(
        r#"{{"id":"{id}","kind":"connection","state":"{state}","name":"Ada","ik":"{}","profile":{{}},"version":2,"asks":{{"muted":false,"paused":false,"cooldowns":0}}}}"#,
        b64(ik)
    )
}

const CONN: &str = "01JB2Z6V9K3M4N5P6Q7R8S9T60";

// ---------------------------------------------------------------------------
// The level.

#[test]
fn the_level_from_call_list() {
    let list = |body: &str| parse_level(&ok_answer(TYPE_CALL_LIST, body));
    assert_eq!(list(r#"{"calls":[],"v":2,"now":"2026-12-30T00:00:00.000Z"}"#), Ok(CallLevel::Form2));
    assert_eq!(list(r#"{"calls":[],"v":3}"#), Ok(CallLevel::Form2));
    assert_eq!(list(r#"{"calls":[{"call_id":"x","more":{"y":1}}],"v":2,"ice_pool":{"usable":0}}"#), Ok(CallLevel::Form2), "other members are the list's");
    assert_eq!(list(r#"{"calls":[]}"#), Ok(CallLevel::None), "no v: a vault from before C2, form 1 only");
    assert_eq!(list(r#"{"calls":[],"v":1}"#), Ok(CallLevel::None));
    assert_eq!(list(r#"{"calls":[],"v":4}"#), Ok(CallLevel::None), "a level this build doesn't know");
    assert_eq!(list(r#"{"calls":[],"v":"2"}"#), Err(CallError::Malformed));
    assert_eq!(list(r#"{"calls":[],"v":2.0}"#), Err(CallError::Malformed));
    assert_eq!(list(r#"{"calls":[],"v":-2}"#), Err(CallError::Malformed));
    assert_eq!(list("not json"), Err(CallError::Malformed));
    assert_eq!(parse_level(&error_answer(TYPE_CALL_LIST, "unsupported_type")), Ok(CallLevel::None));
    assert_eq!(parse_level(&error_answer(TYPE_CALL_LIST, "internal")), Err(CallError::Vault("internal".into())));
    assert_eq!(parse_level(&event(TYPE_CALL_LIST, r#"{"v":2}"#)), Err(CallError::Malformed), "not an answer");
}

/// One `call.list` per unlock: kept under its `unlock_id`, read again under
/// another one, never kept without one.
#[tokio::test]
async fn the_level_is_read_once_per_unlock() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store);
    let a = access_under(&mut vault, &mut s, &mut store, UNLOCK_A).await;
    let mut levels = CallLevels::new();
    assert_eq!(levels.known(&a), None);
    let (got, req) = tokio::join!(levels.level(&a, &mut s, &mut store), answer(&mut vault, TYPE_CALL_LIST, Status::Ok, r#"{"calls":[],"v":2}"#));
    assert_eq!(got, Ok(CallLevel::Form2));
    assert_eq!(&*req.body, r#"{"limit":1}"#);
    assert_eq!(levels.known(&a), Some(CallLevel::Form2));
    assert_eq!(levels.level(&a, &mut s, &mut store).await, Ok(CallLevel::Form2), "no second call.list");
    assert_eq!(vault.waiting(), 0);

    // Another unlock: read again, and the new answer stands.
    let b = access_under(&mut vault, &mut s, &mut store, UNLOCK_B).await;
    assert_eq!(levels.known(&b), None);
    let (got, _) = tokio::join!(levels.level(&b, &mut s, &mut store), answer(&mut vault, TYPE_CALL_LIST, error("internal"), "{}"));
    assert!(matches!(got, Err(CallError::Vault(_))));
    assert_eq!(levels.known(&b), None, "an error is no level");
    assert_eq!(levels.known(&a), None, "the old unlock's level is gone too");
    let (got, _) = tokio::join!(levels.level(&b, &mut s, &mut store), answer(&mut vault, TYPE_CALL_LIST, error("unsupported_type"), "{}"));
    assert_eq!(got, Ok(CallLevel::None));
    assert_eq!(levels.known(&b), Some(CallLevel::None));
    levels.forget();
    assert_eq!(levels.known(&b), None);

    // No unlock_id known: used once, not kept.
    let none = Access::new();
    let (got, _) = tokio::join!(levels.level(&none, &mut s, &mut store), answer(&mut vault, TYPE_CALL_LIST, Status::Ok, r#"{"calls":[],"v":3}"#));
    assert_eq!(got, Ok(CallLevel::Form2));
    assert_eq!(levels.known(&none), None);
    assert_eq!(levels.known(&b), None);
}

// ---------------------------------------------------------------------------
// The peer.

#[test]
fn a_connection_as_a_peer() {
    let ik = key(7);
    let get = |body: &str| parse_connection(&ok_answer(TYPE_CONNECTION_GET, body), CONN);
    let peer = get(&connection(CONN, "active", &ik)).unwrap();
    assert_eq!(peer.connection_id(), CONN);
    assert_eq!(peer.ik(), &ik);
    assert!(!format!("{peer:?}").contains(CONN), "Debug shortens the id");
    for state in ["pending", "stale", "blocked", "waiting", "removed", "Active", ""] {
        assert_eq!(get(&connection(CONN, state, &ik)), Err(CallError::NotCallable), "{state}");
    }
    assert_eq!(get(&connection("01JB2Z6V9K3M4N5P6Q7R8S9T61", "active", &ik)), Err(CallError::Malformed), "another connection's record");
    assert_eq!(get(&connection(CONN, "active", &ik[..31])), Err(CallError::Malformed), "a short ik");
    assert_eq!(get(&connection(CONN, "active", &[ik.as_slice(), &[0]].concat())), Err(CallError::Malformed), "a long ik");
    assert_eq!(get(&format!(r#"{{"id":"{CONN}","state":"active"}}"#)), Err(CallError::Malformed), "no ik");
    assert_eq!(get(&format!(r#"{{"id":"{CONN}","ik":"{}"}}"#, b64(&ik))), Err(CallError::Malformed), "no state");
    // A point that is no Ed25519 key (y = 2 has no x on the curve).
    let mut bad = [0u8; 32];
    bad[0] = 2;
    assert!(ed25519_dalek::VerifyingKey::from_bytes(&bad).is_err());
    assert_eq!(get(&connection(CONN, "active", &bad)), Err(CallError::Malformed), "not a key");
    assert_eq!(parse_connection(&error_answer(TYPE_CONNECTION_GET, "not_found"), CONN), Err(CallError::NotCallable));
    assert_eq!(parse_connection(&error_answer(TYPE_CONNECTION_GET, "forbidden"), CONN), Err(CallError::Vault("forbidden".into())));
    assert_eq!(parse_connection(&event(TYPE_CONNECTION_GET, &connection(CONN, "active", &ik)), CONN), Err(CallError::Malformed), "not an answer");
}

#[tokio::test]
async fn the_peer_from_connection_get() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store);
    let ik = key(7);
    let (got, req) = tokio::join!(CallPeer::get(&mut s, &mut store, CONN), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "active", &ik)));
    assert_eq!(got.unwrap().ik(), &ik);
    assert_eq!(req.body.as_str(), format!(r#"{{"connection_id":"{CONN}"}}"#));
    let (got, _) = tokio::join!(CallPeer::get(&mut s, &mut store, CONN), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "stale", &ik)));
    assert_eq!(got, Err(CallError::NotCallable));
    for bad in ["", "a b", "a\nb", "é", &"x".repeat(65)] {
        assert_eq!(CallPeer::get(&mut s, &mut store, bad).await, Err(CallError::BadConnectionId), "{bad:?}");
    }
    assert_eq!(vault.waiting(), 0, "nothing sent for a bad id");
}

// ---------------------------------------------------------------------------
// The parties and rule 6.

#[tokio::test]
async fn the_parties_come_from_the_records() {
    let (relay, vault, faults, mut store) = paired().await;
    let s = session(&relay, &faults, &mut store);
    let own = s.vault_ik();
    assert_eq!(own, vault.principal().ik.to_bytes(), "the paired vault's ik");
    let peer = CallPeer { connection_id: CONN.into(), ik: key(7) };
    assert_eq!(peer.calling_parties(&own), Parties { caller: own, callee: key(7) });
    assert_eq!(peer.called_parties(&own), Parties { caller: key(7), callee: own });
}

/// DT7's unit part: an offer event whose `peer_ik` is not the key on the
/// connection, or that names another connection, is refused.
#[test]
fn rule_6_for_an_offer() {
    let peer = CallPeer { connection_id: CONN.into(), ik: key(7) };
    assert_eq!(peer.check_offer_event(CONN, &key(7)), Ok(()));
    assert_eq!(peer.check_offer_event(CONN, &key(8)), Err(CallError::Refused), "another key");
    assert_eq!(peer.check_offer_event("01JB2Z6V9K3M4N5P6Q7R8S9T61", &key(7)), Err(CallError::Refused), "another connection");
    assert_eq!(peer.check_offer_event(CONN, &key(7)[..31]), Err(CallError::Refused), "a short key");
    assert_eq!(peer.check_offer_event(CONN, &[]), Err(CallError::Refused), "no key");
}

/// The parties as the two devices build them meet in `vettid_vms::call`:
/// an offer checked with the peer's parties verifies, and with another
/// connection's key on record it is refused.
#[test]
fn the_parties_drive_the_wire_checks() {
    use vettid_vms::call::{check_offer, offer_message2, place, Media, SuiteList, LABEL_VOUCH};
    let caller_device = SigningKey::from_bytes(&[0x61; 32]);
    let caller_vault = SigningKey::from_bytes(&[0x63; 32]);
    let callee_vault = key(0x64);
    // The callee's record of the caller.
    let peer = CallPeer { connection_id: CONN.into(), ik: caller_vault.verifying_key().to_bytes() };
    // The caller's record of the callee, and its parties.
    let p = CallPeer { connection_id: "c".into(), ik: callee_vault }.calling_parties(&caller_vault.verifying_key().to_bytes());
    let id = "01JB2Z6V9K3M4N5P6Q7R8S9T51";
    let (offer, _pending) = place(&caller_device, id, Media::Audio, SuiteList::new(&[1]).unwrap(), p).unwrap();
    let m = offer_message2(id, Media::Audio, &SuiteList::new(&[1]).unwrap(), &p, &offer.ek[..]);
    let mut vouched = caller_device.verifying_key().to_bytes().to_vec();
    vouched.extend_from_slice(&m);
    let vault_sig = vettid_vms::suite::sign::sign(&caller_vault, LABEL_VOUCH, &vouched);
    let dik = caller_device.verifying_key().to_bytes();
    let share = vettid_vms::call::OfferShare {
        call_id: id,
        media: "audio",
        suites: &[1],
        ek: &offer.ek[..],
        device_ik: &dik,
        device_sig2: &offer.ek_sig2,
        vault_sig2: &vault_sig,
        peer_ik: peer.ik(),
    };
    peer.check_offer_event(CONN, share.peer_ik).unwrap();
    let parties = peer.called_parties(&callee_vault);
    assert!(check_offer(&share, &parties.caller, &parties.callee).is_ok());
    let other = CallPeer { connection_id: CONN.into(), ik: key(9) };
    assert_eq!(other.check_offer_event(CONN, share.peer_ik), Err(CallError::Refused));
    let wrong = other.called_parties(&callee_vault);
    assert!(check_offer(&share, &wrong.caller, &wrong.callee).is_err());
}
