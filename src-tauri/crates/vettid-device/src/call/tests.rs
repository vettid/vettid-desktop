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

// The two halves of each read, with the request sent and its answer
// waited for here (the call driver sends and goes on instead).

async fn ask_vault(s: &mut S, store: &mut MemStore, kind: &str, body: &str) -> Result<Inner, CallError> {
    Ok(s.request_expiring(store, kind, body, REQUEST_TIMEOUT, REQUEST_TTL).await?)
}

async fn level(levels: &mut CallLevels, a: &mut Access, s: &mut S, store: &mut MemStore) -> Result<CallLevel, CallError> {
    if let Some(level) = levels.known(a) {
        return Ok(level);
    }
    let ask = levels.ask(a);
    let answer = ask_vault(s, store, TYPE_CALL_LIST, LEVEL_LIST).await?;
    levels.answered(ask, a, &answer)
}

async fn place(level: CallLevel, a: &mut Access, s: &mut S, store: &mut MemStore, connection_id: &str) -> Result<Outgoing, CallError> {
    let ask = Outgoing::ask(level, connection_id)?;
    let answer = ask_vault(s, store, TYPE_CONNECTION_GET, &ask.body()).await?;
    Outgoing::placed(&ask, a, s, &answer)
}

async fn after_refusal(out: Outgoing, a: &mut Access, s: &mut S, store: &mut MemStore) -> Result<Option<Outgoing>, CallError> {
    let Some(ask) = out.ask_again() else { return Ok(None) };
    let answer = ask_vault(s, store, TYPE_CONNECTION_GET, &ask.body()).await?;
    out.after_refusal(a, s, &answer)
}

async fn check_offer(level: CallLevel, a: &mut Access, s: &mut S, store: &mut MemStore, connection_id: &str, share: &OfferShare<'_>) -> Result<Incoming, CallError> {
    let ask = Incoming::ask(level, connection_id)?;
    let answer = ask_vault(s, store, TYPE_CONNECTION_GET, &ask.body()).await?;
    Incoming::checked(&ask, a, s, share, &answer)
}

async fn confirm(incoming: Incoming, a: &mut Access, s: &mut S, store: &mut MemStore) -> Result<VerifiedOffer, NotConfirmed> {
    let ask = incoming.confirm_ask();
    let answer = ask_vault(s, store, TYPE_CONNECTION_GET, &ask.body()).await;
    incoming.confirmed(a, answer.as_ref().map_err(Clone::clone))
}

const UNLOCK_A: &str = "0123456789abcdef0123456789abcdef";
const UNLOCK_B: &str = "fedcba9876543210fedcba9876543210";

async fn paired() -> (Arc<Mutex<Relay>>, Vault, Arc<Mutex<Faults>>, MemStore) {
    let (relay, mut vault, faults) = setup();
    let mut store = MemStore::default();
    let pairing = handshake_done(&relay, &mut vault, &faults, &mut store, Ticking::new()).await;
    let body = vault.paired_body(&vault.device_relay_key());
    vault.send("device.paired", body).await;
    pairing.wait_for_approval(&mut store).await.unwrap();
    features_sent(&mut store);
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
    Inner { id: new_ulid(Utc::now()).unwrap(), kind: kind.into(), ts: Utc::now(), seq: None, response: None, exp: None, features: None, body: Zeroizing::new(body.into()) }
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

/// An `Access` that knows the vault is open from a `vault.status` that
/// names no `unlock_id` (a vault before release L).
async fn access_open_without_id(vault: &mut Vault, s: &mut S, store: &mut MemStore) -> Access {
    let mut a = Access::new();
    let (st, _) = tokio::join!(a.read_status(s, store), answer(vault, crate::access::TYPE_STATUS, Status::Ok, r#"{"vault_id":"vault-1","session":null}"#));
    st.unwrap();
    assert!(matches!(a.vault(), VaultState::Open { unlock_id: None, .. }));
    a
}

/// A `vault.locking` naming `unlock_id`, as the session would hand it on.
fn lock(a: &mut Access, s: &mut S, store: &mut MemStore, unlock_id: &str) {
    let body = format!(r#"{{"unlock_id":"{unlock_id}","reason":"idle"}}"#);
    a.observe(s, store, &event(crate::access::TYPE_LOCKING, &body)).unwrap();
}

fn key(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes()
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// A `connection.get` answer as vettid/vettid-vault `d2a7c02f` writes it
/// for an active connection: printed by its own test `TestAsksTypes`
/// (`vault/asks_test.go`, with a log line added locally to print the
/// answer's body), with `id`, `state` and `ik` put in.
fn connection(id: &str, state: &str, ik: &[u8]) -> String {
    format!(
        r#"{{"id":"{id}","kind":"connection","state":"{state}","name":"Peer c1","ik":"{}","created_at":"2026-12-30T13:50:52.250Z","version":0,"favorite":false,"archived":false,"asks":{{"muted":false,"paused":false,"cooldowns":0}}}}"#,
        b64(ik)
    )
}

/// `call.list` answers as vettid/vettid-vault `d2a7c02f` writes them,
/// printed verbatim by its own tests (`features/calls`, with a log line
/// added locally to print the answer's body): `TestCallFlow` (a call
/// answered and ended), `TestCallListV2` (one ringing out, one ended in)
/// and `TestListIcePool` (no calls, with `ice_pool`).
const CALL_LIST_FLOW: &str = r#"{"v":2,"now":"2026-10-03T12:00:00.000Z","calls":[{"call_id":"01M40T5AG1XTNBE6KTAZFWSA73","connection_id":"cB","direction":"out","media":"video","state":"ended","started_at":"2026-10-03T12:00:00.000Z","reason":"hangup","answered_at":"2026-10-03T12:00:05.000Z","ended_at":"2026-10-03T12:01:00.000Z","exp":"2026-10-03T12:00:45.000Z","device_id":"dev-app"}]}"#;
const CALL_LIST_V2: &str = r#"{"v":2,"now":"2026-10-03T12:00:01.234Z","calls":[{"call_id":"01M40T5AG1TEB1PK1YKJ8C7V42","connection_id":"cB","direction":"out","media":"video","state":"ringing","started_at":"2026-10-03T12:00:00.000Z","exp":"2026-10-03T12:00:45.000Z","device_id":"dev-app"},{"call_id":"01M40T5AG151EX9F52GHNRDDYK","connection_id":"cC","direction":"in","media":"audio","state":"ended","started_at":"2026-10-03T12:00:00.000Z","reason":"busy","ended_at":"2026-10-03T12:00:00.000Z","exp":"2026-10-03T12:00:30.000Z"}]}"#;
const CALL_LIST_POOL: &str = r#"{"v":2,"now":"2026-10-03T12:00:01.000Z","calls":[],"ice_pool":{"usable":4,"last_fetch":"ok","last_fetch_at":"2026-10-03T12:00:00.000Z"}}"#;

const CONN: &str = "01JB2Z6V9K3M4N5P6Q7R8S9T60";

// ---------------------------------------------------------------------------
// The level.

#[test]
fn the_level_from_call_list() {
    let list = |body: &str| parse_level(&ok_answer(TYPE_CALL_LIST, body));
    for (name, body) in [("flow", CALL_LIST_FLOW), ("v2", CALL_LIST_V2), ("pool", CALL_LIST_POOL)] {
        assert_eq!(list(body), Ok(CallLevel::NeedsNewerVault), "today's vault, v 2: {name}");
        assert_eq!(list(&body.replace(r#""v":2"#, r#""v":3"#)), Ok(CallLevel::Form2), "other members are the list's: {name}");
    }
    assert_eq!(list(r#"{"calls":[],"v":3}"#), Ok(CallLevel::Form2));
    assert_eq!(list(r#"{"calls":[]}"#), Ok(CallLevel::NeedsNewerVault), "no v: a vault from before C2, form 1 only");
    assert_eq!(list(r#"{"calls":[],"v":2}"#), Ok(CallLevel::NeedsNewerVault));
    assert_eq!(list(r#"{"calls":[],"v":1}"#), Ok(CallLevel::None));
    assert_eq!(list(r#"{"calls":[],"v":4}"#), Ok(CallLevel::None), "a level this build doesn't know");
    assert_eq!(list(r#"{"calls":[],"v":"3"}"#), Err(CallError::Malformed));
    assert_eq!(list(r#"{"calls":[],"v":3.0}"#), Err(CallError::Malformed));
    assert_eq!(list(r#"{"calls":[],"v":-3}"#), Err(CallError::Malformed));
    assert_eq!(list("not json"), Err(CallError::Malformed));
    assert_eq!(parse_level(&error_answer(TYPE_CALL_LIST, "unsupported_type")), Err(CallError::Vault("unsupported_type")));
    assert_eq!(parse_level(&error_answer(TYPE_CALL_LIST, "internal")), Err(CallError::Vault("internal")));
    for code in ["session_required", "limit", "calls_off"] {
        assert_eq!(parse_level(&error_answer(TYPE_CALL_LIST, code)), Err(CallError::Vault(code)), "a known code");
    }
    assert_eq!(parse_level(&error_answer(TYPE_CALL_LIST, "conn 01JB2Z6V9K3M4N5P6Q7R8S9T60")), Err(CallError::Vault("other")));
    assert_eq!(parse_level(&error_answer(TYPE_CALL_LIST, "owner_check_required")), Err(CallError::Held));
    assert_eq!(parse_level(&event(TYPE_CALL_LIST, r#"{"v":3}"#)), Err(CallError::Malformed), "not an answer");
}

/// One `call.list` per unlock: kept under its `unlock_id`, read again under
/// another one, never kept without one, sent with an `exp`.
#[tokio::test]
async fn the_level_is_read_once_per_unlock() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store);
    let mut a = access_under(&mut vault, &mut s, &mut store, UNLOCK_A).await;
    let mut levels = CallLevels::new();
    assert_eq!(levels.known(&a), None);
    let (got, req) = tokio::join!(level(&mut levels, &mut a, &mut s, &mut store), answer(&mut vault, TYPE_CALL_LIST, Status::Ok, r#"{"calls":[],"v":3}"#));
    assert_eq!(got, Ok(CallLevel::Form2));
    assert_eq!(&*req.body, r#"{"limit":1}"#);
    let exp = req.exp.expect("an exp");
    assert!(exp > req.ts && exp <= req.ts + REQUEST_TTL, "the wait plus the margin");
    assert_eq!(levels.known(&a), Some(CallLevel::Form2));
    assert_eq!(level(&mut levels, &mut a, &mut s, &mut store).await, Ok(CallLevel::Form2), "no second call.list");
    assert_eq!(vault.waiting(), 0);

    // Another unlock: read again, and the new answer stands.
    let mut b = access_under(&mut vault, &mut s, &mut store, UNLOCK_B).await;
    assert_eq!(levels.known(&b), None);
    let (got, _) = tokio::join!(level(&mut levels, &mut b, &mut s, &mut store), answer(&mut vault, TYPE_CALL_LIST, error("internal"), "{}"));
    assert_eq!(got, Err(CallError::Vault("internal")));
    assert_eq!(levels.known(&b), None, "an error is no level");
    assert_eq!(levels.known(&a), None, "the old unlock's level is gone too");
    let (got, _) = tokio::join!(level(&mut levels, &mut b, &mut s, &mut store), answer(&mut vault, TYPE_CALL_LIST, error("unsupported_type"), "{}"));
    assert_eq!(got, Ok(CallLevel::None));
    assert_eq!(levels.known(&b), Some(CallLevel::None));
    levels.forget();
    assert_eq!(levels.known(&b), None);

    // Asked with no unlock_id known, answered once one is: used, not kept
    // under the new one.
    let ask = levels.ask(&Access::new());
    let mut later = access_under(&mut vault, &mut s, &mut store, UNLOCK_A).await;
    let (got, _) = tokio::join!(s.request_expiring(&mut store, TYPE_CALL_LIST, LEVEL_LIST, REQUEST_TIMEOUT, REQUEST_TTL), answer(&mut vault, TYPE_CALL_LIST, Status::Ok, r#"{"calls":[],"v":3}"#));
    assert_eq!(levels.answered(ask, &mut later, &got.unwrap()), Ok(CallLevel::Form2));
    assert_eq!(levels.known(&later), None, "not kept under an unlock it wasn't asked under");

    // No unlock_id known: used once, not kept.
    let mut none = Access::new();
    let (got, _) = tokio::join!(level(&mut levels, &mut none, &mut s, &mut store), answer(&mut vault, TYPE_CALL_LIST, Status::Ok, r#"{"calls":[],"v":3}"#));
    assert_eq!(got, Ok(CallLevel::Form2));
    assert_eq!(levels.known(&none), None);
    assert_eq!(levels.known(&b), None);
}

/// A level counts only while the vault is known to be open: a lock notice
/// ends it, and an open vault without an `unlock_id` keeps none.
#[tokio::test]
async fn the_level_only_while_open() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store);
    let mut a = access_under(&mut vault, &mut s, &mut store, UNLOCK_A).await;
    let mut levels = CallLevels::new();
    let (got, _) = tokio::join!(level(&mut levels, &mut a, &mut s, &mut store), answer(&mut vault, TYPE_CALL_LIST, Status::Ok, r#"{"calls":[],"v":3}"#));
    assert_eq!(got, Ok(CallLevel::Form2));
    assert_eq!(levels.known(&a), Some(CallLevel::Form2));
    // The vault's word that it is open lapses: unknown, with its
    // unlock_id kept, and no level.
    a.vault_unconfirmed();
    assert_eq!(a.unlock_id(), Some(UNLOCK_A));
    assert_eq!(levels.known(&a), None, "unknown: read again");
    // Held, with its unlock_id kept: no level either.
    let mut held = access_under(&mut vault, &mut s, &mut store, UNLOCK_A).await;
    assert_eq!(levels.known(&held), Some(CallLevel::Form2));
    held.learn_held_answer(&error_answer(TYPE_CALL_LIST, "owner_check_required"));
    assert!(matches!(held.vault(), VaultState::Held { .. }));
    assert_eq!(held.unlock_id(), Some(UNLOCK_A));
    assert_eq!(levels.known(&held), None, "held: read again");
    // Locked.
    let mut a = access_under(&mut vault, &mut s, &mut store, UNLOCK_A).await;
    assert_eq!(levels.known(&a), Some(CallLevel::Form2));
    lock(&mut a, &mut s, &mut store, UNLOCK_A);
    assert!(!matches!(a.vault(), VaultState::Open { .. }));
    assert_eq!(levels.known(&a), None, "locked: read again");

    let mut open = access_open_without_id(&mut vault, &mut s, &mut store).await;
    let (got, _) = tokio::join!(level(&mut levels, &mut open, &mut s, &mut store), answer(&mut vault, TYPE_CALL_LIST, Status::Ok, r#"{"calls":[],"v":3}"#));
    assert_eq!(got, Ok(CallLevel::Form2));
    assert_eq!(levels.known(&open), None, "no unlock_id: not kept");
    lock(&mut open, &mut s, &mut store, UNLOCK_B);
    assert_eq!(levels.known(&open), None);
}

/// A held vault's answer is learned by the access session, and is no
/// level.
#[tokio::test]
async fn a_held_answer_is_learned() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store);
    let mut a = access_under(&mut vault, &mut s, &mut store, UNLOCK_A).await;
    let mut levels = CallLevels::new();
    let (got, _) = tokio::join!(level(&mut levels, &mut a, &mut s, &mut store), answer(&mut vault, TYPE_CALL_LIST, error("owner_check_required"), "{}"));
    assert_eq!(got, Err(CallError::Held));
    assert!(matches!(a.vault(), VaultState::Held { .. }));
    assert_eq!(levels.known(&a), None);

    let mut b = access_under(&mut vault, &mut s, &mut store, UNLOCK_B).await;
    let (got, _) = tokio::join!(place(CallLevel::Form2, &mut b, &mut s, &mut store, CONN), answer(&mut vault, TYPE_CONNECTION_GET, error("owner_check_required"), "{}"));
    assert_eq!(got.unwrap_err(), CallError::Held);
    assert!(matches!(b.vault(), VaultState::Held { .. }));
}

// ---------------------------------------------------------------------------
// The peer.

#[test]
fn a_connection_as_a_peer() {
    let ik = key(7);
    let get = |body: &str| parse_connection(&ok_answer(TYPE_CONNECTION_GET, body), CONN);
    let peer = get(&connection(CONN, "active", &ik)).unwrap();
    assert_eq!(format!("{peer:?}"), "Peer { .. }");
    assert_eq!(peer.connection_id, CONN);
    assert_eq!(peer.ik, ik);
    for state in ["pending", "stale", "blocked", "waiting", "removed", "Active", ""] {
        assert_eq!(get(&connection(CONN, state, &ik)), Err(CallError::NotCallable), "{state}");
    }
    assert_eq!(get(&connection("01JB2Z6V9K3M4N5P6Q7R8S9T61", "active", &ik)), Err(CallError::Malformed), "another connection's record");
    assert_eq!(get(&connection(CONN, "active", &ik[..31])), Err(CallError::Malformed), "a short ik");
    assert_eq!(get(&connection(CONN, "active", &[ik.as_slice(), &[0]].concat())), Err(CallError::Malformed), "a long ik");
    assert_eq!(get(&format!(r#"{{"id":"{CONN}","state":"active"}}"#)), Err(CallError::Malformed), "no ik");
    assert_eq!(get(&format!(r#"{{"id":"{CONN}","ik":"{}"}}"#, b64(&ik))), Err(CallError::Malformed), "no state");
    assert_eq!(get(&format!(r#"{{"state":"active","ik":"{}"}}"#, b64(&ik))), Err(CallError::Malformed), "no id");
    // A point that is no Ed25519 key (y = 2 has no x on the curve).
    let mut bad = [0u8; 32];
    bad[0] = 2;
    assert!(ed25519_dalek::VerifyingKey::from_bytes(&bad).is_err());
    assert_eq!(get(&connection(CONN, "active", &bad)), Err(CallError::Malformed), "not a key");
    // The identity point: a valid encoding of small order.
    let mut small = [0u8; 32];
    small[0] = 1;
    assert!(ed25519_dalek::VerifyingKey::from_bytes(&small).unwrap().is_weak());
    assert_eq!(get(&connection(CONN, "active", &small)), Err(CallError::Malformed), "a small-order key");
    assert_eq!(parse_connection(&error_answer(TYPE_CONNECTION_GET, "not_found"), CONN), Err(CallError::NotCallable));
    assert_eq!(parse_connection(&error_answer(TYPE_CONNECTION_GET, "forbidden"), CONN), Err(CallError::Vault("forbidden")));
    assert_eq!(parse_connection(&event(TYPE_CONNECTION_GET, &connection(CONN, "active", &ik)), CONN), Err(CallError::Malformed), "not an answer");
}

#[test]
fn connection_ids() {
    assert!(valid_connection_id(&"x".repeat(MAX_CONNECTION_ID)));
    assert!(!valid_connection_id(&"x".repeat(MAX_CONNECTION_ID + 1)));
    for bad in ["", "a b", "a\nb", "é"] {
        assert!(!valid_connection_id(bad), "{bad:?}");
    }
}

/// A call placed: one `connection.get` with an `exp`; the parties are the
/// session's own vault key and the key on record. A bad id sends nothing.
#[tokio::test]
async fn a_call_placed() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store);
    let mut a = access_under(&mut vault, &mut s, &mut store, UNLOCK_A).await;
    let own = vault.principal().ik.to_bytes();
    assert_eq!(s.vault_ik(), own, "the paired vault's ik");
    let ik = key(7);
    let (got, req) = tokio::join!(place(CallLevel::Form2, &mut a, &mut s, &mut store, CONN), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "active", &ik)));
    let out = got.unwrap();
    assert_eq!(out.connection_id(), CONN);
    assert_eq!(*out.parties(), Parties { caller: own, callee: ik });
    assert_eq!(req.body.as_str(), format!(r#"{{"connection_id":"{CONN}"}}"#));
    assert!(req.exp.is_some_and(|e| e > req.ts && e <= req.ts + REQUEST_TTL));
    let (got, _) = tokio::join!(place(CallLevel::Form2, &mut a, &mut s, &mut store, CONN), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "stale", &ik)));
    assert_eq!(got.unwrap_err(), CallError::NotCallable);
    let (got, _) = tokio::join!(place(CallLevel::Form2, &mut a, &mut s, &mut store, CONN), answer(&mut vault, TYPE_CONNECTION_GET, error("not_found"), "{}"));
    assert_eq!(got.unwrap_err(), CallError::NotCallable);
    let (got, _) = tokio::join!(
        place(CallLevel::Form2, &mut a, &mut s, &mut store, CONN),
        answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection("01JB2Z6V9K3M4N5P6Q7R8S9T61", "active", &ik))
    );
    assert_eq!(got.unwrap_err(), CallError::Malformed, "another connection's record");
    for bad in ["", "a b", &"x".repeat(MAX_CONNECTION_ID + 1)] {
        assert_eq!(place(CallLevel::Form2, &mut a, &mut s, &mut store, bad).await.unwrap_err(), CallError::BadConnectionId, "{bad:?}");
    }
    assert_eq!(vault.waiting(), 0, "nothing sent for a bad id");

    // After a refusal: placed again only when the parties changed, and
    // only once.
    let (again, _) = tokio::join!(after_refusal(out, &mut a, &mut s, &mut store), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "active", &ik)));
    assert!(again.unwrap().is_none(), "the same key: not placed again");
    let (out, _) = tokio::join!(place(CallLevel::Form2, &mut a, &mut s, &mut store, CONN), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "active", &ik)));
    let (again, _) = tokio::join!(after_refusal(out.unwrap(), &mut a, &mut s, &mut store), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "active", &key(8))));
    let again = again.unwrap().unwrap();
    assert_eq!(*again.parties(), Parties { caller: own, callee: key(8) });
    assert!(after_refusal(again, &mut a, &mut s, &mut store).await.unwrap().is_none(), "not a third time");
    assert_eq!(vault.waiting(), 0, "and nothing read for it");
    let (out, _) = tokio::join!(place(CallLevel::Form2, &mut a, &mut s, &mut store, CONN), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "active", &ik)));
    let (again, _) = tokio::join!(after_refusal(out.unwrap(), &mut a, &mut s, &mut store), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "blocked", &key(8))));
    assert_eq!(again.unwrap_err(), CallError::NotCallable);

    // At any level but form 2, nothing is read.
    for level in [CallLevel::None, CallLevel::NeedsNewerVault] {
        assert_eq!(place(level, &mut a, &mut s, &mut store, CONN).await.unwrap_err(), CallError::NoCalls);
    }
    assert_eq!(vault.waiting(), 0);
}

// ---------------------------------------------------------------------------
// An offer: rule 6, the wire check, and the second reading.

struct Caller {
    device: SigningKey,
    vault: SigningKey,
}

impl Caller {
    fn new() -> Self {
        Caller { device: SigningKey::from_bytes(&[0x61; 32]), vault: SigningKey::from_bytes(&[0x63; 32]) }
    }

    fn ik(&self) -> [u8; 32] {
        self.vault.verifying_key().to_bytes()
    }
}

/// What a caller's device and vault send for a call to `callee_vault`.
struct OfferParts {
    id: &'static str,
    ek: Vec<u8>,
    device_sig2: Vec<u8>,
    vault_sig2: Vec<u8>,
    device_ik: [u8; 32],
    peer_ik: [u8; 32],
}

impl OfferParts {
    fn new(c: &Caller, callee_vault: [u8; 32]) -> Self {
        use vettid_vms::call::{offer_message2, place, LABEL_VOUCH};
        let p = Parties { caller: c.ik(), callee: callee_vault };
        let id = "01JB2Z6V9K3M4N5P6Q7R8S9T51";
        let suites = vettid_vms::call::SuiteList::new(&[1]).unwrap();
        let (offer, _pending) = place(&c.device, id, Media::Audio, suites.clone(), p).unwrap();
        let m = offer_message2(id, Media::Audio, &suites, &p, &offer.ek[..]);
        let mut vouched = c.device.verifying_key().to_bytes().to_vec();
        vouched.extend_from_slice(&m);
        let vault_sig2 = vettid_vms::suite::sign::sign(&c.vault, LABEL_VOUCH, &vouched).to_vec();
        OfferParts { id, ek: offer.ek.to_vec(), device_sig2: offer.ek_sig2.to_vec(), vault_sig2, device_ik: c.device.verifying_key().to_bytes(), peer_ik: c.ik() }
    }

    fn share(&self) -> OfferShare<'_> {
        OfferShare {
            call_id: self.id,
            media: "audio",
            suites: &[1],
            ek: &self.ek,
            device_ik: &self.device_ik,
            device_sig2: &self.device_sig2,
            vault_sig2: &self.vault_sig2,
            peer_ik: &self.peer_ik,
        }
    }
}

async fn check(a: &mut Access, s: &mut S, store: &mut MemStore, parts: &OfferParts) -> Result<Incoming, CallError> {
    check_offer(CallLevel::Form2, a, s, store, CONN, &parts.share()).await
}

/// DT7's unit part: an offer rings only from the connection the event
/// names, with its `peer_ik` the key on record, signed over this member's
/// own vault key; and it is answered only if the second reading still
/// gives that key.
#[tokio::test]
async fn an_offer_checked_and_confirmed() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store);
    let mut a = access_under(&mut vault, &mut s, &mut store, UNLOCK_A).await;
    let c = Caller::new();
    let parts = OfferParts::new(&c, vault.principal().ik.to_bytes());


    // The key on record: it rings.
    let (got, req) = tokio::join!(check(&mut a, &mut s, &mut store, &parts), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "active", &c.ik())));
    let incoming = got.unwrap();
    assert_eq!(format!("{incoming:?}"), "Incoming { .. }");
    assert_eq!(req.body.as_str(), format!(r#"{{"connection_id":"{CONN}"}}"#));
    assert_eq!((incoming.connection_id(), incoming.call_id(), incoming.media()), (CONN, parts.id, Media::Audio));

    // Confirmed with the same key: the offer to answer.
    let (offer, _) = tokio::join!(confirm(incoming, &mut a, &mut s, &mut store), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "active", &c.ik())));
    assert_eq!(offer.unwrap().call_id(), parts.id);

    // At any level but form 2, nothing is read and nothing rings.
    for level in [CallLevel::None, CallLevel::NeedsNewerVault] {
        let got = check_offer(level, &mut a, &mut s, &mut store, CONN, &parts.share()).await;
        assert_eq!(got.unwrap_err(), CallError::NoCalls);
    }
    assert_eq!(vault.waiting(), 0);

    // Another key on record: it doesn't ring.
    let (got, _) = tokio::join!(check(&mut a, &mut s, &mut store, &parts), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "active", &key(9))));
    assert_eq!(got.unwrap_err(), CallError::Refused);
    // A connection that can't call: it doesn't ring.
    let (got, _) = tokio::join!(check(&mut a, &mut s, &mut store, &parts), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "blocked", &c.ik())));
    assert_eq!(got.unwrap_err(), CallError::NotCallable);
    // Signed for another callee than this member's vault: it doesn't ring.
    let other = OfferParts::new(&c, key(0x64));
    let (got, _) = tokio::join!(
        async { check_offer(CallLevel::Form2, &mut a, &mut s, &mut store, CONN, &other.share()).await },
        answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "active", &c.ik()))
    );
    assert_eq!(got.unwrap_err(), CallError::Refused);

    // While it rings, the contact changes its key, or is blocked: not
    // answered.
    for (state, ik, want) in [("active", key(9), CallError::Refused), ("blocked", c.ik(), CallError::NotCallable)] {
        let (got, _) = tokio::join!(check(&mut a, &mut s, &mut store, &parts), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "active", &c.ik())));
        let incoming = got.unwrap();
        let (got, _) = tokio::join!(confirm(incoming, &mut a, &mut s, &mut store), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, state, &ik)));
        let e = got.unwrap_err();
        assert_eq!(e.error, want, "{state}");
        assert!(e.again.is_none(), "not answered again: {state}");
    }
    let (got, _) = tokio::join!(check(&mut a, &mut s, &mut store, &parts), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "active", &c.ik())));
    let (got, _) = tokio::join!(confirm(got.unwrap(), &mut a, &mut s, &mut store), answer(&mut vault, TYPE_CONNECTION_GET, error("not_found"), "{}"));
    let e = got.unwrap_err();
    assert_eq!((e.error, e.again.is_none()), (CallError::NotCallable, true), "removed while it rang");
}

/// The member's own vault rotated its key while a call was being placed:
/// its vault refused the share signed over the old key. Once the session
/// has followed the rotation, the parties changed (the caller's key), so
/// the call is placed again once, with the new key; not a third time.
#[tokio::test]
async fn a_call_refused_before_the_own_key_was_followed_is_placed_again() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store);
    let mut a = access_under(&mut vault, &mut s, &mut store, UNLOCK_A).await;
    let old = vault.principal().ik.to_bytes();
    let ik = key(7);
    let (out, _) = tokio::join!(place(CallLevel::Form2, &mut a, &mut s, &mut store, CONN), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "active", &ik)));
    let out = out.unwrap();
    assert_eq!(*out.parties(), Parties { caller: old, callee: ik });

    // The vault rotates, and the session follows its notice.
    let link = vault.rotate(21);
    let body = vettid_vms::strict_json::Builder::new().raw("rotation", &link.marshal()).raw("rotations", &format!("[{}]", link.marshal())).finish();
    deposit(&mut vault, event(crate::session::IDENTITY_ROTATE, &body)).await;
    s.poll(&mut store).await.unwrap();
    let new = vault.principal().ik.to_bytes();
    assert_ne!(new, old);
    assert_eq!(s.vault_ik(), new, "followed");

    let (again, _) = tokio::join!(after_refusal(out, &mut a, &mut s, &mut store), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "active", &ik)));
    let again = again.unwrap().expect("placed again: the caller's key changed");
    assert_eq!(*again.parties(), Parties { caller: new, callee: ik });
    assert!(after_refusal(again, &mut a, &mut s, &mut store).await.unwrap().is_none(), "not a third time");
    assert_eq!(vault.waiting(), 0, "and nothing read for it");
}

/// A reading that fails in the session (here: unanswered, so it times out)
/// gives the offer back, so the member can answer again while it rings.
#[tokio::test(start_paused = true)]
async fn a_confirmation_that_times_out_gives_the_offer_back() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store);
    let mut a = access_under(&mut vault, &mut s, &mut store, UNLOCK_A).await;
    let c = Caller::new();
    let parts = OfferParts::new(&c, vault.principal().ik.to_bytes());
    let (got, _) = tokio::join!(check(&mut a, &mut s, &mut store, &parts), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "active", &c.ik())));
    let incoming = got.unwrap();
    let e = confirm(incoming, &mut a, &mut s, &mut store).await.unwrap_err();
    assert!(matches!(e.error, CallError::Session(SessionError::TimedOut)), "{e:?}");
    let again = e.again.expect("the offer back");
    let _ = receive(&mut vault).await; // the unanswered reading
    let (offer, _) = tokio::join!(confirm(*again, &mut a, &mut s, &mut store), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "active", &c.ik())));
    assert_eq!(offer.unwrap().call_id(), parts.id);
}

/// A reading the vault refuses in a way that may pass (its `internal`,
/// `rate_limited` or `unavailable`, or a held vault) gives the offer back
/// too.
#[tokio::test]
async fn a_confirmation_gives_the_offer_back_only_when_it_may_pass() {
    let (relay, mut vault, faults, mut store) = paired().await;
    let mut s = session(&relay, &faults, &mut store);
    let mut a = access_under(&mut vault, &mut s, &mut store, UNLOCK_A).await;
    let c = Caller::new();
    let parts = OfferParts::new(&c, vault.principal().ik.to_bytes());
    // Every code this module names, and an unknown one: only those that
    // may pass give the offer back. The held vault last: the access learns
    // the hold.
    // (`not_found` reads as a connection gone.)
    let mut codes: Vec<(&str, CallError, bool)> = KNOWN_CODES
        .iter()
        .map(|c| (*c, if *c == "not_found" { CallError::NotCallable } else { CallError::Vault(c) }, matches!(*c, "internal" | "rate_limited" | "unavailable")))
        .collect();
    codes.push(("gone_fishing", CallError::Vault("other"), false));
    codes.push((OWNER_CHECK_REQUIRED, CallError::Held, true));
    for (code, want, back) in codes {
        let (got, _) = tokio::join!(check(&mut a, &mut s, &mut store, &parts), answer(&mut vault, TYPE_CONNECTION_GET, Status::Ok, connection(CONN, "active", &c.ik())));
        let (got, _) = tokio::join!(confirm(got.unwrap(), &mut a, &mut s, &mut store), answer(&mut vault, TYPE_CONNECTION_GET, error(code), "{}"));
        let e = got.unwrap_err();
        assert_eq!(e.error, want, "{code}");
        assert_eq!(e.again.is_some(), back, "the offer back: {code}");
    }
}

// ---------------------------------------------------------------------------
// What is printed.

#[test]
fn nothing_printed_names_an_id_a_key_or_the_vaults_words() {
    let odd = "conn 01JB2Z6V9K3M4N5P6Q7R8S9T60 \u{1b}[2J";
    let e = parse_level(&error_answer(TYPE_CALL_LIST, odd)).unwrap_err();
    assert_eq!(e, CallError::Vault("other"));
    assert_eq!(e.to_string(), "call: the vault answered other");
    assert_eq!(format!("{e:?}"), r#"Vault("other")"#);
    let known = parse_level(&error_answer(TYPE_CALL_LIST, "rate_limited")).unwrap_err();
    assert_eq!((known.to_string(), format!("{known:?}")), ("call: the vault answered rate_limited".to_string(), r#"Vault("rate_limited")"#.to_string()));

    let levels = CallLevels { under: Some((UNLOCK_A.into(), CallLevel::Form2)) };
    let shown = format!("{levels:?}");
    assert_eq!(shown, "CallLevels { level: Some(Form2) }");

    let ik = key(7);
    let out = Outgoing { connection_id: CONN.into(), parties: Parties { caller: key(1), callee: ik }, again: false };
    assert_eq!(format!("{out:?}"), "Outgoing { .. }");
    assert_eq!(format!("{:?}", out.parties()), "Parties { .. }");
}
