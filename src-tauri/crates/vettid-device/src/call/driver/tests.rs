//! The call driver against the in-memory relay and the test vault, from a
//! real pairing: the vault answers `call.start`, `connection.get` and
//! `call.list` as a test scripts it, and the peer's device and vault are
//! keys of the test's own (CALLS-PLAN §14.4 DC1, the engine's "driver's
//! contract").

use std::sync::atomic::AtomicI64;
use std::sync::Mutex;

use base64::Engine;
use vettid_relay::token::Token;
use vettid_vms::call::{offer_message2, Parties, SuiteList, LABEL_ICE, LABEL_VOUCH};
use vettid_vms::envelope::{format_ts, Envelope, Response};
use vettid_vms::strict_json::Builder;
use vettid_vms::suite::sign::sign;

use super::*;
use crate::call::engine::{TYPE_START, TYPE_UPDATE};
use crate::call::{TYPE_CALL_LIST, TYPE_CONNECTION_GET};
use crate::access::{VaultState, TYPE_ENDED, TYPE_STATUS};
use crate::call::engine::{Reason, UpdateFailure, TYPE_END, TYPE_ICE, TYPE_KEEPALIVE, TYPE_RINGING};
use crate::store::MemStore;
use crate::testutil::*;

type S = Session<Mem, Offset>;

const UNLOCK: &str = "0123456789abcdef0123456789abcdef";
const CONN: &str = "01JB2Z6V9K3M4N5P6Q7R8S9T60";
/// An incoming call's id.
const CALL_IN: &str = "01JB2Z6V9K3M4N5P6Q7R8S9T52";
/// The call that wins a glare: lower than any id placed here.
const WINNER: &str = "01JB2Z6V9K3M4N5P6Q7R8S9T51";
const SDP_PEER: &str = "v=0 peer";
const SDP_OWN: &str = "v=0 own";

/// The tests' SDP check: any SDP (DC3 brings the real one).
fn sdp_any(_: Media, _: &str) -> bool {
    true
}

fn peer_device() -> SigningKey {
    SigningKey::from_bytes(&[0x61; 32])
}

fn peer_vault() -> SigningKey {
    SigningKey::from_bytes(&[0x63; 32])
}

fn own_device() -> SigningKey {
    SigningKey::from_bytes(&[0x71; 32])
}

fn key(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes()
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// The driver's two clocks: both move only when a test says so.
#[derive(Clone)]
struct TestClock {
    wall: DateTime<Utc>,
    mono: tokio::time::Instant,
    secs: Arc<AtomicI64>,
}

impl TestClock {
    fn new() -> Self {
        TestClock { wall: Utc::now(), mono: tokio::time::Instant::now(), secs: Arc::default() }
    }

    fn now(&self) -> Now {
        let s = self.secs.load(Ordering::SeqCst);
        Now { wall: self.wall + TimeDelta::seconds(s), mono: self.mono + std::time::Duration::from_secs(s as u64) }
    }

    /// To `s` seconds after the start.
    fn at(&self, s: i64) {
        self.secs.store(s, Ordering::SeqCst);
    }
}

/// A paired device with a live access session, its driver in that
/// session with the vault's level read (form 2), and the test vault.
struct Rig {
    vault: Vault,
    faults: Arc<Mutex<Faults>>,
    s: S,
    store: MemStore,
    a: Access,
    d: CallDriver,
    clock: TestClock,
}

/// A driver call with the rig's access, session and store.
macro_rules! on {
    ($r:ident . $m:ident ( $($arg:expr),* )) => {
        $r.d.$m(&mut $r.a, &mut $r.s, &mut $r.store $(, $arg)*)
    };
}

async fn rig() -> Rig {
    let (relay, mut vault, faults) = setup();
    let mut store = MemStore::default();
    let pairing = handshake_done(&relay, &mut vault, &faults, &mut store, Ticking::new()).await;
    let body = vault.paired_body(&vault.device_relay_key());
    vault.send("device.paired", body).await;
    pairing.wait_for_approval(&mut store).await.unwrap();
    // The session's clock runs with real time: a call's own requests wait
    // one collect, and nothing here waits long.
    let mut s = Session::open(&mut store, mem(&relay, &faults), Offset::default()).unwrap().unwrap();
    let mut a = Access::new();
    let status = format!(
        r#"{{"vault_id":"vault-1","session":{{"session_id":"s-1","expires_at":"{}"}},"unlock_id":"{UNLOCK}"}}"#,
        format_ts(Utc::now() + TimeDelta::minutes(30))
    );
    let (st, _) = tokio::join!(a.read_status(&mut s, &mut store), answer(&mut vault, TYPE_STATUS, Status::Ok, status));
    st.unwrap();
    assert!(a.active_at(Utc::now()));
    let clock = TestClock::new();
    let c = clock.clone();
    let mut d = CallDriver::with_clock(sdp_any, Box::new(move || c.now()));
    d.set_session(&mut a, &mut s, &mut store, true).await;
    let ask = d.levels.ask(&a);
    let (got, _) = tokio::join!(
        s.request_expiring(&mut store, TYPE_CALL_LIST, LEVEL_LIST, REQUEST_TIMEOUT, crate::call::REQUEST_TTL),
        answer(&mut vault, TYPE_CALL_LIST, Status::Ok, r#"{"calls":[],"v":3}"#)
    );
    assert_eq!(d.levels.answered(ask, &mut a, &got.unwrap()), Ok(CallLevel::Form2));
    Rig { vault, faults, s, store, a, d, clock }
}

// ---------------------------------------------------------------------------
// The vault's side.

/// What the desktop sent, opened by the vault.
async fn receive(vault: &mut Vault) -> Inner {
    let m = vault.next().await;
    vault.handshake.as_mut().unwrap().1.open(&Envelope::parse(&m.payload).unwrap()).unwrap()
}

/// Everything the desktop sent that waits at the vault, in order.
async fn sent(vault: &mut Vault) -> Vec<Inner> {
    let mut out = Vec::new();
    while vault.waiting() > 0 {
        out.push(receive(vault).await);
    }
    out
}

fn kinds(msgs: &[Inner]) -> Vec<&str> {
    msgs.iter().map(|m| m.kind.as_str()).collect()
}

fn event(kind: &str, body: &str) -> Inner {
    Inner { id: new_ulid(Utc::now()).unwrap(), kind: kind.into(), ts: Utc::now(), seq: None, response: None, exp: None, features: None, body: Zeroizing::new(body.into()) }
}

fn response(to: &Inner, status: Status, body: &str) -> Inner {
    let mut r = event(&to.kind, body);
    r.response = Some(Response { re: to.id.clone(), status });
    r
}

fn error(code: &str) -> Status {
    Status::Error { code: code.into(), message: None }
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

fn field(body: &str, name: &str) -> String {
    strict_json::parse_object(body.as_bytes()).unwrap().string(name).unwrap()
}

/// This member's vault's record of the peer: active, with the key `ik`.
fn connection(ik: &[u8]) -> String {
    format!(r#"{{"id":"{CONN}","kind":"connection","state":"active","name":"Peer","ik":"{}"}}"#, b64(ik))
}

/// An ICE configuration for `call_id` and its signature by this member's
/// vault.
fn ice(vault: &Vault, call_id: &str) -> (String, String) {
    let exp = Utc::now().timestamp() + 6 * 3600;
    let config = format!(r#"{{"v":1,"call_id":"{call_id}","exp":{exp},"ice_servers":[{{"urls":["stun:stun.example.org:3478"]}}]}}"#);
    let sig = sign(&vault.ik, LABEL_ICE, config.as_bytes());
    (b64(config.as_bytes()), b64(&sig))
}

/// The vault's `call.start` answer for `call_id`: it rings at the peer for
/// 45 s.
fn start_answer(vault: &Vault, call_id: &str) -> String {
    let (config, sig) = ice(vault, call_id);
    Builder::new().string("call_id", call_id).string("exp", &format_ts(Utc::now() + TimeDelta::seconds(45))).string("ice_config", &config).string("ice_sig", &sig).finish()
}

/// The peer's call `call_id` to this member, as this member's vault
/// delivers it: vouched by the peer's vault, with this vault's ICE
/// configuration; it rings for 45 s.
fn offer(vault: &Vault, call_id: &str) -> Inner {
    offer_for(vault, call_id, 45)
}

/// [`offer`], ringing for `secs` seconds.
fn offer_for(vault: &Vault, call_id: &str, secs: i64) -> Inner {
    let parties = Parties { caller: peer_vault().verifying_key().to_bytes(), callee: vault.ik.verifying_key().to_bytes() };
    let suites = SuiteList::new(&[1]).unwrap();
    let (o, _pending) = vettid_vms::call::place(&peer_device(), call_id, Media::Audio, suites.clone(), parties).unwrap();
    let m2 = offer_message2(call_id, Media::Audio, &suites, &parties, &o.ek[..]);
    let mut vouched = peer_device().verifying_key().to_bytes().to_vec();
    vouched.extend_from_slice(&m2);
    let vault_sig2 = sign(&peer_vault(), LABEL_VOUCH, &vouched);
    let (config, isig) = ice(vault, call_id);
    let body = Builder::new()
        .string("call_id", call_id)
        .string("connection_id", CONN)
        .string("media", "audio")
        .string("sdp", SDP_PEER)
        .base64("ek", &o.ek[..])
        .string("exp", &format_ts(Utc::now() + TimeDelta::seconds(secs)))
        .string("ice_config", &config)
        .string("ice_sig", &isig)
        .base64("peer_ik", &peer_vault().verifying_key().to_bytes())
        .base64("device_ik", &peer_device().verifying_key().to_bytes())
        .raw("suites", "[1]")
        .base64("device_sig2", &o.ek_sig2)
        .base64("vault_sig2", &vault_sig2)
        .finish();
    event(TYPE_OFFER, &body)
}

/// An ephemeral event (§8.5: it needs an `exp`).
fn ephemeral(kind: &str, body: &str) -> Inner {
    let mut m = event(kind, body);
    m.exp = Some(Utc::now() + TimeDelta::seconds(30));
    m
}

fn end_of(call_id: &str, reason: &str) -> Inner {
    event(TYPE_END, &Builder::new().string("call_id", call_id).string("reason", reason).finish())
}

// ---------------------------------------------------------------------------
// The link's side: what a collect returns, to Access, then the driver.

/// Collect until nothing waits, as the link does: each message to
/// [`Access::observe`], then to the driver. The messages that are not the
/// calls' (the views').
async fn pump_in(d: &mut CallDriver, a: &mut Access, s: &mut S, store: &mut MemStore) -> Vec<Inner> {
    let mut views = Vec::new();
    loop {
        let msgs = s.poll(store).await.unwrap();
        if msgs.is_empty() {
            return views;
        }
        for m in msgs {
            let _ = a.observe(s, store, &m);
            if !d.on_message(a, s, store, &m).await {
                views.push(m);
            }
        }
    }
}

macro_rules! pump {
    ($r:ident) => {
        pump_in(&mut $r.d, &mut $r.a, &mut $r.s, &mut $r.store)
    };
}

fn ended(events: &[CallEvent]) -> Vec<(&str, &Cause)> {
    events
        .iter()
        .filter_map(|e| match e {
            CallEvent::Ended { call_id, cause } => Some((call_id.as_str(), cause)),
            _ => None,
        })
        .collect()
}

/// The peer's vault key, as this member's vault has it on record.
fn peer() -> [u8; 32] {
    peer_vault().verifying_key().to_bytes()
}

/// An offer comes and is checked: it rings.
async fn ringing(r: &mut Rig, call_id: &str) {
    let m = offer(&r.vault, call_id);
    deposit(&mut r.vault, m).await;
    pump!(r).await;
    assert!(r.d.take_events().is_empty(), "nothing rings before the check's answer");
    let req = answer(&mut r.vault, TYPE_CONNECTION_GET, Status::Ok, connection(&peer())).await;
    assert_eq!(req.body.as_str(), format!(r#"{{"connection_id":"{CONN}"}}"#));
    pump!(r).await;
    let ev = r.d.take_events();
    assert!(matches!(&ev[..], [CallEvent::Ring { call_id: c, media: Media::Audio, .. }] if c == call_id), "{ev:?}");
    assert_eq!(r.vault.waiting(), 0, "nothing is sent for an offer");
}

/// It rings, and the member answers: the connection read again; at its
/// answer, the call is answered.
async fn answered(r: &mut Rig) {
    ringing(r, CALL_IN).await;
    on!(r.answer(&own_device(), CALL_IN, SDP_OWN)).await.unwrap();
    answer(&mut r.vault, TYPE_CONNECTION_GET, Status::Ok, connection(&peer())).await;
    pump!(r).await;
}

/// The member places a call: the connection read; at its answer,
/// `call.start`. Returns its id and the `call.start` as the vault got it.
async fn placed(r: &mut Rig, wish: &CallWish) -> (String, Inner) {
    on!(r.place(&own_device(), CONN, Media::Audio, SDP_OWN, wish)).await.unwrap();
    assert_eq!(r.vault.waiting(), 1, "the read only");
    answer(&mut r.vault, TYPE_CONNECTION_GET, Status::Ok, connection(&peer())).await;
    pump!(r).await;
    let ev = r.d.take_events();
    let [CallEvent::Placing { call_id }] = &ev[..] else { panic!("{ev:?}") };
    let start = receive(&mut r.vault).await;
    assert_eq!(start.kind, TYPE_START);
    assert_eq!(&field(&start.body, "call_id"), call_id);
    (call_id.clone(), start)
}

/// A store that refuses every save while `fail` is set.
struct Failing<'a> {
    inner: &'a mut MemStore,
    fail: bool,
}

impl Persist for Failing<'_> {
    fn save(&mut self, data: &[u8]) -> Result<(), crate::store::StoreError> {
        if self.fail {
            return Err(crate::store::StoreError::Io);
        }
        self.inner.save(data)
    }

    fn load(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, crate::store::StoreError> {
        self.inner.load()
    }

    fn clear(&mut self) -> Result<(), crate::store::StoreError> {
        self.inner.clear()
    }
}

// ---------------------------------------------------------------------------
// Ringing.

/// An offer is checked (one `connection.get`, sent and not waited for),
/// rings at its answer, nothing is sent for it, and it stops at its end.
#[tokio::test]
async fn an_offer_rings_and_stops_at_its_end() {
    let mut r = rig().await;
    ringing(&mut r, CALL_IN).await;
    assert!(r.d.holds_call() && !r.d.needs_collect(), "a ring is held, but needs no collect without a session");
    r.clock.at(46);
    on!(r.tick(r.clock.now())).await;
    let ev = r.d.take_events();
    assert!(matches!(&ev[..], [CallEvent::StopRinging { .. }, CallEvent::Ended { cause: Cause::RingEnded, .. }]), "{ev:?}");
    assert_eq!(r.vault.waiting(), 0, "nothing sent at the ring's end");
    assert!(!r.d.holds_call());
}

/// The driver waits for no answer: an offer's on_message returns with
/// the read sent, though the vault never answers.
#[tokio::test]
async fn an_offers_read_is_sent_and_not_waited_for() {
    let mut r = rig().await;
    let m = offer(&r.vault, CALL_IN);
    deposit(&mut r.vault, m).await;
    let msgs = r.s.poll(&mut r.store).await.unwrap();
    assert_eq!(msgs.len(), 1);
    tokio::time::timeout(std::time::Duration::from_secs(2), on!(r.on_message(&msgs[0]))).await.expect("no wait");
    assert_eq!(kinds(&sent(&mut r.vault).await), [TYPE_CONNECTION_GET]);
    assert!(r.d.needs_tick(), "a read for a call waits: a tick every second");
}

/// A `call.end` that arrives while the offer's check waits for the vault
/// ends it: it doesn't ring, and nothing is sent.
#[tokio::test]
async fn a_call_end_during_the_check_is_taken_before_the_ring() {
    let mut r = rig().await;
    let m = offer(&r.vault, CALL_IN);
    deposit(&mut r.vault, m).await;
    pump!(r).await;
    let req = receive(&mut r.vault).await;
    assert_eq!(req.kind, TYPE_CONNECTION_GET);
    // The caller hangs up meanwhile; its end comes first, and the check is
    // given up.
    deposit(&mut r.vault, end_of(CALL_IN, "hangup")).await;
    pump!(r).await;
    assert!(r.d.reads.is_empty(), "the check is given up at the end");
    deposit(&mut r.vault, response(&req, Status::Ok, &connection(&peer()))).await;
    let views = pump!(r).await;
    assert!(views.is_empty(), "the late answer is the calls', not the views'");
    let ev = r.d.take_events();
    assert!(ev.is_empty(), "no ring: {ev:?}");
    assert!(r.d.engine().ringing().next().is_none());
    assert_eq!(r.vault.waiting(), 0);
}

/// The access session ends while the offer's check waits: it doesn't ring.
#[tokio::test]
async fn a_session_that_ends_during_the_check_rings_nothing() {
    let mut r = rig().await;
    let m = offer(&r.vault, CALL_IN);
    deposit(&mut r.vault, m).await;
    pump!(r).await;
    let req = receive(&mut r.vault).await;
    deposit(&mut r.vault, event(TYPE_ENDED, r#"{"reason":"ended"}"#)).await;
    deposit(&mut r.vault, response(&req, Status::Ok, &connection(&peer()))).await;
    let views = pump!(r).await;
    assert!(!r.a.active_at(Utc::now()));
    let ev = r.d.take_events();
    assert!(ev.is_empty(), "no ring: {ev:?}");
    // The session's end goes to the views' side too (it is not the calls').
    assert_eq!(kinds(&views), [TYPE_ENDED]);
}

/// The link's session ends while an offer's check waits: the read is
/// given up, and its late answer rings nothing.
#[tokio::test]
async fn a_read_is_given_up_when_the_session_ends() {
    let mut r = rig().await;
    let m = offer(&r.vault, CALL_IN);
    deposit(&mut r.vault, m).await;
    pump!(r).await;
    let req = receive(&mut r.vault).await;
    on!(r.set_session(false)).await;
    assert!(!r.d.needs_tick(), "nothing waits");
    on!(r.set_session(true)).await;
    deposit(&mut r.vault, response(&req, Status::Ok, &connection(&peer()))).await;
    let views = pump!(r).await;
    assert!(r.d.take_events().is_empty(), "no ring");
    assert!(views.is_empty(), "an answer to a read given up is dropped, never the views'");
}

/// Without a session nothing is read for an offer, and nothing rings.
#[tokio::test]
async fn no_session_no_ring_and_nothing_read() {
    let mut r = rig().await;
    on!(r.set_session(false)).await;
    let m = offer(&r.vault, CALL_IN);
    deposit(&mut r.vault, m).await;
    pump!(r).await;
    assert!(r.d.take_events().is_empty());
    assert_eq!(r.vault.waiting(), 0, "no connection.get");
}

/// An offer whose SDP the check refuses (every one until DC3, a member's
/// build) is read nothing for, and rings nothing.
#[tokio::test]
async fn an_offer_the_sdp_check_refuses_is_read_nothing_for() {
    let mut r = rig().await;
    let c = r.clock.clone();
    r.d = CallDriver::with_clock(engine::no_sdp_yet, Box::new(move || c.now()));
    on!(r.set_session(true)).await;
    let m = offer(&r.vault, CALL_IN);
    deposit(&mut r.vault, m).await;
    pump!(r).await;
    assert!(r.d.take_events().is_empty());
    assert_eq!(r.vault.waiting(), 0, "no level read, no connection.get");
}

/// Before any read: an offer past its ring time, one for a call ended here
/// already, and the same offer twice are read nothing for (one read);
/// offers being checked count among the calls that ring.
#[tokio::test]
async fn an_offer_is_checked_before_anything_is_read() {
    let mut r = rig().await;
    // Past its ring time by this device's clock.
    r.clock.at(46);
    let m = offer(&r.vault, CALL_IN);
    deposit(&mut r.vault, m).await;
    pump!(r).await;
    assert_eq!(r.vault.waiting(), 0, "past its time: nothing read");
    r.clock.at(0);
    // Twice (two events): one read.
    for _ in 0..2 {
        let m = offer(&r.vault, CALL_IN);
        deposit(&mut r.vault, m).await;
    }
    pump!(r).await;
    assert_eq!(kinds(&sent(&mut r.vault).await), [TYPE_CONNECTION_GET], "one read for the call");
    // With MAX_RINGING offers being checked, another is read nothing for.
    let ids = ["01JB2Z6V9K3M4N5P6Q7R8S9T53", "01JB2Z6V9K3M4N5P6Q7R8S9T54", "01JB2Z6V9K3M4N5P6Q7R8S9T55", "01JB2Z6V9K3M4N5P6Q7R8S9T56"];
    for id in ids {
        let m = offer(&r.vault, id);
        deposit(&mut r.vault, m).await;
    }
    pump!(r).await;
    assert_eq!(sent(&mut r.vault).await.len(), MAX_RINGING - 1, "the fifth isn't read for");
    // A declined call's offer, again: nothing read.
    let mut r = rig().await;
    ringing(&mut r, CALL_IN).await;
    on!(r.decline(CALL_IN)).await;
    sent(&mut r.vault).await;
    let m = offer(&r.vault, CALL_IN);
    deposit(&mut r.vault, m).await;
    pump!(r).await;
    assert_eq!(r.vault.waiting(), 0, "ended here: nothing read");
}

/// A check with no answer is given up after REQUEST_TIMEOUT, or at the
/// offer's ring end if sooner; its late answer rings nothing.
#[tokio::test]
async fn an_unanswered_check_is_given_up() {
    let mut r = rig().await;
    let m = offer(&r.vault, CALL_IN);
    deposit(&mut r.vault, m).await;
    pump!(r).await;
    let req = receive(&mut r.vault).await;
    r.clock.at(29);
    on!(r.tick(r.clock.now())).await;
    assert!(r.d.needs_tick(), "still waits at 29 s");
    r.clock.at(30);
    on!(r.tick(r.clock.now())).await;
    assert!(!r.d.needs_tick(), "given up at 30 s");
    deposit(&mut r.vault, response(&req, Status::Ok, &connection(&peer()))).await;
    pump!(r).await;
    assert!(r.d.take_events().is_empty(), "too late: no ring");
}

/// An offer's check is given up at the offer's ring end, before its own
/// time is over.
#[tokio::test]
async fn a_check_is_given_up_at_the_offers_ring_end() {
    let mut r = rig().await;
    let m = offer_for(&r.vault, CALL_IN, 10);
    deposit(&mut r.vault, m).await;
    pump!(r).await;
    let req = receive(&mut r.vault).await;
    r.clock.at(9);
    on!(r.tick(r.clock.now())).await;
    assert_eq!(r.d.reads.len(), 1, "it may still ring");
    r.clock.at(11);
    on!(r.tick(r.clock.now())).await;
    assert!(r.d.reads.is_empty(), "its ring is over");
    deposit(&mut r.vault, response(&req, Status::Ok, &connection(&peer()))).await;
    pump!(r).await;
    assert!(r.d.take_events().is_empty());
}

/// An offer handled later than it came (kept by an operation's wait)
/// rings from its arrival, not from when it is handled.
#[tokio::test]
async fn a_kept_offer_rings_from_its_arrival() {
    let mut r = rig().await;
    let arrived = r.clock.now();
    let m = offer(&r.vault, CALL_IN);
    deposit(&mut r.vault, m).await;
    let msgs = r.s.poll(&mut r.store).await.unwrap();
    r.clock.at(20);
    for m in &msgs {
        let _ = r.a.observe(&mut r.s, &mut r.store, m);
        assert!(r.d.on_message_at(&mut r.a, &mut r.s, &mut r.store, m, arrived).await);
    }
    answer(&mut r.vault, TYPE_CONNECTION_GET, Status::Ok, connection(&peer())).await;
    pump!(r).await;
    let ev = r.d.take_events();
    let [CallEvent::Ring { until, .. }] = &ev[..] else { panic!("{ev:?}") };
    assert!(*until <= arrived.wall + TimeDelta::seconds(46), "from its arrival: {until} vs {}", arrived.wall);
}

/// A ring stops when the session ends, with nothing sent.
#[tokio::test]
async fn a_ring_stops_when_the_session_ends() {
    let mut r = rig().await;
    ringing(&mut r, CALL_IN).await;
    on!(r.set_session(false)).await;
    let ev = r.d.take_events();
    assert!(matches!(&ev[..], [CallEvent::StopRinging { .. }, CallEvent::Ended { cause: Cause::SessionEnded, .. }]), "{ev:?}");
    assert_eq!(r.vault.waiting(), 0, "nothing sent");
}

/// At most MAX_READS reads wait; past that one is refused, and none
/// waiting is pushed out.
#[tokio::test]
async fn reads_past_the_cap_are_refused() {
    let mut r = rig().await;
    // Four offers being checked, a call placed: five reads.
    let ids = ["01JB2Z6V9K3M4N5P6Q7R8S9T53", "01JB2Z6V9K3M4N5P6Q7R8S9T54", "01JB2Z6V9K3M4N5P6Q7R8S9T55", "01JB2Z6V9K3M4N5P6Q7R8S9T56"];
    for id in ids {
        let m = offer(&r.vault, id);
        deposit(&mut r.vault, m).await;
    }
    pump!(r).await;
    on!(r.place(&own_device(), CONN, Media::Audio, SDP_OWN, &CallWish::new())).await.unwrap();
    assert_eq!(r.d.reads.len(), 5);
    // Up to the cap with sweeps' and confirmations' kind of reads is not
    // reachable from outside; fill it directly and ask once more.
    while r.d.reads.len() < MAX_READS {
        let n = r.d.reads.len();
        r.d.reads.push(Read { id: format!("x{n}"), until: later(r.clock.now(), TimeDelta::seconds(30)), slot: Slot::Sweep, call: Some(format!("{n}")), what: For::Sweep { own: "dev-1".into() } });
    }
    sent(&mut r.vault).await;
    on!(r.sweep()).await;
    assert_eq!(r.vault.waiting(), 0, "refused: nothing sent");
    assert_eq!(r.d.reads.len(), MAX_READS, "nothing pushed out");
    assert!(matches!(r.d.sweep, Sweep::Due { not_before: Some(_) }), "given up: tried again later");
}

// ---------------------------------------------------------------------------
// Answering.

/// Answered: the connection read again (answer returns with the read
/// sent), then, at its answer, `call.answer` sent from memory, the call
/// set up with the caller's candidates kept while it rang, and the first
/// keep-alive at once.
#[tokio::test]
async fn an_answer_sends_call_answer_and_connects() {
    let mut r = rig().await;
    ringing(&mut r, CALL_IN).await;
    deposit(&mut r.vault, ephemeral(TYPE_ICE, &Builder::new().string("call_id", CALL_IN).string("candidate", "c1").finish())).await;
    pump!(r).await;
    assert!(r.d.take_events().is_empty(), "candidates are kept while it rings");
    on!(r.answer(&own_device(), CALL_IN, SDP_OWN)).await.unwrap();
    assert!(r.d.take_events().is_empty(), "nothing connected before the read's answer");
    assert_eq!(on!(r.answer(&own_device(), CALL_IN, "v=0 other")).await, Err(NotAnswered::NotWaiting), "a second answer doesn't replace the one being checked");
    answer(&mut r.vault, TYPE_CONNECTION_GET, Status::Ok, connection(&peer())).await;
    assert_eq!(r.vault.waiting(), 0, "nothing more was sent");
    pump!(r).await;
    let ev = r.d.take_events();
    assert!(
        matches!(&ev[..], [CallEvent::StopRinging { .. }, CallEvent::Connected { established: Established::Callee { .. }, .. }, CallEvent::Candidates { .. }]),
        "{ev:?}"
    );
    let out = sent(&mut r.vault).await;
    assert_eq!(kinds(&out), [TYPE_ANSWER, TYPE_KEEPALIVE]);
    assert_eq!(field(&out[0].body, "sdp"), SDP_OWN);
    assert_eq!(r.s.outbox_len(), 0, "nothing stored");
    assert!(r.d.needs_collect(), "a call in progress outlives the session");
    // Nothing printed names the SDP or the key.
    let shown = format!("{ev:?}");
    assert!(!shown.contains("v=0") && !shown.contains("c1"), "{shown}");
}

/// The read before answering finds the contact's key changed: not
/// answered, and the call ends `not_encrypted`.
#[tokio::test]
async fn an_answer_whose_read_refuses_ends_not_encrypted() {
    let mut r = rig().await;
    ringing(&mut r, CALL_IN).await;
    on!(r.answer(&own_device(), CALL_IN, SDP_OWN)).await.unwrap();
    answer(&mut r.vault, TYPE_CONNECTION_GET, Status::Ok, connection(&key(9))).await;
    pump!(r).await;
    let ev = r.d.take_events();
    assert!(matches!(&ev[..], [CallEvent::StopRinging { .. }, CallEvent::Ended { cause: Cause::NotEncrypted, .. }]), "{ev:?}");
    let out = sent(&mut r.vault).await;
    assert_eq!(kinds(&out), [TYPE_END]);
    assert_eq!(field(&out[0].body, "reason"), "not_encrypted");
}

/// The read before answering surely never went: given up at once, and the
/// call rings on (the reading may pass), so the member can answer again.
#[tokio::test]
async fn an_answer_whose_read_never_went_rings_on() {
    let mut r = rig().await;
    ringing(&mut r, CALL_IN).await;
    let n = r.faults.lock().unwrap().deposits_seen;
    r.faults.lock().unwrap().deposit = Some(n);
    on!(r.answer(&own_device(), CALL_IN, SDP_OWN)).await.unwrap();
    let ev = r.d.take_events();
    assert!(matches!(&ev[..], [CallEvent::NotConfirmed { call_id, why: CallError::Session(_) }] if call_id == CALL_IN), "it rings on, and says so: {ev:?}");
    assert!(r.d.reads.is_empty(), "given up at once");
    // It rings on: answered again, it goes.
    on!(r.answer(&own_device(), CALL_IN, SDP_OWN)).await.unwrap();
    answer(&mut r.vault, TYPE_CONNECTION_GET, Status::Ok, connection(&peer())).await;
    pump!(r).await;
    assert_eq!(kinds(&sent(&mut r.vault).await), [TYPE_ANSWER, TYPE_KEEPALIVE]);
}

/// The caller hangs up while the read before answering waits: nothing is
/// answered, and nothing is sent.
#[tokio::test]
async fn a_call_end_during_the_confirmation_answers_nothing() {
    let mut r = rig().await;
    ringing(&mut r, CALL_IN).await;
    on!(r.answer(&own_device(), CALL_IN, SDP_OWN)).await.unwrap();
    let req = receive(&mut r.vault).await;
    deposit(&mut r.vault, end_of(CALL_IN, "hangup")).await;
    deposit(&mut r.vault, response(&req, Status::Ok, &connection(&peer()))).await;
    pump!(r).await;
    let ev = r.d.take_events();
    assert!(ev.iter().all(|e| !matches!(e, CallEvent::Connected { .. })), "{ev:?}");
    assert_eq!(ended(&ev).len(), 1, "{ev:?}");
    assert_eq!(r.vault.waiting(), 0, "no call.answer");
}

/// A `call.answer` that surely never went: nothing later in its list (no
/// Connected, no keep-alive, no candidates), and the call ends `failed`.
#[tokio::test]
async fn an_answer_that_surely_never_went_ends_the_call_failed() {
    let mut r = rig().await;
    ringing(&mut r, CALL_IN).await;
    // The read's deposit, then the answer's: refused for good.
    let n = r.faults.lock().unwrap().deposits_seen;
    r.faults.lock().unwrap().deposit = Some(n + 1);
    on!(r.answer(&own_device(), CALL_IN, SDP_OWN)).await.unwrap();
    answer(&mut r.vault, TYPE_CONNECTION_GET, Status::Ok, connection(&peer())).await;
    pump!(r).await;
    let ev = r.d.take_events();
    assert!(matches!(&ev[..], [CallEvent::StopRinging { .. }, CallEvent::Ended { cause: Cause::Local(Reason::Failed), .. }]), "{ev:?}");
    let out = sent(&mut r.vault).await;
    assert_eq!(kinds(&out), [TYPE_END], "no answer, no keep-alive");
    assert_eq!(field(&out[0].body, "reason"), "failed");
    assert!(!r.d.needs_collect());
}

/// A `call.answer` that may have arrived counts as sent: the call is set
/// up, and the answer is not sent again.
#[tokio::test]
async fn an_answer_that_may_have_arrived_counts_as_sent() {
    let mut r = rig().await;
    ringing(&mut r, CALL_IN).await;
    let n = r.faults.lock().unwrap().deposits_seen;
    r.faults.lock().unwrap().lost_at = Some(n + 1);
    on!(r.answer(&own_device(), CALL_IN, SDP_OWN)).await.unwrap();
    answer(&mut r.vault, TYPE_CONNECTION_GET, Status::Ok, connection(&peer())).await;
    pump!(r).await;
    let ev = r.d.take_events();
    assert!(matches!(&ev[..], [CallEvent::StopRinging { .. }, CallEvent::Connected { .. }]), "{ev:?}");
    assert_eq!(kinds(&sent(&mut r.vault).await), [TYPE_ANSWER, TYPE_KEEPALIVE], "once");
}

/// A keep-alive whose send fails is not sent again: the next goes 30 s
/// after it.
#[tokio::test]
async fn a_failed_keepalive_is_not_retried() {
    let mut r = rig().await;
    answered(&mut r).await;
    assert_eq!(kinds(&sent(&mut r.vault).await), [TYPE_ANSWER, TYPE_KEEPALIVE]);
    let n = r.faults.lock().unwrap().deposits_seen;
    r.faults.lock().unwrap().deposit = Some(n);
    r.clock.at(30);
    on!(r.tick(r.clock.now())).await;
    assert_eq!(r.faults.lock().unwrap().deposits_seen, n + 1, "tried once");
    r.clock.at(31);
    on!(r.tick(r.clock.now())).await;
    r.clock.at(59);
    on!(r.tick(r.clock.now())).await;
    assert_eq!(r.vault.waiting(), 0, "not sent again");
    r.clock.at(60);
    on!(r.tick(r.clock.now())).await;
    assert_eq!(kinds(&sent(&mut r.vault).await), [TYPE_KEEPALIVE]);
    assert!(ended(&r.d.take_events()).is_empty(), "the call goes on");
}

// ---------------------------------------------------------------------------
// Updates.

/// `call.update` goes as a request from memory, reported with its `seq`
/// and role; one that surely never went is given up at once, and the next
/// offer may go.
#[tokio::test]
async fn an_update_is_reported_with_its_seq_and_role() {
    let mut r = rig().await;
    answered(&mut r).await;
    sent(&mut r.vault).await;
    r.d.take_events();

    let n = r.faults.lock().unwrap().deposits_seen;
    r.faults.lock().unwrap().deposit = Some(n);
    on!(r.update(&own_device(), CALL_IN, Media::Audio, "v=0 restart")).await.unwrap();
    let ev = r.d.take_events();
    assert!(matches!(&ev[..], [CallEvent::UpdateEvent { event: UpdateEvent::Failed { seq: 1, failure: UpdateFailure::NotSent }, .. }]), "{ev:?}");
    assert_eq!(r.vault.waiting(), 0);

    on!(r.update(&own_device(), CALL_IN, Media::Audio, "v=0 restart")).await.unwrap();
    let req = receive(&mut r.vault).await;
    assert_eq!((req.kind.as_str(), field(&req.body, "role").as_str()), (TYPE_UPDATE, "offer"));
    assert_eq!(strict_json::parse_object(req.body.as_bytes()).unwrap().uint("seq", 1, 100).unwrap(), 1, "the seq not sent is used again");
    assert!(req.exp.is_some_and(|e| e > req.ts && e <= req.ts + UPDATE_NO_RESPONSE + STATUS_EXP_MARGIN));
    assert_eq!(r.s.outbox_len(), 0, "from memory only");
    // The vault's `{exp, now}`: the driver reported it sent under this id.
    let now = Utc::now();
    let body = Builder::new().string("exp", &format_ts(now + TimeDelta::seconds(30))).string("now", &format_ts(now)).finish();
    deposit(&mut r.vault, response(&req, Status::Ok, &body)).await;
    pump!(r).await;
    let ev = r.d.take_events();
    assert!(matches!(&ev[..], [CallEvent::UpdateEvent { event: UpdateEvent::OfferAccepted { seq: 1 }, .. }]), "{ev:?}");
}

/// The peer's `call.update` offer `seq` for `call_id`, as this member's
/// vault delivers it, open for `window` seconds.
fn peer_update_offer(vault: &Vault, call_id: &str, seq: u64, window: i64) -> Inner {
    let parties = Parties { caller: peer_vault().verifying_key().to_bytes(), callee: vault.ik.verifying_key().to_bytes() };
    let device_sig = vettid_vms::call::sign_update(&peer_device(), UpdateRole::Offer, call_id, seq, Media::Audio, &parties).unwrap();
    let dik = peer_device().verifying_key().to_bytes();
    let mut vouched = dik.to_vec();
    vouched.extend_from_slice(&vettid_vms::call::update_message(UpdateRole::Offer, call_id, seq, Media::Audio, &parties).unwrap());
    let vault_sig = sign(&peer_vault(), LABEL_VOUCH, &vouched);
    let now = Utc::now();
    let body = Builder::new()
        .string("call_id", call_id)
        .uint("seq", seq)
        .string("role", "offer")
        .string("media", "audio")
        .string("sdp", "v=0 peer-update")
        .string("exp", &format_ts(now + TimeDelta::seconds(window)))
        .string("now", &format_ts(now))
        .base64("device_ik", &dik)
        .base64("device_sig", &device_sig)
        .base64("vault_sig", &vault_sig)
        .base64("peer_ik", &peer_vault().verifying_key().to_bytes())
        .finish();
    event(TYPE_UPDATE, &body)
}

/// The call answered, a peer update offer answered, no `{}` by its `exp`:
/// rolled back, and its resend fails. Returns the first answer.
async fn a_resend_that_failed(r: &mut Rig) -> Inner {
    answered(r).await;
    sent(&mut r.vault).await;
    r.d.take_events();
    let m = peer_update_offer(&r.vault, CALL_IN, 1, 20);
    deposit(&mut r.vault, m).await;
    pump!(r).await;
    let ev = r.d.take_events();
    assert!(matches!(&ev[..], [CallEvent::UpdateEvent { event: UpdateEvent::PeerOffer { seq: 1, .. }, .. }]), "{ev:?}");
    on!(r.update_answer(&own_device(), CALL_IN, 1, Media::Audio, "v=0 own-answer")).await.unwrap();
    let first = receive(&mut r.vault).await;
    assert_eq!((first.kind.as_str(), field(&first.body, "role").as_str()), (TYPE_UPDATE, "answer"));
    let n = r.faults.lock().unwrap().deposits_seen;
    r.faults.lock().unwrap().deposit = Some(n);
    r.clock.at(20);
    on!(r.tick(r.clock.now())).await;
    let ev = r.d.take_events();
    assert!(matches!(&ev[..], [CallEvent::UpdateEvent { event: UpdateEvent::AnswerRolledBack { seq: 1 }, .. }]), "{ev:?}");
    assert_eq!(r.faults.lock().unwrap().deposits_seen, n + 1, "tried once");
    assert_eq!(r.vault.waiting(), 0);
    first
}

/// A resend that can't go out goes at the next tick, under its id and with
/// its first `exp`, once.
#[tokio::test]
async fn a_resend_that_cant_go_out_goes_at_the_next_tick() {
    let mut r = rig().await;
    let first = a_resend_that_failed(&mut r).await;
    r.clock.at(21);
    on!(r.tick(r.clock.now())).await;
    let again = sent(&mut r.vault).await;
    assert_eq!(kinds(&again), [TYPE_UPDATE]);
    assert_eq!((&again[0].id, &again[0].exp), (&first.id, &first.exp));
    r.clock.at(22);
    on!(r.tick(r.clock.now())).await;
    assert_eq!(r.vault.waiting(), 0, "once");
}

/// A resend isn't sent past its first `exp`, nor once its call ended.
#[tokio::test]
async fn a_resend_goes_only_while_its_exp_and_its_call_last() {
    let mut r = rig().await;
    let first = a_resend_that_failed(&mut r).await;
    let exp = first.exp.unwrap();
    r.clock.at((exp - r.clock.now().wall).num_seconds() + 21);
    assert!(r.clock.now().wall >= exp);
    r.d.resends.iter().for_each(|(_, _, _, e)| assert!((*e - exp).num_milliseconds().abs() < 1, "the first exp"));
    // The call's keep-alive timers fire too: only the update matters.
    on!(r.tick(r.clock.now())).await;
    assert!(!kinds(&sent(&mut r.vault).await).contains(&TYPE_UPDATE), "past its exp");

    let mut r = rig().await;
    a_resend_that_failed(&mut r).await;
    on!(r.hang_up(CALL_IN)).await;
    sent(&mut r.vault).await;
    assert!(r.d.resends.is_empty() && r.d.exps.is_empty(), "let go with the call");
    r.clock.at(21);
    on!(r.tick(r.clock.now())).await;
    assert_eq!(r.vault.waiting(), 0);
}

// ---------------------------------------------------------------------------
// Placing.

/// `call.start` goes as a request from memory, with its `exp`; the start
/// answer places it, and the peer's ringing is passed on.
#[tokio::test]
async fn a_call_placed_rings_at_the_peer() {
    let mut r = rig().await;
    let (call_id, start) = placed(&mut r, &CallWish::new()).await;
    assert!(start.exp.is_some_and(|e| e > start.ts && e <= start.ts + START_GIVE_UP + STATUS_EXP_MARGIN), "the give-up plus the margin");
    assert_eq!(field(&start.body, "sdp"), SDP_OWN);
    assert_eq!(r.s.outbox_len(), 0, "from memory only");
    assert!(r.d.needs_collect() && r.d.holds_call());
    let body = start_answer(&r.vault, &call_id);
    deposit(&mut r.vault, response(&start, Status::Ok, &body)).await;
    pump!(r).await;
    deposit(&mut r.vault, ephemeral(TYPE_RINGING, &Builder::new().string("call_id", &call_id).finish())).await;
    pump!(r).await;
    let ev = r.d.take_events();
    assert!(matches!(&ev[..], [CallEvent::Placed { withheld: false, .. }, CallEvent::PeerRinging { .. }]), "{ev:?}");
    assert!(r.d.placing.is_none(), "the parties and the SDP are let go at the start answer");
}

/// The level unknown: the place reads it first, then the connection, each
/// sent and answered in the round.
#[tokio::test]
async fn a_call_placed_reads_the_level_first() {
    let mut r = rig().await;
    r.d.levels.forget();
    on!(r.place(&own_device(), CONN, Media::Audio, SDP_OWN, &CallWish::new())).await.unwrap();
    let req = answer(&mut r.vault, TYPE_CALL_LIST, Status::Ok, r#"{"calls":[],"v":3}"#).await;
    assert_eq!(req.body.as_str(), LEVEL_LIST);
    pump!(r).await;
    answer(&mut r.vault, TYPE_CONNECTION_GET, Status::Ok, connection(&peer())).await;
    pump!(r).await;
    assert!(matches!(&r.d.take_events()[..], [CallEvent::Placing { .. }]));
    assert_eq!(kinds(&sent(&mut r.vault).await), [TYPE_START]);
}

/// The member withdraws the call while its read waits: nothing is placed.
#[tokio::test]
async fn a_call_withdrawn_during_its_read_isnt_placed() {
    let mut r = rig().await;
    let wish = CallWish::new();
    on!(r.place(&own_device(), CONN, Media::Audio, SDP_OWN, &wish)).await.unwrap();
    let req = receive(&mut r.vault).await;
    wish.withdraw();
    on!(r.tick(r.clock.now())).await;
    assert!(r.d.reads.is_empty() && !r.d.needs_tick(), "dropped at the tick");
    let late = response(&req, Status::Ok, &connection(&peer()));
    assert!(r.d.claims(&late), "its late answer is still the calls'");
    deposit(&mut r.vault, late).await;
    let views = pump!(r).await;
    assert!(views.is_empty());
    assert!(r.d.take_events().is_empty());
    assert_eq!(r.vault.waiting(), 0, "no call.start");
    assert!(r.d.placing.is_none() && !r.d.needs_collect());
}

/// A held vault answers the read for a call placed: Access learns the
/// hold (from the answer, at observe and at the check), and the call
/// isn't placed.
#[tokio::test]
async fn a_held_read_is_learned_and_places_nothing() {
    let mut r = rig().await;
    on!(r.place(&own_device(), CONN, Media::Audio, SDP_OWN, &CallWish::new())).await.unwrap();
    let req = receive(&mut r.vault).await;
    let held = response(&req, error("owner_check_required"), "{}");
    deposit(&mut r.vault, held.clone()).await;
    pump!(r).await;
    assert!(matches!(r.a.vault(), VaultState::Held { .. }));
    let ev = r.d.take_events();
    assert!(matches!(&ev[..], [CallEvent::NotPlaced { why: CallError::Held }]), "{ev:?}");
    assert_eq!(r.vault.waiting(), 0, "no call.start");
    // The check learns it by itself too (a driver fed without observe).
    let mut a = Access::new();
    assert!(Outgoing::placed(&Outgoing::ask(CallLevel::Form2, CONN).unwrap(), &mut a, &r.s, &held).is_err());
    assert!(matches!(a.vault(), VaultState::Held { .. }));
}

/// Unanswered: sent again under its id at 10 s and 20 s, then given up at
/// 30 s with `call.end{hangup}`.
#[tokio::test]
async fn an_unanswered_start_is_sent_again_then_given_up() {
    let mut r = rig().await;
    let (call_id, start) = placed(&mut r, &CallWish::new()).await;
    for t in [10, 20] {
        r.clock.at(t);
        on!(r.tick(r.clock.now())).await;
        let again = sent(&mut r.vault).await;
        assert_eq!(kinds(&again), [TYPE_START], "at {t}");
        assert_eq!((&again[0].id, &again[0].exp), (&start.id, &start.exp), "the same id and exp");
    }
    r.clock.at(25);
    on!(r.tick(r.clock.now())).await;
    assert_eq!(r.vault.waiting(), 0);
    r.clock.at(30);
    on!(r.tick(r.clock.now())).await;
    let out = sent(&mut r.vault).await;
    assert_eq!(kinds(&out), [TYPE_END]);
    assert_eq!(field(&out[0].body, "reason"), "hangup");
    assert_eq!(ended(&r.d.take_events()), [(call_id.as_str(), &Cause::NotPlaced)]);
    assert!(!r.d.needs_collect());
}

/// A `call.start` that surely never went: the call ends, not placed, and
/// nothing is sent.
#[tokio::test]
async fn a_start_that_never_went_ends_the_call() {
    let mut r = rig().await;
    let n = r.faults.lock().unwrap().deposits_seen;
    // The read's deposit, then the start's.
    r.faults.lock().unwrap().deposit = Some(n + 1);
    on!(r.place(&own_device(), CONN, Media::Audio, SDP_OWN, &CallWish::new())).await.unwrap();
    answer(&mut r.vault, TYPE_CONNECTION_GET, Status::Ok, connection(&peer())).await;
    pump!(r).await;
    let ev = r.d.take_events();
    let [CallEvent::Placing { call_id }, CallEvent::Ended { call_id: e, cause: Cause::NotPlaced }] = &ev[..] else { panic!("{ev:?}") };
    assert_eq!(call_id, e);
    assert_eq!(r.vault.waiting(), 0, "no call.end for a start that never went");
    assert!(!r.d.needs_collect());
}

/// A held vault refuses `call.start`: the access session learns the hold.
#[tokio::test]
async fn a_held_start_is_learned_by_access() {
    let mut r = rig().await;
    let (call_id, start) = placed(&mut r, &CallWish::new()).await;
    deposit(&mut r.vault, response(&start, error("owner_check_required"), "{}")).await;
    pump!(r).await;
    assert!(matches!(r.a.vault(), VaultState::Held { .. }));
    assert_eq!(ended(&r.d.take_events()), [(call_id.as_str(), &Cause::Held)]);
    assert_eq!(r.vault.waiting(), 0);
}

/// `bad_request` after a key changed: the connection read once more and
/// the call placed again, once per call, also when its retransmission is
/// refused too; a refusal of the call placed again is final.
#[tokio::test]
async fn bad_request_places_the_call_again_once() {
    let mut r = rig().await;
    let (first, start) = placed(&mut r, &CallWish::new()).await;
    r.clock.at(10);
    on!(r.tick(r.clock.now())).await;
    let again = receive(&mut r.vault).await;
    assert_eq!(again.id, start.id, "the retransmission");
    // Both copies are refused.
    deposit(&mut r.vault, response(&start, error("bad_request"), "{}")).await;
    deposit(&mut r.vault, response(&again, error("bad_request"), "{}")).await;
    pump!(r).await;
    let req = answer(&mut r.vault, TYPE_CONNECTION_GET, Status::Ok, connection(&key(8))).await;
    assert_eq!(field(&req.body, "connection_id"), CONN);
    assert_eq!(r.vault.waiting(), 0, "one read for both refusals");
    pump!(r).await;
    let second = receive(&mut r.vault).await;
    assert_eq!(second.kind, TYPE_START);
    let second_id = field(&second.body, "call_id");
    assert_ne!(second_id, first);
    let ev = r.d.take_events();
    assert!(matches!(&ev[..], [CallEvent::PlacedAgain { call_id, new_call_id }] if *call_id == first && *new_call_id == second_id), "{ev:?}");
    assert_eq!(r.vault.waiting(), 0, "placed again once, not per refusal");

    deposit(&mut r.vault, response(&second, error("bad_request"), "{}")).await;
    pump!(r).await;
    assert_eq!(ended(&r.d.take_events()), [(second_id.as_str(), &Cause::Refused("bad_request"))]);
    assert_eq!(r.vault.waiting(), 0, "not a third time, and nothing read for it");
}

/// The member withdraws the call while the connection is read again: the
/// call is not placed again.
#[tokio::test]
async fn bad_request_places_again_only_while_wanted() {
    let mut r = rig().await;
    let wish = CallWish::new();
    let (first, start) = placed(&mut r, &wish).await;
    deposit(&mut r.vault, response(&start, error("bad_request"), "{}")).await;
    pump!(r).await;
    let req = receive(&mut r.vault).await;
    assert_eq!(req.kind, TYPE_CONNECTION_GET);
    wish.withdraw();
    deposit(&mut r.vault, response(&req, Status::Ok, &connection(&key(8)))).await;
    pump!(r).await;
    assert_eq!(ended(&r.d.take_events()), [(first.as_str(), &Cause::Refused("bad_request"))]);
    assert_eq!(r.vault.waiting(), 0, "no second call.start");
}

/// The member hung up before the refusal came: nothing is read for the
/// call, and it isn't placed again.
#[tokio::test]
async fn bad_request_after_a_hang_up_reads_nothing() {
    let mut r = rig().await;
    let wish = CallWish::new();
    let (first, start) = placed(&mut r, &wish).await;
    wish.withdraw();
    deposit(&mut r.vault, response(&start, error("bad_request"), "{}")).await;
    pump!(r).await;
    assert_eq!(ended(&r.d.take_events()), [(first.as_str(), &Cause::Refused("bad_request"))]);
    assert_eq!(r.vault.waiting(), 0, "no connection.get, no second call.start");
}

/// Glare (choice 3a): the call placed here loses to the connection's own
/// call. The cause names the winner, and nothing is answered for it: its
/// offer rings like any other. DC3 item: answer the winning call unasked.
#[tokio::test]
async fn glare_keeps_the_cause_and_answers_nothing() {
    let mut r = rig().await;
    let (call_id, start) = placed(&mut r, &CallWish::new()).await;
    let body = start_answer(&r.vault, &call_id);
    deposit(&mut r.vault, response(&start, Status::Ok, &body)).await;
    pump!(r).await;
    r.d.take_events();
    let end = Builder::new().string("call_id", &call_id).string("reason", "busy").string("superseded_by", WINNER).finish();
    deposit(&mut r.vault, event(TYPE_END, &end)).await;
    pump!(r).await;
    let ev = r.d.take_events();
    assert!(
        matches!(&ev[..], [CallEvent::Ended { cause: Cause::Superseded { by, connection_id, media: Media::Audio }, .. }] if by == WINNER && connection_id == CONN),
        "{ev:?}"
    );
    assert_eq!(r.vault.waiting(), 0, "nothing sent");
    // DC3: the winner's offer is answered unasked; until then it rings.
    ringing(&mut r, WINNER).await;
    assert_eq!(r.vault.waiting(), 0, "nothing answered");
}

// ---------------------------------------------------------------------------
// Access ended on purpose, and ends that can't be stored.

/// The call is ended first, `unavailable`, stored and not deposited (the
/// end of access deposits it, ahead of its own); nothing rings any more.
#[tokio::test]
async fn end_access_ends_the_call_first() {
    let mut r = rig().await;
    answered(&mut r).await;
    sent(&mut r.vault).await;
    r.d.take_events();
    on!(r.end_access()).await;
    assert_eq!(r.vault.waiting(), 0, "not deposited by end_access");
    assert_eq!(r.s.outbox_len(), 1, "stored");
    assert_eq!(ended(&r.d.take_events()), [(CALL_IN, &Cause::AccessEnded)]);
    assert!(!r.d.needs_collect() && !r.d.holds_call());
    // The next exchange deposits it.
    pump!(r).await;
    let out = sent(&mut r.vault).await;
    assert_eq!(kinds(&out), [TYPE_END]);
    assert_eq!(field(&out[0].body, "reason"), "unavailable");
}

/// With a relay that takes forever, end_access returns at once: the end
/// is only stored, and access ends all the same.
#[tokio::test]
async fn end_access_doesnt_wait_for_the_network() {
    let mut r = rig().await;
    let (call_id, _) = placed(&mut r, &CallWish::new()).await;
    let n = r.faults.lock().unwrap().deposits_seen;
    r.faults.lock().unwrap().hang_at = Some(n);
    tokio::time::timeout(std::time::Duration::from_secs(2), on!(r.end_access())).await.expect("no wait");
    assert_eq!(ended(&r.d.take_events()), [(call_id.as_str(), &Cause::AccessEnded)]);
    assert_eq!(r.s.outbox_len(), 1, "the call.end waits in the outbox");
    assert!(!r.d.needs_collect());
}

/// A `call.end` that can't be stored is kept, and stored at a later tick.
#[tokio::test]
async fn an_end_that_cant_be_stored_is_tried_again_at_the_tick() {
    let mut r = rig().await;
    let (call_id, _) = placed(&mut r, &CallWish::new()).await;
    {
        let mut failing = Failing { inner: &mut r.store, fail: true };
        r.d.hang_up(&mut r.a, &mut r.s, &mut failing, &call_id).await;
        assert_eq!(r.d.ends.len(), 1, "kept");
    }
    assert_eq!(r.vault.waiting(), 0);
    on!(r.tick(r.clock.now())).await;
    assert!(r.d.ends.is_empty());
    let out = sent(&mut r.vault).await;
    assert_eq!(kinds(&out), [TYPE_END]);
    assert_eq!(field(&out[0].body, "call_id"), call_id);
}

// ---------------------------------------------------------------------------
// The sweep.

fn list(calls: &[(&str, &str, &str, &str)]) -> String {
    let now = Utc::now();
    let calls: Vec<String> = calls
        .iter()
        .map(|(id, dir, state, device)| {
            format!(
                r#"{{"call_id":"{id}","connection_id":"cB","direction":"{dir}","media":"audio","state":"{state}","started_at":"{}","exp":"{}","device_id":"{device}"}}"#,
                format_ts(now - TimeDelta::minutes(5)),
                format_ts(now - TimeDelta::minutes(4))
            )
        })
        .collect();
    format!(r#"{{"v":3,"now":"{}","calls":[{}]}}"#, format_ts(now), calls.join(","))
}

const STALE_A: &str = "01JB2Z6V9K3M4N5P6Q7R8S9T71";
const STALE_B: &str = "01JB2Z6V9K3M4N5P6Q7R8S9T72";
const OTHERS: &str = "01JB2Z6V9K3M4N5P6Q7R8S9T73";

/// Once: the sweep's `call.list` is sent from memory and not waited for;
/// at its answer the calls the vault still holds with this device as their
/// device are ended (`failed` if active, `timeout` if outgoing past
/// `exp`); another device's are left alone. A second sweep reads nothing.
#[tokio::test]
async fn the_sweep_runs_once() {
    let mut r = rig().await;
    on!(r.sweep()).await;
    assert!(!r.d.swept() && !r.d.needs_tick(), "asked; the sweep alone needs no tick");
    assert_eq!(r.s.outbox_len(), 0, "from memory only");
    let body = list(&[(STALE_A, "in", "active", "dev-1"), (STALE_B, "out", "ringing", "dev-1"), (OTHERS, "in", "active", "dev-app")]);
    let req = answer(&mut r.vault, TYPE_CALL_LIST, Status::Ok, body).await;
    assert_eq!(req.body.as_str(), SWEEP_LIST);
    let views = pump!(r).await;
    assert!(views.is_empty(), "the list is the calls'");
    let out = sent(&mut r.vault).await;
    let ends: Vec<(String, String)> = out.iter().map(|m| (field(&m.body, "call_id"), field(&m.body, "reason"))).collect();
    assert_eq!(ends, [(STALE_A.to_string(), "failed".to_string()), (STALE_B.to_string(), "timeout".to_string())]);
    assert_eq!(ended(&r.d.take_events()), [(STALE_A, &Cause::Stale(Reason::Failed)), (STALE_B, &Cause::Stale(Reason::Timeout))]);
    assert!(r.d.swept());
    on!(r.sweep()).await;
    assert_eq!(r.vault.waiting(), 0, "once");
}

/// A message that comes while the sweep's answer waits is the views',
/// once, in its place.
#[tokio::test]
async fn a_message_during_the_sweep_reaches_the_views_once() {
    let mut r = rig().await;
    on!(r.sweep()).await;
    let req = receive(&mut r.vault).await;
    deposit(&mut r.vault, event("message.new", r#"{"id":"m-1"}"#)).await;
    deposit(&mut r.vault, response(&req, Status::Ok, &list(&[]))).await;
    let views = pump!(r).await;
    assert_eq!(kinds(&views), ["message.new"]);
    assert!(r.d.swept());
}

/// The sweep isn't done until its `call.end`s are stored: one that can't
/// be is kept, and the sweep is done once it is stored at a tick.
#[tokio::test]
async fn the_sweep_is_done_once_its_ends_are_stored() {
    let mut r = rig().await;
    on!(r.sweep()).await;
    let req = receive(&mut r.vault).await;
    deposit(&mut r.vault, response(&req, Status::Ok, &list(&[(STALE_A, "in", "active", "dev-1")]))).await;
    let msgs = r.s.poll(&mut r.store).await.unwrap();
    {
        let mut failing = Failing { inner: &mut r.store, fail: true };
        for m in &msgs {
            let _ = r.a.observe(&mut r.s, &mut failing, m);
            r.d.on_message(&mut r.a, &mut r.s, &mut failing, m).await;
        }
    }
    assert!(!r.d.swept(), "its end isn't stored");
    assert_eq!(r.d.sweep, Sweep::Ending);
    on!(r.tick(r.clock.now())).await;
    assert!(r.d.swept());
    assert_eq!(kinds(&sent(&mut r.vault).await), [TYPE_END]);
}

/// The sweep asks nothing without a session, live as the access session
/// says too; one whose session ends before the answer is given up.
#[tokio::test]
async fn the_sweep_needs_a_session() {
    let mut r = rig().await;
    on!(r.set_session(false)).await;
    on!(r.sweep()).await;
    assert_eq!(r.vault.waiting(), 0);
    on!(r.set_session(true)).await;
    on!(r.sweep()).await;
    let req = receive(&mut r.vault).await;
    deposit(&mut r.vault, event(TYPE_ENDED, r#"{"reason":"ended"}"#)).await;
    deposit(&mut r.vault, response(&req, Status::Ok, &list(&[(STALE_A, "in", "active", "dev-1")]))).await;
    pump!(r).await;
    assert!(!r.d.swept(), "given up: the session ended");
    assert!(ended(&r.d.take_events()).is_empty());
    assert_eq!(r.vault.waiting(), 0, "nothing ended");
    // The access session over: not asked, whatever the link last said.
    on!(r.set_session(true)).await;
    r.clock.at(SWEEP_RETRY.num_seconds());
    on!(r.sweep()).await;
    assert_eq!(r.vault.waiting(), 0);
}

/// With a call here the sweep reads nothing and waits; once no call is
/// here it runs, with a fresh `call.list`. A `call.list` refused for now,
/// or unanswered, is tried again after a while.
#[tokio::test]
async fn the_sweep_runs_again_once_no_call_is_here() {
    let mut r = rig().await;
    ringing(&mut r, CALL_IN).await;
    on!(r.sweep()).await;
    assert_eq!(r.vault.waiting(), 0, "skipped: a call rings here");
    assert!(!r.d.swept());
    on!(r.decline(CALL_IN)).await;
    assert_eq!(kinds(&sent(&mut r.vault).await), [TYPE_END]);
    r.d.take_events();

    // Refused for now: again after SWEEP_RETRY.
    on!(r.sweep()).await;
    answer(&mut r.vault, TYPE_CALL_LIST, error("internal"), "{}").await;
    pump!(r).await;
    assert!(!r.d.swept());
    on!(r.sweep()).await;
    assert_eq!(r.vault.waiting(), 0, "not at once");
    // Unanswered: given up at its time, and again after SWEEP_RETRY.
    r.clock.at(SWEEP_RETRY.num_seconds());
    on!(r.sweep()).await;
    receive(&mut r.vault).await;
    r.clock.at(SWEEP_RETRY.num_seconds() + 30);
    on!(r.tick(r.clock.now())).await;
    on!(r.sweep()).await;
    assert_eq!(r.vault.waiting(), 0, "not at once");
    r.clock.at(2 * SWEEP_RETRY.num_seconds() + 30);
    on!(r.sweep()).await;
    answer(&mut r.vault, TYPE_CALL_LIST, Status::Ok, list(&[(STALE_A, "in", "active", "dev-1")])).await;
    pump!(r).await;
    assert!(r.d.swept());
    assert_eq!(kinds(&sent(&mut r.vault).await), [TYPE_END]);
    assert_eq!(ended(&r.d.take_events()), [(STALE_A, &Cause::Stale(Reason::Failed))]);
}

/// A sweep whose answer comes once a call is here isn't done: it is
/// asked again, with a fresh `call.list`, once no call is here.
#[tokio::test]
async fn a_sweep_skipped_by_a_call_isnt_done() {
    let mut r = rig().await;
    on!(r.sweep()).await;
    let req = receive(&mut r.vault).await;
    ringing(&mut r, CALL_IN).await;
    deposit(&mut r.vault, response(&req, Status::Ok, &list(&[(STALE_A, "in", "active", "dev-1")]))).await;
    pump!(r).await;
    assert!(!r.d.swept(), "skipped, not done");
    assert_eq!(r.d.sweep, Sweep::Due { not_before: None });
    assert_eq!(r.vault.waiting(), 0, "nothing ended");
    on!(r.decline(CALL_IN)).await;
    assert_eq!(kinds(&sent(&mut r.vault).await), [TYPE_END]);
    on!(r.sweep()).await;
    let again = receive(&mut r.vault).await;
    assert_eq!(again.kind, TYPE_CALL_LIST);
    assert_ne!(again.id, req.id, "a fresh call.list");
}

/// `unsupported_type` (no calls at this vault) and `bad_request` end the
/// sweep for good.
#[tokio::test]
async fn a_sweep_the_vault_cant_answer_ends_for_good() {
    for code in ["unsupported_type", "bad_request"] {
        let mut r = rig().await;
        on!(r.sweep()).await;
        answer(&mut r.vault, TYPE_CALL_LIST, error(code), "{}").await;
        pump!(r).await;
        assert!(r.d.swept(), "{code}");
        r.clock.at(2 * SWEEP_RETRY.num_seconds());
        on!(r.sweep()).await;
        assert_eq!(r.vault.waiting(), 0, "{code}: not asked again");
    }
}

// ---------------------------------------------------------------------------
// Reads and the member's choices.

/// While a placed call's read waits, another place is refused (`Busy`);
/// once the member withdrew the first, a new one goes at once, and the
/// first read's late answer places nothing.
#[tokio::test]
async fn a_place_while_its_read_waits_is_busy_until_withdrawn() {
    let mut r = rig().await;
    let wish = CallWish::new();
    on!(r.place(&own_device(), CONN, Media::Audio, SDP_OWN, &wish)).await.unwrap();
    let first = receive(&mut r.vault).await;
    let next = CallWish::new();
    assert!(matches!(on!(r.place(&own_device(), CONN, Media::Audio, SDP_OWN, &next)).await, Err(CallError::Busy)));
    assert_eq!(r.vault.waiting(), 0, "nothing read for it");
    wish.withdraw();
    on!(r.place(&own_device(), CONN, Media::Audio, SDP_OWN, &next)).await.unwrap();
    let second = receive(&mut r.vault).await;
    assert_eq!(r.d.reads.len(), 1, "the first read is gone");
    deposit(&mut r.vault, response(&first, Status::Ok, &connection(&peer()))).await;
    deposit(&mut r.vault, response(&second, Status::Ok, &connection(&peer()))).await;
    let views = pump!(r).await;
    assert!(views.is_empty(), "both answers are the calls'");
    let ev = r.d.take_events();
    assert!(matches!(&ev[..], [CallEvent::Placing { .. }]), "placed once: {ev:?}");
    assert_eq!(kinds(&sent(&mut r.vault).await), [TYPE_START]);
}

/// A call set up here while the placed call's read waits: at the read's
/// answer the call isn't placed (`Busy`).
#[tokio::test]
async fn a_call_set_up_meanwhile_isnt_placed_over() {
    let mut r = rig().await;
    let wish = CallWish::new();
    on!(r.place(&own_device(), CONN, Media::Audio, SDP_OWN, &wish)).await.unwrap();
    let req = receive(&mut r.vault).await;
    answered(&mut r).await;
    assert!(r.d.engine().active().is_some());
    r.d.take_events();
    assert_eq!(kinds(&sent(&mut r.vault).await), [TYPE_ANSWER, TYPE_KEEPALIVE]);
    deposit(&mut r.vault, response(&req, Status::Ok, &connection(&peer()))).await;
    pump!(r).await;
    let ev = r.d.take_events();
    assert!(matches!(&ev[..], [CallEvent::NotPlaced { why: CallError::Busy }]), "{ev:?}");
    assert_eq!(r.vault.waiting(), 0, "no call.start");
    assert!(r.d.placing.is_none());
}

/// The end of access gives up every read and the call being placed; a
/// hang-up while the call is read again after `bad_request` ends it at
/// once, and the read's late answer does nothing.
#[tokio::test]
async fn end_access_and_hang_up_clear_reads_and_placing() {
    let mut r = rig().await;
    let wish = CallWish::new();
    on!(r.place(&own_device(), CONN, Media::Audio, SDP_OWN, &wish)).await.unwrap();
    receive(&mut r.vault).await;
    let m = offer(&r.vault, CALL_IN);
    deposit(&mut r.vault, m).await;
    pump!(r).await;
    receive(&mut r.vault).await;
    assert_eq!(r.d.reads.len(), 2, "the place's and the offer's");
    on!(r.end_access()).await;
    assert!(r.d.reads.is_empty() && r.d.placing.is_none());
    let ev = r.d.take_events();
    assert!(matches!(&ev[..], [CallEvent::NotPlaced { why: CallError::NoSession }]), "{ev:?}");

    let mut r = rig().await;
    let wish = CallWish::new();
    let (first, start) = placed(&mut r, &wish).await;
    deposit(&mut r.vault, response(&start, error("bad_request"), "{}")).await;
    pump!(r).await;
    let req = receive(&mut r.vault).await;
    assert_eq!(req.kind, TYPE_CONNECTION_GET);
    assert!(r.d.take_events().is_empty());
    on!(r.hang_up(&first)).await;
    assert_eq!(ended(&r.d.take_events()), [(first.as_str(), &Cause::Local(Reason::Hangup))], "ended at once");
    assert!(r.d.reads.is_empty() && r.d.placing.is_none() && !wish.stands());
    deposit(&mut r.vault, response(&req, Status::Ok, &connection(&key(8)))).await;
    let views = pump!(r).await;
    assert!(views.is_empty());
    assert!(r.d.take_events().is_empty(), "nothing more");
    assert_eq!(r.vault.waiting(), 0, "not placed again");
}

/// At most [`ENDS_KEEP`] `call.end`s that couldn't be stored are kept.
#[tokio::test]
async fn at_most_ends_keep_ends_are_kept() {
    let mut r = rig().await;
    on!(r.sweep()).await;
    let req = receive(&mut r.vault).await;
    let ids: Vec<String> = (10..10 + ENDS_KEEP + 4).map(|i| format!("01JB2Z6V9K3M4N5P6Q7R8S9V{i:02}")).collect();
    let calls: Vec<(&str, &str, &str, &str)> = ids.iter().map(|id| (id.as_str(), "in", "active", "dev-1")).collect();
    deposit(&mut r.vault, response(&req, Status::Ok, &list(&calls))).await;
    let msgs = r.s.poll(&mut r.store).await.unwrap();
    {
        let mut failing = Failing { inner: &mut r.store, fail: true };
        for m in &msgs {
            let _ = r.a.observe(&mut r.s, &mut failing, m);
            r.d.on_message(&mut r.a, &mut r.s, &mut failing, m).await;
        }
    }
    assert_eq!(r.d.ends.len(), ENDS_KEEP);
    on!(r.tick(r.clock.now())).await;
    assert!(r.d.ends.is_empty() && r.d.swept());
    assert_eq!(sent(&mut r.vault).await.len(), ENDS_KEEP);
}

// ---------------------------------------------------------------------------
// What is printed.

#[test]
fn nothing_printed_names_a_key_an_sdp_or_a_body() {
    let e = CallEvent::Candidates { call_id: CALL_IN.into(), body: Zeroizing::new(r#"{"candidate":"secret-candidate"}"#.into()) };
    assert_eq!(format!("{e:?}"), format!("Candidates({CALL_IN})"));
    let u = CallEvent::UpdateEvent { call_id: CALL_IN.into(), event: UpdateEvent::Answered { seq: 2, media: Media::Audio, sdp: Zeroizing::new("v=0 secret".into()) } };
    assert!(!format!("{u:?}").contains("secret"));
    let d = CallDriver::new(engine::no_sdp_yet);
    assert!(format!("{d:?}").starts_with("CallDriver {"));
}
