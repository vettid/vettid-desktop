//! The call engine between two devices, each with a test vault that
//! vouches for the shares and signs the ICE configurations as a vault does
//! (VAULT-MESSAGING §10.10; DT10, and DT2's unit part for `v: 3`).

use base64::Engine;
use chrono::{DateTime, TimeDelta, Utc};
use ed25519_dalek::SigningKey;
use vettid_vms::call::{answer_message2, offer_message2, Media, SuiteList, LABEL_ICE, LABEL_VOUCH};
use vettid_vms::envelope::{format_ts, new_ulid, Inner, Response, Status};
use vettid_vms::strict_json::{self, Builder};
use vettid_vms::suite::sign::sign;
use zeroize::Zeroizing;

use super::*;

pub(super) const CALL: &str = "01JB2Z6V9K3M4N5P6Q7R8S9T51";
pub(super) const CONN_AT_A: &str = "conn-of-b";
pub(super) const CONN_AT_B: &str = "conn-of-a";
pub(super) const CALL2: &str = "01JB2Z6V9K3M4N5P6Q7R8S9T52";
pub(super) const SDP_A: &str = "v=0 caller";
pub(super) const SDP_B: &str = "v=0 callee";

pub(super) fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

pub(super) fn t0() -> DateTime<Utc> {
    DateTime::from_timestamp(1_900_000_000, 0).unwrap()
}

pub(super) fn secs(n: i64) -> TimeDelta {
    TimeDelta::seconds(n)
}

/// The monotonic clock at [`t0`].
pub(super) fn mono0() -> tokio::time::Instant {
    static BASE: std::sync::OnceLock<tokio::time::Instant> = std::sync::OnceLock::new();
    *BASE.get_or_init(tokio::time::Instant::now)
}

/// Both clocks at `wall`, moved on together from [`t0`].
pub(super) fn at(wall: DateTime<Utc>) -> Now {
    Now { wall, mono: mono0() + (wall - t0()).to_std().unwrap() }
}

/// The wall clock at `wall`, the monotonic one `mono` after [`t0`]: a
/// clock set, or a sleep it doesn't count.
pub(super) fn at2(wall: DateTime<Utc>, mono: TimeDelta) -> Now {
    Now { wall, mono: mono0() + mono.to_std().unwrap() }
}

/// A's vault's key and B's, as their sessions give them.
pub(super) fn ik_a() -> [u8; IK_SIZE] {
    SigningKey::from_bytes(&[0x63; 32]).verifying_key().to_bytes()
}

pub(super) fn ik_b() -> [u8; IK_SIZE] {
    SigningKey::from_bytes(&[0x64; 32]).verifying_key().to_bytes()
}

pub(super) fn inner(kind: &str, body: &str, ts: DateTime<Utc>) -> Inner {
    Inner { id: new_ulid(ts).unwrap(), kind: kind.into(), ts, seq: None, response: None, exp: None, features: None, body: Zeroizing::new(body.into()) }
}

pub(super) fn reply(re: &str, status: Status, body: &str, ts: DateTime<Utc>) -> Inner {
    let mut m = inner(TYPE_START, body, ts);
    m.response = Some(Response { re: re.into(), status });
    m
}

/// The two members: A calls B.
pub(super) struct World {
    pub(super) a_device: SigningKey,
    pub(super) a_vault: SigningKey,
    pub(super) b_device: SigningKey,
    pub(super) b_vault: SigningKey,
}

impl World {
    pub(super) fn new() -> World {
        World {
            a_device: SigningKey::from_bytes(&[0x61; 32]),
            a_vault: SigningKey::from_bytes(&[0x63; 32]),
            b_device: SigningKey::from_bytes(&[0x62; 32]),
            b_vault: SigningKey::from_bytes(&[0x64; 32]),
        }
    }

    pub(super) fn a(&self) -> CallEngine {
        live(CallEngine::new(sdp_any))
    }

    pub(super) fn b(&self) -> CallEngine {
        live(CallEngine::new(sdp_any))
    }

    /// A call from A to B, as `Outgoing::place` names it from A's record of
    /// B.
    pub(super) fn to_b(&self) -> Placed {
        Placed { connection_id: CONN_AT_A.into(), parties: self.parties(), again: false }
    }

    /// A call from B to A.
    pub(super) fn to_a(&self) -> Placed {
        let p = self.parties();
        Placed { connection_id: CONN_AT_B.into(), parties: vettid_vms::call::Parties { caller: p.callee, callee: p.caller }, again: false }
    }

    pub(super) fn parties(&self) -> vettid_vms::call::Parties {
        vettid_vms::call::Parties { caller: self.a_vault.verifying_key().to_bytes(), callee: self.b_vault.verifying_key().to_bytes() }
    }

    /// An offer at B, checked as `Incoming::check_offer` checks it, with
    /// `record` as B's record of the caller's key: `None` where it refuses.
    pub(super) fn checked_at_b(&self, m: &Inner, record: [u8; IK_SIZE]) -> Option<Checked> {
        let f = offer_fields(m)?;
        if f.connection_id() != CONN_AT_B {
            return None;
        }
        // As `Incoming::check_offer` calls it, without the session.
        #[allow(clippy::disallowed_methods)]
        let offer = vettid_vms::call::check_offer(&f.share(), &record, &self.b_vault.verifying_key().to_bytes()).ok()?;
        Some(Checked { connection_id: CONN_AT_B.into(), peer_ik: record, offer })
    }

    /// B's driver with an offer: checked against B's record of A, then to
    /// the engine; nothing if the check refuses it.
    pub(super) fn ring(&self, b: &mut CallEngine, m: &Inner, now: DateTime<Utc>) -> Vec<Action> {
        self.ring_with(b, m, self.a_vault.verifying_key().to_bytes(), now)
    }

    pub(super) fn ring_with(&self, b: &mut CallEngine, m: &Inner, record: [u8; IK_SIZE], now: DateTime<Utc>) -> Vec<Action> {
        match self.checked_at_b(m, record) {
            Some(c) => b.on_offer(m, c, &self.b_vault.verifying_key().to_bytes(), at(now), at(now)),
            None => Vec::new(),
        }
    }
}

/// The driver answering, with the connection confirmed: the offer taken,
/// then answered.
pub(super) fn answer_now(e: &mut CallEngine, device: &SigningKey, call_id: &str, sdp: &str, now: DateTime<Utc>) -> Vec<Action> {
    match e.take_ringing(call_id, at(now)) {
        Some(c) => e.answer(device, c.offer, sdp, at(now)).unwrap_or_default(),
        None => Vec::new(),
    }
}

/// The tests' SDP check: any SDP (DC3 brings the real one).
pub(super) fn sdp_any(_: Media, _: &str) -> bool {
    true
}

thread_local! {
    static SDP_SEEN: std::cell::RefCell<Vec<(Media, String)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// An SDP check that records what it saw and refuses it.
pub(super) fn sdp_refuse_and_record(media: Media, sdp: &str) -> bool {
    SDP_SEEN.with(|s| s.borrow_mut().push((media, sdp.to_owned())));
    false
}

/// An engine in a live access session.
pub(super) fn live(mut e: CallEngine) -> CallEngine {
    assert!(e.set_session(true).is_empty());
    e
}

/// A canonical ICE configuration and its `ice_sig` by `vault`.
pub(super) fn ice(vault: &SigningKey, call_id: &str, exp: i64) -> (String, String) {
    let config = format!(r#"{{"v":1,"call_id":"{call_id}","exp":{exp},"ice_servers":[{{"urls":["stun:stun.example.org:3478"]}}]}}"#);
    let sig = sign(vault, LABEL_ICE, config.as_bytes());
    (b64(config.as_bytes()), b64(&sig))
}

pub(super) fn start_answer_body(vault: &SigningKey, call_id: &str, exp: i64) -> String {
    let (config, sig) = ice(vault, call_id, exp);
    Builder::new().string("call_id", call_id).string("exp", &format_ts(t0() + secs(45))).raw("ice_config", &format!("\"{config}\"")).raw("ice_sig", &format!("\"{sig}\"")).finish()
}

pub(super) fn field(body: &str, name: &str) -> String {
    strict_json::parse_object(body.as_bytes()).unwrap().string(name).unwrap()
}

/// The only `Start` action, for any call.
pub(super) fn start_body_any(out: &[Action]) -> String {
    match out {
        [Action::Start { body, .. }] => body.to_string(),
        other => panic!("{other:?}"),
    }
}

/// The only `Start` action.
pub(super) fn start_body(out: &[Action]) -> String {
    match out {
        [Action::Start { call_id, body }] if call_id == CALL => body.to_string(),
        other => panic!("{other:?}"),
    }
}

/// A's vault turns `call.start` into B's `call.offer`: vouched by A's
/// vault, with B's vault's ICE configuration.
pub(super) fn offer_from(w: &World, start: &str, ts: DateTime<Utc>, exp: DateTime<Utc>) -> Inner {
    let o = strict_json::parse_object(start.as_bytes()).unwrap();
    let call_id = o.string("call_id").unwrap();
    let ek = o.base64("ek", None).unwrap();
    let suites: Vec<u64> = o.array("suites").unwrap().into_iter().map(|n| strict_json::as_uint(n, 1, 65_535).unwrap()).collect();
    let list = SuiteList::new(&suites).unwrap();
    let media = Media::parse(&o.string("media").unwrap()).unwrap();
    let m = offer_message2(&call_id, media, &list, &w.parties(), &ek);
    let dik = w.a_device.verifying_key().to_bytes();
    let mut vouched = dik.to_vec();
    vouched.extend_from_slice(&m);
    let vault_sig2 = sign(&w.a_vault, LABEL_VOUCH, &vouched);
    let (config, isig) = ice(&w.b_vault, &call_id, ts.timestamp() + 6 * 3600);
    let suites_json = o.get("suites").unwrap();
    let body = Builder::new()
        .string("call_id", &call_id)
        .string("connection_id", CONN_AT_B)
        .string("media", media.as_str())
        .string("sdp", &o.string("sdp").unwrap())
        .base64("ek", &ek)
        .string("exp", &format_ts(exp))
        .raw("ice_config", &format!("\"{config}\""))
        .raw("ice_sig", &format!("\"{isig}\""))
        .base64("peer_ik", &w.a_vault.verifying_key().to_bytes())
        .base64("device_ik", &dik)
        .raw("suites", suites_json)
        .base64("device_sig2", &o.base64("ek_sig2", None).unwrap())
        .base64("vault_sig2", &vault_sig2)
        .finish();
    inner(TYPE_OFFER, &body, ts)
}

/// B's vault turns B's `call.answer` into A's: vouched by B's vault.
pub(super) fn answer_from(w: &World, answer: &str, ts: DateTime<Utc>) -> Inner {
    let o = strict_json::parse_object(answer.as_bytes()).unwrap();
    let call_id = o.string("call_id").unwrap();
    let enc = o.base64("enc", None).unwrap();
    let suite = o.uint("suite", 1, 65_535).unwrap();
    let offered: Vec<u64> = o.array("offered").unwrap().into_iter().map(|n| strict_json::as_uint(n, 1, 65_535).unwrap()).collect();
    let m = answer_message2(&call_id, suite as u16, &SuiteList::new(&offered).unwrap(), &w.parties(), &enc);
    let dik = w.b_device.verifying_key().to_bytes();
    let mut vouched = dik.to_vec();
    vouched.extend_from_slice(&m);
    let vault_sig = sign(&w.b_vault, LABEL_VOUCH, &vouched);
    let body = Builder::new()
        .string("call_id", &call_id)
        .string("sdp", &o.string("sdp").unwrap())
        .base64("enc", &enc)
        .base64("device_ik", &dik)
        .base64("device_sig", &o.base64("enc_sig", None).unwrap())
        .base64("vault_sig", &vault_sig)
        .base64("peer_ik", &w.b_vault.verifying_key().to_bytes())
        .uint("suite", suite)
        .raw("offered", o.get("offered").unwrap())
        .raw("confirm", o.get("confirm").unwrap())
        .finish();
    inner(TYPE_ANSWER, &body, ts)
}

/// `body` with field `name` set to the JSON value `v`.
pub(super) fn with(body: &str, name: &str, v: &str) -> String {
    let o = strict_json::parse_object(body.as_bytes()).unwrap();
    assert!(o.has(name), "{name}");
    let mut b = Builder::new();
    for n in o.names() {
        b = b.raw(n, if n == name { v } else { o.get(n).unwrap() });
    }
    b.finish()
}

/// `body` without field `name`.
pub(super) fn without(body: &str, name: &str) -> String {
    let o = strict_json::parse_object(body.as_bytes()).unwrap();
    assert!(o.has(name), "{name}");
    let mut b = Builder::new();
    for n in o.names().filter(|n| *n != name) {
        b = b.raw(n, o.get(n).unwrap());
    }
    b.finish()
}

pub(super) fn end(call_id: &str, reason: &str, ts: DateTime<Utc>) -> Inner {
    inner(TYPE_END, &Builder::new().string("call_id", call_id).string("reason", reason).finish(), ts)
}

/// A places the call and the vault takes it; returns the start body and
/// the request id.
pub(super) fn placed(w: &World, a: &mut CallEngine) -> (String, String) {
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, at(t0()));
    let out = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 6 * 3600), t0() + secs(1)), &ik_a(), at(t0() + secs(1)));
    assert!(matches!(&out[..], [Action::Placed { withheld: false, .. }]), "{out:?}");
    (start, id)
}

/// B rings for A's call and answers it; returns B's `call.answer` body.
pub(super) fn rung_and_answered(w: &World, b: &mut CallEngine, start: &str) -> (String, AnswerKey) {
    let out = w.ring(b, &offer_from(w, start, t0() + secs(1), t0() + secs(46)), t0() + secs(1));
    assert!(matches!(&out[..], [Action::Ring { media: Media::Audio, .. }]), "{out:?}");
    let mut out = answer_now(b, &w.b_device, CALL, SDP_B, t0() + secs(5));
    assert!(is_keepalive(&out.pop().unwrap(), t0() + secs(5)), "the first keep-alive at once");
    let Some(Action::Connected { established: Established::Callee { key, suite: 1, peer_sdp, .. }, .. }) = out.pop() else { panic!() };
    assert_eq!(peer_sdp.as_str(), SDP_A);
    let [Action::StopRinging { .. }, Action::Send { kind: TYPE_ANSWER, body }] = &out[..] else { panic!("{out:?}") };
    (body.to_string(), key)
}

/// A `call.keepalive` for CALL sent at `at` (the wall clock).
pub(super) fn is_keepalive(a: &Action, at: DateTime<Utc>) -> bool {
    matches!(a, Action::SendOnce { kind: TYPE_KEEPALIVE, body, exp } if field(body, "call_id") == CALL && *exp == at + KEEPALIVE_EVERY)
}

pub(super) fn ended_with(out: &[Action]) -> Option<(Option<&str>, &Cause)> {
    let sent = out.iter().find_map(|a| match a {
        Action::Send { kind: TYPE_END, body } => Some(body.as_str()),
        _ => None,
    });
    out.iter().find_map(|a| match a {
        Action::Ended { cause, .. } => Some((sent, cause)),
        _ => None,
    })
}

pub(super) fn reason_of(body: Option<&str>) -> Option<String> {
    body.map(|b| field(b, "reason"))
}

// ---------------------------------------------------------------------------

#[test]
fn a_call_set_up_end_to_end() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let (start, _) = placed(&w, &mut a);
    // Form 2 only: suites and ek_sig2, no form 1 signature.
    let o = strict_json::parse_object(start.as_bytes()).unwrap();
    assert!(o.has("suites") && o.has("ek_sig2") && !o.has("ek_sig") && o.bool("keepalive").unwrap());
    assert_eq!(field(&start, "connection_id"), CONN_AT_A);
    let (answer, b_key) = rung_and_answered(&w, &mut b, &start);
    assert_eq!(b.active(), Some(CALL));
    let out = a.on_message(&answer_from(&w, &answer, t0() + secs(6)), &ik_a(), at(t0() + secs(6)));
    let [Action::Connected { established: Established::Caller { key, suite: 1, peer_sdp, peer_device_ik }, .. }, ka] = &out[..] else { panic!("{out:?}") };
    assert!(is_keepalive(ka, t0() + secs(6)), "the first keep-alive at once");
    assert_eq!(key.expose(), b_key.expose());
    assert_eq!(peer_sdp.as_str(), SDP_B);
    assert_eq!(*peer_device_ik, w.b_device.verifying_key().to_bytes());
    assert_eq!((a.active(), a.outgoing()), (Some(CALL), None));
    // A second answer finds nothing to accept.
    assert!(a.on_message(&answer_from(&w, &answer, t0() + secs(7)), &ik_a(), at(t0() + secs(7))).is_empty());
}

#[test]
fn call_start_is_sent_again_at_10_and_20_s_and_given_up_at_30() {
    let w = World::new();
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    // Nothing is sent again before the driver reports it sent.
    assert!(a.tick(at(t0() + secs(5))).is_empty());
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, at(t0()));
    assert!(a.tick(at(t0() + secs(9))).is_empty());
    assert!(matches!(&a.tick(at(t0() + secs(10)))[..], [Action::Retransmit { id: i, .. }] if *i == id));
    assert!(a.tick(at(t0() + secs(11))).is_empty());
    assert!(matches!(&a.tick(at(t0() + secs(20)))[..], [Action::Retransmit { .. }]));
    assert!(a.tick(at(t0() + secs(29))).is_empty());
    let out = a.tick(at(t0() + secs(30)));
    let (sent, cause) = ended_with(&out).unwrap();
    assert_eq!((reason_of(sent).as_deref(), cause), (Some("hangup"), &Cause::NotPlaced));
    assert_eq!(a.outgoing(), None);
    // A late answer matches nothing.
    let late = reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(31));
    assert!(a.on_message(&late, &ik_a(), at(t0() + secs(31))).is_empty());
}

#[test]
fn a_refused_call_start_ends_with_the_code_and_is_not_sent_again() {
    let w = World::new();
    for code in ["bad_request", "busy", "calls_off"] {
        let mut a = w.a();
        let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
        let id = new_ulid(t0()).unwrap();
        a.started(CALL, &id, at(t0()));
        let out = a.on_message(&reply(&id, Status::Error { code: code.into(), message: None }, "{}", t0() + secs(1)), &ik_a(), at(t0() + secs(1)));
        assert!(matches!(&out[..], [Action::Ended { cause: Cause::Refused(c), .. }] if *c == code), "{out:?}");
        assert!(a.tick(at(t0() + secs(10))).is_empty() && a.tick(at(t0() + secs(30))).is_empty());
        // The call_id is spent.
        assert_eq!(a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).err(), Some(CallError::Invalid));
    }
}

#[test]
fn a_start_answer_that_does_not_check_out_ends_the_call() {
    let w = World::new();
    let exp = t0().timestamp() + 3600;
    let other = SigningKey::from_bytes(&[0x70; 32]);
    let cases = [
        start_answer_body(&other, CALL, exp),                                // another key
        start_answer_body(&w.b_vault, CALL, exp),                            // the peer's vault
        start_answer_body(&w.a_vault, CALL, t0().timestamp()),               // expired
        start_answer_body(&w.a_vault, "01JB2Z6V9K3M4N5P6Q7R8S9T52", exp),    // another call's configuration
        r#"{"call_id":"01JB2Z6V9K3M4N5P6Q7R8S9T51"}"#.to_string(),           // none
        with(&start_answer_body(&w.a_vault, CALL, exp), "call_id", "\"01JB2Z6V9K3M4N5P6Q7R8S9T52\""), // another call's answer
    ];
    for (i, body) in cases.iter().enumerate() {
        let mut a = w.a();
        let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
        let id = new_ulid(t0()).unwrap();
        a.started(CALL, &id, at(t0()));
        let out = a.on_message(&reply(&id, Status::Ok, body, t0() + secs(1)), &ik_a(), at(t0() + secs(1)));
        let (sent, cause) = ended_with(&out).unwrap_or_else(|| panic!("case {i}: {out:?}"));
        assert_eq!((reason_of(sent).as_deref(), cause), (Some("hangup"), &Cause::BadStartAnswer), "case {i}");
    }
    // A withheld copy is used, and says so.
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, at(t0()));
    let body = start_answer_body(&w.a_vault, CALL, exp).replacen('{', r#"{"withheld":true,"#, 1);
    assert!(matches!(&a.on_message(&reply(&id, Status::Ok, &body, t0() + secs(1)), &ik_a(), at(t0() + secs(1)))[..], [Action::Placed { withheld: true, .. }]));
}

#[test]
fn messages_before_the_start_answer_are_kept_and_used_once_it_comes() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, at(t0()));
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    let ice_msg = inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL}","candidates":[]}}"#), t0() + secs(6));
    assert!(a.on_message(&ice_msg, &ik_a(), at(t0() + secs(6))).is_empty());
    assert!(a.on_message(&answer_from(&w, &answer, t0() + secs(7)), &ik_a(), at(t0() + secs(7))).is_empty());
    let out = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(8)), &ik_a(), at(t0() + secs(8)));
    assert!(matches!(&out[..], [Action::Placed { .. }, Action::Candidates { .. }, Action::Connected { .. }, Action::SendOnce { .. }]), "{out:?}");
}

#[test]
fn an_end_before_the_start_answer_ends_the_call_and_nothing_after_it_is_used() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, at(t0()));
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    let out = a.on_message(&end(CALL, "decline", t0() + secs(6)), &ik_a(), at(t0() + secs(6)));
    // Ended at once, with nothing sent and no retransmission after it.
    assert!(matches!(&out[..], [Action::Ended { cause: Cause::Peer(Reason::Decline), .. }]), "{out:?}");
    assert_eq!((a.outgoing(), a.active()), (None, None));
    assert!(a.tick(at(t0() + secs(10))).is_empty() && a.tick(at(t0() + secs(30))).is_empty());
    assert!(a.on_message(&answer_from(&w, &answer, t0() + secs(7)), &ik_a(), at(t0() + secs(7))).is_empty());
    let out = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(8)), &ik_a(), at(t0() + secs(8)));
    assert!(out.is_empty(), "{out:?}");
    // The call_id is spent.
    assert_eq!(a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).err(), Some(CallError::Invalid));
}

#[test]
fn messages_before_the_start_answer_are_kept_while_it_is_placed() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, at(t0()));
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    assert!(a.on_message(&answer_from(&w, &answer, t0() + secs(1)), &ik_a(), at(t0() + secs(1))).is_empty());
    let _ = a.tick(at(t0() + secs(10)));
    // The start answer comes 28 s later (after the second retransmission,
    // due first): the answer kept is used.
    let out = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(29)), &ik_a(), at(t0() + secs(29)));
    assert!(matches!(&out[..], [Action::Retransmit { .. }, Action::Placed { .. }, Action::Connected { .. }, Action::SendOnce { .. }]), "{out:?}");
}

#[test]
fn an_answer_that_does_not_check_out_ends_the_call_not_encrypted() {
    let w = World::new();
    let zeros = format!("\"{}\"", b64(&[0u8; 32]));
    let sig0 = format!("\"{}\"", b64(&[0u8; 64]));
    type Alter<'a> = Box<dyn Fn(&str) -> String + 'a>;
    let cases: Vec<(&str, Alter)> = vec![
        ("confirm", Box::new(|b| with(b, "confirm", &zeros))),
        ("vault_sig", Box::new(|b| with(b, "vault_sig", &sig0))),
        ("device_sig", Box::new(|b| with(b, "device_sig", &sig0))),
        ("peer_ik", Box::new(|b| with(b, "peer_ik", &zeros))),
        ("suite not offered", Box::new(|b| with(b, "suite", "2"))),
        ("offered changed", Box::new(|b| with(b, "offered", "[1,2]"))),
        ("form 1 (no suite)", Box::new(|b| without(b, "suite"))),
        ("no confirm", Box::new(|b| without(b, "confirm"))),
        ("empty sdp", Box::new(|b| with(b, "sdp", "\"\""))),
    ];
    for (name, alter) in cases {
        let (mut a, mut b) = (w.a(), w.b());
        let (start, _) = placed(&w, &mut a);
        let (answer, _) = rung_and_answered(&w, &mut b, &start);
        let m = answer_from(&w, &answer, t0() + secs(6));
        let bad = inner(TYPE_ANSWER, &alter(&m.body), t0() + secs(6));
        let out = a.on_message(&bad, &ik_a(), at(t0() + secs(6)));
        let (sent, cause) = ended_with(&out).unwrap_or_else(|| panic!("{name}: {out:?}"));
        assert_eq!((reason_of(sent).as_deref(), cause), (Some("not_encrypted"), &Cause::NotEncrypted), "{name}");
        assert!(!out.iter().any(|a| matches!(a, Action::Connected { .. })), "{name}");
        // The genuine answer after it is too late.
        assert!(a.on_message(&m, &ik_a(), at(t0() + secs(7))).is_empty(), "{name}");
    }
}

#[test]
fn a_rotation_between_call_start_and_its_answer() {
    // The vault rotates its key after call.start: the answer's ICE
    // configuration is signed under the new key, which the session gives
    // with the answer (§10.10: the vault's current key).
    let w = World::new();
    let rotated = SigningKey::from_bytes(&[0x71; 32]);
    let exp = t0().timestamp() + 3600;
    for (signer, ok) in [(&w.a_vault, false), (&rotated, true)] {
        let mut a = w.a();
        let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
        let id = new_ulid(t0()).unwrap();
        a.started(CALL, &id, at(t0()));
        let out = a.on_message(&reply(&id, Status::Ok, &start_answer_body(signer, CALL, exp), t0() + secs(1)), &rotated.verifying_key().to_bytes(), at(t0() + secs(1)));
        if ok {
            assert!(matches!(&out[..], [Action::Placed { .. }]), "{out:?}");
        } else {
            let (_, cause) = ended_with(&out).unwrap_or_else(|| panic!("{out:?}"));
            assert_eq!(cause, &Cause::BadStartAnswer);
        }
    }
}

#[test]
fn an_offer_rings_only_when_everything_checks_out() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let good = offer_from(&w, &start, t0(), t0() + secs(45));
    let alter = |body: String| inner(TYPE_OFFER, &body, t0());
    let g = good.body.as_str();
    let other_vault = b64(&SigningKey::from_bytes(&[0x70; 32]).verifying_key().to_bytes());
    let (bad_ice, bad_sig) = ice(&w.a_vault, CALL, t0().timestamp() + 3600); // the caller's vault's
    let cases: Vec<(&str, Inner)> = vec![
        ("another connection's ik", alter(with(g, "peer_ik", &format!("\"{other_vault}\"")))),
        ("another connection_id", alter(with(g, "connection_id", "\"other\""))),
        ("form 1 (no suites)", alter(without(g, "suites"))),
        ("suites changed", alter(with(g, "suites", "[2,1]"))),
        ("suites replaced (signed)", alter(with(g, "suites", "[7]"))),
        ("vault_sig2", alter(with(g, "vault_sig2", &format!("\"{}\"", b64(&[0u8; 64]))))),
        ("ice by the caller's vault", alter(with(&with(g, "ice_config", &format!("\"{bad_ice}\"")), "ice_sig", &format!("\"{bad_sig}\"")))),
        ("no ice_sig", alter(without(g, "ice_sig"))),
        ("exp passed", alter(with(g, "exp", &format!("\"{}\"", format_ts(t0()))))),
        ("not a ulid", alter(with(g, "call_id", "\"call-1\""))),
        ("media changed (signed)", alter(with(g, "media", "\"video\""))),
    ];
    for (name, m) in cases {
        let mut b = w.b();
        assert!(w.ring(&mut b, &m, t0()).is_empty(), "{name}");
        assert_eq!(b.ringing().count(), 0, "{name}");
    }
    // The connection record decides too: one that names another vault.
    let mut b = w.b();
    let wrong = SigningKey::from_bytes(&[0x70; 32]).verifying_key().to_bytes();
    assert!(w.ring_with(&mut b, &good, wrong, t0()).is_empty());
    // And the genuine one rings, for the offer's own time.
    let out = w.ring(&mut b, &good, t0() + secs(3));
    assert!(matches!(&out[..], [Action::Ring { until, .. }] if *until == t0() + secs(48)), "{out:?}");
}

#[test]
fn an_offer_with_no_suite_in_common_does_not_ring() {
    // The caller offers only a suite this desktop doesn't support, signed
    // as a caller would sign it.
    let w = World::new();
    let p = w.parties();
    let (offer, _pending) = vettid_vms::call::place(&w.a_device, CALL, Media::Audio, SuiteList::new(&[7]).unwrap(), p).unwrap();
    let start = Builder::new()
        .string("connection_id", CONN_AT_A)
        .string("call_id", CALL)
        .string("media", "audio")
        .string("sdp", SDP_A)
        .base64("ek", &offer.ek[..])
        .raw("suites", "[7]")
        .base64("ek_sig2", &offer.ek_sig2)
        .finish();
    let mut b = w.b();
    assert!(w.ring(&mut b, &offer_from(&w, &start, t0(), t0() + secs(45)), t0()).is_empty());
    assert_eq!(b.ringing().count(), 0);
}

#[test]
fn ringing_is_capped_and_ends_at_exp() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let mut b = w.b();
    let out = w.ring(&mut b, &offer_from(&w, &start, t0(), t0() + secs(600)), t0());
    assert!(matches!(&out[..], [Action::Ring { until, .. }] if *until == t0() + MAX_RING), "{out:?}");
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer_from(&w, &start, t0(), t0() + secs(45)), t0());
    assert!(b.tick(at(t0() + secs(44))).is_empty());
    let out = b.tick(at(t0() + secs(45)));
    assert!(matches!(&out[..], [Action::StopRinging { .. }, Action::Ended { cause: Cause::RingEnded, .. }]), "{out:?}");
    assert!(answer_now(&mut b, &w.b_device, CALL, SDP_B, t0() + secs(46)).is_empty());
    // The same offer again doesn't ring: the call ended here.
    assert!(w.ring(&mut b, &offer_from(&w, &start, t0() + secs(46), t0() + secs(60)), t0() + secs(46)).is_empty());
}

#[test]
fn an_offer_repeated_or_already_ended_does_not_ring() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));
    let mut b = w.b();
    assert_eq!(w.ring(&mut b, &offer, t0()).len(), 1);
    assert!(w.ring(&mut b, &offer, t0() + secs(1)).is_empty());
    // A call.end that came first.
    let mut b = w.b();
    assert!(b.on_message(&end(CALL, "hangup", t0()), &ik_b(), at(t0())).is_empty());
    assert!(w.ring(&mut b, &offer, t0() + secs(1)).is_empty());
}

#[test]
fn ringing_ends_with_the_callers_end_or_a_decline() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer, t0());
    // Candidates from the caller are not used before the member answers.
    assert!(b.on_message(&inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL}"}}"#), t0()), &ik_b(), at(t0())).is_empty());
    let out = b.on_message(&end(CALL, "answered_elsewhere", t0() + secs(2)), &ik_b(), at(t0() + secs(2)));
    assert!(matches!(&out[..], [Action::StopRinging { .. }, Action::Ended { cause: Cause::Peer(Reason::AnsweredElsewhere), .. }]), "{out:?}");
    // An unknown reason is `failed`.
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer, t0());
    let out = b.on_message(&end(CALL, "gone fishing", t0() + secs(2)), &ik_b(), at(t0() + secs(2)));
    assert!(matches!(&out[..], [_, Action::Ended { cause: Cause::Peer(Reason::Failed), .. }]), "{out:?}");
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer, t0());
    let out = b.decline(CALL);
    let (sent, cause) = ended_with(&out).unwrap();
    assert_eq!((reason_of(sent).as_deref(), cause), (Some("decline"), &Cause::Local(Reason::Decline)));
    assert!(b.decline(CALL).is_empty());
}

#[test]
fn one_call_at_a_time() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let (start, _) = placed(&w, &mut a);
    assert_eq!(a.place(&w.a_device, &w.to_b(), "01JB2Z6V9K3M4N5P6Q7R8S9T52", Media::Audio, SDP_A, at(t0())).err(), Some(CallError::Busy));
    // While placing, A doesn't answer another call: it rings, but the
    // answer sends nothing.
    let other = SigningKey::from_bytes(&[0x71; 32]);
    let w2 = World { a_device: other, a_vault: SigningKey::from_bytes(&[0x64; 32]), b_device: SigningKey::from_bytes(&[0x72; 32]), b_vault: SigningKey::from_bytes(&[0x63; 32]) };
    let mut c = w2.a();
    let c_start = start_body_any(&c.place(&w2.a_device, &w2.to_b(), CALL2, Media::Audio, SDP_A, at(t0())).unwrap());
    assert_eq!(w2.ring(&mut a, &offer_from(&w2, &c_start, t0(), t0() + secs(45)), t0()).len(), 1);
    assert!(answer_now(&mut a, &w.a_device, CALL2, SDP_A, t0()).is_empty());
    assert_eq!(a.ringing().count(), 1);
    let (_answer, _) = rung_and_answered(&w, &mut b, &start);
    assert_eq!(b.place(&w.b_device, &w.to_a(), "01JB2Z6V9K3M4N5P6Q7R8S9T52", Media::Audio, SDP_B, at(t0())).err(), Some(CallError::Busy));
    // Bad arguments send nothing.
    let mut c = w.a();
    assert_eq!(c.place(&w.a_device, &w.to_b(), "not-a-ulid", Media::Audio, SDP_A, at(t0())).err(), Some(CallError::Invalid));
    assert_eq!(c.place(&w.a_device, &w.to_b(), CALL, Media::Audio, "", at(t0())).err(), Some(CallError::Invalid));
    assert_eq!(c.place(&w.a_device, &w.to_b(), CALL, Media::Audio, &"x".repeat(MAX_SDP + 1), at(t0())).err(), Some(CallError::Invalid));
    assert_eq!(c.outgoing(), None);
}

#[test]
fn a_call_that_is_set_up_ends_by_either_side() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let (start, _) = placed(&w, &mut a);
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    let _ = a.on_message(&answer_from(&w, &answer, t0() + secs(6)), &ik_a(), at(t0() + secs(6)));
    // Candidates flow once it is set up.
    let ice_msg = inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL}"}}"#), t0() + secs(7));
    assert!(matches!(&a.on_message(&ice_msg, &ik_a(), at(t0() + secs(7)))[..], [Action::Candidates { .. }]));
    assert!(matches!(&b.on_message(&ice_msg, &ik_b(), at(t0() + secs(7)))[..], [Action::Candidates { .. }]));
    let out = a.hang_up(CALL);
    let (sent, cause) = ended_with(&out).unwrap();
    assert_eq!((reason_of(sent).as_deref(), cause), (Some("hangup"), &Cause::Local(Reason::Hangup)));
    let out = b.on_message(&end(CALL, "hangup", t0() + secs(8)), &ik_b(), at(t0() + secs(8)));
    assert!(matches!(&out[..], [Action::Ended { cause: Cause::Peer(Reason::Hangup), .. }]), "{out:?}");
    assert_eq!((a.active(), b.active()), (None, None));
    assert!(a.hang_up(CALL).is_empty() && b.hang_up(CALL).is_empty());
}

#[test]
fn a_response_to_another_request_is_not_the_start_answer() {
    let w = World::new();
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    a.started(CALL, &new_ulid(t0()).unwrap(), at(t0()));
    let other = reply(&new_ulid(t0()).unwrap(), Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0());
    assert!(a.on_message(&other, &ik_a(), at(t0())).is_empty());
    assert!(a.outgoing().is_some());
}

#[test]
fn nothing_secret_is_printed() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let out = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    let printed = format!("{out:?} {a:?}");
    assert!(!printed.contains("caller") && !printed.contains("ek"), "{printed}");
    let start = start_body(&out);
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, at(t0()));
    let _ = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0()), &ik_a(), at(t0()));
    let _ = w.ring(&mut b, &offer_from(&w, &start, t0(), t0() + secs(45)), t0());
    let out = answer_now(&mut b, &w.b_device, CALL, SDP_B, t0());
    let printed = format!("{out:?}");
    assert!(!printed.contains("callee") && !printed.contains("stun"), "{printed}");
}

#[test]
fn a_start_answer_after_30_s_is_not_used_even_before_the_tick() {
    let w = World::new();
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, at(t0()));
    let late = reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(30));
    let out = a.on_message(&late, &ik_a(), at(t0() + secs(30)));
    let (sent, cause) = ended_with(&out).unwrap();
    assert_eq!((reason_of(sent).as_deref(), cause), (Some("hangup"), &Cause::NotPlaced));
    assert!(!out.iter().any(|x| matches!(x, Action::Placed { .. })));
}

#[test]
fn an_answer_needs_a_ringing_call_and_an_sdp() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer_from(&w, &start, t0(), t0() + secs(45)), t0());
    assert!(answer_now(&mut b, &w.b_device, CALL, "", t0()).is_empty());
    assert!(answer_now(&mut b, &w.b_device, CALL, &"x".repeat(MAX_SDP + 1), t0()).is_empty());
    // At exp, even before the tick ends the ring.
    assert!(answer_now(&mut b, &w.b_device, CALL, SDP_B, t0() + secs(45)).is_empty());
    assert!(answer_now(&mut b, &w.b_device, CALL2, SDP_B, t0()).is_empty());
    assert_eq!((b.ringing().count(), b.active()), (1, None));
    assert_eq!(answer_now(&mut b, &w.b_device, CALL, SDP_B, t0() + secs(44)).len(), 4);
}

#[test]
fn at_most_4_calls_ring_at_once() {
    let w = World::new();
    let mut b = w.b();
    for n in 0..=MAX_RINGING {
        let id = format!("01JB2Z6V9K3M4N5P6Q7R8S9T{:02}", 60 + n);
        let mut a = w.a();
        let start = start_body_any(&a.place(&w.a_device, &w.to_b(), &id, Media::Audio, SDP_A, at(t0())).unwrap());
        let out = w.ring(&mut b, &offer_from(&w, &start, t0(), t0() + secs(45)), t0());
        assert_eq!(out.len(), usize::from(n < MAX_RINGING), "{n}");
    }
    assert_eq!(b.ringing().count(), MAX_RINGING);
}

#[test]
fn at_most_32_messages_are_kept_before_the_start_answer() {
    let w = World::new();
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, at(t0()));
    let ice_msg = inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL}"}}"#), t0());
    for _ in 0..EARLY_CAP + 5 {
        assert!(a.on_message(&ice_msg, &ik_a(), at(t0())).is_empty());
    }
    let ring = inner(TYPE_RINGING, &format!(r#"{{"call_id":"{CALL}"}}"#), t0());
    assert!(a.on_message(&ring, &ik_a(), at(t0())).is_empty());
    let out = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(1)), &ik_a(), at(t0() + secs(1)));
    assert_eq!(out.iter().filter(|x| matches!(x, Action::Candidates { .. })).count(), EARLY_CAP);
    assert!(!out.iter().any(|x| matches!(x, Action::PeerRinging { .. })));
    // After the answer, call.ringing is passed on.
    assert!(matches!(&a.on_message(&ring, &ik_a(), at(t0() + secs(2)))[..], [Action::PeerRinging { .. }]));
}

#[test]
fn an_end_while_placing_is_not_lost_behind_the_cap() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, at(t0()));
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    let ice_msg = inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL}"}}"#), t0());
    for _ in 0..EARLY_CAP {
        assert!(a.on_message(&ice_msg, &ik_a(), at(t0())).is_empty());
    }
    // The answer and the end still count, the cap full.
    assert!(a.on_message(&answer_from(&w, &answer, t0() + secs(6)), &ik_a(), at(t0() + secs(6))).is_empty());
    let out = a.on_message(&end(CALL, "hangup", t0() + secs(7)), &ik_a(), at(t0() + secs(7)));
    assert!(matches!(&out[..], [Action::Ended { cause: Cause::Peer(Reason::Hangup), .. }]), "{out:?}");
}

#[test]
fn the_answer_is_kept_outside_the_cap() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, at(t0()));
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    let ice_msg = inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL}"}}"#), t0());
    for _ in 0..EARLY_CAP + 3 {
        let _ = a.on_message(&ice_msg, &ik_a(), at(t0()));
    }
    let _ = a.on_message(&answer_from(&w, &answer, t0() + secs(6)), &ik_a(), at(t0() + secs(6)));
    let out = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(7)), &ik_a(), at(t0() + secs(7)));
    assert!(matches!(&out[out.len() - 2..], [Action::Connected { .. }, Action::SendOnce { .. }]), "{out:?}");
}

#[test]
fn a_placed_call_ends_at_the_start_answers_exp() {
    let w = World::new();
    let mut a = w.a();
    // Placed at t0 + 1 s; the answer's exp is t0 + 45 s, its ts t0 + 1 s.
    let _ = placed(&w, &mut a);
    assert!(a.tick(at(t0() + secs(44))).is_empty());
    let out = a.tick(at(t0() + secs(45)));
    let (sent, cause) = ended_with(&out).unwrap();
    assert_eq!((reason_of(sent).as_deref(), cause), (Some("timeout"), &Cause::Local(Reason::Timeout)));
    assert_eq!(a.outgoing(), None);
    // A start answer without exp, or one already passed, doesn't place it.
    for body in [without(&start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), "exp"), with(&start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), "exp", &format!("\"{}\"", format_ts(t0())))] {
        let mut a = w.a();
        let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
        let id = new_ulid(t0()).unwrap();
        a.started(CALL, &id, at(t0()));
        let out = a.on_message(&reply(&id, Status::Ok, &body, t0() + secs(1)), &ik_a(), at(t0() + secs(1)));
        assert!(matches!(ended_with(&out), Some((_, Cause::BadStartAnswer))), "{out:?}");
    }
}

#[test]
fn a_call_start_never_reported_sent_is_given_up_too() {
    let w = World::new();
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    assert!(a.tick(at(t0() + secs(10))).is_empty(), "no id to send again under");
    let out = a.tick(at(t0() + secs(30)));
    assert!(matches!(ended_with(&out), Some((_, Cause::NotPlaced))), "{out:?}");
    assert!(a.place(&w.a_device, &w.to_b(), CALL2, Media::Audio, SDP_A, at(t0() + secs(31))).is_ok());
}

#[test]
fn a_late_tick_sends_one_retransmission() {
    let w = World::new();
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    a.started(CALL, &new_ulid(t0()).unwrap(), at(t0()));
    assert_eq!(a.tick(at(t0() + secs(25))).len(), 1);
    assert!(a.tick(at(t0() + secs(26))).is_empty());
}

#[test]
fn an_offer_for_the_call_in_progress_does_not_ring() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let (start, _) = placed(&w, &mut a);
    let _ = rung_and_answered(&w, &mut b, &start);
    assert!(w.ring(&mut b, &offer_from(&w, &start, t0() + secs(6), t0() + secs(46)), t0() + secs(6)).is_empty());
    assert_eq!(b.ringing().count(), 0);
}

#[test]
fn the_callers_candidates_while_ringing_come_after_the_answer() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer_from(&w, &start, t0(), t0() + secs(45)), t0());
    let ice_msg = inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL}","n":1}}"#), t0());
    for _ in 0..EARLY_CAP + 2 {
        assert!(b.on_message(&ice_msg, &ik_b(), at(t0())).is_empty());
    }
    let out = answer_now(&mut b, &w.b_device, CALL, SDP_B, t0() + secs(2));
    assert!(matches!(&out[..4], [Action::StopRinging { .. }, Action::Send { kind: TYPE_ANSWER, .. }, Action::Connected { .. }, Action::SendOnce { .. }]), "{out:?}");
    assert_eq!(out[4..].iter().filter(|x| matches!(x, Action::Candidates { .. })).count(), EARLY_CAP);
    assert_eq!(out.len(), 4 + EARLY_CAP);
}

#[test]
fn an_unknown_refusal_code_is_other() {
    let w = World::new();
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, at(t0()));
    let out = a.on_message(&reply(&id, Status::Error { code: "bad\u{1b}[2J".into(), message: None }, "{}", t0()), &ik_a(), at(t0()));
    assert!(matches!(&out[..], [Action::Ended { cause: Cause::Refused("other"), .. }]), "{out:?}");
}

#[test]
fn the_first_answer_before_the_start_answer_is_the_one_used() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, at(t0()));
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    let genuine = answer_from(&w, &answer, t0() + secs(6));
    let forged = inner(TYPE_ANSWER, &with(&genuine.body, "confirm", &format!("\"{}\"", b64(&[0u8; 32]))), t0() + secs(6));
    let _ = a.on_message(&genuine, &ik_a(), at(t0() + secs(6)));
    let _ = a.on_message(&forged, &ik_a(), at(t0() + secs(6)));
    let out = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(7)), &ik_a(), at(t0() + secs(7)));
    assert!(matches!(&out[..], [Action::Placed { .. }, Action::Connected { .. }, Action::SendOnce { .. }]), "{out:?}");
}

#[test]
fn without_the_sdp_check_of_dc3_nothing_rings_and_no_answer_is_used() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));
    // The only check outside tests in this part refuses: the genuine offer
    // doesn't ring and nothing is sent.
    let mut b = live(CallEngine::new(no_sdp_yet));
    assert!(w.ring(&mut b, &offer, t0()).is_empty());
    assert_eq!(b.ringing().count(), 0);
    // And a caller with it ends a genuine answer not_encrypted, the
    // answer to this very call (it would connect with an SDP check).
    let mut a = live(CallEngine::new(no_sdp_yet));
    let (start, _) = placed(&w, &mut a);
    let mut b = w.b();
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    let out = a.on_message(&answer_from(&w, &answer, t0() + secs(6)), &ik_a(), at(t0() + secs(6)));
    let (sent, cause) = ended_with(&out).unwrap();
    assert_eq!((reason_of(sent).as_deref(), cause), (Some("not_encrypted"), &Cause::NotEncrypted));
    assert!(!out.iter().any(|x| matches!(x, Action::Connected { .. })));
}

#[test]
fn the_sdp_check_runs_after_the_signatures_and_the_suite() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let good = offer_from(&w, &start, t0(), t0() + secs(45));
    let seen = || SDP_SEEN.with(|s| std::mem::take(&mut *s.borrow_mut()));
    let mut b = live(CallEngine::new(sdp_refuse_and_record));
    let _ = seen();
    // A forged vouch, another connection, an offer without suites: not
    // asked.
    for bad in [
        with(&good.body, "vault_sig2", &format!("\"{}\"", b64(&[0u8; 64]))),
        with(&good.body, "connection_id", "\"other\""),
        without(&good.body, "suites"),
    ] {
        assert!(w.ring(&mut b, &inner(TYPE_OFFER, &bad, t0()), t0()).is_empty());
    }
    assert!(seen().is_empty());
    // The genuine offer: asked, with the caller's SDP and the call's
    // media; refused, it doesn't ring and sends nothing.
    assert!(w.ring(&mut b, &good, t0()).is_empty());
    assert_eq!(seen(), vec![(Media::Audio, SDP_A.to_owned())]);
    assert_eq!(b.ringing().count(), 0);
    // As caller: a forged answer isn't asked; the genuine one is, with
    // the callee's SDP.
    for forged in [true, false] {
        let mut a = live(CallEngine::new(sdp_refuse_and_record));
        let (start, _) = placed(&w, &mut a);
        let mut b2 = w.b();
        let (answer, _) = rung_and_answered(&w, &mut b2, &start);
        let genuine = answer_from(&w, &answer, t0() + secs(6));
        let m = if forged { inner(TYPE_ANSWER, &with(&genuine.body, "confirm", &format!("\"{}\"", b64(&[0u8; 32]))), t0() + secs(6)) } else { genuine };
        let out = a.on_message(&m, &ik_a(), at(t0() + secs(6)));
        assert!(matches!(ended_with(&out), Some((_, Cause::NotEncrypted))), "{out:?}");
        let want = if forged { vec![] } else { vec![(Media::Audio, SDP_B.to_owned())] };
        assert_eq!(seen(), want, "forged: {forged}");
    }
}

// ---------------------------------------------------------------------------
// The keep-alive and the session rules.

/// A and B with the call set up, at t0 + 6 s (A) and t0 + 5 s (B).
pub(super) fn connected(w: &World) -> (CallEngine, CallEngine) {
    let (mut a, mut b) = (w.a(), w.b());
    let (start, _) = placed(w, &mut a);
    let (answer, _) = rung_and_answered(w, &mut b, &start);
    let out = a.on_message(&answer_from(w, &answer, t0() + secs(6)), &ik_a(), at(t0() + secs(6)));
    assert!(matches!(&out[..], [Action::Connected { .. }, Action::SendOnce { .. }]), "{out:?}");
    (a, b)
}

pub(super) fn keepalives(out: &[Action]) -> usize {
    out.iter().filter(|x| matches!(x, Action::SendOnce { kind: TYPE_KEEPALIVE, .. })).count()
}

#[test]
fn a_keepalive_every_30_s_while_the_call_is_active() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    assert_eq!(keepalives(&a.tick(at(t0() + secs(35)))), 0);
    let out = a.tick(at(t0() + secs(36)));
    assert!(matches!(&out[..], [k] if is_keepalive(k, t0() + secs(36))), "{out:?}");
    // A late tick sends one, and the next is 30 s after it.
    assert_eq!(keepalives(&b.tick(at(t0() + secs(200)))), 1);
    assert_eq!(keepalives(&b.tick(at(t0() + secs(229)))), 0);
    assert_eq!(keepalives(&b.tick(at(t0() + secs(230)))), 1);
    // None once the call ended, and none for a call only ringing or placed.
    let _ = a.hang_up(CALL);
    assert_eq!(keepalives(&a.tick(at(t0() + secs(300)))), 0);
    let mut c = w.a();
    let _ = placed(&w, &mut c);
    assert_eq!(keepalives(&c.tick(at(t0() + secs(40)))), 0);
}

/// The keep-alive runs on both clocks: a wall clock set back doesn't hold
/// it, and a sleep the monotonic clock doesn't count doesn't either. Its
/// `exp` is the wall clock's.
#[test]
fn the_keepalive_runs_on_both_clocks() {
    let w = World::new();
    // B answered at t0 + 5 s on both clocks.
    let (_, mut b) = connected(&w);
    let back = t0() - TimeDelta::hours(1);
    assert_eq!(keepalives(&b.tick(at2(back, secs(34)))), 0);
    let out = b.tick(at2(back, secs(35)));
    assert!(matches!(&out[..], [k] if is_keepalive(k, back)), "{out:?}");
    let (_, mut b) = connected(&w);
    assert_eq!(keepalives(&b.tick(at2(t0() + secs(34), secs(6)))), 0);
    assert_eq!(keepalives(&b.tick(at2(t0() + secs(35), secs(6)))), 1);
}

#[test]
fn without_a_session_no_call_is_placed_rung_or_answered() {
    let w = World::new();
    let mut a = CallEngine::new(sdp_any);
    assert_eq!(a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).err(), Some(CallError::NoSession));
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));
    let mut b = CallEngine::new(sdp_any);
    assert!(w.ring(&mut b, &offer, t0()).is_empty());
    // It rings, the session ends: it stops at once, with nothing sent.
    let mut b = w.b();
    assert_eq!(w.ring(&mut b, &offer, t0()).len(), 1);
    let out = b.set_session(false);
    assert!(matches!(&out[..], [Action::StopRinging { .. }, Action::Ended { cause: Cause::SessionEnded, .. }]), "{out:?}");
    assert!(answer_now(&mut b, &w.b_device, CALL, SDP_B, t0() + secs(1)).is_empty());
    // A live session again doesn't bring that call back.
    let _ = b.set_session(true);
    assert!(w.ring(&mut b, &offer, t0() + secs(2)).is_empty());
    // An offer taken to be confirmed when the session ends: not answered.
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer, t0());
    let taken = b.take_ringing(CALL, at(t0() + secs(1))).unwrap();
    let _ = b.set_session(false);
    assert!(b.take_ringing(CALL, at(t0() + secs(1))).is_none());
    assert_eq!(b.answer(&w.b_device, taken.offer, SDP_B, at(t0() + secs(1))).err(), Some(NotAnswered::NotWaiting));
}

#[test]
fn a_call_in_progress_outlives_an_expired_session() {
    let w = World::new();
    let (mut a, _b) = connected(&w);
    assert!(a.set_session(false).is_empty());
    assert_eq!(a.active(), Some(CALL));
    assert!(a.needs_collect());
    assert_eq!(keepalives(&a.tick(at(t0() + secs(36)))), 1);
    let ice_msg = inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL}"}}"#), t0() + secs(37));
    assert!(matches!(&a.on_message(&ice_msg, &ik_a(), at(t0() + secs(37)))[..], [Action::Candidates { .. }]));
    let out = a.on_message(&end(CALL, "hangup", t0() + secs(38)), &ik_a(), at(t0() + secs(38)));
    assert!(matches!(&out[..], [Action::Ended { .. }]));
    assert!(!a.needs_collect());
    // An outgoing call placed in a session goes on after it, too.
    let mut c = w.a();
    let _ = placed(&w, &mut c);
    assert!(c.set_session(false).is_empty());
    assert!(c.outgoing().is_some() && c.needs_collect());
}

/// CALLS-PLAN §14.2 "Sessions": access ended on purpose ends the call
/// `unavailable`.
#[test]
fn ending_access_on_purpose_ends_the_call_unavailable_first() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    for e in [&mut a, &mut b] {
        let out = e.end_access();
        let (sent, cause) = ended_with(&out).unwrap();
        assert_eq!((reason_of(sent).as_deref(), cause), (Some("unavailable"), &Cause::AccessEnded));
        assert_eq!(e.active(), None);
        assert_eq!(e.place(&w.a_device, &w.to_b(), CALL2, Media::Audio, SDP_A, at(t0())).err(), Some(CallError::NoSession));
    }
    let mut c = w.a();
    let _ = placed(&w, &mut c);
    assert!(matches!(ended_with(&c.end_access()), Some((Some(_), Cause::AccessEnded))));
    assert!(w.a().end_access().is_empty());
    // A call whose start isn't reported sent yet: ended, and its late
    // report gives the end to send after the start, as for a hang-up.
    let mut c = w.a();
    let _ = c.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    assert!(matches!(ended_with(&c.end_access()), Some((Some(_), Cause::AccessEnded))));
    let out = c.started(CALL, &new_ulid(t0()).unwrap(), at(t0()));
    assert!(matches!(&out[..], [Action::Send { kind: TYPE_END, body }] if field(body, "reason") == "unavailable"), "{out:?}");
    // A hang-up's late report still gives `hangup`.
    let mut c = w.a();
    let _ = c.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    let _ = c.hang_up(CALL);
    let out = c.started(CALL, &new_ulid(t0()).unwrap(), at(t0()));
    assert!(matches!(&out[..], [Action::Send { kind: TYPE_END, body }] if field(body, "reason") == "hangup"), "{out:?}");
}

/// The call ended by `end_access` is remembered: a sweep after it (the
/// vault may still list it) doesn't end it again.
#[test]
fn a_call_ended_by_end_access_is_not_swept_again() {
    let w = World::new();
    let listed_active = call_list(&format_ts(t0()), &[listed(CALL, "out", "active", &format_ts(t0() + secs(60)), Some("dev-1"))]);
    let (mut a, _) = connected(&w);
    assert!(ended_with(&a.end_access()).is_some());
    assert!(a.sweep(&listed_active, "dev-1").unwrap().is_empty());
    // A device that never had it ends it.
    let out = w.a().sweep(&listed_active, "dev-1").unwrap();
    assert!(matches!(ended_with(&out), Some((Some(_), Cause::Stale(Reason::Failed)))), "{out:?}");
}

pub(super) fn call_list(now: &str, calls: &[String]) -> String {
    format!(r#"{{"v":2,"now":"{now}","calls":[{}]}}"#, calls.join(","))
}

pub(super) fn listed(id: &str, direction: &str, state: &str, exp: &str, device: Option<&str>) -> String {
    let device = device.map(|d| format!(r#","device_id":"{d}""#)).unwrap_or_default();
    format!(r#"{{"call_id":"{id}","connection_id":"c","direction":"{direction}","media":"audio","state":"{state}","started_at":"2030-03-17T17:46:00.000Z","exp":"{exp}"{device}}}"#)
}

#[test]
fn the_sweep_at_start_ends_this_devices_stale_calls_only() {
    let w = World::new();
    let (now, past, ahead) = (format_ts(t0()), format_ts(t0() - secs(60)), format_ts(t0() + secs(60)));
    let (now, past, ahead) = (now.as_str(), past.as_str(), ahead.as_str());
    let ids = ["01JB2Z6V9K3M4N5P6Q7R8S9T71", "01JB2Z6V9K3M4N5P6Q7R8S9T72", "01JB2Z6V9K3M4N5P6Q7R8S9T73", "01JB2Z6V9K3M4N5P6Q7R8S9T74", "01JB2Z6V9K3M4N5P6Q7R8S9T75", "01JB2Z6V9K3M4N5P6Q7R8S9T76"];
    let body = call_list(
        now,
        &[
            listed(ids[0], "in", "active", ahead, Some("dev-1")),   // ours, active: failed
            listed(ids[1], "out", "ringing", past, Some("dev-1")),  // ours, out, past exp: timeout
            listed(ids[2], "out", "ringing", ahead, Some("dev-1")), // ours, still within exp
            listed(ids[2], "out", "ringing", now, Some("dev-1")).replace(ids[2], "01JB2Z6V9K3M4N5P6Q7R8S9T77"), // ours, at exp: timeout
            listed(ids[3], "in", "active", ahead, Some("dev-2")),   // another device's
            listed(ids[4], "in", "ringing", past, None),            // rings on every device
            listed("01JB2Z6V9K3M4N5P6Q7R8S9T78", "in", "ringing", past, Some("dev-1")), // incoming: never by this rule
            listed(ids[5], "out", "ended", past, Some("dev-1")),    // over
        ],
    );
    let mut a = w.a();
    let out = a.sweep(&body, "dev-1").unwrap();
    let ended: Vec<(String, Option<String>, Cause)> = out
        .chunks(2)
        .map(|p| match p {
            [Action::Send { kind: TYPE_END, body }, Action::Ended { call_id, cause }] => (call_id.clone(), Some(field(body, "reason")), cause.clone()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        ended,
        vec![
            (ids[0].to_string(), Some("failed".to_string()), Cause::Stale(Reason::Failed)),
            (ids[1].to_string(), Some("timeout".to_string()), Cause::Stale(Reason::Timeout)),
            ("01JB2Z6V9K3M4N5P6Q7R8S9T77".to_string(), Some("timeout".to_string()), Cause::Stale(Reason::Timeout)),
        ]
    );
    // A second sweep ends none of them again: they ended here.
    assert!(a.sweep(&body, "dev-1").unwrap().is_empty());
    // Skipped while a call is in progress here, and says so; nothing
    // without a device id.
    let (mut c, _) = connected(&w);
    assert!(c.sweep(&body, "dev-1").is_none());
    assert!(w.a().sweep(&body, "").unwrap().is_empty());
    // Nor while a call rings here.
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer_from(&w, &start, t0(), t0() + secs(45)), t0());
    assert!(b.sweep(&body, "dev-1").is_none());
    // Once none is, it runs.
    let _ = b.decline(CALL);
    assert_eq!(b.sweep(&body, "dev-1").unwrap().len(), 6);
    // A list without `now` is not judged by this device's clock.
    assert!(w.a().sweep(&body.replacen(&format!(r#""now":"{now}","#), "", 1), "dev-1").unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Answering after the connection is read again (`Incoming::confirm`).

/// `confirm`'s answer for a contact whose key changed.
fn refused() -> NotConfirmed {
    NotConfirmed { error: CallError::Refused, again: None }
}

/// The driver reads the connection again before answering: what it takes
/// out can't be taken twice, isn't there while another call is placed
/// here, and, if the reading doesn't confirm the caller, the call ends
/// `not_encrypted` and isn't answered.
#[test]
fn an_offer_is_answered_only_once_confirmed() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));

    // Not confirmed: ended, nothing answered.
    let mut b = w.b();
    assert_eq!(w.ring(&mut b, &offer, t0()).len(), 1);
    assert!(b.not_confirmed(CALL, refused()).is_empty(), "not being confirmed: nothing");
    let taken = b.take_ringing(CALL, at(t0() + secs(1))).expect("it rings");
    assert!(b.take_ringing(CALL, at(t0() + secs(1))).is_none(), "taken once");
    let out = b.not_confirmed(CALL, refused());
    assert!(matches!(ended_with(&out), Some((Some(_), Cause::NotEncrypted))), "{out:?}");
    assert!(matches!(&out[0], Action::StopRinging { .. }));
    assert_eq!(b.answer(&w.b_device, taken.offer, SDP_B, at(t0() + secs(2))).err(), Some(NotAnswered::NotWaiting), "ended: nothing to answer");
    assert_eq!(b.ringing().count(), 0);

    // An SDP that isn't valid: nothing sent, and it rings again.
    let mut b = w.b();
    assert_eq!(w.ring(&mut b, &offer, t0()).len(), 1);
    let taken = b.take_ringing(CALL, at(t0() + secs(1))).unwrap();
    assert_eq!(b.answer(&w.b_device, taken.offer, "", at(t0() + secs(1))).err(), Some(NotAnswered::BadSdp));
    let out = answer_now(&mut b, &w.b_device, CALL, SDP_B, t0() + secs(2));
    assert!(out.iter().any(|x| matches!(x, Action::Connected { .. })), "answered after all: {out:?}");

    // The reading failed (a timeout): the offer goes back, and the member
    // can answer again.
    let mut b = w.b();
    assert_eq!(w.ring(&mut b, &offer, t0()).len(), 1);
    let taken = b.take_ringing(CALL, at(t0() + secs(1))).unwrap();
    assert!(b.take_ringing(CALL, at(t0() + secs(1))).is_none());
    assert!(b.not_confirmed(CALL, NotConfirmed { error: CallError::Session(crate::session::SessionError::TimedOut), again: Some(Box::new(taken)) }).is_empty());
    let out = answer_now(&mut b, &w.b_device, CALL, SDP_B, t0() + secs(2));
    assert!(out.iter().any(|x| matches!(x, Action::Connected { .. })), "answered after all: {out:?}");

    // Past its ring time: nothing to take.
    let mut b = w.b();
    assert_eq!(w.ring(&mut b, &offer, t0()).len(), 1);
    assert!(b.take_ringing(CALL, at(t0() + secs(45))).is_none());

    // Busy here: nothing to take.
    let mut b = w.b();
    assert_eq!(w.ring(&mut b, &offer, t0()).len(), 1);
    let _ = b.place(&w.b_device, &w.to_a(), CALL2, Media::Audio, SDP_B, at(t0())).unwrap();
    assert!(b.take_ringing(CALL, at(t0() + secs(1))).is_none());
}

/// An offer checked from one event isn't taken for another: a different
/// call, connection or `peer_ik` doesn't ring.
#[test]
fn a_checked_offer_rings_only_for_its_own_event() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));
    let a_ik = w.a_vault.verifying_key().to_bytes();
    for (what, edit) in [
        ("call_id", (r#""call_id":"01JB2Z6V9K3M4N5P6Q7R8S9T51""#, r#""call_id":"01JB2Z6V9K3M4N5P6Q7R8S9T52""#)),
        ("connection_id", (r#""connection_id":"conn-of-a""#, r#""connection_id":"conn-of-c""#)),
    ] {
        let mut other = offer.clone();
        assert!(other.body.contains(edit.0), "{what}");
        other.body = Zeroizing::new(other.body.replace(edit.0, edit.1));
        let checked = w.checked_at_b(&offer, a_ik).unwrap();
        let mut b = w.b();
        assert!(b.on_offer(&other, checked, &ik_b(), at(t0()), at(t0())).is_empty(), "{what}");
    }
    let mut checked = w.checked_at_b(&offer, a_ik).unwrap();
    checked.peer_ik = SigningKey::from_bytes(&[0x70; 32]).verifying_key().to_bytes();
    let mut b = w.b();
    assert!(b.on_offer(&offer, checked, &ik_b(), at(t0()), at(t0())).is_empty(), "peer_ik");
    let checked = w.checked_at_b(&offer, a_ik).unwrap();
    assert_eq!(b.on_offer(&offer, checked, &ik_b(), at(t0()), at(t0())).len(), 1, "its own event rings");
}

/// `offer_fields` takes only a `call.offer` event, and prints nothing of it.
#[test]
fn offer_fields_of_an_event() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));
    let f = offer_fields(&offer).unwrap();
    assert_eq!((f.connection_id(), f.share().call_id), (CONN_AT_B, CALL));
    assert_eq!(format!("{f:?}"), "OfferFields { .. }");
    let mut not_offer = offer.clone();
    not_offer.kind = TYPE_ANSWER.into();
    assert!(offer_fields(&not_offer).is_none());
    let mut answer = offer.clone();
    answer.response = Some(Response { re: answer.id.clone(), status: Status::Ok });
    assert!(offer_fields(&answer).is_none());
}

// ---------------------------------------------------------------------------
// Time: both clocks.

/// The wall clock set back an hour: the call being placed is given up, the
/// placed one stops ringing at the peer, and an incoming one stops ringing,
/// each by the monotonic clock.
#[test]
fn a_wall_clock_set_back_holds_no_call_open() {
    let w = World::new();
    let back = t0() - TimeDelta::hours(1);
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    a.started(CALL, &new_ulid(t0()).unwrap(), at(t0()));
    let out = a.tick(at2(back, secs(30)));
    assert!(matches!(ended_with(&out), Some((Some(_), Cause::NotPlaced))), "{out:?}");
    let mut a = w.a();
    let (start, _) = placed(&w, &mut a);
    assert!(a.tick(at2(back, secs(44))).is_empty());
    let out = a.tick(at2(back, secs(45)));
    assert!(matches!(ended_with(&out), Some((_, Cause::Local(Reason::Timeout)))), "{out:?}");
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer_from(&w, &start, t0(), t0() + secs(45)), t0());
    assert!(b.take_ringing(CALL, at2(back, secs(45))).is_none(), "over");
    let out = b.tick(at2(back, secs(45)));
    assert!(matches!(&out[..], [Action::StopRinging { .. }, Action::Ended { cause: Cause::RingEnded, .. }]), "{out:?}");
}

/// A sleep the monotonic clock doesn't count: the wall clock ends the ring.
#[test]
fn a_sleep_the_monotonic_clock_does_not_count_ends_the_ring() {
    let w = World::new();
    let mut a = w.a();
    let (start, _) = placed(&w, &mut a);
    let out = a.tick(at2(t0() + secs(45), secs(2)));
    assert!(matches!(ended_with(&out), Some((_, Cause::Local(Reason::Timeout)))), "{out:?}");
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer_from(&w, &start, t0(), t0() + secs(600)), t0());
    assert_eq!(b.tick(at2(t0() + secs(90), secs(2))).len(), 2);
}

/// An offer rings from when its event was received, not from when the
/// driver passed it on; one past its exp doesn't ring.
#[test]
fn an_offer_rings_from_its_receipt() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let a_ik = w.a_vault.verifying_key().to_bytes();
    // Received at t0, passed on 10 s later: 90 s from t0.
    let offer = offer_from(&w, &start, t0(), t0() + secs(600));
    let mut b = w.b();
    let out = b.on_offer(&offer, w.checked_at_b(&offer, a_ik).unwrap(), &ik_b(), at(t0()), at(t0() + secs(10)));
    assert!(matches!(&out[..], [Action::Ring { until, .. }] if *until == t0() + MAX_RING), "{out:?}");
    assert!(b.tick(at(t0() + secs(89))).is_empty());
    assert_eq!(b.tick(at(t0() + secs(90))).len(), 2);
    // Received 40 s after its ts (or on a clock 40 s fast): it rings
    // exp − ts from then, whatever this clock says of its exp (§10.10).
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));
    let mut b = w.b();
    let out = w.ring(&mut b, &offer, t0() + secs(40));
    assert!(matches!(&out[..], [Action::Ring { until, .. }] if *until == t0() + secs(85)), "{out:?}");
    assert!(b.tick(at(t0() + secs(84))).is_empty());
    assert_eq!(b.tick(at(t0() + secs(85))).len(), 2);
    // Received at its exp, or with its ring over by the time it is passed
    // on: it doesn't ring.
    let mut b = w.b();
    assert!(w.ring(&mut b, &offer, t0() + secs(45)).is_empty());
    let out = b.on_offer(&offer, w.checked_at_b(&offer, a_ik).unwrap(), &ik_b(), at2(t0() - secs(60), TimeDelta::zero()), at2(t0() - secs(60), secs(45)));
    assert!(out.is_empty(), "{out:?}");
}

/// An answer handled after the outgoing ring is over (on waking, before
/// the tick) isn't used: the deadline is applied first.
#[test]
fn an_answer_after_the_ring_is_over_is_not_used() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let (start, _) = placed(&w, &mut a);
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    let out = a.on_message(&answer_from(&w, &answer, t0() + secs(6)), &ik_a(), at(t0() + secs(50)));
    let (sent, cause) = ended_with(&out).unwrap();
    assert_eq!((reason_of(sent).as_deref(), cause), (Some("timeout"), &Cause::Local(Reason::Timeout)));
    assert!(!out.iter().any(|x| matches!(x, Action::Connected { .. })), "{out:?}");
    // An offer handled late too: the rings due end first.
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer_from(&w, &start, t0(), t0() + secs(45)), t0());
    let other = SigningKey::from_bytes(&[0x71; 32]);
    let w2 = World { a_device: other, a_vault: SigningKey::from_bytes(&[0x63; 32]), b_device: SigningKey::from_bytes(&[0x72; 32]), b_vault: SigningKey::from_bytes(&[0x64; 32]) };
    let mut c = w2.a();
    let c_start = start_body_any(&c.place(&w2.a_device, &w2.to_b(), CALL2, Media::Audio, SDP_A, at(t0() + secs(50))).unwrap());
    let out = w2.ring(&mut b, &offer_from(&w2, &c_start, t0() + secs(50), t0() + secs(90)), t0() + secs(50));
    assert!(matches!(&out[..], [Action::StopRinging { call_id }, Action::Ended { .. }, Action::Ring { .. }] if call_id == CALL), "{out:?}");
}

/// The candidates kept are passed on whatever their age: the session
/// checked their exp on delivery, and a late answer still needs them.
#[test]
fn a_late_answer_still_gets_the_candidates_kept() {
    let w = World::new();
    let ice_until = |exp: DateTime<Utc>| {
        let mut m = inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL}"}}"#), t0());
        m.exp = Some(exp);
        m
    };
    // The caller: kept before the start answer, which comes after their exp.
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, at(t0()));
    assert!(a.on_message(&ice_until(t0() + secs(5)), &ik_a(), at(t0())).is_empty());
    let out = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(8)), &ik_a(), at(t0() + secs(8)));
    assert!(matches!(&out[..], [Action::Placed { .. }, Action::Candidates { .. }]), "{out:?}");
    // The callee: kept while it rings; the member answers at 35 s, after
    // their 30 s.
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer_from(&w, &start, t0(), t0() + secs(45)), t0());
    for _ in 0..2 {
        assert!(b.on_message(&ice_until(t0() + secs(30)), &ik_b(), at(t0())).is_empty());
    }
    let out = answer_now(&mut b, &w.b_device, CALL, SDP_B, t0() + secs(35));
    assert_eq!(out.iter().filter(|x| matches!(x, Action::Candidates { .. })).count(), 2, "{out:?}");
}

// ---------------------------------------------------------------------------
// The caller's ring time, the withheld copy and refusals.

/// The caller's ring: the start answer's exp minus its ts, at most 90 s,
/// counted from when the answer came.
#[test]
fn the_callers_ring_is_the_answers_exp_minus_its_ts_capped() {
    let w = World::new();
    for (exp, ts, now, ends) in [(45, 1, 5, 49), (600, 1, 1, 91)] {
        let mut a = w.a();
        let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
        let id = new_ulid(t0()).unwrap();
        a.started(CALL, &id, at(t0()));
        let body = with(&start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), "exp", &format!("\"{}\"", format_ts(t0() + secs(exp))));
        let out = a.on_message(&reply(&id, Status::Ok, &body, t0() + secs(ts)), &ik_a(), at(t0() + secs(now)));
        assert!(matches!(&out[..], [Action::Placed { .. }]), "{out:?}");
        assert!(a.tick(at(t0() + secs(ends - 1))).is_empty(), "{exp}");
        assert!(matches!(ended_with(&a.tick(at(t0() + secs(ends)))), Some((_, Cause::Local(Reason::Timeout)))), "{exp}");
    }
}

/// A withheld copy is kept without the servers that carry a credential.
#[test]
fn a_withheld_copy_keeps_no_credentials() {
    let w = World::new();
    let config = format!(
        r#"{{"v":1,"call_id":"{CALL}","exp":{},"ice_servers":[{{"urls":["stun:stun.example.org:3478"]}},{{"urls":["turn:turn.example.org:3478"],"username":"u","credential":"c"}}]}}"#,
        t0().timestamp() + 3600
    );
    let sig = sign(&w.a_vault, LABEL_ICE, config.as_bytes());
    let base = Builder::new().string("call_id", CALL).string("exp", &format_ts(t0() + secs(45))).string("ice_config", &b64(config.as_bytes())).string("ice_sig", &b64(&sig)).finish();
    for (withheld, servers) in [(false, 2), (true, 1)] {
        let mut a = w.a();
        let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
        let id = new_ulid(t0()).unwrap();
        a.started(CALL, &id, at(t0()));
        let body = if withheld { base.replacen('{', r#"{"withheld":true,"#, 1) } else { base.clone() };
        let out = a.on_message(&reply(&id, Status::Ok, &body, t0() + secs(1)), &ik_a(), at(t0() + secs(1)));
        let [Action::Placed { ice, withheld: w2, .. }] = &out[..] else { panic!("{out:?}") };
        assert_eq!((*w2, ice.servers().len()), (withheld, servers));
        assert!(ice.servers().iter().all(|s| !withheld || s.urls()[0].starts_with("stun:")));
    }
}

/// `owner_check_required` ends the call as held, for the driver to tell
/// the access; the other codes are kept (bad_request for the driver's
/// placing again).
#[test]
fn a_held_vault_refuses_call_start() {
    let w = World::new();
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, at(t0()));
    let out = a.on_message(&reply(&id, Status::Error { code: OWNER_CHECK_REQUIRED.into(), message: None }, "{}", t0()), &ik_a(), at(t0()));
    assert!(matches!(&out[..], [Action::Ended { cause: Cause::Held, .. }]), "{out:?}");
    // §10.10's codes, named here (not read from the list under test).
    for code in ["bad_request", "busy", "calls_off", "connection_unavailable", "exists", "internal", "not_found", "session_required"] {
        assert!(START_CODES.contains(&code), "{code}");
    }
    for code in START_CODES {
        let mut a = w.a();
        let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
        a.started(CALL, &id, at(t0()));
        let out = a.on_message(&reply(&id, Status::Error { code: (*code).into(), message: None }, "{}", t0()), &ik_a(), at(t0()));
        assert!(matches!(&out[..], [Action::Ended { cause: Cause::Refused(c), .. }] if c == code), "{out:?}");
    }
}

// ---------------------------------------------------------------------------
// The driver's contract.

#[test]
fn started_after_the_end_sends_hangup_and_counts_once() {
    let w = World::new();
    // Given up before the driver reported the start sent.
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    let _ = a.tick(at(t0() + secs(30)));
    let out = a.started(CALL, &new_ulid(t0()).unwrap(), at(t0() + secs(31)));
    assert_eq!(out.iter().map(|x| match x { Action::Send { kind: TYPE_END, body } => reason_of(Some(body)), _ => None }).collect::<Vec<_>>(), [Some("hangup".to_owned())]);
    assert!(a.started(CALL, &new_ulid(t0()).unwrap(), at(t0() + secs(31))).is_empty(), "once");
    // Hung up before it.
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    let _ = a.hang_up(CALL);
    assert_eq!(a.started(CALL, &new_ulid(t0()).unwrap(), at(t0())).len(), 1);
    // A second report, or one for another call: nothing.
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    let id = new_ulid(t0()).unwrap();
    assert!(a.started(CALL2, &id, at(t0())).is_empty());
    assert!(a.started(CALL, &id, at(t0())).is_empty());
    assert!(a.started(CALL, &new_ulid(t0() + secs(1)).unwrap(), at(t0() + secs(5))).is_empty());
    // The first id and time hold: sent again at 10 s, under it.
    assert!(matches!(&a.tick(at(t0() + secs(10)))[..], [Action::Retransmit { id: i, .. }] if *i == id));
}

#[test]
fn a_start_that_never_went_ends_the_call_without_a_word() {
    let w = World::new();
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    assert!(a.start_failed(CALL2).is_empty(), "another call");
    let out = a.start_failed(CALL);
    assert!(matches!(&out[..], [Action::Ended { cause: Cause::NotPlaced, .. }]), "{out:?}");
    assert_eq!(a.outgoing(), None);
    assert!(a.started(CALL, &new_ulid(t0()).unwrap(), at(t0())).is_empty(), "nothing to end");
    // Not for one reported sent.
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    a.started(CALL, &new_ulid(t0()).unwrap(), at(t0()));
    assert!(a.start_failed(CALL).is_empty());
    assert_eq!(a.outgoing(), Some(CALL));
}

#[test]
fn an_answer_that_never_went_ends_the_call_failed() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let (start, _) = placed(&w, &mut a);
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    assert!(a.answer_failed(CALL).is_empty(), "not answered here");
    let _ = a.on_message(&answer_from(&w, &answer, t0() + secs(6)), &ik_a(), at(t0() + secs(6)));
    assert!(a.answer_failed(CALL).is_empty(), "placed here");
    assert!(b.answer_failed(CALL2).is_empty());
    let out = b.answer_failed(CALL);
    let (sent, cause) = ended_with(&out).unwrap();
    assert_eq!((reason_of(sent).as_deref(), cause), (Some("failed"), &Cause::Local(Reason::Failed)));
    assert_eq!(b.active(), None);
}

#[test]
fn answer_says_why_it_did_nothing() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer, t0());
    let taken = b.take_ringing(CALL, at(t0())).unwrap();
    // Each refusal puts the offer back; it can be taken again.
    let (taken, why) = {
        let why = b.answer(&w.b_device, taken.offer, SDP_B, at(t0() + secs(45))).err();
        (b.take_ringing(CALL, at(t0() + secs(1))), why)
    };
    assert_eq!(why, Some(NotAnswered::RingOver));
    let taken = taken.expect("back");
    let _ = b.place(&w.b_device, &w.to_a(), CALL2, Media::Audio, SDP_B, at(t0())).unwrap();
    assert_eq!(b.answer(&w.b_device, taken.offer, SDP_B, at(t0() + secs(1))).err(), Some(NotAnswered::Busy));
    let _ = b.hang_up(CALL2);
    let taken = b.take_ringing(CALL, at(t0() + secs(1))).expect("back");
    assert_eq!(b.answer(&w.b_device, taken.offer, &"x".repeat(MAX_SDP + 1), at(t0() + secs(1))).err(), Some(NotAnswered::BadSdp));
    // Not taken: not waiting.
    let other = w.checked_at_b(&offer, w.a_vault.verifying_key().to_bytes()).unwrap();
    assert_eq!(b.answer(&w.b_device, other.offer, SDP_B, at(t0() + secs(1))).err(), Some(NotAnswered::NotWaiting));
    let taken = b.take_ringing(CALL, at(t0() + secs(1))).expect("back");
    let out = b.answer(&w.b_device, taken.offer, SDP_B, at(t0() + secs(1))).unwrap();
    assert_eq!(out.len(), 4);
    let [_, Action::Send { kind: TYPE_ANSWER, body }, _, _] = &out[..] else { panic!("{out:?}") };
    let o = strict_json::parse_object(body.as_bytes()).unwrap();
    assert!(o.bool("keepalive").unwrap(), "keepalive in call.answer");
}

#[test]
fn ring_again_only_for_a_taken_offer() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer, t0());
    // Not taken: a second offer value isn't put in beside the first.
    let extra = w.checked_at_b(&offer, w.a_vault.verifying_key().to_bytes()).unwrap();
    b.ring_again(extra);
    let taken = b.take_ringing(CALL, at(t0())).unwrap();
    assert!(b.take_ringing(CALL, at(t0())).is_none());
    b.ring_again(taken);
    assert!(b.take_ringing(CALL, at(t0())).is_some());
}

#[test]
fn not_confirmed_ends_with_the_reason_of_its_error() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));
    for (error, reason, cause) in [
        (CallError::Refused, "not_encrypted", Cause::NotEncrypted),
        (CallError::NotCallable, "failed", Cause::Local(Reason::Failed)),
        (CallError::Malformed, "failed", Cause::Local(Reason::Failed)),
        (CallError::Vault("not_found"), "failed", Cause::Local(Reason::Failed)),
    ] {
        let mut b = w.b();
        let _ = w.ring(&mut b, &offer, t0());
        let _ = b.take_ringing(CALL, at(t0())).unwrap();
        let out = b.not_confirmed(CALL, NotConfirmed { error: error.clone(), again: None });
        let (sent, got) = ended_with(&out).unwrap();
        assert_eq!((reason_of(sent).as_deref(), got), (Some(reason), &cause), "{error:?}");
    }
}

// ---------------------------------------------------------------------------
// Matching calls.

/// Another call's messages don't touch the call placed here, nor the call
/// set up here (most of all: another call's call.end doesn't end it).
#[test]
fn another_calls_messages_do_not_touch_this_one() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let (start, _) = placed(&w, &mut a);
    let others = [
        end(CALL2, "hangup", t0() + secs(2)),
        inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL2}"}}"#), t0() + secs(2)),
        inner(TYPE_RINGING, &format!(r#"{{"call_id":"{CALL2}"}}"#), t0() + secs(2)),
        inner(TYPE_ANSWER, &format!(r#"{{"call_id":"{CALL2}"}}"#), t0() + secs(2)),
    ];
    for m in &others {
        assert!(a.on_message(m, &ik_a(), at(t0() + secs(2))).is_empty(), "{}", m.kind);
    }
    assert_eq!(a.outgoing(), Some(CALL));
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    for m in &others {
        assert!(b.on_message(m, &ik_b(), at(t0() + secs(6))).is_empty(), "{}", m.kind);
    }
    assert_eq!(b.active(), Some(CALL));
    let _ = a.on_message(&answer_from(&w, &answer, t0() + secs(6)), &ik_a(), at(t0() + secs(6)));
    for m in &others {
        assert!(a.on_message(m, &ik_a(), at(t0() + secs(7))).is_empty(), "{}", m.kind);
    }
    assert_eq!(a.active(), Some(CALL));
}

/// A second start answer (one to a retransmission) is not used.
#[test]
fn a_second_start_answer_is_not_used() {
    let w = World::new();
    let mut a = w.a();
    let (_, id) = placed(&w, &mut a);
    let again = reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(11));
    assert!(a.on_message(&again, &ik_a(), at(t0() + secs(11))).is_empty());
    let refused = reply(&id, Status::Error { code: "busy".into(), message: None }, "{}", t0() + secs(12));
    assert!(a.on_message(&refused, &ik_a(), at(t0() + secs(12))).is_empty());
    assert_eq!(a.outgoing(), Some(CALL));
}

/// Glare: the vault ends the call placed here for the connection's own
/// call, with the lower id; the ending names it, with the connection and
/// the media.
#[test]
fn a_superseded_call_names_the_winner() {
    const LOWER: &str = "01JB2Z6V9K3M4N5P6Q7R8S9T50";
    let w = World::new();
    let body = |reason: &str, by: &str| inner(TYPE_END, &Builder::new().string("call_id", CALL).string("reason", reason).string("superseded_by", by).finish(), t0() + secs(2));
    let mut a = w.a();
    let _ = placed(&w, &mut a);
    let out = a.on_message(&body("busy", LOWER), &ik_a(), at(t0() + secs(2)));
    let [Action::Ended { cause: Cause::Superseded { by, connection_id, media }, .. }] = &out[..] else { panic!("{out:?}") };
    assert_eq!((by.as_str(), connection_id.as_str(), *media), (LOWER, CONN_AT_A, Media::Audio));
    // Not a ULID, a higher id, another reason, or a winner that ended
    // here: an ordinary end.
    for (reason, by, ended, want) in [("busy", "call-2", false, Reason::Busy), ("busy", CALL2, false, Reason::Busy), ("hangup", LOWER, false, Reason::Hangup), ("busy", LOWER, true, Reason::Busy)] {
        let mut a = w.a();
        if ended {
            a.remember_ended(LOWER);
        }
        let _ = placed(&w, &mut a);
        let out = a.on_message(&body(reason, by), &ik_a(), at(t0() + secs(2)));
        assert!(matches!(&out[..], [Action::Ended { cause: Cause::Peer(r), .. }] if *r == want), "{reason} {by} {ended}: {out:?}");
    }
}

/// An offer for a call ended here in any way doesn't ring; the newest
/// ENDED_KEEP calls are kept.
#[test]
fn an_offer_after_every_kind_of_end_does_not_ring() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));
    let again = offer_from(&w, &start, t0() + secs(3), t0() + secs(45));
    type End<'a> = Box<dyn Fn(&mut CallEngine) + 'a>;
    let ends: Vec<(&str, End)> = vec![
        ("declined", Box::new(|b| drop(b.decline(CALL)))),
        ("the caller's end", Box::new(|b| drop(b.on_message(&end(CALL, "hangup", t0() + secs(1)), &ik_b(), at(t0() + secs(1)))))),
        ("ring over", Box::new(|b| drop(b.tick(at(t0() + secs(45)))))),
        ("not confirmed", Box::new(|b| {
            let _ = b.take_ringing(CALL, at(t0()));
            drop(b.not_confirmed(CALL, refused()))
        })),
        ("answered, then hung up", Box::new(|b| {
            let _ = answer_now(b, &w.b_device, CALL, SDP_B, t0() + secs(1));
            drop(b.hang_up(CALL))
        })),
        ("answered, then ended by the peer", Box::new(|b| {
            let _ = answer_now(b, &w.b_device, CALL, SDP_B, t0() + secs(1));
            drop(b.on_message(&end(CALL, "hangup", t0() + secs(2)), &ik_b(), at(t0() + secs(2))))
        })),
        ("answer failed", Box::new(|b| {
            let _ = answer_now(b, &w.b_device, CALL, SDP_B, t0() + secs(1));
            drop(b.answer_failed(CALL))
        })),
    ];
    for (name, end_it) in ends {
        let mut b = w.b();
        assert_eq!(w.ring(&mut b, &offer, t0()).len(), 1, "{name}");
        end_it(&mut b);
        assert!(b.ringing().next().is_none() && b.active().is_none(), "{name}");
        assert!(w.ring(&mut b, &again, t0() + secs(3)).is_empty(), "{name}");
    }
    // Past ENDED_KEEP newer ones, it is forgotten (the vault's own rules
    // stop a repeat by then).
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer, t0());
    let _ = b.decline(CALL);
    for n in 0..ENDED_KEEP - 1 {
        b.remember_ended(&format!("{n}"));
    }
    assert!(b.is_ended(CALL));
    b.remember_ended("one more");
    assert!(!b.is_ended(CALL));
    assert_eq!(w.ring(&mut b, &again, t0() + secs(3)).len(), 1);
}

/// An offer for the call placed here doesn't ring; nor one whose ICE
/// configuration has expired, or whose SDP is too long.
#[test]
fn an_offer_that_is_this_call_expired_or_too_long_does_not_ring() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let good = offer_from(&w, &start, t0(), t0() + secs(45));
    assert!(w.ring(&mut a, &good, t0()).is_empty(), "the call placed here");
    let (old_ice, old_sig) = ice(&w.b_vault, CALL, t0().timestamp());
    for (name, body) in [
        ("ice expired", with(&with(&good.body, "ice_config", &format!("\"{old_ice}\"")), "ice_sig", &format!("\"{old_sig}\""))),
        ("sdp too long", with(&good.body, "sdp", &format!("\"{}\"", "x".repeat(MAX_SDP + 1)))),
    ] {
        let mut b = w.b();
        assert!(w.ring(&mut b, &inner(TYPE_OFFER, &body, t0()), t0()).is_empty(), "{name}");
    }
}

/// The SDP check of an answer is asked with the call's own media.
#[test]
fn the_sdp_check_of_an_answer_gets_the_calls_media() {
    let w = World::new();
    let mut a = live(CallEngine::new(sdp_refuse_and_record));
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Video, SDP_A, at(t0())).unwrap());
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, at(t0()));
    let _ = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(1)), &ik_a(), at(t0() + secs(1)));
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer_from(&w, &start, t0() + secs(1), t0() + secs(46)), t0() + secs(1));
    let out = answer_now(&mut b, &w.b_device, CALL, SDP_B, t0() + secs(5));
    let [_, Action::Send { body, .. }, Action::Connected { .. }, Action::SendOnce { .. }] = &out[..] else { panic!("{out:?}") };
    let _ = SDP_SEEN.with(|s| std::mem::take(&mut *s.borrow_mut()));
    let _ = a.on_message(&answer_from(&w, body, t0() + secs(6)), &ik_a(), at(t0() + secs(6)));
    assert_eq!(SDP_SEEN.with(|s| std::mem::take(&mut *s.borrow_mut())), vec![(Media::Video, SDP_B.to_owned())]);
}

/// A clock 30 s fast still rings the offer's whole time (§10.10: exp − ts
/// "whatever its own clock says").
#[test]
fn a_clock_30_s_fast_rings_the_whole_time() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let mut b = w.b();
    // Sent at t0 by the vault's clock, received at once, on a clock that
    // reads t0 + 30 s.
    let out = w.ring(&mut b, &offer_from(&w, &start, t0(), t0() + secs(45)), t0() + secs(30));
    assert!(matches!(&out[..], [Action::Ring { until, .. }] if *until == t0() + secs(75)), "{out:?}");
    assert!(b.tick(at(t0() + secs(74))).is_empty());
    assert!(b.take_ringing(CALL, at(t0() + secs(74))).is_some());
}

/// The offer's ICE configuration is verified under the vault key given
/// with it (the vault's current key).
#[test]
fn an_offer_checks_its_ice_under_the_key_given() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));
    let a_ik = w.a_vault.verifying_key().to_bytes();
    let rotated = SigningKey::from_bytes(&[0x71; 32]).verifying_key().to_bytes();
    for (key, rings) in [(rotated, false), (ik_b(), true)] {
        let mut b = w.b();
        let out = b.on_offer(&offer, w.checked_at_b(&offer, a_ik).unwrap(), &key, at(t0()), at(t0()));
        assert_eq!(out.len(), usize::from(rings), "{out:?}");
    }
}

/// A call ended by start_failed or by a refused start answer is spent:
/// not placed again under its id, and no offer for it rings.
#[test]
fn a_call_ended_before_it_was_placed_is_spent() {
    let w = World::new();
    for refused in [false, true] {
        let mut a = w.a();
        let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
        if refused {
            let id = new_ulid(t0()).unwrap();
            a.started(CALL, &id, at(t0()));
            let _ = a.on_message(&reply(&id, Status::Error { code: "busy".into(), message: None }, "{}", t0()), &ik_a(), at(t0()));
        } else {
            let _ = a.start_failed(CALL);
        }
        assert!(a.is_ended(CALL), "refused {refused}");
        assert_eq!(a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).err(), Some(CallError::Invalid));
        // The same id offered to this device (B's view, for the check).
        assert!(w.ring(&mut a, &offer_from(&w, &start, t0(), t0() + secs(45)), t0()).is_empty());
    }
}

/// started for another call than the one given up gives nothing, and
/// leaves the given-up one's hangup for its own report.
#[test]
fn started_for_another_call_gives_nothing() {
    let w = World::new();
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap();
    let _ = a.hang_up(CALL);
    assert!(a.started(CALL2, &new_ulid(t0()).unwrap(), at(t0())).is_empty());
    assert_eq!(a.started(CALL, &new_ulid(t0()).unwrap(), at(t0())).len(), 1);
}

/// ring_again for a call that no longer waits for its confirmation (it
/// ended meanwhile, or its offer wasn't taken) does nothing.
#[test]
fn ring_again_for_an_ended_call_does_nothing() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.to_b(), CALL, Media::Audio, SDP_A, at(t0())).unwrap());
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer, t0());
    let taken = b.take_ringing(CALL, at(t0())).unwrap();
    let _ = b.on_message(&end(CALL, "hangup", t0() + secs(1)), &ik_b(), at(t0() + secs(1)));
    b.ring_again(taken);
    assert_eq!(b.ringing().count(), 0);
    assert!(b.take_ringing(CALL, at(t0() + secs(1))).is_none());
    // Not taken: not_confirmed with the offer back leaves it ringing as is.
    let mut b = w.b();
    let _ = w.ring(&mut b, &offer, t0());
    let extra = w.checked_at_b(&offer, w.a_vault.verifying_key().to_bytes()).unwrap();
    assert!(b.not_confirmed(CALL, NotConfirmed { error: CallError::Held, again: Some(Box::new(extra)) }).is_empty());
    assert_eq!(b.ringing().count(), 1);
}
