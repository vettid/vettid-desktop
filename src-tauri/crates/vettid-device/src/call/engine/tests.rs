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
use crate::call::CallPeer;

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

pub(super) fn inner(kind: &str, body: &str, ts: DateTime<Utc>) -> Inner {
    Inner { id: new_ulid(ts).unwrap(), kind: kind.into(), ts, seq: None, response: None, exp: None, body: Zeroizing::new(body.into()) }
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
        live(CallEngine::new(self.a_vault.verifying_key().to_bytes(), sdp_any))
    }

    pub(super) fn b(&self) -> CallEngine {
        live(CallEngine::new(self.b_vault.verifying_key().to_bytes(), sdp_any))
    }

    /// A's record of B, and B's of A.
    pub(super) fn peer_at_a(&self) -> CallPeer {
        CallPeer { connection_id: CONN_AT_A.into(), ik: self.b_vault.verifying_key().to_bytes() }
    }

    pub(super) fn peer_at_b(&self) -> CallPeer {
        CallPeer { connection_id: CONN_AT_B.into(), ik: self.a_vault.verifying_key().to_bytes() }
    }

    pub(super) fn parties(&self) -> vettid_vms::call::Parties {
        self.peer_at_a().calling_parties(&self.a_vault.verifying_key().to_bytes())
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
    let start = start_body(&a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap());
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, t0());
    let out = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 6 * 3600), t0() + secs(1)), t0() + secs(1));
    assert!(matches!(&out[..], [Action::Placed { withheld: false, .. }]), "{out:?}");
    (start, id)
}

/// B rings for A's call and answers it; returns B's `call.answer` body.
pub(super) fn rung_and_answered(w: &World, b: &mut CallEngine, start: &str) -> (String, AnswerKey) {
    let out = b.on_offer(&offer_from(w, start, t0() + secs(1), t0() + secs(46)), &w.peer_at_b(), t0() + secs(1));
    assert!(matches!(&out[..], [Action::Ring { media: Media::Audio, .. }]), "{out:?}");
    let mut out = b.answer(&w.b_device, CALL, SDP_B, t0() + secs(5));
    assert!(is_keepalive(&out.pop().unwrap(), t0() + secs(5)), "the first keep-alive at once");
    let Some(Action::Connected { established: Established::Callee { key, suite: 1, peer_sdp, .. }, .. }) = out.pop() else { panic!() };
    assert_eq!(peer_sdp.as_str(), SDP_A);
    let [Action::StopRinging { .. }, Action::Send { kind: TYPE_ANSWER, body }] = &out[..] else { panic!("{out:?}") };
    (body.to_string(), key)
}

/// A `call.keepalive` for CALL sent at `at`.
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
    let out = a.on_message(&answer_from(&w, &answer, t0() + secs(6)), t0() + secs(6));
    let [Action::Connected { established: Established::Caller { key, suite: 1, peer_sdp, peer_device_ik }, .. }, ka] = &out[..] else { panic!("{out:?}") };
    assert!(is_keepalive(ka, t0() + secs(6)));
    assert_eq!(key.expose(), b_key.expose());
    assert_eq!(peer_sdp.as_str(), SDP_B);
    assert_eq!(*peer_device_ik, w.b_device.verifying_key().to_bytes());
    assert_eq!((a.active(), a.outgoing()), (Some(CALL), None));
    // A second answer finds nothing to accept.
    assert!(a.on_message(&answer_from(&w, &answer, t0() + secs(7)), t0() + secs(7)).is_empty());
}

#[test]
fn call_start_is_sent_again_at_10_and_20_s_and_given_up_at_30() {
    let w = World::new();
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap();
    // Nothing is sent again before the driver reports it sent.
    assert!(a.tick(t0() + secs(5)).is_empty());
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, t0());
    assert!(a.tick(t0() + secs(9)).is_empty());
    assert!(matches!(&a.tick(t0() + secs(10))[..], [Action::Retransmit { id: i, .. }] if *i == id));
    assert!(a.tick(t0() + secs(11)).is_empty());
    assert!(matches!(&a.tick(t0() + secs(20))[..], [Action::Retransmit { .. }]));
    assert!(a.tick(t0() + secs(29)).is_empty());
    let out = a.tick(t0() + secs(30));
    let (sent, cause) = ended_with(&out).unwrap();
    assert_eq!((reason_of(sent).as_deref(), cause), (Some("hangup"), &Cause::NotPlaced));
    assert_eq!(a.outgoing(), None);
    // A late answer matches nothing.
    let late = reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(31));
    assert!(a.on_message(&late, t0() + secs(31)).is_empty());
}

#[test]
fn a_refused_call_start_ends_with_the_code_and_is_not_sent_again() {
    let w = World::new();
    for code in ["bad_request", "busy", "calls_off"] {
        let mut a = w.a();
        let _ = a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap();
        let id = new_ulid(t0()).unwrap();
        a.started(CALL, &id, t0());
        let out = a.on_message(&reply(&id, Status::Error { code: code.into(), message: None }, "{}", t0() + secs(1)), t0() + secs(1));
        assert!(matches!(&out[..], [Action::Ended { cause: Cause::Refused(c), .. }] if c == code), "{out:?}");
        assert!(a.tick(t0() + secs(10)).is_empty() && a.tick(t0() + secs(30)).is_empty());
        // The call_id is spent.
        assert_eq!(a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).err(), Some(CallError::Invalid));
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
        let _ = a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap();
        let id = new_ulid(t0()).unwrap();
        a.started(CALL, &id, t0());
        let out = a.on_message(&reply(&id, Status::Ok, body, t0() + secs(1)), t0() + secs(1));
        let (sent, cause) = ended_with(&out).unwrap_or_else(|| panic!("case {i}: {out:?}"));
        assert_eq!((reason_of(sent).as_deref(), cause), (Some("hangup"), &Cause::BadStartAnswer), "case {i}");
    }
    // A withheld copy is used, and says so.
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap();
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, t0());
    let body = start_answer_body(&w.a_vault, CALL, exp).replacen('{', r#"{"withheld":true,"#, 1);
    assert!(matches!(&a.on_message(&reply(&id, Status::Ok, &body, t0() + secs(1)), t0() + secs(1))[..], [Action::Placed { withheld: true, .. }]));
}

#[test]
fn messages_before_the_start_answer_are_kept_and_used_once_it_comes() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let start = start_body(&a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap());
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, t0());
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    let ice_msg = inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL}","candidates":[]}}"#), t0() + secs(6));
    assert!(a.on_message(&ice_msg, t0() + secs(6)).is_empty());
    assert!(a.on_message(&answer_from(&w, &answer, t0() + secs(7)), t0() + secs(7)).is_empty());
    let out = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(8)), t0() + secs(8));
    assert!(matches!(&out[..], [Action::Placed { .. }, Action::Candidates { .. }, Action::Connected { .. }, Action::SendOnce { .. }]), "{out:?}");
}

#[test]
fn an_end_before_the_start_answer_ends_the_call_and_nothing_after_it_is_used() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let start = start_body(&a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap());
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, t0());
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    let out = a.on_message(&end(CALL, "decline", t0() + secs(6)), t0() + secs(6));
    // Ended at once, with nothing sent and no retransmission after it.
    assert!(matches!(&out[..], [Action::Ended { cause: Cause::Peer(Reason::Decline), .. }]), "{out:?}");
    assert_eq!((a.outgoing(), a.active()), (None, None));
    assert!(a.tick(t0() + secs(10)).is_empty() && a.tick(t0() + secs(30)).is_empty());
    assert!(a.on_message(&answer_from(&w, &answer, t0() + secs(7)), t0() + secs(7)).is_empty());
    let out = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(8)), t0() + secs(8));
    assert!(out.is_empty(), "{out:?}");
    // The call_id is spent.
    assert_eq!(a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).err(), Some(CallError::Invalid));
}

#[test]
fn messages_before_the_start_answer_are_kept_30_s_only() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let start = start_body(&a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap());
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, t0());
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    assert!(a.on_message(&answer_from(&w, &answer, t0() + secs(1)), t0() + secs(1)).is_empty());
    let _ = a.tick(t0() + secs(10));
    // The answer comes 29 s later: the one kept is 31 s old by then (the
    // start is still within its own 30 s here only because the test
    // reports it sent later).
    a.outgoing.as_mut().unwrap().request = Some((id.clone(), t0() + secs(20)));
    let out = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(32)), t0() + secs(32));
    assert!(matches!(&out[..], [Action::Placed { .. }]), "{out:?}");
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
        let out = a.on_message(&bad, t0() + secs(6));
        let (sent, cause) = ended_with(&out).unwrap_or_else(|| panic!("{name}: {out:?}"));
        assert_eq!((reason_of(sent).as_deref(), cause), (Some("not_encrypted"), &Cause::NotEncrypted), "{name}");
        assert!(!out.iter().any(|a| matches!(a, Action::Connected { .. })), "{name}");
        // The genuine answer after it is too late.
        assert!(a.on_message(&m, t0() + secs(7)).is_empty(), "{name}");
    }
}

#[test]
fn an_offer_rings_only_when_everything_checks_out() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap());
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
        assert!(b.on_offer(&m, &w.peer_at_b(), t0()).is_empty(), "{name}");
        assert_eq!(b.ringing().count(), 0, "{name}");
    }
    // The connection record decides too: one that names another vault.
    let mut b = w.b();
    let wrong = CallPeer { connection_id: CONN_AT_B.into(), ik: SigningKey::from_bytes(&[0x70; 32]).verifying_key().to_bytes() };
    assert!(b.on_offer(&good, &wrong, t0()).is_empty());
    // And the genuine one rings, for the offer's own time.
    let out = b.on_offer(&good, &w.peer_at_b(), t0() + secs(3));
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
    assert!(b.on_offer(&offer_from(&w, &start, t0(), t0() + secs(45)), &w.peer_at_b(), t0()).is_empty());
    assert_eq!(b.ringing().count(), 0);
}

#[test]
fn ringing_is_capped_and_ends_at_exp() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap());
    let mut b = w.b();
    let out = b.on_offer(&offer_from(&w, &start, t0(), t0() + secs(600)), &w.peer_at_b(), t0());
    assert!(matches!(&out[..], [Action::Ring { until, .. }] if *until == t0() + MAX_RING), "{out:?}");
    let mut b = w.b();
    let _ = b.on_offer(&offer_from(&w, &start, t0(), t0() + secs(45)), &w.peer_at_b(), t0());
    assert!(b.tick(t0() + secs(44)).is_empty());
    let out = b.tick(t0() + secs(45));
    assert!(matches!(&out[..], [Action::StopRinging { .. }, Action::Ended { cause: Cause::RingEnded, .. }]), "{out:?}");
    assert!(b.answer(&w.b_device, CALL, SDP_B, t0() + secs(46)).is_empty());
    // The same offer again doesn't ring: the call ended here.
    assert!(b.on_offer(&offer_from(&w, &start, t0() + secs(46), t0() + secs(60)), &w.peer_at_b(), t0() + secs(46)).is_empty());
}

#[test]
fn an_offer_repeated_or_already_ended_does_not_ring() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap());
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));
    let mut b = w.b();
    assert_eq!(b.on_offer(&offer, &w.peer_at_b(), t0()).len(), 1);
    assert!(b.on_offer(&offer, &w.peer_at_b(), t0() + secs(1)).is_empty());
    // A call.end that came first.
    let mut b = w.b();
    assert!(b.on_message(&end(CALL, "hangup", t0()), t0()).is_empty());
    assert!(b.on_offer(&offer, &w.peer_at_b(), t0() + secs(1)).is_empty());
}

#[test]
fn ringing_ends_with_the_callers_end_or_a_decline() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap());
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));
    let mut b = w.b();
    let _ = b.on_offer(&offer, &w.peer_at_b(), t0());
    // Candidates from the caller are not used before the member answers.
    assert!(b.on_message(&inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL}"}}"#), t0()), t0()).is_empty());
    let out = b.on_message(&end(CALL, "answered_elsewhere", t0() + secs(2)), t0() + secs(2));
    assert!(matches!(&out[..], [Action::StopRinging { .. }, Action::Ended { cause: Cause::Peer(Reason::AnsweredElsewhere), .. }]), "{out:?}");
    // An unknown reason is `failed`.
    let mut b = w.b();
    let _ = b.on_offer(&offer, &w.peer_at_b(), t0());
    let out = b.on_message(&end(CALL, "gone fishing", t0() + secs(2)), t0() + secs(2));
    assert!(matches!(&out[..], [_, Action::Ended { cause: Cause::Peer(Reason::Failed), .. }]), "{out:?}");
    let mut b = w.b();
    let _ = b.on_offer(&offer, &w.peer_at_b(), t0());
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
    assert_eq!(a.place(&w.a_device, &w.peer_at_a(), "01JB2Z6V9K3M4N5P6Q7R8S9T52", Media::Audio, SDP_A, t0()).err(), Some(CallError::Busy));
    // While placing, A doesn't answer another call: it rings, but the
    // answer sends nothing.
    let other = SigningKey::from_bytes(&[0x71; 32]);
    let w2 = World { a_device: other, a_vault: SigningKey::from_bytes(&[0x64; 32]), b_device: SigningKey::from_bytes(&[0x72; 32]), b_vault: SigningKey::from_bytes(&[0x63; 32]) };
    let mut c = w2.a();
    let c_start = start_body_any(&c.place(&w2.a_device, &w2.peer_at_a(), CALL2, Media::Audio, SDP_A, t0()).unwrap());
    assert_eq!(a.on_offer(&offer_from(&w2, &c_start, t0(), t0() + secs(45)), &w2.peer_at_b(), t0()).len(), 1);
    assert!(a.answer(&w.a_device, CALL2, SDP_A, t0()).is_empty());
    assert_eq!(a.ringing().count(), 1);
    let (_answer, _) = rung_and_answered(&w, &mut b, &start);
    assert_eq!(b.place(&w.b_device, &w.peer_at_b(), "01JB2Z6V9K3M4N5P6Q7R8S9T52", Media::Audio, SDP_B, t0()).err(), Some(CallError::Busy));
    // Bad arguments send nothing.
    let mut c = w.a();
    assert_eq!(c.place(&w.a_device, &w.peer_at_a(), "not-a-ulid", Media::Audio, SDP_A, t0()).err(), Some(CallError::Invalid));
    assert_eq!(c.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, "", t0()).err(), Some(CallError::Invalid));
    assert_eq!(c.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, &"x".repeat(MAX_SDP + 1), t0()).err(), Some(CallError::Invalid));
    assert_eq!(c.outgoing(), None);
}

#[test]
fn a_call_that_is_set_up_ends_by_either_side() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let (start, _) = placed(&w, &mut a);
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    let _ = a.on_message(&answer_from(&w, &answer, t0() + secs(6)), t0() + secs(6));
    // Candidates flow once it is set up.
    let ice_msg = inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL}"}}"#), t0() + secs(7));
    assert!(matches!(&a.on_message(&ice_msg, t0() + secs(7))[..], [Action::Candidates { .. }]));
    assert!(matches!(&b.on_message(&ice_msg, t0() + secs(7))[..], [Action::Candidates { .. }]));
    let out = a.hang_up(CALL);
    let (sent, cause) = ended_with(&out).unwrap();
    assert_eq!((reason_of(sent).as_deref(), cause), (Some("hangup"), &Cause::Local(Reason::Hangup)));
    let out = b.on_message(&end(CALL, "hangup", t0() + secs(8)), t0() + secs(8));
    assert!(matches!(&out[..], [Action::Ended { cause: Cause::Peer(Reason::Hangup), .. }]), "{out:?}");
    assert_eq!((a.active(), b.active()), (None, None));
    assert!(a.hang_up(CALL).is_empty() && b.hang_up(CALL).is_empty());
}

#[test]
fn a_response_to_another_request_is_not_the_start_answer() {
    let w = World::new();
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap();
    a.started(CALL, &new_ulid(t0()).unwrap(), t0());
    let other = reply(&new_ulid(t0()).unwrap(), Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0());
    assert!(a.on_message(&other, t0()).is_empty());
    assert!(a.outgoing().is_some());
}

#[test]
fn nothing_secret_is_printed() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let out = a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap();
    let printed = format!("{out:?} {a:?}");
    assert!(!printed.contains("caller") && !printed.contains("ek"), "{printed}");
    let start = start_body(&out);
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, t0());
    let _ = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0()), t0());
    let _ = b.on_offer(&offer_from(&w, &start, t0(), t0() + secs(45)), &w.peer_at_b(), t0());
    let out = b.answer(&w.b_device, CALL, SDP_B, t0());
    let printed = format!("{out:?}");
    assert!(!printed.contains("callee") && !printed.contains("stun"), "{printed}");
}

#[test]
fn a_start_answer_after_30_s_is_not_used_even_before_the_tick() {
    let w = World::new();
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap();
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, t0());
    let late = reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(30));
    let out = a.on_message(&late, t0() + secs(30));
    let (sent, cause) = ended_with(&out).unwrap();
    assert_eq!((reason_of(sent).as_deref(), cause), (Some("hangup"), &Cause::NotPlaced));
    assert!(!out.iter().any(|x| matches!(x, Action::Placed { .. })));
}

#[test]
fn an_answer_needs_a_ringing_call_and_an_sdp() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap());
    let mut b = w.b();
    let _ = b.on_offer(&offer_from(&w, &start, t0(), t0() + secs(45)), &w.peer_at_b(), t0());
    assert!(b.answer(&w.b_device, CALL, "", t0()).is_empty());
    assert!(b.answer(&w.b_device, CALL, &"x".repeat(MAX_SDP + 1), t0()).is_empty());
    // At exp, even before the tick ends the ring.
    assert!(b.answer(&w.b_device, CALL, SDP_B, t0() + secs(45)).is_empty());
    assert!(b.answer(&w.b_device, CALL2, SDP_B, t0()).is_empty());
    assert_eq!((b.ringing().count(), b.active()), (1, None));
    assert_eq!(b.answer(&w.b_device, CALL, SDP_B, t0() + secs(44)).len(), 4);
}

#[test]
fn at_most_4_calls_ring_at_once() {
    let w = World::new();
    let mut b = w.b();
    for n in 0..=MAX_RINGING {
        let id = format!("01JB2Z6V9K3M4N5P6Q7R8S9T{:02}", 60 + n);
        let mut a = w.a();
        let start = start_body_any(&a.place(&w.a_device, &w.peer_at_a(), &id, Media::Audio, SDP_A, t0()).unwrap());
        let out = b.on_offer(&offer_from(&w, &start, t0(), t0() + secs(45)), &w.peer_at_b(), t0());
        assert_eq!(out.len(), usize::from(n < MAX_RINGING), "{n}");
    }
    assert_eq!(b.ringing().count(), MAX_RINGING);
}

#[test]
fn at_most_32_messages_are_kept_before_the_start_answer() {
    let w = World::new();
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap();
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, t0());
    let ice_msg = inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL}"}}"#), t0());
    for _ in 0..EARLY_CAP + 5 {
        assert!(a.on_message(&ice_msg, t0()).is_empty());
    }
    let ring = inner(TYPE_RINGING, &format!(r#"{{"call_id":"{CALL}"}}"#), t0());
    assert!(a.on_message(&ring, t0()).is_empty());
    let out = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(1)), t0() + secs(1));
    assert_eq!(out.iter().filter(|x| matches!(x, Action::Candidates { .. })).count(), EARLY_CAP);
    assert!(!out.iter().any(|x| matches!(x, Action::PeerRinging { .. })));
    // After the answer, call.ringing is passed on.
    assert!(matches!(&a.on_message(&ring, t0() + secs(2))[..], [Action::PeerRinging { .. }]));
}

#[test]
fn an_end_while_placing_is_not_lost_behind_the_cap() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let start = start_body(&a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap());
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, t0());
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    let ice_msg = inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL}"}}"#), t0());
    for _ in 0..EARLY_CAP {
        assert!(a.on_message(&ice_msg, t0()).is_empty());
    }
    // The answer and the end still count, the cap full.
    assert!(a.on_message(&answer_from(&w, &answer, t0() + secs(6)), t0() + secs(6)).is_empty());
    let out = a.on_message(&end(CALL, "hangup", t0() + secs(7)), t0() + secs(7));
    assert!(matches!(&out[..], [Action::Ended { cause: Cause::Peer(Reason::Hangup), .. }]), "{out:?}");
}

#[test]
fn the_answer_is_kept_outside_the_cap() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let start = start_body(&a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap());
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, t0());
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    let ice_msg = inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL}"}}"#), t0());
    for _ in 0..EARLY_CAP + 3 {
        let _ = a.on_message(&ice_msg, t0());
    }
    let _ = a.on_message(&answer_from(&w, &answer, t0() + secs(6)), t0() + secs(6));
    let out = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(7)), t0() + secs(7));
    assert!(matches!(&out[out.len() - 2..], [Action::Connected { .. }, Action::SendOnce { .. }]), "{out:?}");
}

#[test]
fn a_placed_call_ends_at_the_start_answers_exp() {
    let w = World::new();
    let mut a = w.a();
    // Placed at t0 + 1 s; the answer's exp is t0 + 45 s, its ts t0 + 1 s.
    let _ = placed(&w, &mut a);
    assert!(a.tick(t0() + secs(44)).is_empty());
    let out = a.tick(t0() + secs(45));
    let (sent, cause) = ended_with(&out).unwrap();
    assert_eq!((reason_of(sent).as_deref(), cause), (Some("timeout"), &Cause::Local(Reason::Timeout)));
    assert_eq!(a.outgoing(), None);
    // A start answer without exp, or one already passed, doesn't place it.
    for body in [without(&start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), "exp"), with(&start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), "exp", &format!("\"{}\"", format_ts(t0())))] {
        let mut a = w.a();
        let _ = a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap();
        let id = new_ulid(t0()).unwrap();
        a.started(CALL, &id, t0());
        let out = a.on_message(&reply(&id, Status::Ok, &body, t0() + secs(1)), t0() + secs(1));
        assert!(matches!(ended_with(&out), Some((_, Cause::BadStartAnswer))), "{out:?}");
    }
}

#[test]
fn a_call_start_never_reported_sent_is_given_up_too() {
    let w = World::new();
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap();
    assert!(a.tick(t0() + secs(10)).is_empty(), "no id to send again under");
    let out = a.tick(t0() + secs(30));
    assert!(matches!(ended_with(&out), Some((_, Cause::NotPlaced))), "{out:?}");
    assert!(a.place(&w.a_device, &w.peer_at_a(), CALL2, Media::Audio, SDP_A, t0() + secs(31)).is_ok());
}

#[test]
fn a_late_tick_sends_one_retransmission() {
    let w = World::new();
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap();
    a.started(CALL, &new_ulid(t0()).unwrap(), t0());
    assert_eq!(a.tick(t0() + secs(25)).len(), 1);
    assert!(a.tick(t0() + secs(26)).is_empty());
}

#[test]
fn an_offer_for_the_call_in_progress_does_not_ring() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let (start, _) = placed(&w, &mut a);
    let _ = rung_and_answered(&w, &mut b, &start);
    assert!(b.on_offer(&offer_from(&w, &start, t0() + secs(6), t0() + secs(46)), &w.peer_at_b(), t0() + secs(6)).is_empty());
    assert_eq!(b.ringing().count(), 0);
}

#[test]
fn the_callers_candidates_while_ringing_come_after_the_answer() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap());
    let mut b = w.b();
    let _ = b.on_offer(&offer_from(&w, &start, t0(), t0() + secs(45)), &w.peer_at_b(), t0());
    let ice_msg = inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL}","n":1}}"#), t0());
    for _ in 0..EARLY_CAP + 2 {
        assert!(b.on_message(&ice_msg, t0()).is_empty());
    }
    let out = b.answer(&w.b_device, CALL, SDP_B, t0() + secs(2));
    assert!(matches!(&out[..4], [Action::StopRinging { .. }, Action::Send { kind: TYPE_ANSWER, .. }, Action::Connected { .. }, Action::SendOnce { .. }]), "{out:?}");
    assert_eq!(out[4..].iter().filter(|x| matches!(x, Action::Candidates { .. })).count(), EARLY_CAP);
    assert_eq!(out.len(), 4 + EARLY_CAP);
}

#[test]
fn a_refusal_code_prints_filtered() {
    let w = World::new();
    let mut a = w.a();
    let _ = a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap();
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, t0());
    let out = a.on_message(&reply(&id, Status::Error { code: "bad\u{1b}[2J".into(), message: None }, "{}", t0()), t0());
    let [Action::Ended { cause: Cause::Refused(code), .. }] = &out[..] else { panic!("{out:?}") };
    assert!(code.starts_with("bad") && !code.chars().any(char::is_control), "{out:?}");
}

#[test]
fn the_first_answer_before_the_start_answer_is_the_one_used() {
    let w = World::new();
    let (mut a, mut b) = (w.a(), w.b());
    let start = start_body(&a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap());
    let id = new_ulid(t0()).unwrap();
    a.started(CALL, &id, t0());
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    let genuine = answer_from(&w, &answer, t0() + secs(6));
    let forged = inner(TYPE_ANSWER, &with(&genuine.body, "confirm", &format!("\"{}\"", b64(&[0u8; 32]))), t0() + secs(6));
    let _ = a.on_message(&genuine, t0() + secs(6));
    let _ = a.on_message(&forged, t0() + secs(6));
    let out = a.on_message(&reply(&id, Status::Ok, &start_answer_body(&w.a_vault, CALL, t0().timestamp() + 3600), t0() + secs(7)), t0() + secs(7));
    assert!(matches!(&out[..], [Action::Placed { .. }, Action::Connected { .. }, Action::SendOnce { .. }]), "{out:?}");
}

#[test]
fn without_the_sdp_check_of_dc3_nothing_rings_and_no_answer_is_used() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap());
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));
    // The only check outside tests in this part refuses: the genuine offer
    // doesn't ring and nothing is sent.
    let mut b = live(CallEngine::new(w.b_vault.verifying_key().to_bytes(), no_sdp_yet));
    assert!(b.on_offer(&offer, &w.peer_at_b(), t0()).is_empty());
    assert_eq!(b.ringing().count(), 0);
    // And a caller with it ends a genuine answer not_encrypted, the
    // answer to this very call (it would connect with an SDP check).
    let mut a = live(CallEngine::new(w.a_vault.verifying_key().to_bytes(), no_sdp_yet));
    let (start, _) = placed(&w, &mut a);
    let mut b = w.b();
    let (answer, _) = rung_and_answered(&w, &mut b, &start);
    let out = a.on_message(&answer_from(&w, &answer, t0() + secs(6)), t0() + secs(6));
    let (sent, cause) = ended_with(&out).unwrap();
    assert_eq!((reason_of(sent).as_deref(), cause), (Some("not_encrypted"), &Cause::NotEncrypted));
    assert!(!out.iter().any(|x| matches!(x, Action::Connected { .. })));
}

#[test]
fn the_sdp_check_runs_after_the_signatures_and_the_suite() {
    let w = World::new();
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap());
    let good = offer_from(&w, &start, t0(), t0() + secs(45));
    let seen = || SDP_SEEN.with(|s| std::mem::take(&mut *s.borrow_mut()));
    let mut b = live(CallEngine::new(w.b_vault.verifying_key().to_bytes(), sdp_refuse_and_record));
    let _ = seen();
    // A forged vouch, another connection, an offer without suites: not
    // asked.
    for bad in [
        with(&good.body, "vault_sig2", &format!("\"{}\"", b64(&[0u8; 64]))),
        with(&good.body, "connection_id", "\"other\""),
        without(&good.body, "suites"),
    ] {
        assert!(b.on_offer(&inner(TYPE_OFFER, &bad, t0()), &w.peer_at_b(), t0()).is_empty());
    }
    assert!(seen().is_empty());
    // The genuine offer: asked, with the caller's SDP and the call's
    // media; refused, it doesn't ring and sends nothing.
    assert!(b.on_offer(&good, &w.peer_at_b(), t0()).is_empty());
    assert_eq!(seen(), vec![(Media::Audio, SDP_A.to_owned())]);
    assert_eq!(b.ringing().count(), 0);
    // As caller: a forged answer isn't asked; the genuine one is, with
    // the callee's SDP.
    for forged in [true, false] {
        let mut a = live(CallEngine::new(w.a_vault.verifying_key().to_bytes(), sdp_refuse_and_record));
        let (start, _) = placed(&w, &mut a);
        let mut b2 = w.b();
        let (answer, _) = rung_and_answered(&w, &mut b2, &start);
        let genuine = answer_from(&w, &answer, t0() + secs(6));
        let m = if forged { inner(TYPE_ANSWER, &with(&genuine.body, "confirm", &format!("\"{}\"", b64(&[0u8; 32]))), t0() + secs(6)) } else { genuine };
        let out = a.on_message(&m, t0() + secs(6));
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
    let out = a.on_message(&answer_from(w, &answer, t0() + secs(6)), t0() + secs(6));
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
    assert_eq!(keepalives(&a.tick(t0() + secs(35))), 0);
    let out = a.tick(t0() + secs(36));
    assert!(matches!(&out[..], [k] if is_keepalive(k, t0() + secs(36))), "{out:?}");
    // A late tick sends one, and the next is 30 s after it.
    assert_eq!(keepalives(&b.tick(t0() + secs(200))), 1);
    assert_eq!(keepalives(&b.tick(t0() + secs(229))), 0);
    assert_eq!(keepalives(&b.tick(t0() + secs(230))), 1);
    // None once the call ended, and none for a call only ringing or placed.
    let _ = a.hang_up(CALL);
    assert_eq!(keepalives(&a.tick(t0() + secs(300))), 0);
    let mut c = w.a();
    let _ = placed(&w, &mut c);
    assert_eq!(keepalives(&c.tick(t0() + secs(40))), 0);
}

#[test]
fn without_a_session_no_call_is_placed_rung_or_answered() {
    let w = World::new();
    let mut a = CallEngine::new(w.a_vault.verifying_key().to_bytes(), sdp_any);
    assert_eq!(a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).err(), Some(CallError::NoSession));
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap());
    let offer = offer_from(&w, &start, t0(), t0() + secs(45));
    let mut b = CallEngine::new(w.b_vault.verifying_key().to_bytes(), sdp_any);
    assert!(b.on_offer(&offer, &w.peer_at_b(), t0()).is_empty());
    // It rings, the session ends: it stops at once, with nothing sent.
    let mut b = w.b();
    assert_eq!(b.on_offer(&offer, &w.peer_at_b(), t0()).len(), 1);
    let out = b.set_session(false);
    assert!(matches!(&out[..], [Action::StopRinging { .. }, Action::Ended { cause: Cause::SessionEnded, .. }]), "{out:?}");
    assert!(b.answer(&w.b_device, CALL, SDP_B, t0() + secs(1)).is_empty());
    // A live session again doesn't bring that call back.
    let _ = b.set_session(true);
    assert!(b.on_offer(&offer, &w.peer_at_b(), t0() + secs(2)).is_empty());
}

#[test]
fn a_call_in_progress_outlives_an_expired_session() {
    let w = World::new();
    let (mut a, _b) = connected(&w);
    assert!(a.set_session(false).is_empty());
    assert_eq!(a.active(), Some(CALL));
    assert!(a.needs_collect());
    assert_eq!(keepalives(&a.tick(t0() + secs(36))), 1);
    let ice_msg = inner(TYPE_ICE, &format!(r#"{{"call_id":"{CALL}"}}"#), t0() + secs(37));
    assert!(matches!(&a.on_message(&ice_msg, t0() + secs(37))[..], [Action::Candidates { .. }]));
    let out = a.on_message(&end(CALL, "hangup", t0() + secs(38)), t0() + secs(38));
    assert!(matches!(&out[..], [Action::Ended { .. }]));
    assert!(!a.needs_collect());
    // An outgoing call placed in a session goes on after it, too.
    let mut c = w.a();
    let _ = placed(&w, &mut c);
    assert!(c.set_session(false).is_empty());
    assert!(c.outgoing().is_some() && c.needs_collect());
}

#[test]
fn ending_access_on_purpose_hangs_up_first() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    for e in [&mut a, &mut b] {
        let out = e.end_access();
        let (sent, cause) = ended_with(&out).unwrap();
        assert_eq!((reason_of(sent).as_deref(), cause), (Some("hangup"), &Cause::AccessEnded));
        assert_eq!(e.active(), None);
        assert_eq!(e.place(&w.a_device, &w.peer_at_a(), CALL2, Media::Audio, SDP_A, t0()).err(), Some(CallError::NoSession));
    }
    let mut c = w.a();
    let _ = placed(&w, &mut c);
    assert!(matches!(ended_with(&c.end_access()), Some((Some(_), Cause::AccessEnded))));
    assert!(w.a().end_access().is_empty());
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
    let out = a.sweep(&body, "dev-1");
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
    // Not while a call is in progress here, and not without a device id.
    let (mut c, _) = connected(&w);
    assert!(c.sweep(&body, "dev-1").is_empty());
    assert!(w.a().sweep(&body, "").is_empty());
    // Nor while a call rings here.
    let mut a = w.a();
    let start = start_body(&a.place(&w.a_device, &w.peer_at_a(), CALL, Media::Audio, SDP_A, t0()).unwrap());
    let mut b = w.b();
    let _ = b.on_offer(&offer_from(&w, &start, t0(), t0() + secs(45)), &w.peer_at_b(), t0());
    assert!(b.sweep(&body, "dev-1").is_empty());
    // A list without `now` is not judged by this device's clock.
    assert!(w.a().sweep(&body.replacen(&format!(r#""now":"{now}","#), "", 1), "dev-1").is_empty());
}
