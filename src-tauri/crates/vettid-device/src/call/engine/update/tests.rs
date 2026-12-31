//! `call.update` between two devices whose call is set up, each vault
//! vouching as a vault does (§10.10 "Changing a call").

use chrono::{DateTime, TimeDelta, Utc};
use ed25519_dalek::SigningKey;
use vettid_vms::call::{update_message, Media, UpdateRole, LABEL_VOUCH};
use vettid_vms::envelope::{format_ts, Inner, Response, Status};
use vettid_vms::strict_json::{self, Builder};
use vettid_vms::suite::sign::sign;

use super::super::tests::*;
use super::*;
use crate::call::engine::{Action, CallEngine, Now};

fn t(n: i64) -> DateTime<Utc> {
    t0() + TimeDelta::seconds(n)
}

/// A vault's response to a `call.update` request.
fn reply(re: &str, status: Status, body: &str, at: DateTime<Utc>) -> Inner {
    let mut m = inner(TYPE_UPDATE, body, at);
    m.response = Some(Response { re: re.into(), status });
    m
}

/// A `call.update` as a device signs it: by A's device (`from_a`) or B's.
fn signed(w: &World, from_a: bool, seq: u64, role: UpdateRole, media: Media, sdp: &str) -> String {
    let device = if from_a { &w.a_device } else { &w.b_device };
    let sig = vettid_vms::call::sign_update(device, role, CALL, seq, media, &w.parties()).unwrap();
    let r = if role == UpdateRole::Offer { "offer" } else { "answer" };
    Builder::new().string("call_id", CALL).uint("seq", seq).string("role", r).string("media", media.as_str()).string("sdp", sdp).base64("update_sig", &sig).finish()
}

/// The only `Update` body of `out`.
fn update_body(out: &[Action]) -> String {
    match out {
        [Action::Update { body, .. }] => body.to_string(),
        other => panic!("{other:?}"),
    }
}

/// The actions of `out`, the update events by their event; the
/// keep-alives the tick in `on_message` sends are left out.
fn events(out: &[Action]) -> Vec<String> {
    out.iter()
        .filter(|a| !matches!(a, Action::SendOnce { kind: super::super::TYPE_KEEPALIVE, .. }))
        .map(|a| match a {
            Action::UpdateEvent { event, .. } => format!("{event:?}"),
            other => format!("{other:?}"),
        })
        .collect()
}

/// The sending device's vault turns its `call.update` into the peer's:
/// vouched, with `exp` and `now` for an offer. `from_a`: A sent it.
fn relay(w: &World, body: &str, from_a: bool, times: Option<(DateTime<Utc>, DateTime<Utc>)>, at: DateTime<Utc>) -> vettid_vms::envelope::Inner {
    let o = strict_json::parse_object(body.as_bytes()).unwrap();
    let call_id = o.string("call_id").unwrap();
    let seq = o.uint("seq", 1, 65_535).unwrap();
    let role = if o.string("role").unwrap() == "offer" { UpdateRole::Offer } else { UpdateRole::Answer };
    let media = Media::parse(&o.string("media").unwrap()).unwrap();
    let (device, vault): (&SigningKey, &SigningKey) = if from_a { (&w.a_device, &w.a_vault) } else { (&w.b_device, &w.b_vault) };
    let dik = device.verifying_key().to_bytes();
    let mut vouched = dik.to_vec();
    vouched.extend_from_slice(&update_message(role, &call_id, seq, media, &w.parties()).unwrap());
    let vault_sig = sign(vault, LABEL_VOUCH, &vouched);
    let mut b = Builder::new()
        .string("call_id", &call_id)
        .uint("seq", seq)
        .string("role", &o.string("role").unwrap())
        .string("media", media.as_str())
        .string("sdp", &o.string("sdp").unwrap());
    if let Some((exp, now)) = times {
        b = b.string("exp", &format_ts(exp)).string("now", &format_ts(now));
    }
    let body = b
        .base64("device_ik", &dik)
        .base64("device_sig", &o.base64("update_sig", None).unwrap())
        .base64("vault_sig", &vault_sig)
        .base64("peer_ik", &vault.verifying_key().to_bytes())
        .finish();
    inner(TYPE_UPDATE, &body, at)
}

/// The vault's `{exp, now}` for an accepted offer, 30 s ahead of `now`.
fn accepted(id: &str, now: DateTime<Utc>) -> vettid_vms::envelope::Inner {
    reply(id, Status::Ok, &Builder::new().string("exp", &format_ts(now + TimeDelta::seconds(30))).string("now", &format_ts(now)).finish(), now)
}

fn refused(id: &str, code: &str, body: &str, at: DateTime<Utc>) -> vettid_vms::envelope::Inner {
    reply(id, Status::Error { code: code.into(), message: None }, body, at)
}

/// A offers an update at `at`, sent under a fresh id; returns the body and
/// the id.
fn a_offers(w: &World, a: &mut CallEngine, media: Media, when: DateTime<Utc>) -> (String, String) {
    let body = update_body(&a.update(&w.a_device, CALL, media, "v=0 a-update", at(when)).unwrap());
    let id = vettid_vms::envelope::new_ulid(when).unwrap();
    a.update_sent(CALL, field_uint(&body, "seq"), UpdateRole::Offer, &id, at(when));
    (body, id)
}

#[test]
fn an_ice_restart_end_to_end() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let (offer, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    assert_eq!(field(&offer, "role"), "offer");
    assert!(!strict_json::parse_object(offer.as_bytes()).unwrap().has("exp"), "the vault sets exp");
    assert_eq!(events(&a.on_message(&accepted(&id, t(11)), &ik_a(), at(t(11)))), ["OfferAccepted(1)"]);
    let out = b.on_message(&relay(&w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    let [Action::UpdateEvent { event: UpdateEvent::PeerOffer { seq: 1, media: Media::Audio, sdp, answer_by }, .. }] = &out[..] else { panic!("{out:?}") };
    assert_eq!((sdp.as_str(), *answer_by), ("v=0 a-update", t(12) + TimeDelta::seconds(25)));
    let answer = update_body(&b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0 b-answer", at(t(13))).unwrap());
    let bid = vettid_vms::envelope::new_ulid(t(13)).unwrap();
    b.update_sent(CALL, 1, UpdateRole::Answer, &bid, at(t(13)));
    assert_eq!(events(&b.on_message(&reply(&bid, Status::Ok, "{}", t(14)), &ik_b(), at(t(14)))), ["AnswerAccepted(1)"]);
    let out = a.on_message(&relay(&w, &answer, false, None, t(15)), &ik_a(), at(t(15)));
    let [Action::UpdateEvent { event: UpdateEvent::Answered { seq: 1, media: Media::Audio, sdp }, .. }] = &out[..] else { panic!("{out:?}") };
    assert_eq!(sdp.as_str(), "v=0 b-answer");
    // The next offer, from either side, has seq 2.
    let next = update_body(&b.update(&w.b_device, CALL, Media::Audio, "v=0 b-next", at(t(16))).unwrap());
    assert_eq!(field_uint(&next, "seq"), 2);
    let (again, _) = a_offers(&w, &mut a, Media::Audio, t(16));
    assert_eq!(field_uint(&again, "seq"), 2);
}

fn field_uint(body: &str, name: &str) -> u64 {
    strict_json::parse_object(body.as_bytes()).unwrap().uint(name, 0, u64::MAX).unwrap()
}

#[test]
fn a_peer_offer_that_does_not_check_out_is_not_used() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let (offer, _) = a_offers(&w, &mut a, Media::Audio, t(10));
    let good = relay(&w, &offer, true, Some((t(41), t(11))), t(12));
    let g = good.body.as_str();
    let other_dev = SigningKey::from_bytes(&[0x75; 32]);
    let cases: Vec<(&str, String)> = vec![
        ("vault_sig", with(g, "vault_sig", &format!("\"{}\"", b64(&[0u8; 64])))),
        ("device_sig", with(g, "device_sig", &format!("\"{}\"", b64(&[0u8; 64])))),
        ("another device", with(g, "device_ik", &format!("\"{}\"", b64(&other_dev.verifying_key().to_bytes())))),
        ("media changed (signed)", with(g, "media", "\"video\"")),
        ("seq changed (signed)", with(g, "seq", "2")),
        ("an answer's role", with(g, "role", "\"answer\"")),
        ("no now", without(g, "now")),
        ("exp too far", with(g, "exp", &format!("\"{}\"", format_ts(t(11) + TimeDelta::seconds(91))))),
        ("exp not after now", with(g, "exp", &format!("\"{}\"", format_ts(t(11))))),
        ("no peer_ik", without(g, "peer_ik")),
        ("another peer_ik", with(g, "peer_ik", &format!("\"{}\"", b64(&other_dev.verifying_key().to_bytes())))),
        ("B's own vault as peer_ik", with(g, "peer_ik", &format!("\"{}\"", b64(&ik_b())))),
        ("a share in it", g.replacen('{', &format!("{{\"confirm\":\"{}\",", b64(&[0u8; 32])), 1)),
        ("empty sdp", with(g, "sdp", "\"\"")),
    ];
    for (name, body) in cases {
        let mut b2 = connected(&w).1;
        assert!(b2.on_message(&inner(TYPE_UPDATE, &body, t(12)), &ik_b(), at(t(12))).is_empty(), "{name}");
        // The genuine one still works afterwards.
        assert_eq!(b2.on_message(&good, &ik_b(), at(t(12))).len(), 1, "{name}");
    }
    // A repeated offer (the same seq) is not taken twice.
    assert_eq!(b.on_message(&good, &ik_b(), at(t(12))).len(), 1);
    let _ = b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0 b", at(t(13))).unwrap();
    b.update_sent(CALL, 1, UpdateRole::Answer, "bid", at(t(13)));
    let _ = b.on_message(&reply("bid", Status::Ok, "{}", t(13)), &ik_b(), at(t(13)));
    assert!(b.on_message(&good, &ik_b(), at(t(14))).is_empty());
}

#[test]
fn one_offer_at_a_time_and_the_caller_waits_30_s_after_busy() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    assert_eq!(a.update(&w.a_device, CALL2, Media::Audio, "v=0", at(t(10))).err(), Some(CallError::Invalid));
    assert_eq!(a.update(&w.a_device, CALL, Media::Audio, "", at(t(10))).err(), Some(CallError::Invalid));
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    assert_eq!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(10))).err(), Some(CallError::Busy));
    let out = a.on_message(&refused(&id, "busy", "{}", t(11)), &ik_a(), at(t(11)));
    assert_eq!(events(&out), ["Failed(1, Busy)"]);
    assert_eq!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(40))).err(), Some(CallError::Busy));
    assert!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(41))).is_ok());
    // The caller (A) waits its 30 s even when it handles a peer offer in
    // between: only the callee may go earlier.
    let (mut a, _) = connected(&w);
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&refused(&id, "busy", "{}", t(11)), &ik_a(), at(t(11)));
    let offer = update_body(&b.update(&w.b_device, CALL, Media::Audio, "v=0 b", at(t(12))).unwrap());
    let out = a.on_message(&relay(&w, &offer, false, Some((t(42), t(12))), t(12)), &ik_a(), at(t(12)));
    assert!(matches!(&out[..], [Action::UpdateEvent { event: UpdateEvent::PeerOffer { .. }, .. }]), "{out:?}");
    // While the peer's offer is unanswered, none of its own.
    assert_eq!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(13))).err(), Some(CallError::Busy));
    let seq = field_uint(&offer, "seq");
    let _ = a.update_answer(&w.a_device, CALL, seq, Media::Audio, "v=0 a", at(t(13))).unwrap();
    a.update_sent(CALL, seq, UpdateRole::Answer, "aid", at(t(13)));
    assert_eq!(events(&a.on_message(&reply("aid", Status::Ok, "{}", t(14)), &ik_a(), at(t(14)))), [format!("AnswerAccepted({seq})")]);
    assert_eq!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(15))).err(), Some(CallError::Busy));
    assert_eq!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(40))).err(), Some(CallError::Busy));
    assert!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(41))).is_ok());
}

#[test]
fn a_stale_seq_catches_up_from_highest() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let out = a.on_message(&refused(&id, "bad_request", r#"{"highest":7}"#, t(11)), &ik_a(), at(t(11)));
    assert_eq!(events(&out), ["Failed(1, Stale)"]);
    let (body, _) = a_offers(&w, &mut a, Media::Audio, t(12));
    assert_eq!(field_uint(&body, "seq"), 8);
    // unsupported_type is a refusal like any other; the call goes on.
    let (mut a, _) = connected(&w);
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    assert_eq!(events(&a.on_message(&refused(&id, "unsupported_type", "{}", t(11)), &ik_a(), at(t(11)))), ["Failed(1, Refused(\"unsupported_type\"))"]);
    assert_eq!(a.active(), Some(CALL));
}

#[test]
fn an_offer_unanswered_or_unacknowledged_is_given_up() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&id, t(11)), &ik_a(), at(t(11)));
    // exp − now = 30 s from receipt, + 5 s of grace.
    assert!(events(&a.update_tick_for_test(at(t(45)))).is_empty());
    assert_eq!(events(&a.update_tick_for_test(at(t(46)))), ["Failed(1, Unanswered)"]);
    let (mut a, _) = connected(&w);
    let _ = a_offers(&w, &mut a, Media::Audio, t(10));
    assert!(events(&a.update_tick_for_test(at(t(39)))).is_empty());
    assert_eq!(events(&a.update_tick_for_test(at(t(40)))), ["Failed(1, NoResponse)"]);
    assert_eq!(a.active(), Some(CALL));
}

impl CallEngine {
    fn update_tick_for_test(&mut self, now: Now) -> Vec<Action> {
        self.tick(now).into_iter().filter(|x| matches!(x, Action::UpdateEvent { .. } | Action::RetransmitUpdate { .. })).collect()
    }
}

#[test]
fn a_video_answer_to_an_audio_offer_is_not_used() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let (offer, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&id, t(11)), &ik_a(), at(t(11)));
    let _ = b.on_message(&relay(&w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    // B's engine refuses to make such an answer.
    assert_eq!(b.update_answer(&w.b_device, CALL, 1, Media::Video, "v=0", at(t(13))).err(), Some(CallError::Invalid));
    // One made anyway, signed by B's device and vouched, isn't used by A.
    let sig = vettid_vms::call::sign_update(&w.b_device, UpdateRole::Answer, CALL, 1, Media::Video, &w.parties()).unwrap();
    let forged = Builder::new().string("call_id", CALL).uint("seq", 1).string("role", "answer").string("media", "video").string("sdp", "v=0").base64("update_sig", &sig).finish();
    let out = a.on_message(&relay(&w, &forged, false, None, t(14)), &ik_a(), at(t(14)));
    assert_eq!(events(&out), ["Failed(1, Unusable)", "Restore"]);
}

/// A peer offer that reaches a device was accepted by its vault, which
/// drops a glare the caller wins (§10.10 "Glare inside a call"): so
/// either side rolls its own offer back and answers the peer's, even
/// one accepted and open here.
#[test]
fn a_peer_offer_that_comes_is_answered_on_either_side() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let (a_offer, aid) = a_offers(&w, &mut a, Media::Audio, t(10));
    assert_eq!(events(&a.on_message(&accepted(&aid, t(11)), &ik_a(), at(t(11)))), ["OfferAccepted(1)"]);
    let b_offer = update_body(&b.update(&w.b_device, CALL, Media::Audio, "v=0 b", at(t(10))).unwrap());
    b.update_sent(CALL, 1, UpdateRole::Offer, "bid", at(t(10)));
    assert_eq!(events(&b.on_message(&accepted("bid", t(11)), &ik_b(), at(t(11)))), ["OfferAccepted(1)"]);
    // The caller rolls its own back and takes the callee's.
    let out = a.on_message(&relay(&w, &b_offer, false, Some((t(41), t(11))), t(12)), &ik_a(), at(t(12)));
    assert_eq!(events(&out), ["Failed(1, LostGlare)".to_string(), format!("PeerOffer(1, Audio, {})", t(37))]);
    assert!(a.update_answer(&w.a_device, CALL, 1, Media::Audio, "v=0 a", at(t(13))).is_ok());
    // The callee rolls its own back and takes the caller's.
    let out = b.on_message(&relay(&w, &a_offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    assert_eq!(events(&out), ["Failed(1, LostGlare)".to_string(), format!("PeerOffer(1, Audio, {})", t(37))]);
    assert!(b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0 b", at(t(13))).is_ok());
}

#[test]
fn an_answer_is_made_only_for_the_open_offer_in_time() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    // A's video offer (a phone's: this desktop offers none until DC5).
    let _ = &mut a;
    let offer = signed(&w, true, 1, UpdateRole::Offer, Media::Video, "v=0 video");
    assert_eq!(events(&b.on_message(&relay(&w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)))), [format!("PeerOffer(1, Video, {})", t(37))]);
    assert_eq!(b.update_answer(&w.b_device, CALL, 2, Media::Audio, "v=0", at(t(13))).err(), Some(CallError::Invalid));
    assert_eq!(b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(42))).err(), Some(CallError::Invalid));
    // An audio answer to a video offer is fine (the member said no).
    assert!(b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(41))).is_ok());
    assert_eq!(b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(41))).err(), Some(CallError::Invalid), "one answer");
}

#[test]
fn an_answer_without_a_response_is_rolled_back_and_sent_once_more() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let (offer, _) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = b.on_message(&relay(&w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    let body = update_body(&b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(13))).unwrap());
    b.update_sent(CALL, 1, UpdateRole::Answer, "bid", at(t(13)));
    assert!(b.update_tick_for_test(at(t(41))).is_empty());
    let out = b.update_tick_for_test(at(t(42)));
    assert!(matches!(&out[..], [Action::UpdateEvent { event: UpdateEvent::AnswerRolledBack { seq: 1 }, .. }, Action::RetransmitUpdate { id, body: again }] if id == "bid" && again.as_str() == body), "{out:?}");
    // Its late `{}`: restore.
    assert_eq!(events(&b.on_message(&reply("bid", Status::Ok, "{}", t(43)), &ik_b(), at(t(43)))), ["Restore"]);
    assert!(b.update_tick_for_test(at(t(100))).is_empty());
}

#[test]
fn a_late_answer_to_an_offer_given_up_asks_to_restore() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let (offer, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&id, t(11)), &ik_a(), at(t(11)));
    let _ = b.on_message(&relay(&w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    let answer = update_body(&b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(13))).unwrap());
    let _ = a.update_tick_for_test(at(t(46)));
    assert_eq!(events(&a.on_message(&relay(&w, &answer, false, None, t(50)), &ik_a(), at(t(50)))), ["Restore"]);
    // Once only.
    assert!(a.on_message(&relay(&w, &answer, false, None, t(51)), &ik_a(), at(t(51))).is_empty());
}

#[test]
fn updates_belong_to_the_active_call_only() {
    let w = World::new();
    let mut a = w.a();
    let _ = placed(&w, &mut a);
    assert_eq!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(2))).err(), Some(CallError::Invalid));
    let (mut a, mut b) = connected(&w);
    let (offer, _) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = b.hang_up(CALL);
    assert!(b.on_message(&relay(&w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12))).is_empty());
    // Nothing secret prints.
    let printed = format!("{:?}", a.update(&w.a_device, CALL, Media::Audio, "v=0 secret-sdp", at(t(13))));
    assert!(!printed.contains("secret-sdp"), "{printed}");
}

#[test]
fn the_offers_timers_run_on_the_vaults_clock() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    // The vault's clock is 1,000 s ahead of A's; exp − now is still 30 s.
    let (offer, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let vault_now = t(1_011);
    let resp = reply(&id, Status::Ok, &Builder::new().string("exp", &format_ts(vault_now + TimeDelta::seconds(30))).string("now", &format_ts(vault_now)).finish(), t(11));
    assert_eq!(events(&a.on_message(&resp, &ik_a(), at(t(11)))), ["OfferAccepted(1)"]);
    assert!(a.update_tick_for_test(at(t(45))).is_empty());
    assert_eq!(events(&a.update_tick_for_test(at(t(46)))), ["Failed(1, Unanswered)"]);
    // The peer's deadline too.
    let out = b.on_message(&relay(&w, &offer, true, Some((t(2_041), t(2_011))), t(12)), &ik_b(), at(t(12)));
    assert_eq!(events(&out), [format!("PeerOffer(1, Audio, {})", t(37))]);
    // A response that can't be timed gives the offer up at once.
    let (mut a, _) = connected(&w);
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let flat = reply(&id, Status::Ok, &Builder::new().string("exp", &format_ts(t(11))).string("now", &format_ts(t(11))).finish(), t(11));
    assert_eq!(events(&a.on_message(&flat, &ik_a(), at(t(11)))), ["Failed(1, Unanswered)"]);
    let (next, _) = a_offers(&w, &mut a, Media::Audio, t(12));
    assert_eq!(field_uint(&next, "seq"), 2, "its seq still counts");
}

#[test]
fn an_answer_with_another_seq_is_not_used() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&id, t(11)), &ik_a(), at(t(11)));
    let sig = vettid_vms::call::sign_update(&w.b_device, UpdateRole::Answer, CALL, 2, Media::Audio, &w.parties()).unwrap();
    let other = Builder::new().string("call_id", CALL).uint("seq", 2).string("role", "answer").string("media", "audio").string("sdp", "v=0").base64("update_sig", &sig).finish();
    assert!(a.on_message(&relay(&w, &other, false, None, t(12)), &ik_a(), at(t(12))).is_empty());
    assert_eq!(events(&a.update_tick_for_test(at(t(46)))), ["Failed(1, Unanswered)"], "still open until then");
}

#[test]
fn a_late_answer_after_a_newer_peer_offer_restores_nothing() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let (offer, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&id, t(11)), &ik_a(), at(t(11)));
    let _ = b.on_message(&relay(&w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    let answer = update_body(&b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(13))).unwrap());
    b.update_sent(CALL, 1, UpdateRole::Answer, "bid", at(t(13)));
    let _ = b.on_message(&reply("bid", Status::Ok, "{}", t(13)), &ik_b(), at(t(13)));
    let _ = a.update_tick_for_test(at(t(46)));
    // B offers again (seq 2) and A takes it; then B's old answer arrives.
    let b2 = update_body(&b.update(&w.b_device, CALL, Media::Audio, "v=0 b2", at(t(47))).unwrap());
    assert_eq!(a.on_message(&relay(&w, &b2, false, Some((t(77), t(47))), t(47)), &ik_a(), at(t(47))).len(), 1);
    assert!(a.on_message(&relay(&w, &answer, false, None, t(48)), &ik_a(), at(t(48))).is_empty());
}

/// A vault forwards no second peer offer while the first is open, so a
/// newer one proves the one held is over: it replaces it.
#[test]
fn a_newer_peer_offer_replaces_the_one_held() {
    let w = World::new();
    let (_, mut b) = connected(&w);
    let mk = |seq: u64| signed(&w, true, seq, UpdateRole::Offer, Media::Audio, "v=0");
    assert_eq!(b.on_message(&relay(&w, &mk(1), true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12))).len(), 1);
    let out = b.on_message(&relay(&w, &mk(2), true, Some((t(42), t(12))), t(13)), &ik_b(), at(t(13)));
    assert_eq!(events(&out), ["PeerOfferExpired(1)".to_string(), format!("PeerOffer(2, Audio, {})", t(38))]);
    assert_eq!(b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(14))).err(), Some(CallError::Invalid));
    assert!(b.update_answer(&w.b_device, CALL, 2, Media::Audio, "v=0", at(t(14))).is_ok());
    // Neither comes back.
    assert!(b.on_message(&relay(&w, &mk(1), true, Some((t(41), t(11))), t(15)), &ik_b(), at(t(15))).is_empty());
    assert!(b.on_message(&relay(&w, &mk(2), true, Some((t(42), t(12))), t(15)), &ik_b(), at(t(15))).is_empty());
    // One answered, its answer sent with no response yet: rolled back and
    // sent once more; a late `{}` then asks for a restore, once the newer
    // offer is done.
    let (_, mut b) = connected(&w);
    let _ = b.on_message(&relay(&w, &mk(1), true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    let body = update_body(&b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(13))).unwrap());
    b.update_sent(CALL, 1, UpdateRole::Answer, "bid1", at(t(13)));
    let out = b.on_message(&relay(&w, &mk(2), true, Some((t(44), t(14))), t(14)), &ik_b(), at(t(14)));
    assert!(
        matches!(&out[..], [
            Action::UpdateEvent { event: UpdateEvent::AnswerRolledBack { seq: 1 }, .. },
            Action::RetransmitUpdate { id, body: again },
            Action::UpdateEvent { event: UpdateEvent::PeerOffer { seq: 2, .. }, .. },
        ] if id == "bid1" && again.as_str() == body),
        "{out:?}"
    );
    assert!(b.on_message(&reply("bid1", Status::Ok, "{}", t(15)), &ik_b(), at(t(15))).is_empty(), "offer 2 is in hand");
    assert_eq!(events(&b.update_tick_for_test(at(t(44)))), ["PeerOfferExpired(2)", "Restore"]);
}

#[test]
fn a_caller_past_its_offers_exp_takes_the_peers_offer() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let (_, aid) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&aid, t(11)), &ik_a(), at(t(11)));
    // At t(42) A's offer is past its exp (t41), within the grace (t46).
    let b_offer = update_body(&b.update(&w.b_device, CALL, Media::Audio, "v=0 b", at(t(42))).unwrap());
    let out = a.on_message(&relay(&w, &b_offer, false, Some((t(72), t(42))), t(42)), &ik_a(), at(t(42)));
    assert_eq!(events(&out), ["Failed(1, LostGlare)".to_string(), format!("PeerOffer(1, Audio, {})", t(67))]);
}

#[test]
fn an_unknown_refusal_code_is_other() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let out = a.on_message(&refused(&id, "bad\u{1b}[2J", "{}", t(11)), &ik_a(), at(t(11)));
    assert!(matches!(&out[..], [Action::UpdateEvent { event: UpdateEvent::Failed { failure: UpdateFailure::Refused("other"), .. }, .. }]), "{out:?}");
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(12));
    let out = a.on_message(&refused(&id, "limit", "{}", t(13)), &ik_a(), at(t(13)));
    assert!(matches!(&out[..], [Action::UpdateEvent { event: UpdateEvent::Failed { failure: UpdateFailure::Refused("limit"), .. }, .. }]), "{out:?}");
}

#[test]
fn a_caller_whose_offer_is_not_yet_accepted_takes_the_peers() {
    // The callee's offer reached the caller's vault first: it is forwarded
    // before the caller's own offer is answered `busy`.
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let (_, aid) = a_offers(&w, &mut a, Media::Audio, t(10));
    let b_offer = update_body(&b.update(&w.b_device, CALL, Media::Audio, "v=0 b", at(t(10))).unwrap());
    let out = a.on_message(&relay(&w, &b_offer, false, Some((t(41), t(11))), t(11)), &ik_a(), at(t(11)));
    assert_eq!(events(&out), ["Failed(1, LostGlare)".to_string(), format!("PeerOffer(1, Audio, {})", t(36))]);
    // The later `busy` for its own tells nothing more (it was rolled back);
    // it answers the peer, and then waits its 30 s from the busy.
    assert!(a.on_message(&refused(&aid, "busy", "{}", t(12)), &ik_a(), at(t(12))).is_empty());
    assert!(a.update_answer(&w.a_device, CALL, 1, Media::Audio, "v=0 a", at(t(13))).is_ok());
    a.update_sent(CALL, 1, UpdateRole::Answer, "ans", at(t(13)));
    assert_eq!(events(&a.on_message(&reply("ans", Status::Ok, "{}", t(14)), &ik_a(), at(t(14)))), ["AnswerAccepted(1)"]);
    assert_eq!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(41))).err(), Some(CallError::Busy));
    assert!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(42))).is_ok());
}

#[test]
fn an_offer_never_reported_sent_is_given_up() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let _ = a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(10))).unwrap();
    assert!(a.update_tick_for_test(at(t(39))).is_empty());
    assert_eq!(events(&a.update_tick_for_test(at(t(40)))), ["Failed(1, NoResponse)"]);
    // Never sent, so its seq counted nowhere: the next is 1 again.
    let (next, _) = a_offers(&w, &mut a, Media::Audio, t(41));
    assert_eq!(field_uint(&next, "seq"), 1);
}

#[test]
fn a_peer_offer_that_expires_is_told() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let (offer, _) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = b.on_message(&relay(&w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    assert!(b.update_tick_for_test(at(t(41))).is_empty());
    assert_eq!(events(&b.update_tick_for_test(at(t(42)))), ["PeerOfferExpired(1)"]);
    // An answer made but never sent is rolled back at exp.
    let (mut a, mut b) = connected(&w);
    let (offer, _) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = b.on_message(&relay(&w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    let _ = b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(13))).unwrap();
    assert_eq!(events(&b.update_tick_for_test(at(t(42)))), ["AnswerRolledBack(1)"]);
    assert!(b.update(&w.b_device, CALL, Media::Audio, "v=0", at(t(43))).is_ok());
}

#[test]
fn highest_follows_what_the_vault_counted() {
    let w = World::new();
    // A peer offer at 3 while the caller's own (1) is open: taken, and
    // its seq counts.
    let (mut a, mut b) = connected(&w);
    let (_, aid) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&aid, t(11)), &ik_a(), at(t(11)));
    let _ = b.update(&w.b_device, CALL, Media::Audio, "v=0", at(t(10))).unwrap();
    let out = a.on_message(&relay(&w, &signed(&w, false, 3, UpdateRole::Offer, Media::Audio, "v=0"), false, Some((t(41), t(11))), t(12)), &ik_a(), at(t(12)));
    assert_eq!(events(&out), ["Failed(1, LostGlare)".to_string(), format!("PeerOffer(3, Audio, {})", t(37))]);
    assert_eq!(events(&a.update_tick_for_test(at(t(46)))), ["PeerOfferExpired(3)"]);
    let (next, _) = a_offers(&w, &mut a, Media::Audio, t(47));
    assert_eq!(field_uint(&next, "seq"), 4);
    // An answer read before the vault's response: its seq counts.
    let (mut a, mut b) = connected(&w);
    let (offer, _) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = b.on_message(&relay(&w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    let answer = update_body(&b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(13))).unwrap());
    assert_eq!(events(&a.on_message(&relay(&w, &answer, false, None, t(14)), &ik_a(), at(t(14)))), ["Answered(1, Audio)"]);
    let (next, _) = a_offers(&w, &mut a, Media::Audio, t(15));
    assert_eq!(field_uint(&next, "seq"), 2);
    // Sent, no response: the next is above it.
    let (mut a, _) = connected(&w);
    let _ = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.update_tick_for_test(at(t(40)));
    let (next, _) = a_offers(&w, &mut a, Media::Audio, t(41));
    assert_eq!(field_uint(&next, "seq"), 2);
}

#[test]
fn only_an_accepted_unanswered_offer_is_restored_by_a_late_answer() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let (offer, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&id, t(11)), &ik_a(), at(t(11)));
    let _ = b.on_message(&relay(&w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    let answer = update_body(&b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(13))).unwrap());
    let m = relay(&w, &answer, false, None, t(14));
    assert_eq!(events(&a.on_message(&m, &ik_a(), at(t(14)))), ["Answered(1, Audio)"]);
    // The same answer again: nothing.
    assert!(a.on_message(&m, &ik_a(), at(t(15))).is_empty());
    // An offer accepted, then given up; another refused `busy`: a late
    // answer to the accepted one still restores.
    let (mut a, mut b) = connected(&w);
    let (offer, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&id, t(11)), &ik_a(), at(t(11)));
    let _ = b.on_message(&relay(&w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    let answer = update_body(&b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(13))).unwrap());
    let _ = a.update_tick_for_test(at(t(46)));
    let (_, id2) = a_offers(&w, &mut a, Media::Audio, t(47));
    let _ = a.on_message(&refused(&id2, "busy", "{}", t(48)), &ik_a(), at(t(48)));
    // The restore is an offer: it waits for the caller's 30 s after busy.
    assert!(a.on_message(&relay(&w, &answer, false, None, t(49)), &ik_a(), at(t(49))).is_empty());
    assert!(a.update_tick_for_test(at(t(77))).is_empty());
    assert_eq!(events(&a.update_tick_for_test(at(t(78)))), ["Restore"]);
}

#[test]
fn the_vaults_window_for_its_own_offer_is_capped_at_90_s() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let long = reply(&id, Status::Ok, &Builder::new().string("exp", &format_ts(t(11) + TimeDelta::hours(5))).string("now", &format_ts(t(11))).finish(), t(11));
    let _ = a.on_message(&long, &ik_a(), at(t(11)));
    assert!(a.update_tick_for_test(at(t(105))).is_empty());
    assert_eq!(events(&a.update_tick_for_test(at(t(106)))), ["Failed(1, Unanswered)"]);
}

#[test]
fn an_update_from_another_device_of_the_peer_is_not_used() {
    // Signed by a second device of A's member and vouched by A's vault:
    // genuine signatures, but not the device that signed the call's offer.
    let w = World::new();
    let (_, mut b) = connected(&w);
    let other = SigningKey::from_bytes(&[0x75; 32]);
    let sig = vettid_vms::call::sign_update(&other, UpdateRole::Offer, CALL, 1, Media::Audio, &w.parties()).unwrap();
    let body = Builder::new().string("call_id", CALL).uint("seq", 1).string("role", "offer").string("media", "audio").string("sdp", "v=0").base64("update_sig", &sig).finish();
    let w2 = World { a_device: other, a_vault: SigningKey::from_bytes(&[0x63; 32]), b_device: SigningKey::from_bytes(&[0x62; 32]), b_vault: SigningKey::from_bytes(&[0x64; 32]) };
    let m = relay(&w2, &body, true, Some((t(41), t(11))), t(12));
    assert!(b.on_message(&m, &ik_b(), at(t(12))).is_empty());
    // The same, by the call's device, is used.
    let sig = vettid_vms::call::sign_update(&w.a_device, UpdateRole::Offer, CALL, 1, Media::Audio, &w.parties()).unwrap();
    let body = Builder::new().string("call_id", CALL).uint("seq", 1).string("role", "offer").string("media", "audio").string("sdp", "v=0").base64("update_sig", &sig).finish();
    assert_eq!(b.on_message(&relay(&w, &body, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12))).len(), 1);
}

/// The update timers run on both clocks: a wall clock set back holds none
/// of them, and a sleep the monotonic clock doesn't count doesn't either.
#[test]
fn the_update_timers_run_on_both_clocks() {
    let w = World::new();
    let back = t0() - TimeDelta::hours(1);
    // The own offer's wait for its answer.
    let (mut a, mut b) = connected(&w);
    let (offer, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&id, t(11)), &ik_a(), at(t(11)));
    assert!(a.update_tick_for_test(at2(back, secs(45))).is_empty());
    assert_eq!(events(&a.update_tick_for_test(at2(back, secs(46)))), ["Failed(1, Unanswered)"]);
    let (mut a, _) = connected(&w);
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&id, t(11)), &ik_a(), at(t(11)));
    assert!(a.update_tick_for_test(at2(t(45), secs(12))).is_empty());
    assert_eq!(events(&a.update_tick_for_test(at2(t(46), secs(12)))), ["Failed(1, Unanswered)"]);
    // No response.
    let (mut a, _) = connected(&w);
    let _ = a_offers(&w, &mut a, Media::Audio, t(10));
    assert!(a.update_tick_for_test(at2(back, secs(39))).is_empty());
    assert_eq!(events(&a.update_tick_for_test(at2(back, secs(40)))), ["Failed(1, NoResponse)"]);
    // The peer's offer, and its answer_by on the wall clock.
    let out = b.on_message(&relay(&w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at2(back, secs(12)));
    assert_eq!(events(&out), [format!("PeerOffer(1, Audio, {})", back + secs(25))]);
    assert!(b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at2(back, secs(42))).is_err());
    assert!(b.update_tick_for_test(at2(back, secs(41))).is_empty());
    assert_eq!(events(&b.update_tick_for_test(at2(back, secs(42)))), ["PeerOfferExpired(1)"]);
    // Thirty seconds after busy.
    let (mut a, _) = connected(&w);
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&refused(&id, "busy", "{}", t(11)), &ik_a(), at(t(11)));
    assert_eq!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at2(back, secs(40))).err(), Some(CallError::Busy));
    assert!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at2(back, secs(41))).is_ok());
}

// ---------------------------------------------------------------------------
// The review's points (VAULT-MESSAGING §10.10 "Changing a call").

/// A sent offer rolled back by the timer with no response from the vault,
/// which the peer answered: its answer asks for a restoring offer.
#[test]
fn a_late_answer_to_an_offer_given_up_without_a_response_asks_to_restore() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let (offer, _) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = b.on_message(&relay(&w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    let answer = update_body(&b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(13))).unwrap());
    assert_eq!(events(&a.update_tick_for_test(at(t(40)))), ["Failed(1, NoResponse)"]);
    assert_eq!(events(&a.on_message(&relay(&w, &answer, false, None, t(41)), &ik_a(), at(t(41)))), ["Restore"]);
    // An offer that was never sent is not: no answer can be to it.
    let (mut a, _) = connected(&w);
    let _ = a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(10))).unwrap();
    assert_eq!(events(&a.update_tick_for_test(at(t(40)))), ["Failed(1, NoResponse)"]);
    assert!(a.on_message(&relay(&w, &answer, false, None, t(41)), &ik_a(), at(t(41))).is_empty());
}

/// A sent offer rolled back by a peer's offer stays known as possibly
/// accepted: an answer at its seq asks for a restore, once the peer's
/// offer is done, and not if that exchange succeeds.
#[test]
fn an_answer_to_an_offer_rolled_back_by_a_peer_offer_restores_after_it() {
    let w = World::new();
    for answered in [false, true] {
        let (mut a, _) = connected(&w);
        let _ = a_offers(&w, &mut a, Media::Audio, t(10));
        let b2 = signed(&w, false, 2, UpdateRole::Offer, Media::Audio, "v=0 b2");
        let out = a.on_message(&relay(&w, &b2, false, Some((t(42), t(12))), t(12)), &ik_a(), at(t(12)));
        assert_eq!(events(&out), ["Failed(1, LostGlare)".to_string(), format!("PeerOffer(2, Audio, {})", t(37))]);
        let answer1 = signed(&w, false, 1, UpdateRole::Answer, Media::Audio, "v=0 b1");
        assert!(a.on_message(&relay(&w, &answer1, false, None, t(13)), &ik_a(), at(t(13))).is_empty(), "waits for offer 2");
        if answered {
            let _ = a.update_answer(&w.a_device, CALL, 2, Media::Audio, "v=0 a", at(t(14))).unwrap();
            a.update_sent(CALL, 2, UpdateRole::Answer, "ans", at(t(14)));
            assert_eq!(events(&a.on_message(&reply("ans", Status::Ok, "{}", t(15)), &ik_a(), at(t(15)))), ["AnswerAccepted(2)"]);
            assert!(a.update_tick_for_test(at(t(100))).is_empty(), "the exchange made it unneeded");
        } else {
            assert_eq!(events(&a.update_tick_for_test(at(t(42)))), ["PeerOfferExpired(2)", "Restore"]);
        }
    }
}

/// `seq` never runs more than 16 above what the vault confirmed: 20 offers
/// lost, then one that arrives.
#[test]
fn twenty_offers_lost_then_one_that_arrives() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let mut seqs = Vec::new();
    for k in 0..20 {
        let when = t(10 + 40 * k);
        let (body, _) = a_offers(&w, &mut a, Media::Audio, when);
        seqs.push(field_uint(&body, "seq"));
        assert_eq!(events(&a.update_tick_for_test(at(when + TimeDelta::seconds(30)))), [format!("Failed({}, NoResponse)", seqs[k as usize])]);
    }
    let mut expected: Vec<u64> = (1..=16).collect();
    expected.extend([16, 16, 16, 16]);
    assert_eq!(seqs, expected);
    let (body, id) = a_offers(&w, &mut a, Media::Audio, t(900));
    assert_eq!(field_uint(&body, "seq"), 16);
    assert_eq!(events(&a.on_message(&accepted(&id, t(901)), &ik_a(), at(t(901)))), ["OfferAccepted(16)"]);
    // Confirmed: the next may go above it.
    assert_eq!(events(&a.update_tick_for_test(at(t(936)))), ["Failed(16, Unanswered)"]);
    let (body, _) = a_offers(&w, &mut a, Media::Audio, t(937));
    assert_eq!(field_uint(&body, "seq"), 17);
}

/// The vault's `{highest}` sets the highest, also downwards; a stale seq
/// is `Stale` only when the next offer has another seq (no loop).
#[test]
fn highest_from_the_vault_sets_it_also_downwards() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    for k in 0..3 {
        let _ = a_offers(&w, &mut a, Media::Audio, t(10 + 40 * k));
        let _ = a.update_tick_for_test(at(t(40 + 40 * k)));
    }
    let (body, id) = a_offers(&w, &mut a, Media::Audio, t(200));
    assert_eq!(field_uint(&body, "seq"), 4);
    assert_eq!(events(&a.on_message(&refused(&id, "bad_request", r#"{"highest":1}"#, t(201)), &ik_a(), at(t(201)))), ["Failed(4, Stale)"]);
    let (body, id) = a_offers(&w, &mut a, Media::Audio, t(202));
    assert_eq!(field_uint(&body, "seq"), 2);
    // `{highest}` that gives the same seq again: a plain refusal.
    assert_eq!(events(&a.on_message(&refused(&id, "bad_request", r#"{"highest":1}"#, t(203)), &ik_a(), at(t(203)))), ["Failed(2, Refused(\"bad_request\"))"]);
    // `{highest}` with another code is not taken.
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(204));
    assert_eq!(events(&a.on_message(&refused(&id, "limit", r#"{"highest":9}"#, t(205)), &ik_a(), at(t(205)))), ["Failed(2, Refused(\"limit\"))"]);
}

/// `update_sent` names its update: a late report for an offer that is
/// over doesn't put its id on the answer made since.
#[test]
fn a_report_names_its_update() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let _ = a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(10))).unwrap();
    // B's offer comes before the driver reported A's own sent.
    let b1 = signed(&w, false, 1, UpdateRole::Offer, Media::Audio, "v=0 b1");
    let out = a.on_message(&relay(&w, &b1, false, Some((t(41), t(11))), t(11)), &ik_a(), at(t(11)));
    assert_eq!(events(&out), ["Failed(1, LostGlare)".to_string(), format!("PeerOffer(1, Audio, {})", t(36))]);
    let _ = a.update_answer(&w.a_device, CALL, 1, Media::Audio, "v=0 a", at(t(12))).unwrap();
    // The late report of the offer, and reports of the wrong role or seq.
    a.update_sent(CALL, 1, UpdateRole::Offer, "offer-id", at(t(12)));
    a.update_sent(CALL, 2, UpdateRole::Answer, "wrong-seq", at(t(12)));
    assert!(a.on_message(&reply("offer-id", Status::Ok, "{}", t(13)), &ik_a(), at(t(13))).is_empty());
    assert!(a.on_message(&reply("wrong-seq", Status::Ok, "{}", t(13)), &ik_a(), at(t(13))).is_empty());
    a.update_sent(CALL, 1, UpdateRole::Answer, "answer-id", at(t(13)));
    // A second report doesn't change it.
    a.update_sent(CALL, 1, UpdateRole::Answer, "again", at(t(13)));
    assert!(a.on_message(&reply("again", Status::Ok, "{}", t(14)), &ik_a(), at(t(14))).is_empty());
    assert_eq!(events(&a.on_message(&reply("answer-id", Status::Ok, "{}", t(14)), &ik_a(), at(t(14)))), ["AnswerAccepted(1)"]);
}

/// After `busy`, the callee waits until it has handled a peer offer (also
/// one handled before the busy came), or 30 s.
#[test]
fn the_callee_waits_after_busy_until_it_handled_a_peer_offer() {
    let w = World::new();
    // 30 s with no peer offer.
    let (_, mut b) = connected(&w);
    let _ = b.update(&w.b_device, CALL, Media::Audio, "v=0", at(t(10))).unwrap();
    b.update_sent(CALL, 1, UpdateRole::Offer, "bid", at(t(10)));
    assert_eq!(events(&b.on_message(&refused("bid", "busy", "{}", t(11)), &ik_b(), at(t(11)))), ["Failed(1, Busy)"]);
    assert_eq!(b.update(&w.b_device, CALL, Media::Audio, "v=0", at(t(40))).err(), Some(CallError::Busy));
    assert!(b.update(&w.b_device, CALL, Media::Audio, "v=0", at(t(41))).is_ok());
    // A peer offer handled after the busy ends the wait.
    let (_, mut b) = connected(&w);
    let _ = b.update(&w.b_device, CALL, Media::Audio, "v=0", at(t(10))).unwrap();
    b.update_sent(CALL, 1, UpdateRole::Offer, "bid", at(t(10)));
    let _ = b.on_message(&refused("bid", "busy", "{}", t(11)), &ik_b(), at(t(11)));
    let a1 = signed(&w, true, 1, UpdateRole::Offer, Media::Audio, "v=0 a1");
    assert_eq!(b.on_message(&relay(&w, &a1, true, Some((t(42), t(12))), t(12)), &ik_b(), at(t(12))).len(), 1);
    assert_eq!(b.update(&w.b_device, CALL, Media::Audio, "v=0", at(t(13))).err(), Some(CallError::Busy), "the peer's offer is in hand");
    let _ = b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0 b", at(t(13))).unwrap();
    b.update_sent(CALL, 1, UpdateRole::Answer, "ans", at(t(13)));
    let _ = b.on_message(&reply("ans", Status::Ok, "{}", t(14)), &ik_b(), at(t(14)));
    assert!(b.update(&w.b_device, CALL, Media::Audio, "v=0", at(t(15))).is_ok());
    // A peer offer handled before the busy came: no wait at all.
    let (_, mut b) = connected(&w);
    let _ = b.update(&w.b_device, CALL, Media::Audio, "v=0", at(t(10))).unwrap();
    b.update_sent(CALL, 1, UpdateRole::Offer, "bid", at(t(10)));
    let out = b.on_message(&relay(&w, &a1, true, Some((t(41), t(11))), t(11)), &ik_b(), at(t(11)));
    assert_eq!(events(&out), ["Failed(1, LostGlare)".to_string(), format!("PeerOffer(1, Audio, {})", t(36))]);
    let _ = b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0 b", at(t(12))).unwrap();
    b.update_sent(CALL, 1, UpdateRole::Answer, "ans", at(t(12)));
    let _ = b.on_message(&reply("ans", Status::Ok, "{}", t(13)), &ik_b(), at(t(13)));
    assert!(b.on_message(&refused("bid", "busy", "{}", t(14)), &ik_b(), at(t(14))).is_empty());
    assert!(b.update(&w.b_device, CALL, Media::Audio, "v=0", at(t(15))).is_ok());
}

/// The caller waits its 30 s after `busy` even when it handled the peer's
/// offer before the busy came.
#[test]
fn the_caller_waits_30_s_after_busy_whatever_it_handled_before() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let (_, aid) = a_offers(&w, &mut a, Media::Audio, t(10));
    let b1 = signed(&w, false, 1, UpdateRole::Offer, Media::Audio, "v=0 b1");
    let _ = a.on_message(&relay(&w, &b1, false, Some((t(41), t(11))), t(11)), &ik_a(), at(t(11)));
    let _ = a.update_answer(&w.a_device, CALL, 1, Media::Audio, "v=0 a", at(t(12))).unwrap();
    a.update_sent(CALL, 1, UpdateRole::Answer, "ans", at(t(12)));
    let _ = a.on_message(&reply("ans", Status::Ok, "{}", t(13)), &ik_a(), at(t(13)));
    let _ = a.on_message(&refused(&aid, "busy", "{}", t(14)), &ik_a(), at(t(14)));
    assert_eq!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(43))).err(), Some(CallError::Busy));
    assert!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(44))).is_ok());
}

/// A peer's offer that comes while the call is still placed here (its
/// answer not yet in) is held, and handed on once the call is active, its
/// window counted from its receipt.
#[test]
fn a_peer_offer_while_the_call_connects_is_held_until_it_is_active() {
    let w = World::new();
    for late in [false, true] {
        let (mut a, mut b) = (w.a(), w.b());
        let (start, _) = placed(&w, &mut a);
        let (answer, _) = rung_and_answered(&w, &mut b, &start);
        // B offers at once; its offer reaches A before B's answer.
        let offer = update_body(&b.update(&w.b_device, CALL, Media::Audio, "v=0 b", at(t(5))).unwrap());
        let m = relay(&w, &offer, false, Some((t(36), t(6))), t(6));
        assert!(a.on_message(&m, &ik_a(), at(t(6))).is_empty());
        // An answer while it connects is not held.
        let stray = relay(&w, &signed(&w, false, 1, UpdateRole::Answer, Media::Audio, "v=0"), false, None, t(6));
        assert!(a.on_message(&stray, &ik_a(), at(t(6))).is_empty());
        let when = if late { t(36) } else { t(7) };
        let out = a.on_message(&answer_from(&w, &answer, when), &ik_a(), at(when));
        if late {
            // Its window passed meanwhile: not handed on, but its seq counts.
            assert!(matches!(&out[..], [Action::Connected { .. }, Action::SendOnce { .. }]), "{out:?}");
            let (next, _) = a_offers(&w, &mut a, Media::Audio, t(37));
            assert_eq!(field_uint(&next, "seq"), 2);
        } else {
            assert!(matches!(&out[..], [Action::Connected { .. }, Action::SendOnce { .. }, Action::UpdateEvent { .. }]), "{out:?}");
            assert_eq!(events(&out[2..]), [format!("PeerOffer(1, Audio, {})", t(31))]);
            assert!(a.update_answer(&w.a_device, CALL, 1, Media::Audio, "v=0 a", at(t(8))).is_ok());
        }
    }
}

/// The SDP check runs for an update's offers and answers before they are
/// handed on.
#[test]
fn the_sdp_check_covers_updates() {
    fn no_bad(_: Media, sdp: &str) -> bool {
        !sdp.contains("bad")
    }
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    b.sdp_ok = no_bad;
    a.sdp_ok = no_bad;
    // An offer that fails it is not handed on (its seq counts).
    let bad = signed(&w, true, 1, UpdateRole::Offer, Media::Audio, "v=0 bad");
    assert!(b.on_message(&relay(&w, &bad, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12))).is_empty());
    let good = signed(&w, true, 2, UpdateRole::Offer, Media::Audio, "v=0 good");
    assert_eq!(events(&b.on_message(&relay(&w, &good, true, Some((t(42), t(12))), t(12)), &ik_b(), at(t(12)))), [format!("PeerOffer(2, Audio, {})", t(37))]);
    // An answer that fails it is not used: the peer applied it, so a
    // restore follows.
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&id, t(11)), &ik_a(), at(t(11)));
    let answer = signed(&w, false, 1, UpdateRole::Answer, Media::Audio, "v=0 bad");
    assert_eq!(events(&a.on_message(&relay(&w, &answer, false, None, t(12)), &ik_a(), at(t(12)))), ["Failed(1, Unusable)", "Restore"]);
}

/// Until DC5 this desktop sends no video, in an offer or an answer.
#[test]
fn no_video_is_sent_until_dc5() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    assert_eq!(a.update(&w.a_device, CALL, Media::Video, "v=0", at(t(10))).err(), Some(CallError::Invalid));
    // A phone's video offer is answered audio only.
    let video = signed(&w, true, 1, UpdateRole::Offer, Media::Video, "v=0 video");
    let _ = b.on_message(&relay(&w, &video, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    assert_eq!(b.update_answer(&w.b_device, CALL, 1, Media::Video, "v=0", at(t(13))).err(), Some(CallError::Invalid));
    assert!(b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(13))).is_ok());
    // An audio offer still goes.
    assert!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(10))).is_ok());
}

/// An offer with less than the 5 s of the prompt left is taken: its
/// `answer_by` is its receipt (a video offer is answered audio at once).
#[test]
fn an_offer_with_less_than_5_s_left_is_taken() {
    let w = World::new();
    let (_, mut b) = connected(&w);
    let video = signed(&w, true, 1, UpdateRole::Offer, Media::Video, "v=0 video");
    let out = b.on_message(&relay(&w, &video, true, Some((t(14), t(11))), t(12)), &ik_b(), at(t(12)));
    assert_eq!(events(&out), [format!("PeerOffer(1, Video, {})", t(12))]);
    assert!(b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(14))).is_ok());
    let (_, mut b) = connected(&w);
    let _ = b.on_message(&relay(&w, &video, true, Some((t(14), t(11))), t(12)), &ik_b(), at(t(12)));
    assert_eq!(b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(15))).err(), Some(CallError::Invalid), "its 3 s are over");
}

/// Answers rolled back without a response are all kept (a second doesn't
/// overwrite the first); a late `{}` asks for one restore, a late refusal
/// for none, and an exchange that succeeds since makes them unneeded.
#[test]
fn answers_rolled_back_are_kept_and_cleared_by_a_later_exchange() {
    let w = World::new();
    let mk = |seq: u64| signed(&w, true, seq, UpdateRole::Offer, Media::Audio, "v=0");
    // Two answers rolled back: one replaced by a newer offer, one at exp.
    let roll_back_two = |b: &mut CallEngine| {
        let _ = b.on_message(&relay(&w, &mk(1), true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
        let _ = b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(13))).unwrap();
        b.update_sent(CALL, 1, UpdateRole::Answer, "id1", at(t(13)));
        let _ = b.on_message(&relay(&w, &mk(2), true, Some((t(44), t(14))), t(14)), &ik_b(), at(t(14)));
        let _ = b.update_answer(&w.b_device, CALL, 2, Media::Audio, "v=0", at(t(15))).unwrap();
        b.update_sent(CALL, 2, UpdateRole::Answer, "id2", at(t(15)));
        assert_eq!(events(&b.update_tick_for_test(at(t(44)))), ["AnswerRolledBack(2)", "RetransmitUpdate"]);
    };
    let (_, mut b) = connected(&w);
    roll_back_two(&mut b);
    // The first's `{}` (not overwritten by the second): a restore.
    assert_eq!(events(&b.on_message(&reply("id1", Status::Ok, "{}", t(45)), &ik_b(), at(t(45)))), ["Restore"]);
    // The same `{}` again, and the second's: no second restore.
    assert!(b.on_message(&reply("id1", Status::Ok, "{}", t(46)), &ik_b(), at(t(46))).is_empty());
    assert!(b.on_message(&reply("id2", Status::Ok, "{}", t(46)), &ik_b(), at(t(46))).is_empty());
    // A late refusal: no restore.
    let (_, mut b) = connected(&w);
    roll_back_two(&mut b);
    let no = refused("id1", "bad_request", "{}", t(45));
    assert!(b.on_message(&no, &ik_b(), at(t(45))).is_empty());
    // A later exchange that succeeds clears them.
    let (_, mut b) = connected(&w);
    roll_back_two(&mut b);
    let _ = b.on_message(&relay(&w, &mk(3), true, Some((t(80), t(50))), t(50)), &ik_b(), at(t(50)));
    let _ = b.update_answer(&w.b_device, CALL, 3, Media::Audio, "v=0", at(t(51))).unwrap();
    b.update_sent(CALL, 3, UpdateRole::Answer, "id3", at(t(51)));
    assert_eq!(events(&b.on_message(&reply("id3", Status::Ok, "{}", t(52)), &ik_b(), at(t(52)))), ["AnswerAccepted(3)"]);
    assert!(b.on_message(&reply("id1", Status::Ok, "{}", t(53)), &ik_b(), at(t(53))).is_empty());
    assert!(b.on_message(&reply("id2", Status::Ok, "{}", t(53)), &ik_b(), at(t(53))).is_empty());
}

#[test]
fn connection_unavailable_is_a_known_code() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    assert_eq!(events(&a.on_message(&refused(&id, "connection_unavailable", "{}", t(11)), &ik_a(), at(t(11)))), ["Failed(1, Refused(\"connection_unavailable\"))"]);
}

/// A repeated `{exp, now}` doesn't move the deadline.
#[test]
fn a_repeated_window_does_not_move_the_deadline() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    assert_eq!(events(&a.on_message(&accepted(&id, t(11)), &ik_a(), at(t(11)))), ["OfferAccepted(1)"]);
    assert!(a.on_message(&accepted(&id, t(30)), &ik_a(), at(t(30))).is_empty());
    assert_eq!(events(&a.update_tick_for_test(at(t(46)))), ["Failed(1, Unanswered)"]);
}

/// An update whose send surely never went: an offer is given up at once
/// and its seq counted nowhere; an answer is rolled back.
#[test]
fn an_update_that_never_went_is_reported() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let _ = a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(10))).unwrap();
    assert!(a.update_failed(CALL, 2, UpdateRole::Offer, at(t(11))).is_empty(), "another seq");
    assert!(a.update_failed(CALL, 1, UpdateRole::Answer, at(t(11))).is_empty(), "another role");
    assert_eq!(events(&a.update_failed(CALL, 1, UpdateRole::Offer, at(t(11)))), ["Failed(1, NotSent)"]);
    let (next, _) = a_offers(&w, &mut a, Media::Audio, t(12));
    assert_eq!(field_uint(&next, "seq"), 1);
    // Once reported sent, not.
    assert!(a.update_failed(CALL, 1, UpdateRole::Offer, at(t(13))).is_empty());
    let a1 = signed(&w, true, 1, UpdateRole::Offer, Media::Audio, "v=0");
    let _ = b.on_message(&relay(&w, &a1, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    let _ = b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(13))).unwrap();
    assert_eq!(events(&b.update_failed(CALL, 1, UpdateRole::Answer, at(t(14)))), ["AnswerRolledBack(1)"]);
    assert!(b.update(&w.b_device, CALL, Media::Audio, "v=0", at(t(15))).is_ok());
}

/// A description the media fails to apply: the peer applied its side, so
/// a restoring offer follows; only for the exchange handed on.
#[test]
fn a_description_the_media_fails_to_apply_asks_to_restore() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let (offer, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&id, t(11)), &ik_a(), at(t(11)));
    let _ = b.on_message(&relay(&w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    let answer = update_body(&b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(13))).unwrap());
    b.update_sent(CALL, 1, UpdateRole::Answer, "bid", at(t(13)));
    assert_eq!(events(&b.on_message(&reply("bid", Status::Ok, "{}", t(14)), &ik_b(), at(t(14)))), ["AnswerAccepted(1)"]);
    assert!(b.update_not_applied(CALL, 2, at(t(15))).is_empty());
    assert_eq!(events(&b.update_not_applied(CALL, 1, at(t(15)))), ["Restore"]);
    assert!(b.update_not_applied(CALL, 1, at(t(15))).is_empty(), "once");
    assert_eq!(events(&a.on_message(&relay(&w, &answer, false, None, t(14)), &ik_a(), at(t(14)))), ["Answered(1, Audio)"]);
    assert_eq!(events(&a.update_not_applied(CALL, 1, at(t(15)))), ["Restore"]);
}

/// A restore asked for while an offer comes first: `update` says Busy, and
/// the restore is asked for again once the offer is done.
#[test]
fn a_restore_that_meets_busy_is_asked_for_again() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let (offer, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&id, t(11)), &ik_a(), at(t(11)));
    let _ = b.on_message(&relay(&w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    let answer = update_body(&b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(13))).unwrap());
    let _ = a.update_tick_for_test(at(t(46)));
    assert_eq!(events(&a.on_message(&relay(&w, &answer, false, None, t(47)), &ik_a(), at(t(47)))), ["Restore"]);
    // B's offer comes before A's driver makes the restore.
    let b2 = signed(&w, false, 2, UpdateRole::Offer, Media::Audio, "v=0 b2");
    let _ = a.on_message(&relay(&w, &b2, false, Some((t(78), t(48))), t(48)), &ik_a(), at(t(48)));
    assert_eq!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(49))).err(), Some(CallError::Busy));
    // B's offer expires unanswered: the restore is asked for again.
    assert_eq!(events(&a.update_tick_for_test(at(t(78)))), ["PeerOfferExpired(2)", "Restore"]);
    // Made: no further one.
    let _ = a_offers(&w, &mut a, Media::Audio, t(79));
    assert!(a.update_tick_for_test(at(t(80))).is_empty());
}

/// A restore owed while an own offer is out waits for it; an answered
/// offer makes it unneeded, one that fails asks for it.
#[test]
fn a_restore_waits_for_an_own_offer() {
    let w = World::new();
    for answered in [false, true] {
        let (mut a, _) = connected(&w);
        let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
        let _ = a.on_message(&accepted(&id, t(11)), &ik_a(), at(t(11)));
        let _ = a.update_tick_for_test(at(t(46)));
        let (_, id2) = a_offers(&w, &mut a, Media::Audio, t(47));
        let answer1 = signed(&w, false, 1, UpdateRole::Answer, Media::Audio, "v=0 b1");
        assert!(a.on_message(&relay(&w, &answer1, false, None, t(48)), &ik_a(), at(t(48))).is_empty());
        if answered {
            let answer2 = signed(&w, false, 2, UpdateRole::Answer, Media::Audio, "v=0 b2");
            assert_eq!(events(&a.on_message(&relay(&w, &answer2, false, None, t(49)), &ik_a(), at(t(49)))), ["Answered(2, Audio)"]);
            assert!(a.update_tick_for_test(at(t(200))).is_empty());
        } else {
            assert_eq!(events(&a.on_message(&refused(&id2, "limit", "{}", t(49)), &ik_a(), at(t(49)))), ["Failed(2, Refused(\"limit\"))", "Restore"]);
        }
    }
}

/// An answer at the seq of an own offer not yet sent is not used.
#[test]
fn an_answer_to_an_unsent_offer_is_not_used() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let _ = a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(10))).unwrap();
    let answer = signed(&w, false, 1, UpdateRole::Answer, Media::Audio, "v=0");
    assert!(a.on_message(&relay(&w, &answer, false, None, t(11)), &ik_a(), at(t(11))).is_empty());
    assert_eq!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(12))).err(), Some(CallError::Busy), "still in hand");
}

/// The peer's highest seq is kept in a glare too: the caller's offer that
/// rolled the callee's back isn't taken again.
#[test]
fn peer_highest_is_kept_in_a_glare() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let (a_offer, _) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = b.update(&w.b_device, CALL, Media::Audio, "v=0 b", at(t(10))).unwrap();
    b.update_sent(CALL, 1, UpdateRole::Offer, "bid", at(t(10)));
    let m = relay(&w, &a_offer, true, Some((t(41), t(11))), t(12));
    assert_eq!(events(&b.on_message(&m, &ik_b(), at(t(12)))), ["Failed(1, LostGlare)".to_string(), format!("PeerOffer(1, Audio, {})", t(37))]);
    let _ = b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(13))).unwrap();
    b.update_sent(CALL, 1, UpdateRole::Answer, "ans", at(t(13)));
    let _ = b.on_message(&reply("ans", Status::Ok, "{}", t(14)), &ik_b(), at(t(14)));
    assert!(b.on_message(&m, &ik_b(), at(t(15))).is_empty());
}

/// A refused answer is rolled back, never read as accepted.
#[test]
fn a_refused_answer_is_rolled_back() {
    let w = World::new();
    let (_, mut b) = connected(&w);
    let a1 = signed(&w, true, 1, UpdateRole::Offer, Media::Audio, "v=0");
    let _ = b.on_message(&relay(&w, &a1, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    let _ = b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(13))).unwrap();
    b.update_sent(CALL, 1, UpdateRole::Answer, "ans", at(t(13)));
    assert_eq!(events(&b.on_message(&refused("ans", "bad_request", "{}", t(14)), &ik_b(), at(t(14)))), ["AnswerRolledBack(1)"]);
    assert!(b.update_not_applied(CALL, 1, at(t(15))).is_empty(), "nothing was applied");
    assert!(b.update_tick_for_test(at(t(100))).is_empty());
}

#[test]
fn update_answer_checks_the_sdp() {
    let w = World::new();
    let (_, mut b) = connected(&w);
    let a1 = signed(&w, true, 1, UpdateRole::Offer, Media::Audio, "v=0");
    let _ = b.on_message(&relay(&w, &a1, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    assert_eq!(b.update_answer(&w.b_device, CALL, 1, Media::Audio, "", at(t(13))).err(), Some(CallError::Invalid));
    let long = "v".repeat(crate::call::engine::MAX_SDP + 1);
    assert_eq!(b.update_answer(&w.b_device, CALL, 1, Media::Audio, &long, at(t(13))).err(), Some(CallError::Invalid));
    assert!(b.update_answer(&w.b_device, CALL, 1, Media::Audio, &long[..crate::call::engine::MAX_SDP], at(t(13))).is_ok());
}

/// The wait for the vault's response runs from when the offer was sent,
/// not from when it was made.
#[test]
fn no_response_counts_from_sent() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let _ = a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(10))).unwrap();
    a.update_sent(CALL, 1, UpdateRole::Offer, "late", at(t(25)));
    assert!(a.update_tick_for_test(at(t(54))).is_empty());
    assert_eq!(events(&a.update_tick_for_test(at(t(55)))), ["Failed(1, NoResponse)"]);
}

/// A late answer to an own offer rolled back asks for no restore once a
/// later exchange has succeeded: both sides agree since.
#[test]
fn a_late_answer_after_a_later_exchange_restores_nothing() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&id, t(11)), &ik_a(), at(t(11)));
    let _ = a.update_tick_for_test(at(t(46)));
    let (_, id2) = a_offers(&w, &mut a, Media::Audio, t(47));
    let _ = a.on_message(&accepted(&id2, t(48)), &ik_a(), at(t(48)));
    let answer2 = signed(&w, false, 2, UpdateRole::Answer, Media::Audio, "v=0 b2");
    assert_eq!(events(&a.on_message(&relay(&w, &answer2, false, None, t(49)), &ik_a(), at(t(49)))), ["Answered(2, Audio)"]);
    let answer1 = signed(&w, false, 1, UpdateRole::Answer, Media::Audio, "v=0 b1");
    assert!(a.on_message(&relay(&w, &answer1, false, None, t(50)), &ik_a(), at(t(50))).is_empty());
    assert!(a.update_tick_for_test(at(t(200))).is_empty());
}

/// The vault's `{highest}` never takes the next seq below a peer offer
/// already seen: it would be refused again.
#[test]
fn highest_from_the_vault_stays_above_the_peers_offers() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let b3 = signed(&w, false, 3, UpdateRole::Offer, Media::Audio, "v=0 b3");
    assert_eq!(a.on_message(&relay(&w, &b3, false, Some((t(41), t(11))), t(11)), &ik_a(), at(t(11))).len(), 1);
    assert_eq!(events(&a.update_tick_for_test(at(t(42)))), ["PeerOfferExpired(3)"]);
    let (body, id) = a_offers(&w, &mut a, Media::Audio, t(43));
    assert_eq!(field_uint(&body, "seq"), 4);
    assert_eq!(events(&a.on_message(&refused(&id, "bad_request", r#"{"highest":1}"#, t(44)), &ik_a(), at(t(44)))), ["Failed(4, Refused(\"bad_request\"))"]);
    let (body, _) = a_offers(&w, &mut a, Media::Audio, t(45));
    assert_eq!(field_uint(&body, "seq"), 4);
}

/// A late report for an own offer that is over doesn't mark the newer
/// offer, not yet reported, as sent.
#[test]
fn a_late_report_of_an_older_offer_leaves_the_newer_unsent() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let _ = a_offers(&w, &mut a, Media::Audio, t(10));
    assert_eq!(events(&a.update_tick_for_test(at(t(40)))), ["Failed(1, NoResponse)"]);
    let body = update_body(&a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(41))).unwrap());
    assert_eq!(field_uint(&body, "seq"), 2);
    a.update_sent(CALL, 1, UpdateRole::Offer, "late", at(t(41)));
    a.update_sent(CALL, 2, UpdateRole::Offer, "id2", at(t(41)));
    assert!(a.on_message(&reply("late", Status::Ok, "{}", t(42)), &ik_a(), at(t(42))).is_empty());
    assert_eq!(events(&a.on_message(&accepted("id2", t(42)), &ik_a(), at(t(42)))), ["OfferAccepted(2)"]);
}

/// A restore told and then met by a wait after a late `busy` is asked for
/// again when the wait is over.
#[test]
fn a_restore_met_by_a_late_busy_is_asked_for_after_the_wait() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let (_, id1) = a_offers(&w, &mut a, Media::Audio, t(10));
    assert_eq!(events(&a.update_tick_for_test(at(t(40)))), ["Failed(1, NoResponse)"]);
    let _ = a_offers(&w, &mut a, Media::Audio, t(41));
    assert_eq!(events(&a.update_tick_for_test(at(t(71)))), ["Failed(2, NoResponse)"]);
    let answer2 = signed(&w, false, 2, UpdateRole::Answer, Media::Audio, "v=0 b2");
    assert_eq!(events(&a.on_message(&relay(&w, &answer2, false, None, t(72)), &ik_a(), at(t(72)))), ["Restore"]);
    // Offer 1's late `busy` comes before the driver makes the restore.
    assert!(a.on_message(&refused(&id1, "busy", "{}", t(73)), &ik_a(), at(t(73))).is_empty());
    assert_eq!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(74))).err(), Some(CallError::Busy));
    assert!(a.update_tick_for_test(at(t(102))).is_empty());
    assert_eq!(events(&a.update_tick_for_test(at(t(103)))), ["Restore"]);
}

/// A at `t(50)` has just been asked for a restore: its offer 1 was given
/// up, and B's answer to it came late.
fn restore_asked(w: &World) -> CallEngine {
    let (mut a, mut b) = connected(w);
    let (offer, id) = a_offers(w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&id, t(11)), &ik_a(), at(t(11)));
    let _ = b.on_message(&relay(w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    let answer = update_body(&b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(13))).unwrap());
    let _ = a.update_tick_for_test(at(t(46)));
    assert_eq!(events(&a.on_message(&relay(w, &answer, false, None, t(50)), &ik_a(), at(t(50)))), ["Restore"]);
    a
}

/// A restoring offer that fails is owed again, 30 s after it was made;
/// one refused for good is not.
#[test]
fn a_restoring_offer_that_fails_is_owed_again() {
    let w = World::new();
    // Never sent.
    let mut a = restore_asked(&w);
    let _ = a.update(&w.a_device, CALL, Media::Audio, "v=0 restore", at(t(51))).unwrap();
    assert_eq!(events(&a.update_failed(CALL, 2, UpdateRole::Offer, at(t(52)))), ["Failed(2, NotSent)"]);
    assert!(a.update_tick_for_test(at(t(80))).is_empty(), "not within 30 s of the last");
    assert_eq!(events(&a.update_tick_for_test(at(t(81)))), ["Restore"]);
    // No response.
    let mut a = restore_asked(&w);
    let _ = a_offers(&w, &mut a, Media::Audio, t(51));
    assert_eq!(events(&a.update_tick_for_test(at(t(81)))), ["Failed(2, NoResponse)", "Restore"]);
    // Accepted, unanswered.
    let mut a = restore_asked(&w);
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(51));
    let _ = a.on_message(&accepted(&id, t(52)), &ik_a(), at(t(52)));
    assert_eq!(events(&a.update_tick_for_test(at(t(87)))), ["Failed(2, Unanswered)", "Restore"]);
    // Refused: a stale seq, bad_request, busy; each owed again.
    for (code, body, failure, again) in [
        ("bad_request", r#"{"highest":5}"#, "Failed(2, Stale)", 81),
        ("bad_request", "{}", "Failed(2, Refused(\"bad_request\"))", 81),
        ("internal", "{}", "Failed(2, Refused(\"internal\"))", 81),
        ("busy", "{}", "Failed(2, Busy)", 82),
    ] {
        let mut a = restore_asked(&w);
        let (_, id) = a_offers(&w, &mut a, Media::Audio, t(51));
        assert_eq!(events(&a.on_message(&refused(&id, code, body, t(52)), &ik_a(), at(t(52)))), [failure]);
        assert!(a.update_tick_for_test(at(t(again - 1))).is_empty(), "{code}");
        assert_eq!(events(&a.update_tick_for_test(at(t(again)))), ["Restore"], "{code}");
    }
    // Refused for good: not owed again.
    for code in ["limit", "not_found", "unsupported_type"] {
        let mut a = restore_asked(&w);
        let (_, id) = a_offers(&w, &mut a, Media::Audio, t(51));
        assert_eq!(events(&a.on_message(&refused(&id, code, "{}", t(52)), &ik_a(), at(t(52)))), [format!("Failed(2, Refused(\"{code}\"))")]);
        assert!(a.update_tick_for_test(at(t(300))).is_empty(), "{code}");
    }
    // Rolled back by B's offer, which then expires unanswered.
    let mut a = restore_asked(&w);
    let _ = a_offers(&w, &mut a, Media::Audio, t(51));
    let b3 = signed(&w, false, 3, UpdateRole::Offer, Media::Audio, "v=0 b3");
    let out = a.on_message(&relay(&w, &b3, false, Some((t(82), t(52))), t(52)), &ik_a(), at(t(52)));
    assert_eq!(events(&out), ["Failed(2, LostGlare)".to_owned(), format!("PeerOffer(3, Audio, {})", t(77))]);
    assert_eq!(events(&a.update_tick_for_test(at(t(82)))), ["PeerOfferExpired(3)", "Restore"]);
    // An offer made with no restore owed is not one.
    let (mut a, _) = connected(&w);
    let _ = a_offers(&w, &mut a, Media::Audio, t(10));
    assert_eq!(events(&a.update_tick_for_test(at(t(40)))), ["Failed(1, NoResponse)"]);
    assert!(a.update_tick_for_test(at(t(200))).is_empty());
}

/// Restores owed because the peer's answers can't be used, or the media
/// can't apply them, go at most every 30 s.
#[test]
fn restores_go_at_most_every_30_s() {
    let w = World::new();
    let mut a = restore_asked(&w);
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(51));
    let _ = a.on_message(&accepted(&id, t(52)), &ik_a(), at(t(52)));
    let video = signed(&w, false, 2, UpdateRole::Answer, Media::Video, "v=0 b2");
    assert_eq!(events(&a.on_message(&relay(&w, &video, false, None, t(53)), &ik_a(), at(t(53)))), ["Failed(2, Unusable)"]);
    assert!(a.update_tick_for_test(at(t(80))).is_empty());
    assert_eq!(events(&a.update_tick_for_test(at(t(81)))), ["Restore"]);
    // The next restore is answered, and the media can't apply it.
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(82));
    let _ = a.on_message(&accepted(&id, t(83)), &ik_a(), at(t(83)));
    let answer = signed(&w, false, 3, UpdateRole::Answer, Media::Audio, "v=0 b3");
    assert_eq!(events(&a.on_message(&relay(&w, &answer, false, None, t(84)), &ik_a(), at(t(84)))), ["Answered(3, Audio)"]);
    assert!(a.update_not_applied(CALL, 3, at(t(85))).is_empty());
    assert!(a.update_tick_for_test(at(t(111))).is_empty());
    assert_eq!(events(&a.update_tick_for_test(at(t(112)))), ["Restore"]);
}

/// A's offers 1 to 16 sent and given up with no response: the next is
/// held at 16 above the confirmed 0. Their ids, and the time after.
fn sixteen_lost(w: &World) -> (CallEngine, Vec<String>, DateTime<Utc>) {
    let (mut a, _) = connected(w);
    let mut ids = Vec::new();
    let mut now = t(10);
    for seq in 1..=16 {
        let (body, id) = a_offers(w, &mut a, Media::Audio, now);
        assert_eq!(field_uint(&body, "seq"), seq);
        ids.push(id);
        now += TimeDelta::seconds(30);
        assert_eq!(events(&a.update_tick_for_test(at(now))), [format!("Failed({seq}, NoResponse)")]);
        now += TimeDelta::seconds(1);
    }
    (a, ids, now)
}

/// What a late response or answer for an offer given up says about the
/// highest `seq` is kept.
#[test]
fn late_responses_to_offers_given_up_move_the_seq() {
    let w = World::new();
    // Held at 16.
    let (mut a, _, now) = sixteen_lost(&w);
    let (body, _) = a_offers(&w, &mut a, Media::Audio, now);
    assert_eq!(field_uint(&body, "seq"), 16);
    // A late `{exp, now}` confirms its seq.
    let (mut a, ids, now) = sixteen_lost(&w);
    assert!(events(&a.on_message(&accepted(&ids[15], now), &ik_a(), at(now))).is_empty());
    let (body, _) = a_offers(&w, &mut a, Media::Audio, now);
    assert_eq!(field_uint(&body, "seq"), 17);
    // So does a late answer (which asks for a restore).
    let (mut a, _, now) = sixteen_lost(&w);
    let answer = signed(&w, false, 16, UpdateRole::Answer, Media::Audio, "v=0 b16");
    assert_eq!(events(&a.on_message(&relay(&w, &answer, false, None, now), &ik_a(), at(now))), ["Restore"]);
    let (body, _) = a_offers(&w, &mut a, Media::Audio, now);
    assert_eq!(field_uint(&body, "seq"), 17);
    // A late refusal's `{highest}` sets it.
    let (mut a, ids, now) = sixteen_lost(&w);
    assert!(events(&a.on_message(&refused(&ids[15], "bad_request", r#"{"highest":40}"#, now), &ik_a(), at(now))).is_empty());
    let (body, _) = a_offers(&w, &mut a, Media::Audio, now);
    assert_eq!(field_uint(&body, "seq"), 41);
}

/// A second report of one offer sent changes neither its id nor its time.
#[test]
fn a_second_report_of_one_offer_changes_nothing() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let _ = a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(10))).unwrap();
    a.update_sent(CALL, 1, UpdateRole::Offer, "first", at(t(10)));
    a.update_sent(CALL, 1, UpdateRole::Offer, "second", at(t(20)));
    assert!(a.on_message(&accepted("second", t(21)), &ik_a(), at(t(21))).is_empty());
    assert_eq!(events(&a.update_tick_for_test(at(t(40)))), ["Failed(1, NoResponse)"], "30 s from the first");
    let (mut a, _) = connected(&w);
    let _ = a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(10))).unwrap();
    a.update_sent(CALL, 1, UpdateRole::Offer, "first", at(t(10)));
    a.update_sent(CALL, 1, UpdateRole::Offer, "second", at(t(20)));
    assert_eq!(events(&a.on_message(&accepted("first", t(21)), &ik_a(), at(t(21)))), ["OfferAccepted(1)"]);
}

/// A restore asked for and not made because a peer's offer came first is
/// asked for again once that offer is over; one the media couldn't make
/// is asked for again 30 s later.
#[test]
fn a_restore_not_made_is_asked_for_again() {
    let w = World::new();
    let mut a = restore_asked(&w);
    let b2 = signed(&w, false, 2, UpdateRole::Offer, Media::Audio, "v=0 b2");
    let out = a.on_message(&relay(&w, &b2, false, Some((t(81), t(51))), t(51)), &ik_a(), at(t(51)));
    assert_eq!(events(&out), [format!("PeerOffer(2, Audio, {})", t(76))]);
    assert_eq!(events(&a.update_tick_for_test(at(t(81)))), ["PeerOfferExpired(2)", "Restore"]);
    let mut a = restore_asked(&w);
    a.restore_not_made(CALL, at(t(51)));
    assert!(a.update_tick_for_test(at(t(80))).is_empty());
    assert_eq!(events(&a.update_tick_for_test(at(t(81)))), ["Restore"]);
}

/// A member's change made while a restore is owed and not yet asked for
/// is the restore: refused for good, it is not owed again; given up, it
/// is.
#[test]
fn a_change_made_while_a_restore_is_owed_is_the_restore() {
    let w = World::new();
    for limit in [true, false] {
        let mut a = restore_asked(&w);
        let (_, id) = a_offers(&w, &mut a, Media::Audio, t(51));
        let _ = a.on_message(&accepted(&id, t(52)), &ik_a(), at(t(52)));
        let video = signed(&w, false, 2, UpdateRole::Answer, Media::Video, "v=0 b2");
        assert_eq!(events(&a.on_message(&relay(&w, &video, false, None, t(53)), &ik_a(), at(t(53)))), ["Failed(2, Unusable)"]);
        // Owed, not asked for (within 30 s of the last): the member's
        // change goes, and is the restore.
        let (_, id) = a_offers(&w, &mut a, Media::Audio, t(60));
        if limit {
            assert_eq!(events(&a.on_message(&refused(&id, "limit", "{}", t(61)), &ik_a(), at(t(61)))), ["Failed(3, Refused(\"limit\"))"]);
            assert!(a.update_tick_for_test(at(t(300))).is_empty());
        } else {
            assert_eq!(events(&a.update_tick_for_test(at(t(90)))), ["Failed(3, NoResponse)", "Restore"]);
        }
    }
}

mod sim;
