//! `call.update` between two devices whose call is set up, each vault
//! vouching as a vault does (§10.10 "Changing a call").

use chrono::{DateTime, TimeDelta, Utc};
use ed25519_dalek::SigningKey;
use vettid_vms::call::{update_message, Media, UpdateRole, LABEL_VOUCH};
use vettid_vms::envelope::{format_ts, Status};
use vettid_vms::strict_json::{self, Builder};
use vettid_vms::suite::sign::sign;

use super::super::tests::*;
use super::*;
use crate::call::engine::{Action, CallEngine, Now};

fn t(n: i64) -> DateTime<Utc> {
    t0() + TimeDelta::seconds(n)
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
    a.update_sent(CALL, &id, at(when));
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
    b.update_sent(CALL, &bid, at(t(13)));
    assert_eq!(events(&b.on_message(&reply(&bid, Status::Ok, "{}", t(14)), &ik_b(), at(t(14)))), ["AnswerAccepted(1)"]);
    let out = a.on_message(&relay(&w, &answer, false, None, t(15)), &ik_a(), at(t(15)));
    let [Action::UpdateEvent { event: UpdateEvent::Answered { seq: 1, media: Media::Audio, sdp }, .. }] = &out[..] else { panic!("{out:?}") };
    assert_eq!(sdp.as_str(), "v=0 b-answer");
    // The next offer, from either side, has seq 2.
    let next = update_body(&b.update(&w.b_device, CALL, Media::Video, "v=0 b-video", at(t(16))).unwrap());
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
        ("exp within the grace", with(g, "exp", &format!("\"{}\"", format_ts(t(16))))),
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
    b.update_sent(CALL, "bid", at(t(13)));
    let _ = b.on_message(&reply("bid", Status::Ok, "{}", t(13)), &ik_b(), at(t(13)));
    assert!(b.on_message(&good, &ik_b(), at(t(14))).is_empty());
}

#[test]
fn one_offer_at_a_time_and_busy_waits_30_s() {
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
    // A peer offer handled ends the wait at once.
    let (mut a, _) = connected(&w);
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&refused(&id, "busy", "{}", t(11)), &ik_a(), at(t(11)));
    let offer = update_body(&b.update(&w.b_device, CALL, Media::Audio, "v=0 b", at(t(12))).unwrap());
    let out = a.on_message(&relay(&w, &offer, false, Some((t(42), t(12))), t(12)), &ik_a(), at(t(12)));
    assert!(matches!(&out[..], [Action::UpdateEvent { event: UpdateEvent::PeerOffer { .. }, .. }]), "{out:?}");
    // While the peer's offer is unanswered, none of its own.
    assert_eq!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(13))).err(), Some(CallError::Busy));
    let _ = a.update_answer(&w.a_device, CALL, field_uint(&offer, "seq"), Media::Audio, "v=0 a", at(t(13))).unwrap();
    a.update_sent(CALL, "aid", at(t(13)));
    let _ = a.on_message(&reply("aid", Status::Ok, "{}", t(14)), &ik_a(), at(t(14)));
    assert!(a.update(&w.a_device, CALL, Media::Audio, "v=0", at(t(15))).is_ok());
}

#[test]
fn a_stale_seq_catches_up_from_highest() {
    let w = World::new();
    let (mut a, _) = connected(&w);
    let (_, id) = a_offers(&w, &mut a, Media::Audio, t(10));
    let out = a.on_message(&refused(&id, "bad_request", r#"{"highest":7}"#, t(11)), &ik_a(), at(t(11)));
    assert_eq!(events(&out), ["Failed(1, Refused(\"bad_request\"))"]);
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

#[test]
fn the_callers_offer_wins_a_glare() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let (a_offer, aid) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&aid, t(11)), &ik_a(), at(t(11)));
    let b_offer = update_body(&b.update(&w.b_device, CALL, Media::Video, "v=0 b", at(t(10))).unwrap());
    b.update_sent(CALL, "bid", at(t(10)));
    let _ = b.on_message(&accepted("bid", t(11)), &ik_b(), at(t(11)));
    // The caller ignores the callee's offer while its own is open.
    assert!(a.on_message(&relay(&w, &b_offer, false, Some((t(41), t(11))), t(12)), &ik_a(), at(t(12))).is_empty());
    // The callee rolls its own back and takes the caller's.
    let out = b.on_message(&relay(&w, &a_offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
    assert_eq!(events(&out), ["Failed(1, LostGlare)".to_string(), format!("PeerOffer(1, Audio, {})", t(37))]);
    assert!(b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0 b", at(t(13))).is_ok());
}

#[test]
fn an_answer_is_made_only_for_the_open_offer_in_time() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let (offer, _) = a_offers(&w, &mut a, Media::Video, t(10));
    let _ = b.on_message(&relay(&w, &offer, true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12)));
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
    b.update_sent(CALL, "bid", at(t(13)));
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
    b.update_sent(CALL, "bid", at(t(13)));
    let _ = b.on_message(&reply("bid", Status::Ok, "{}", t(13)), &ik_b(), at(t(13)));
    let _ = a.update_tick_for_test(at(t(46)));
    // B offers again (seq 2) and A takes it; then B's old answer arrives.
    let b2 = update_body(&b.update(&w.b_device, CALL, Media::Audio, "v=0 b2", at(t(47))).unwrap());
    assert_eq!(a.on_message(&relay(&w, &b2, false, Some((t(77), t(47))), t(47)), &ik_a(), at(t(47))).len(), 1);
    assert!(a.on_message(&relay(&w, &answer, false, None, t(48)), &ik_a(), at(t(48))).is_empty());
}

#[test]
fn a_second_peer_offer_while_one_is_open_is_not_taken() {
    let w = World::new();
    let (mut a, mut b) = connected(&w);
    let mk = |seq: u64| {
        let sig = vettid_vms::call::sign_update(&w.a_device, UpdateRole::Offer, CALL, seq, Media::Audio, &w.parties()).unwrap();
        Builder::new().string("call_id", CALL).uint("seq", seq).string("role", "offer").string("media", "audio").string("sdp", "v=0").base64("update_sig", &sig).finish()
    };
    let _ = &mut a;
    assert_eq!(b.on_message(&relay(&w, &mk(1), true, Some((t(41), t(11))), t(12)), &ik_b(), at(t(12))).len(), 1);
    assert!(b.on_message(&relay(&w, &mk(2), true, Some((t(42), t(12))), t(13)), &ik_b(), at(t(13))).is_empty());
    assert!(b.update_answer(&w.b_device, CALL, 1, Media::Audio, "v=0", at(t(14))).is_ok());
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
    // The later `busy` for its own matches nothing; it answers the peer.
    assert!(a.on_message(&refused(&aid, "busy", "{}", t(12)), &ik_a(), at(t(12))).is_empty());
    assert!(a.update_answer(&w.a_device, CALL, 1, Media::Audio, "v=0 a", at(t(13))).is_ok());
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
    // A glare the caller wins: the dropped offer's seq counts.
    let (mut a, mut b) = connected(&w);
    let (_, aid) = a_offers(&w, &mut a, Media::Audio, t(10));
    let _ = a.on_message(&accepted(&aid, t(11)), &ik_a(), at(t(11)));
    let _ = b.update(&w.b_device, CALL, Media::Audio, "v=0", at(t(10))).unwrap();
    let mk = |seq: u64| {
        let sig = vettid_vms::call::sign_update(&w.b_device, UpdateRole::Offer, CALL, seq, Media::Audio, &w.parties()).unwrap();
        Builder::new().string("call_id", CALL).uint("seq", seq).string("role", "offer").string("media", "audio").string("sdp", "v=0").base64("update_sig", &sig).finish()
    };
    assert!(a.on_message(&relay(&w, &mk(3), false, Some((t(41), t(11))), t(12)), &ik_a(), at(t(12))).is_empty());
    let _ = a.update_tick_for_test(at(t(46)));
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
    assert_eq!(events(&a.on_message(&relay(&w, &answer, false, None, t(49)), &ik_a(), at(t(49)))), ["Restore"]);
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
