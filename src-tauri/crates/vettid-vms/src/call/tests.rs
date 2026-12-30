//! The call wire against the vault's `calls.json` (VAULT-MESSAGING §16,
//! "Calls"), its negative cases and altered copies of it.

use super::*;
use crate::suite::hpke::tests::{setup_sender_with, FixedRng};
use crate::suite::sign::identity_from_seed;
use crate::suite::vectors;

fn v() -> serde_json::Value {
    vectors::load("calls")
}

fn key32(b: Vec<u8>) -> [u8; 32] {
    b.try_into().expect("32 bytes")
}

fn ik(seed: &serde_json::Value) -> SigningKey {
    identity_from_seed(&vectors::seed(seed))
}

/// The vector's parties: its caller's and callee's vault keys.
fn parties(v: &serde_json::Value) -> Parties {
    Parties { caller: key32(vectors::b64(&v["caller"]["vault_ik_b64"])), callee: key32(vectors::b64(&v["callee"]["vault_ik_b64"])) }
}

fn list(v: &serde_json::Value) -> Vec<u64> {
    v.as_array().expect("a list").iter().map(|n| n.as_u64().expect("a number")).collect()
}

/// The vector's call, placed with its fixed KEM seed.
fn placed(v: &serde_json::Value) -> (Offer, PendingCall) {
    let sk = PrivateKey::from_seed(&vectors::seed(&v["offer_kem_seed_hex"])).unwrap();
    let offered = SuiteList::new(&list(&v["offer_share2"]["suites"])).unwrap();
    place_with(&ik(&v["caller"]["device_ik_seed_hex"]), v["call_id"].as_str().unwrap(), Media::Audio, offered, parties(v), sk).unwrap()
}

/// The vector's offer, checked by the callee.
fn verified(v: &serde_json::Value) -> VerifiedOffer {
    let o = &v["offer_share2"];
    let (ek, suites, dik, ds, vs, peer) = (
        vectors::b64(&v["ek_b64"]),
        list(&o["suites"]),
        vectors::b64(&v["caller"]["device_ik_b64"]),
        vectors::b64(&o["device_sig_b64"]),
        vectors::b64(&o["vault_sig_b64"]),
        vectors::b64(&v["caller"]["vault_ik_b64"]),
    );
    let share = OfferShare {
        call_id: v["call_id"].as_str().unwrap(),
        media: o["media"].as_str().unwrap(),
        suites: &suites,
        ek: &ek,
        device_ik: &dik,
        device_sig2: &ds,
        vault_sig2: &vs,
        peer_ik: &peer,
    };
    check_offer(&share, &parties(v).caller, &parties(v).callee).unwrap()
}

/// The vector's answer, made with its fixed encapsulation randomness.
fn answered(v: &serde_json::Value) -> (AnswerOut, AnswerKey) {
    let offer = verified(v);
    let pk = PublicKey::parse(&vectors::b64(&v["ek_b64"])).unwrap();
    let mut rng = FixedRng(vectors::hex(&v["answer_randomness_hex"]), 0);
    let (enc, sender) = setup_sender_with(&pk, v["info"].as_str().unwrap().as_bytes(), &mut rng);
    let chosen = v["answer_share2"]["suite"].as_u64().unwrap() as u16;
    offer.finish_answer(&ik(&v["callee"]["device_ik_seed_hex"]), chosen, enc, &sender).unwrap()
}

/// The answer event as the vector has it, with `confirm` replaceable.
struct AnswerFields {
    offered: Vec<u64>,
    suite: u64,
    confirm: Vec<u8>,
    enc: Vec<u8>,
    device_ik: Vec<u8>,
    device_sig: Vec<u8>,
    vault_sig: Vec<u8>,
    peer_ik: Vec<u8>,
}

impl AnswerFields {
    fn of(v: &serde_json::Value) -> AnswerFields {
        let a = &v["answer_share2"];
        AnswerFields {
            offered: list(&a["offered"]),
            suite: a["suite"].as_u64().unwrap(),
            confirm: vectors::b64(&v["confirm_b64"]),
            enc: vectors::b64(&v["enc_b64"]),
            device_ik: vectors::b64(&v["callee"]["device_ik_b64"]),
            device_sig: vectors::b64(&a["device_sig_b64"]),
            vault_sig: vectors::b64(&a["vault_sig_b64"]),
            peer_ik: vectors::b64(&v["callee"]["vault_ik_b64"]),
        }
    }

    fn share(&self) -> AnswerShare<'_> {
        AnswerShare {
            suite: self.suite,
            offered: &self.offered,
            confirm: &self.confirm,
            enc: &self.enc,
            device_ik: &self.device_ik,
            device_sig: &self.device_sig,
            vault_sig: &self.vault_sig,
            peer_ik: &self.peer_ik,
        }
    }
}

const SUPPORTED: &[u16] = &[1];

/// A named change to a test's fields.
type Alter<'a, T> = (&'a str, Box<dyn Fn(&mut T)>);

/// The labels are the vault's.
#[test]
fn labels_are_the_vectors() {
    let v = v();
    assert_eq!(v["label_call"], LABEL_CALL);
    assert_eq!(v["label_call_key"], LABEL_CALL_KEY);
    assert_eq!(v["media_salt"], MEDIA_SALT);
    assert_eq!(v["label_share"], LABEL_SHARE);
    assert_eq!(v["label_vouch"], LABEL_VOUCH);
    assert_eq!(v["label_ice"], LABEL_ICE);
    assert_eq!(v["label_confirm"], LABEL_CONFIRM);
    assert_eq!(v["info"].as_str().unwrap().as_bytes(), &call_info(v["call_id"].as_str().unwrap())[..]);
}

/// The seeds give the vector's keys, and the parties are §16's printed
/// `caller_ik` and `callee_ik`.
#[test]
fn the_parties_are_the_vectors() {
    let v = v();
    for side in ["caller", "callee"] {
        for k in ["device", "vault"] {
            let key = ik(&v[side][format!("{k}_ik_seed_hex")]);
            assert_eq!(key.verifying_key().to_bytes().to_vec(), vectors::b64(&v[side][format!("{k}_ik_b64")]), "{side} {k}");
        }
    }
    let p = parties(&v);
    assert_eq!(hex::encode(p.caller), "c050c5637a44fa8629fff3cccce2300cb362a63d99d95fc54145266f4332445a");
    assert_eq!(hex::encode(p.callee), "f80cccdce4ae1c07ae208a2adf99a310ae4207e0306fa0236110b06827bbb8d0");
}

/// The caller's side of `offer_share2`: its `ek`, `m2` and `ek_sig2`
/// exactly; the vault's vouch verifies over the vector's vouch message.
#[test]
fn the_offer_is_the_vectors() {
    let v = v();
    let o = &v["offer_share2"];
    let (offer, pending) = placed(&v);
    assert_eq!(offer.ek[..], vectors::b64(&v["ek_b64"])[..]);
    let m = offer_message2(pending.call_id(), Media::Audio, &pending.offered, &pending.parties, &offer.ek[..]);
    assert_eq!(m, vectors::b64(&o["message_b64"]), "m2");
    assert_eq!(offer.ek_sig2.to_vec(), vectors::b64(&o["device_sig_b64"]), "ek_sig2");
    let device_ik = key32(vectors::b64(&v["caller"]["device_ik_b64"]));
    let mut vouched = device_ik.to_vec();
    vouched.extend_from_slice(&m);
    assert_eq!(vouched, vectors::b64(&o["vouch_message_b64"]), "the vouch message");
    assert_eq!(verify_vouched(&parties(&v).caller, &device_ik, &m, &offer.ek_sig2, &vectors::b64(&o["vault_sig_b64"])), Ok(()));
    assert_eq!(pending.offered.text(), "2 1");
}

/// The callee's side of `answer_share2`: `enc`, `m2`, `enc_sig`,
/// `confirm` and `k_call` (form 2) exactly, and `k_confirm`.
#[test]
fn the_answer_is_the_vectors() {
    let v = v();
    let a = &v["answer_share2"];
    let (out, key) = answered(&v);
    assert_eq!(out.enc[..], vectors::b64(&v["enc_b64"])[..], "enc");
    let m = answer_message2(v["call_id"].as_str().unwrap(), out.suite, &out.offered, &parties(&v), &out.enc[..]);
    assert_eq!(m, vectors::b64(&a["message_b64"]), "m2");
    assert_eq!(out.enc_sig.to_vec(), vectors::b64(&a["device_sig_b64"]), "enc_sig");
    assert_eq!(out.suite, 1);
    assert_eq!(out.offered.as_slice(), &[2, 1]);
    assert_eq!(out.confirm.to_vec(), vectors::b64(&v["confirm_b64"]), "confirm");
    assert_eq!(hex::encode(key.expose()), v["k_call2_hex"].as_str().unwrap(), "k_call (form 2)");
    assert_eq!(hex::encode(&k_confirm(key.expose(), v["call_id"].as_str().unwrap())[..]), v["k_confirm_hex"].as_str().unwrap());
    let dik = key32(vectors::b64(&v["callee"]["device_ik_b64"]));
    assert_eq!(verify_vouched(&parties(&v).callee, &dik, &m, &out.enc_sig, &vectors::b64(&a["vault_sig_b64"])), Ok(()));
    let mut vouched = dik.to_vec();
    vouched.extend_from_slice(&m);
    assert_eq!(vouched, vectors::b64(&a["vouch_message_b64"]), "the vouch message");
    assert_eq!(format!("{key:?}"), "AnswerKey(..)");
}

/// The exporter secret is the vector's (both sides).
#[test]
fn the_exporter_secret_is_the_vectors() {
    let v = v();
    let sk = PrivateKey::from_seed(&vectors::seed(&v["offer_kem_seed_hex"])).unwrap();
    let r = hpke::setup_recipient(&vectors::b64(&v["enc_b64"]), &sk, &call_info(v["call_id"].as_str().unwrap())).unwrap();
    let mut k = [0u8; 32];
    r.export(LABEL_CALL_KEY.as_bytes(), &mut k).unwrap();
    assert_eq!(hex::encode(k), v["exporter_hex"].as_str().unwrap());
}

/// The caller accepts the vector's answer, and gets the same `k_call`.
#[test]
fn the_caller_accepts_the_vectors_answer() {
    let v = v();
    let (_, pending) = placed(&v);
    let accepted = pending.accept(&AnswerFields::of(&v).share(), SUPPORTED).unwrap();
    assert_eq!(hex::encode(accepted.key.expose()), v["k_call2_hex"].as_str().unwrap());
    assert_eq!(accepted.suite, 1);
    assert_eq!(accepted.peer_device_ik.to_vec(), vectors::b64(&v["callee"]["device_ik_b64"]));
    assert_eq!(format!("{accepted:?}"), "Accepted { suite: 1, .. }");
    assert_eq!(format!("{:?}", accepted.key), "CallKey(..)");
}

/// §16's confirm values for the other rows, from the vector's `k_confirm`.
#[test]
fn confirm_rows() {
    let v = v();
    let kc = key32(vectors::hex(&v["k_confirm_hex"]));
    let id = v["call_id"].as_str().unwrap();
    let p = parties(&v);
    for (offered, chosen, want) in [
        (&[1u64][..], 1, "79c34a326ba978264d68200745b47606b51e21e76a392d00211d277b4613eb78"),
        (&[2, 1][..], 2, "ae9cd7eb039aec21e28e12980d752412c0454713227ad338b2a9192235640976"),
        (&[2, 1][..], 1, "5ed63e824d485ef4e2af8ac7d58936fec1eec26a437b5506722692e5db83357c"),
    ] {
        assert_eq!(hex::encode(confirm(&kc, chosen, &SuiteList::new(offered).unwrap(), id, &p)), want);
    }
}

/// §16's confirms that MUST NOT verify, each with the answer's signatures
/// intact (`confirm` isn't signed), so only `confirm` refuses them: the
/// two keys swapped in the HMAC only; swapped in `k_call` too; and the
/// relayed call's ("C calls B").
#[test]
fn the_vectors_wrong_confirms_are_refused() {
    let v = v();
    for wrong in [
        hex::decode("987cb11aea0528421f48a28898b26e1e1b1d8bf98c9c8dde0b60046eb52f5dec").unwrap(),
        hex::decode("b5bd80febcdfa5939a6624ae625e502ebb33dfca7ee9902d207da637371ce5a1").unwrap(),
        vectors::b64(&v["confirm_relayed_b64"]),
    ] {
        let (_, pending) = placed(&v);
        let mut a = AnswerFields::of(&v);
        a.confirm = wrong;
        assert_eq!(pending.accept(&a.share(), SUPPORTED).unwrap_err(), CallError::Refused);
    }
    // The relayed callee's k_call is §16's, and differs from the caller's.
    let relay = key32(vectors::b64(&v["relay_vault_ik_b64"]));
    assert_eq!(hex::encode(relay), "88df556413538b002015e9619b01bdb5cc48c7215645792563f5460f7307a763");
    let k = Zeroizing::new(key32(vectors::hex(&v["exporter_hex"])));
    let theirs = k_call2(&k, v["call_id"].as_str().unwrap(), &Parties { caller: relay, callee: parties(&v).callee });
    assert_eq!(hex::encode(&theirs[..]), v["k_call2_relayed_callee_hex"].as_str().unwrap());
}

/// Every altered answer is refused with the one error, before any key:
/// each field of what the event carries, one at a time. (The signatures
/// cover the suite, the list and `enc`, so most of these fail on them too;
/// the tests further down isolate each check.)
#[test]
fn an_altered_answer_is_refused() {
    let v = v();
    let other = ik(&v["caller"]["device_ik_seed_hex"]).verifying_key().to_bytes().to_vec();
    let cases: Vec<Alter<AnswerFields>> = vec![
        ("a suite not offered (signed for 1)", Box::new(|a| a.suite = 3)),
        ("another suite (signed for 1)", Box::new(|a| a.suite = 2)),
        ("a suite past u16", Box::new(|a| a.suite = 65_537)),
        ("offered in another order", Box::new(|a| a.offered = vec![1, 2])),
        ("offered shortened", Box::new(|a| a.offered = vec![1])),
        ("offered with a repeat", Box::new(|a| a.offered = vec![2, 1, 1])),
        ("offered empty", Box::new(|a| a.offered = vec![])),
        ("another peer_ik (the vouch is under the callee's)", Box::new(|a| a.peer_ik[0] ^= 1)),
        ("a short peer_ik", Box::new(|a| a.peer_ik.truncate(31))),
        ("another device_ik", Box::new(move |a| a.device_ik = other.clone())),
        ("a tampered enc", Box::new(|a| a.enc[100] ^= 1)),
        ("a short enc", Box::new(|a| a.enc.truncate(1119))),
        ("a tampered enc_sig", Box::new(|a| a.device_sig[0] ^= 1)),
        ("a tampered vault_sig", Box::new(|a| a.vault_sig[0] ^= 1)),
        ("a short confirm", Box::new(|a| a.confirm.truncate(31))),
        ("a confirm one bit off", Box::new(|a| a.confirm[31] ^= 1)),
        ("no confirm", Box::new(|a| a.confirm.clear())),
    ];
    for (name, alter) in cases {
        let (_, pending) = placed(&v);
        let mut a = AnswerFields::of(&v);
        alter(&mut a);
        assert_eq!(pending.accept(&a.share(), SUPPORTED).unwrap_err(), CallError::Refused, "{name}");
    }
    // A caller that supports only suite 2 refuses the answer's choice of 1.
    let (_, pending) = placed(&v);
    assert_eq!(pending.accept(&AnswerFields::of(&v).share(), &[2]).unwrap_err(), CallError::Refused);
}

/// An answer signed over the caller's parties as the callee saw them
/// differently (a third vault in the middle) fails on the signatures: the
/// calling device builds `m2` from its own records only.
#[test]
fn an_answer_naming_other_parties_is_refused() {
    let v = v();
    let relay = key32(vectors::b64(&v["relay_vault_ik_b64"]));
    let offer = verified(&v);
    // The callee's answer as the vector makes it, but over "C calls B".
    let swapped = VerifiedOffer { parties: Parties { caller: relay, callee: offer.parties.callee }, ..offer };
    let pk = PublicKey::parse(&vectors::b64(&v["ek_b64"])).unwrap();
    let mut rng = FixedRng(vectors::hex(&v["answer_randomness_hex"]), 0);
    let (enc, sender) = setup_sender_with(&pk, v["info"].as_str().unwrap().as_bytes(), &mut rng);
    let callee_device = ik(&v["callee"]["device_ik_seed_hex"]);
    let (out, _) = swapped.finish_answer(&callee_device, 1, enc, &sender).unwrap();
    assert_eq!(out.confirm.to_vec(), vectors::b64(&v["confirm_relayed_b64"]), "the relayed confirm of §16");
    let callee_vault = ik(&v["callee"]["vault_ik_seed_hex"]);
    let m = answer_message2(v["call_id"].as_str().unwrap(), 1, &out.offered, &Parties { caller: relay, callee: parties(&v).callee }, &out.enc[..]);
    let mut vouched = callee_device.verifying_key().to_bytes().to_vec();
    vouched.extend_from_slice(&m);
    let mut a = AnswerFields::of(&v);
    a.enc = out.enc.to_vec();
    a.confirm = out.confirm.to_vec();
    a.device_sig = out.enc_sig.to_vec();
    a.vault_sig = sign::sign(&callee_vault, LABEL_VOUCH, &vouched).to_vec();
    let (_, pending) = placed(&v);
    assert_eq!(pending.accept(&a.share(), SUPPORTED).unwrap_err(), CallError::Refused);
}

/// A form 1 share's signatures are never taken as form 2's: the vector's
/// form 1 offer and answer signatures, put where form 2's go.
#[test]
fn form_1_signatures_never_verify_as_form_2() {
    let v = v();
    let o1 = &v["offer_share"];
    let (ek, dik, peer) = (vectors::b64(&v["ek_b64"]), vectors::b64(&v["caller"]["device_ik_b64"]), vectors::b64(&v["caller"]["vault_ik_b64"]));
    let (ds, vs) = (vectors::b64(&o1["device_sig_b64"]), vectors::b64(&o1["vault_sig_b64"]));
    for suites in [vec![1u64], vec![2, 1]] {
        let share = OfferShare {
            call_id: v["call_id"].as_str().unwrap(),
            media: "audio",
            suites: &suites,
            ek: &ek,
            device_ik: &dik,
            device_sig2: &ds,
            vault_sig2: &vs,
            peer_ik: &peer,
        };
        assert_eq!(check_offer(&share, &parties(&v).caller, &parties(&v).callee).unwrap_err(), CallError::Refused, "offer, suites {suites:?}");
    }
    let a1 = &v["answer_share"];
    let mut a = AnswerFields::of(&v);
    a.device_sig = vectors::b64(&a1["device_sig_b64"]);
    a.vault_sig = vectors::b64(&a1["vault_sig_b64"]);
    let (_, pending) = placed(&v);
    assert_eq!(pending.accept(&a.share(), SUPPORTED).unwrap_err(), CallError::Refused, "answer");
}

/// The called device's check of an offer: the vector's verifies; each
/// field altered fails, `suites` changed after signing included (DT3).
#[test]
fn an_altered_offer_is_refused() {
    let v = v();
    let o = &v["offer_share2"];
    struct F {
        call_id: String,
        media: String,
        suites: Vec<u64>,
        ek: Vec<u8>,
        dik: Vec<u8>,
        ds: Vec<u8>,
        vs: Vec<u8>,
        peer: Vec<u8>,
        conn: [u8; 32],
        own: [u8; 32],
    }
    let base = || F {
        call_id: v["call_id"].as_str().unwrap().to_owned(),
        media: "audio".into(),
        suites: list(&o["suites"]),
        ek: vectors::b64(&v["ek_b64"]),
        dik: vectors::b64(&v["caller"]["device_ik_b64"]),
        ds: vectors::b64(&o["device_sig_b64"]),
        vs: vectors::b64(&o["vault_sig_b64"]),
        peer: vectors::b64(&v["caller"]["vault_ik_b64"]),
        conn: parties(&v).caller,
        own: parties(&v).callee,
    };
    let check = |f: &F| {
        check_offer(
            &OfferShare {
                call_id: &f.call_id,
                media: &f.media,
                suites: &f.suites,
                ek: &f.ek,
                device_ik: &f.dik,
                device_sig2: &f.ds,
                vault_sig2: &f.vs,
                peer_ik: &f.peer,
            },
            &f.conn,
            &f.own,
        )
    };
    let ok = check(&base()).unwrap();
    assert_eq!((ok.call_id(), ok.media(), ok.suites().as_slice()), (v["call_id"].as_str().unwrap(), Media::Audio, &[2u16, 1][..]));
    assert_eq!(ok.peer_device_ik().to_vec(), vectors::b64(&v["caller"]["device_ik_b64"]));
    assert_eq!(ok.choose(&[1]), Some(1));
    assert_eq!(ok.choose(&[1, 2]), Some(2), "the offer's preference first");
    assert_eq!(ok.choose(&[3]), None);
    let cases: Vec<Alter<F>> = vec![
        ("suites changed after signing", Box::new(|f| f.suites = vec![1])),
        ("suites reordered", Box::new(|f| f.suites = vec![1, 2])),
        ("suites out of limits", Box::new(|f| f.suites = vec![2, 1, 0])),
        ("nine suites", Box::new(|f| f.suites = (1..=9).collect())),
        ("video", Box::new(|f| f.media = "video".into())),
        ("an unknown media", Box::new(|f| f.media = "audio ".into())),
        ("another call_id", Box::new(|f| f.call_id.replace_range(25..26, "1"))),
        ("a call_id that is no ULID", Box::new(|f| f.call_id = f.call_id.to_lowercase())),
        ("a tampered ek", Box::new(|f| f.ek[5] ^= 1)),
        ("a short ek", Box::new(|f| f.ek.truncate(1215))),
        ("a tampered ek_sig2", Box::new(|f| f.ds[1] ^= 1)),
        ("a tampered vault_sig2", Box::new(|f| f.vs[1] ^= 1)),
        ("another device_ik", Box::new(|f| f.dik[0] ^= 1)),
        ("another peer_ik", Box::new(|f| f.peer[0] ^= 1)),
        ("another own vault ik", Box::new(|f| f.own[0] ^= 1)),
        ("another connection on record", Box::new(|f| f.conn[0] ^= 1)),
    ];
    for (name, alter) in cases {
        let mut f = base();
        alter(&mut f);
        assert_eq!(check(&f).unwrap_err(), CallError::Refused, "{name}");
    }
    // The parties swapped for real: the callee's key as the caller and the reverse.
    let mut f = base();
    let caller = f.peer.clone();
    f.peer = f.own.to_vec();
    f.own = key32(caller);
    assert_eq!(check(&f).unwrap_err(), CallError::Refused, "the parties swapped");
}

/// Answering with a suite the offer doesn't list is this side's error, and
/// nothing is derived.
#[test]
fn answering_with_a_suite_not_offered_is_invalid() {
    let v = v();
    let offer = verified(&v);
    assert_eq!(offer.answer(&ik(&v["callee"]["device_ik_seed_hex"]), &[3]).unwrap_err(), CallError::Invalid);
}

/// A whole call with fresh keys: both sides get the same `k_call`; a
/// second call's answer doesn't fit the first.
#[test]
fn a_fresh_call_agrees_on_one_key() {
    let caller_device = identity_from_seed(&[0x61; 32]);
    let callee_device = identity_from_seed(&[0x62; 32]);
    let caller_vault = identity_from_seed(&[0x63; 32]);
    let callee_vault = identity_from_seed(&[0x64; 32]);
    let p = Parties { caller: caller_vault.verifying_key().to_bytes(), callee: callee_vault.verifying_key().to_bytes() };
    let call = |id: &str| {
        let (offer, pending) = place(&caller_device, id, Media::Video, SuiteList::new(&[1]).unwrap(), p).unwrap();
        let m = offer_message2(id, Media::Video, &SuiteList::new(&[1]).unwrap(), &p, &offer.ek[..]);
        let mut vouched = caller_device.verifying_key().to_bytes().to_vec();
        vouched.extend_from_slice(&m);
        let vault_sig = sign::sign(&caller_vault, LABEL_VOUCH, &vouched);
        let dik = caller_device.verifying_key().to_bytes();
        let share = OfferShare {
            call_id: id,
            media: "video",
            suites: &[1],
            ek: &offer.ek[..],
            device_ik: &dik,
            device_sig2: &offer.ek_sig2,
            vault_sig2: &vault_sig,
            peer_ik: &p.caller,
        };
        let verified = check_offer(&share, &p.caller, &p.callee).unwrap();
        let (out, key) = verified.answer(&callee_device, &[1]).unwrap();
        let m = answer_message2(id, 1, &out.offered, &p, &out.enc[..]);
        let mut vouched = callee_device.verifying_key().to_bytes().to_vec();
        vouched.extend_from_slice(&m);
        (pending, out, key, sign::sign(&callee_vault, LABEL_VOUCH, &vouched))
    };
    let share = |out: &AnswerOut, vault_sig: &[u8; 64], dik: &[u8; 32]| AnswerFields {
        offered: vec![1],
        suite: u64::from(out.suite),
        confirm: out.confirm.to_vec(),
        enc: out.enc.to_vec(),
        device_ik: dik.to_vec(),
        device_sig: out.enc_sig.to_vec(),
        vault_sig: vault_sig.to_vec(),
        peer_ik: p.callee.to_vec(),
    };
    let dik = callee_device.verifying_key().to_bytes();
    let (pending, out, theirs, vault_sig) = call("01JB2Z6V9K3M4N5P6Q7R8S9T51");
    let ours = pending.accept(&share(&out, &vault_sig, &dik).share(), SUPPORTED).unwrap();
    assert_eq!(ours.key.expose(), theirs.expose());

    let (first, _, _, _) = call("01JB2Z6V9K3M4N5P6Q7R8S9T52");
    let (_, out2, _, vault_sig2) = call("01JB2Z6V9K3M4N5P6Q7R8S9T52");
    assert_eq!(first.accept(&share(&out2, &vault_sig2, &dik).share(), SUPPORTED).unwrap_err(), CallError::Refused, "another call's answer");
    assert!(place(&caller_device, "not a ulid", Media::Audio, SuiteList::new(&[1]).unwrap(), p).is_err());
}

/// The suite lists' limits.
#[test]
fn suite_list_limits() {
    assert_eq!(SuiteList::new(&[2, 1]).unwrap().text(), "2 1");
    assert_eq!(SuiteList::new(&[65_535]).unwrap().text(), "65535");
    assert_eq!(SuiteList::new(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap().as_slice().len(), 8);
    for bad in [&[][..], &[0], &[65_536], &[1, 1], &[1, 2, 3, 4, 5, 6, 7, 8, 9], &[u64::MAX]] {
        assert!(SuiteList::new(bad).is_none(), "{bad:?}");
    }
}

/// The `call.update` vectors: `mu` and both signatures for the offer and
/// the answer at `seq` 1, the offer at `seq` 2 and at `seq` 12 with audio;
/// each verifies as the peer's device checks it.
#[test]
fn the_update_vectors() {
    let v = v();
    let u = &v["update"];
    let p = parties(&v);
    let id = v["call_id"].as_str().unwrap();
    for (name, role, side) in [
        ("offer", UpdateRole::Offer, "caller"),
        ("answer", UpdateRole::Answer, "callee"),
        ("offer_seq2", UpdateRole::Offer, "caller"),
        ("offer_seq12_audio", UpdateRole::Offer, "caller"),
    ] {
        let c = &u[name];
        let seq = c["seq"].as_u64().unwrap();
        let media = Media::parse(c["media"].as_str().unwrap()).unwrap();
        assert_eq!(update_message(role, id, seq, media, &p).unwrap(), vectors::b64(&c["message_b64"]), "{name} mu");
        let sig = sign_update(&ik(&v[side]["device_ik_seed_hex"]), role, id, seq, media, &p).unwrap();
        assert_eq!(sig.to_vec(), vectors::b64(&c["device_sig_b64"]), "{name} update_sig");
        let dik = key32(vectors::b64(&v[side]["device_ik_b64"]));
        let vik = key32(vectors::b64(&v[side]["vault_ik_b64"]));
        let vs = vectors::b64(&c["vault_sig_b64"]);
        let mut vouched = dik.to_vec();
        vouched.extend_from_slice(&update_message(role, id, seq, media, &p).unwrap());
        assert_eq!(vouched, vectors::b64(&c["vouch_message_b64"]), "{name} vouch message");
        assert_eq!(verify_vouched(&vik, &dik, &vouched[32..], &sig, &vs), Ok(()), "{name} vault_sig");
        // The device receiving it is on the other side.
        let own = if side == "caller" { Side::Callee } else { Side::Caller };
        assert_eq!(verify_update(own, &dik, &dik, role, id, seq, media, &p, &sig, &vs), Ok(()), "{name}");
        // From another device than the call's: refused, whatever it signed.
        let mut other = dik;
        other[0] ^= 1;
        assert_eq!(verify_update(own, &other, &dik, role, id, seq, media, &p, &sig, &vs), Err(CallError::Refused), "{name}: not the call's device");
        // Checked as if this device were the sender's side: the vouch is
        // then looked for under its own vault's key, and fails.
        let same = if own == Side::Caller { Side::Callee } else { Side::Caller };
        assert_eq!(verify_update(same, &dik, &dik, role, id, seq, media, &p, &sig, &vs), Err(CallError::Refused), "{name}: under the own vault's key");
    }
    // §16's printed bytes for the first one.
    assert_eq!(
        hex::encode(update_message(UpdateRole::Offer, id, 1, Media::Video, &p).unwrap()),
        "7570646174652d6f666665720030314a42325a3656394b334d344e355036513752385339543530003100766964656f00c050c5637a44fa8629fff3cccce2300cb362a63d99d95fc54145266f4332445af80cccdce4ae1c07ae208a2adf99a310ae4207e0306fa0236110b06827bbb8d0"
    );
}

/// `calls.json`'s `must_not_verify`, and §16's negatives: an offer's
/// signatures as an answer's and the reverse, `seq` 2 for 1 and the
/// reverse, and the parties swapped.
#[test]
fn the_update_negatives() {
    let v = v();
    let u = &v["update"];
    let p = parties(&v);
    let id = v["call_id"].as_str().unwrap();
    let cases = u["must_not_verify"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for c in cases {
        let m = vectors::b64(&c["message_b64"]);
        let dik = key32(vectors::b64(&c["device_ik_b64"]));
        let vik = key32(vectors::b64(&c["vault_ik_b64"]));
        let r = verify_vouched(&vik, &dik, &m, &vectors::b64(&c["device_sig_b64"]), &vectors::b64(&c["vault_sig_b64"]));
        assert_eq!(r, Err(CallError::Refused), "{}", c["case"]);
    }
    let sig = |name: &str| (vectors::b64(&u[name]["device_sig_b64"]), vectors::b64(&u[name]["vault_sig_b64"]));
    let (caller, callee) = (Side::Caller, Side::Callee);
    let device = |from: Side| key32(vectors::b64(&v[if from == Side::Caller { "caller" } else { "callee" }]["device_ik_b64"]));
    // An update from `from`'s device, checked by the other side's.
    let check = |from: Side, role, seq, media, p: &Parties, s: &(Vec<u8>, Vec<u8>)| {
        let own = if from == Side::Caller { Side::Callee } else { Side::Caller };
        verify_update(own, &device(from), &device(from), role, id, seq, media, p, &s.0, &s.1)
    };
    assert!(check(caller, UpdateRole::Offer, 1, Media::Video, &p, &sig("offer")).is_ok(), "the control");
    assert!(check(caller, UpdateRole::Answer, 1, Media::Video, &p, &sig("offer")).is_err(), "the offer's as an answer's");
    assert!(check(callee, UpdateRole::Offer, 1, Media::Video, &p, &sig("answer")).is_err(), "the answer's as an offer's");
    assert!(check(caller, UpdateRole::Offer, 1, Media::Video, &p, &sig("offer_seq2")).is_err(), "seq 2 for 1");
    assert!(check(caller, UpdateRole::Offer, 2, Media::Video, &p, &sig("offer")).is_err(), "seq 1 for 2");
    assert!(check(caller, UpdateRole::Offer, 12, Media::Video, &p, &sig("offer_seq12_audio")).is_err(), "audio for video");
    let swapped = Parties { caller: p.callee, callee: p.caller };
    assert!(check(caller, UpdateRole::Offer, 1, Media::Video, &swapped, &sig("offer")).is_err(), "the parties swapped");
    // The bounds of seq, and a call_id that is no ULID.
    assert!(update_message(UpdateRole::Offer, id, 0, Media::Audio, &p).is_none());
    assert!(update_message(UpdateRole::Offer, id, 65_536, Media::Audio, &p).is_none());
    assert!(update_message(UpdateRole::Offer, id, 65_535, Media::Audio, &p).is_some());
    assert!(update_message(UpdateRole::Offer, "x", 1, Media::Audio, &p).is_none());
    let dev = ik(&v["caller"]["device_ik_seed_hex"]);
    assert_eq!(sign_update(&dev, UpdateRole::Offer, id, 0, Media::Audio, &p).unwrap_err(), CallError::Invalid);
}

// ---------------------------------------------------------------------------
// ICE.

const NOW: u64 = 1_700_000_000;

/// The vector's two configurations verify under the caller's vault `ik`,
/// for the call, before `exp`; with their servers as they are.
#[test]
fn the_ice_vectors_verify() {
    let v = v();
    let vik = key32(vectors::b64(&v["caller"]["vault_ik_b64"]));
    let id = v["call_id"].as_str().unwrap();
    for name in ["ice", "ice_no_servers"] {
        let c = &v[name];
        let bytes = vectors::b64(&c["ice_config_b64"]);
        assert_eq!(bytes, c["config"].as_str().unwrap().as_bytes(), "{name}");
        let got = verify_ice(&vik, &bytes, &vectors::b64(&c["ice_sig_b64"]), id, NOW).unwrap();
        assert_eq!(got.call_id(), id);
        assert_eq!(got.exp(), v["ice_exp"].as_u64().unwrap());
        assert_eq!(super::ice::marshal_for_test(&got).unwrap().as_bytes(), &bytes[..], "{name} re-marshals to its bytes");
        if name == "ice_no_servers" {
            assert!(got.servers().is_empty());
        } else {
            assert!(!got.servers().is_empty());
            let s = &got.servers()[0];
            assert!(s.username().is_some() == s.credential().is_some());
            assert!(s.urls().iter().all(|u| u.starts_with("stun:") || u.starts_with("turn:") || u.starts_with("turns:")));
            assert_eq!(format!("{s:?}"), format!("IceServer {{ urls: {}, .. }}", s.urls().len()));
            assert!(!format!("{got:?}").contains("turn:") && !format!("{s:?}").contains("stun:"), "no server in Debug");
        }
    }
}

/// What a device MUST refuse (DT9's unit part): a signature that doesn't
/// verify, one under another `ik` (a former vault key), an `exp` that has
/// passed, another call's `call_id`.
#[test]
fn an_ice_configuration_that_fails_a_check_is_refused() {
    let v = v();
    let vik = key32(vectors::b64(&v["caller"]["vault_ik_b64"]));
    let former = key32(vectors::b64(&v["callee"]["vault_ik_b64"]));
    let id = v["call_id"].as_str().unwrap();
    let exp = v["ice_exp"].as_u64().unwrap();
    let bytes = vectors::b64(&v["ice"]["ice_config_b64"]);
    let sig = vectors::b64(&v["ice"]["ice_sig_b64"]);
    let mut bad_sig = sig.clone();
    bad_sig[10] ^= 1;
    assert_eq!(verify_ice(&vik, &bytes, &bad_sig, id, NOW).unwrap_err(), CallError::Refused, "a signature that doesn't verify");
    assert_eq!(verify_ice(&vik, &bytes, &sig[..63], id, NOW).unwrap_err(), CallError::Refused, "a short signature");
    assert_eq!(verify_ice(&former, &bytes, &sig, id, NOW).unwrap_err(), CallError::Refused, "another (a former) vault ik");
    assert_eq!(verify_ice(&vik, &bytes, &sig, id, exp).unwrap_err(), CallError::Refused, "at exp");
    assert_eq!(verify_ice(&vik, &bytes, &sig, id, exp + 1).unwrap_err(), CallError::Refused, "after exp");
    assert!(verify_ice(&vik, &bytes, &sig, id, exp - 1).is_ok(), "a second before exp");
    assert_eq!(verify_ice(&vik, &bytes, &sig, "01JB2Z6V9K3M4N5P6Q7R8S9T51", NOW).unwrap_err(), CallError::Refused, "another call");
    let mut tampered = bytes.clone();
    let at = tampered.len() - 5;
    tampered[at] ^= 1;
    assert_eq!(verify_ice(&vik, &tampered, &sig, id, NOW).unwrap_err(), CallError::Refused, "the bytes changed");
}

/// Configurations signed by the right key but not in canonical form, or
/// outside the limits, are refused too: each is signed here with the
/// vector's vault seed, so only the format refuses it.
#[test]
fn a_signed_but_malformed_ice_configuration_is_refused() {
    let v = v();
    let vault = ik(&v["caller"]["vault_ik_seed_hex"]);
    let vik = vault.verifying_key().to_bytes();
    let id = v["call_id"].as_str().unwrap();
    let ok = |s: &str| verify_ice(&vik, s.as_bytes(), &sign::sign(&vault, LABEL_ICE, s.as_bytes()), id, NOW);
    let head = format!(r#"{{"v":1,"call_id":"{id}","exp":1800000000,"ice_servers":"#);
    let good = format!(r#"{head}[{{"urls":["turn:t.example:3478?transport=udp"],"username":"u","credential":"c"}}]}}"#);
    assert!(ok(&good).is_ok(), "the control");
    assert!(ok(&format!(r#"{head}[{{"urls":["stun:s.example:3478"]}}]}}"#)).is_ok(), "STUN with no credential");
    let url = |u: &str| format!(r#"{head}[{{"urls":["{u}"]}}]}}"#);
    let mut bad = vec![
        ("whitespace", good.replace(",\"exp\"", ", \"exp\"")),
        ("an extra member", good.replace("{\"v\":1,", "{\"v\":1,\"x\":1,")),
        ("members reordered", format!(r#"{{"call_id":"{id}","v":1,"exp":1800000000,"ice_servers":[]}}"#)),
        ("v 2", good.replace("{\"v\":1,", "{\"v\":2,")),
        ("exp 0", good.replace("1800000000", "0")),
        ("a username without a credential", format!(r#"{head}[{{"urls":["turn:t.example"],"username":"u"}}]}}"#)),
        ("a credential without a username", format!(r#"{head}[{{"urls":["turn:t.example"],"credential":"c"}}]}}"#)),
        ("an empty username", format!(r#"{head}[{{"urls":["turn:t.example"],"username":"","credential":""}}]}}"#)),
        ("credential before username", format!(r#"{head}[{{"urls":["turn:t.example"],"credential":"c","username":"u"}}]}}"#)),
        ("no urls", format!(r#"{head}[{{"urls":[]}}]}}"#)),
        ("an http URL", url("http://x.example")),
        ("a bare scheme", url("turn:")),
        ("a space in a URL", url("turn:a b")),
        ("a control escape in a URL", url("turn:a\\u0001")),
        ("five URLs", format!(r#"{head}[{{"urls":["stun:a","stun:b","stun:c","stun:d","stun:e"]}}]}}"#)),
        ("an escape spelled another way", url("stun:\\u0061")),
        ("a long URL", url(&format!("stun:{}", "a".repeat(508)))),
        ("a control in a username", format!(r#"{head}[{{"urls":["turn:t"],"username":"\u001f","credential":"c"}}]}}"#)),
    ];
    let nine = std::iter::repeat_n(r#"{"urls":["stun:a"]}"#, 9).collect::<Vec<_>>().join(",");
    bad.push(("nine servers", format!("{head}[{nine}]}}")));
    bad.push(("too long", format!(r#"{head}[{{"urls":["stun:a"],"username":"{}","credential":"c"}}]}}"#, "u".repeat(MAX_ICE_CONFIG))));
    for (name, text) in &bad {
        assert_eq!(ok(text).unwrap_err(), CallError::Refused, "{name}");
    }
    assert!(ok(&url(&format!("stun:{}", "a".repeat(507)))).is_ok(), "a URL of 512 bytes");
    let eight = std::iter::repeat_n(r#"{"urls":["stun:a","stun:b","stun:c","stun:d"]}"#, 8).collect::<Vec<_>>().join(",");
    assert!(ok(&format!("{head}[{eight}]}}")).is_ok(), "eight servers of four URLs");
}

/// The vouch of `m` by `vault` for `device`.
fn vouch(vault: &SigningKey, device: &SigningKey, m: &[u8]) -> [u8; 64] {
    let mut vouched = device.verifying_key().to_bytes().to_vec();
    vouched.extend_from_slice(m);
    sign::sign(vault, LABEL_VOUCH, &vouched)
}

/// Another vault (not the one the call was placed to) that answers in full,
/// with its own valid signatures over the caller's own `m2` and the right
/// `confirm`, is refused: `peer_ik` must be the connection called.
#[test]
fn an_answer_vouched_by_another_vault_is_refused() {
    let v = v();
    let (out, _) = answered(&v);
    let other_vault = identity_from_seed(&[0x70; 32]);
    let callee_device = ik(&v["callee"]["device_ik_seed_hex"]);
    let m = answer_message2(v["call_id"].as_str().unwrap(), 1, &out.offered, &parties(&v), &out.enc[..]);
    let mut a = AnswerFields::of(&v);
    a.vault_sig = vouch(&other_vault, &callee_device, &m).to_vec();
    a.peer_ik = other_vault.verifying_key().to_bytes().to_vec();
    let (_, pending) = placed(&v);
    assert_eq!(pending.accept(&a.share(), SUPPORTED).unwrap_err(), CallError::Refused);
}

/// An answer that chose a suite the caller didn't offer is refused even
/// when it is consistent in full (signed, `confirm` right) and the caller
/// supports that suite.
#[test]
fn a_consistent_answer_with_a_suite_not_offered_is_refused() {
    let v = v();
    let offer = verified(&v);
    let pk = PublicKey::parse(&vectors::b64(&v["ek_b64"])).unwrap();
    let mut rng = FixedRng(vectors::hex(&v["answer_randomness_hex"]), 0);
    let (enc, sender) = setup_sender_with(&pk, v["info"].as_str().unwrap().as_bytes(), &mut rng);
    let callee_device = ik(&v["callee"]["device_ik_seed_hex"]);
    let (out, _) = offer.finish_answer(&callee_device, 3, enc, &sender).unwrap();
    let m = answer_message2(v["call_id"].as_str().unwrap(), 3, &out.offered, &parties(&v), &out.enc[..]);
    let mut a = AnswerFields::of(&v);
    a.suite = 3;
    a.enc = out.enc.to_vec();
    a.confirm = out.confirm.to_vec();
    a.device_sig = out.enc_sig.to_vec();
    a.vault_sig = vouch(&ik(&v["callee"]["vault_ik_seed_hex"]), &callee_device, &m).to_vec();
    let (_, pending) = placed(&v);
    assert_eq!(pending.accept(&a.share(), &[1, 2, 3]).unwrap_err(), CallError::Refused);
}

/// An offer whose `call_id` is no ULID is refused even when both
/// signatures over it verify.
#[test]
fn a_signed_offer_with_a_call_id_that_is_no_ulid_is_refused() {
    let v = v();
    let p = parties(&v);
    let ek = vectors::b64(&v["ek_b64"]);
    let device = ik(&v["caller"]["device_ik_seed_hex"]);
    let vault = ik(&v["caller"]["vault_ik_seed_hex"]);
    let dik = device.verifying_key().to_bytes();
    let offered = SuiteList::new(&[2, 1]).unwrap();
    for (id, ok) in [(v["call_id"].as_str().unwrap().to_owned(), true), (v["call_id"].as_str().unwrap().to_lowercase(), false), ("x".to_owned(), false)] {
        let m = offer_message2(&id, Media::Audio, &offered, &p, &ek);
        let (ds, vs) = (sign::sign(&device, LABEL_SHARE, &m), vouch(&vault, &device, &m));
        let share = OfferShare { call_id: &id, media: "audio", suites: &[2, 1], ek: &ek, device_ik: &dik, device_sig2: &ds, vault_sig2: &vs, peer_ik: &p.caller };
        assert_eq!(check_offer(&share, &p.caller, &p.callee).is_ok(), ok, "{id}");
    }
}

/// An offer another vault vouched for, in full and validly over the callee's
/// own `m2` with that vault as `caller_ik`, is refused: `peer_ik` must be
/// the connection on record (rule 6).
#[test]
fn an_offer_from_another_vault_than_the_connection_is_refused() {
    let v = v();
    let other = identity_from_seed(&[0x71; 32]);
    let p = Parties { caller: other.verifying_key().to_bytes(), callee: parties(&v).callee };
    let ek = vectors::b64(&v["ek_b64"]);
    let device = ik(&v["caller"]["device_ik_seed_hex"]);
    let dik = device.verifying_key().to_bytes();
    let id = v["call_id"].as_str().unwrap();
    let m = offer_message2(id, Media::Audio, &SuiteList::new(&[1]).unwrap(), &p, &ek);
    let (ds, vs) = (sign::sign(&device, LABEL_SHARE, &m), vouch(&other, &device, &m));
    let share = OfferShare { call_id: id, media: "audio", suites: &[1], ek: &ek, device_ik: &dik, device_sig2: &ds, vault_sig2: &vs, peer_ik: &p.caller };
    assert!(check_offer(&share, &p.caller, &p.callee).is_ok(), "the control: had it been the connection");
    assert_eq!(check_offer(&share, &parties(&v).caller, &p.callee).unwrap_err(), CallError::Refused);
}

/// A `call.update` from another device of the same peer vault, validly
/// vouched, is refused: it must come from the device that signed the
/// call's offer or answer. And one vouched by the receiving device's own
/// vault, or by a vault outside the call, is refused even when signed in
/// full: the vouch is checked under the other member's key only.
#[test]
fn an_update_from_another_device_or_vault_is_refused() {
    let v = v();
    let p = parties(&v);
    let id = v["call_id"].as_str().unwrap();
    let call_device = key32(vectors::b64(&v["caller"]["device_ik_b64"]));
    let vault = ik(&v["caller"]["vault_ik_seed_hex"]);
    let second = identity_from_seed(&[0x72; 32]);
    let mu = update_message(UpdateRole::Offer, id, 1, Media::Video, &p).unwrap();
    let (ds, vs) = (sign_update(&second, UpdateRole::Offer, id, 1, Media::Video, &p).unwrap(), vouch(&vault, &second, &mu));
    let sik = second.verifying_key().to_bytes();
    assert_eq!(verify_update(Side::Callee, &sik, &sik, UpdateRole::Offer, id, 1, Media::Video, &p, &ds, &vs), Ok(()), "the control: had it been the call's device");
    assert_eq!(verify_update(Side::Callee, &call_device, &sik, UpdateRole::Offer, id, 1, Media::Video, &p, &ds, &vs), Err(CallError::Refused));
    for (name, vault) in [("the receiver's own vault", ik(&v["callee"]["vault_ik_seed_hex"])), ("a vault outside the call", identity_from_seed(&[0x73; 32]))] {
        let vs2 = vouch(&vault, &second, &mu);
        assert_eq!(verify_update(Side::Callee, &sik, &sik, UpdateRole::Offer, id, 1, Media::Video, &p, &ds, &vs2), Err(CallError::Refused), "{name}");
    }
}

/// The ICE limits on `call_id` (64 bytes) and on a username or credential
/// (512 bytes), inside a configuration of at most 8,192 bytes.
#[test]
fn the_ice_field_limits() {
    let v = v();
    let vault = ik(&v["caller"]["vault_ik_seed_hex"]);
    let vik = vault.verifying_key().to_bytes();
    let check = |id: &str, user: &str| {
        let s = format!(r#"{{"v":1,"call_id":"{id}","exp":1800000000,"ice_servers":[{{"urls":["turn:t"],"username":"{user}","credential":"c"}}]}}"#);
        assert!(s.len() <= MAX_ICE_CONFIG);
        verify_ice(&vik, s.as_bytes(), &sign::sign(&vault, LABEL_ICE, s.as_bytes()), id, NOW)
    };
    assert!(check(&"A".repeat(64), "u").is_ok());
    assert_eq!(check(&"A".repeat(65), "u").unwrap_err(), CallError::Refused, "a call_id of 65 bytes");
    assert!(check("A", &"u".repeat(512)).is_ok());
    assert_eq!(check("A", &"u".repeat(513)).unwrap_err(), CallError::Refused, "a username of 513 bytes");
}

/// A call between one member and itself: this side's error when placing
/// it, and refused when checking one, even when signed in full.
#[test]
fn a_call_between_one_member_is_refused() {
    let v = v();
    let own = parties(&v).callee;
    let same = Parties { caller: own, callee: own };
    let device = ik(&v["caller"]["device_ik_seed_hex"]);
    assert_eq!(place(&device, v["call_id"].as_str().unwrap(), Media::Audio, SuiteList::new(&[1]).unwrap(), same).unwrap_err(), CallError::Invalid);
    let vault = ik(&v["callee"]["vault_ik_seed_hex"]);
    let ek = vectors::b64(&v["ek_b64"]);
    let id = v["call_id"].as_str().unwrap();
    let m = offer_message2(id, Media::Audio, &SuiteList::new(&[1]).unwrap(), &same, &ek);
    let (ds, vs) = (sign::sign(&device, LABEL_SHARE, &m), vouch(&vault, &device, &m));
    let dik = device.verifying_key().to_bytes();
    let share = OfferShare { call_id: id, media: "audio", suites: &[1], ek: &ek, device_ik: &dik, device_sig2: &ds, vault_sig2: &vs, peer_ik: &own };
    assert_eq!(check_offer(&share, &own, &own).unwrap_err(), CallError::Refused);
}

/// An offer whose `ek` has a low-order X25519 half doesn't ring, even when
/// signed in full: nothing could be encapsulated to it.
#[test]
fn an_offer_with_a_low_order_ek_is_refused() {
    let v = v();
    let p = parties(&v);
    let device = ik(&v["caller"]["device_ik_seed_hex"]);
    let vault = ik(&v["caller"]["vault_ik_seed_hex"]);
    let dik = device.verifying_key().to_bytes();
    let id = v["call_id"].as_str().unwrap();
    let good = vectors::b64(&v["ek_b64"]);
    for (name, x, ok) in [("the vector's", None, true), ("u = 0", Some([0u8; 32]), false), ("u = 1", Some({ let mut one = [0u8; 32]; one[0] = 1; one }), false)] {
        let mut ek = good.clone();
        if let Some(u) = x {
            ek[EK_SIZE - 32..].copy_from_slice(&u);
        }
        let m = offer_message2(id, Media::Audio, &SuiteList::new(&[1]).unwrap(), &p, &ek);
        let (ds, vs) = (sign::sign(&device, LABEL_SHARE, &m), vouch(&vault, &device, &m));
        let share = OfferShare { call_id: id, media: "audio", suites: &[1], ek: &ek, device_ik: &dik, device_sig2: &ds, vault_sig2: &vs, peer_ik: &p.caller };
        assert_eq!(check_offer(&share, &p.caller, &p.callee).is_ok(), ok, "{name}");
    }
}

/// `answer` picks the suite from what this device supports, in the
/// offer's order; with none in common it answers nothing.
#[test]
fn answer_picks_the_suite() {
    let v = v();
    let device = ik(&v["callee"]["device_ik_seed_hex"]);
    for (supported, want) in [(&[1u16][..], Some(1)), (&[2][..], Some(2)), (&[1, 2][..], Some(2)), (&[3][..], None), (&[][..], None)] {
        let got = verified(&v).answer(&device, supported);
        match want {
            Some(s) => assert_eq!(got.unwrap().0.suite, s, "{supported:?}"),
            None => assert_eq!(got.unwrap_err(), CallError::Invalid, "{supported:?}"),
        }
    }
    let (_, pending) = placed(&v);
    assert_eq!(format!("{pending:?}"), "PendingCall(..)");
}

/// The rest of the ICE limits, each with everything else valid and signed:
/// the 8,192-byte size, non-ASCII and DEL in a URL, DEL in a field, the
/// credential's length, an empty credential, `exp` past 2^40, an empty
/// `call_id`.
#[test]
fn the_other_ice_limits() {
    let v = v();
    let vault = ik(&v["caller"]["vault_ik_seed_hex"]);
    let vik = vault.verifying_key().to_bytes();
    let signed = |s: &str, id: &str, now: u64| verify_ice(&vik, s.as_bytes(), &sign::sign(&vault, LABEL_ICE, s.as_bytes()), id, now);
    let config = |id: &str, exp: u64, servers: &str| format!(r#"{{"v":1,"call_id":"{id}","exp":{exp},"ice_servers":[{servers}]}}"#);
    let one = |server: &str| config("A", 1_800_000_000, server);
    // The size: eight servers of four URLs, just over and just under.
    let big = |n: usize| {
        let url = format!(r#""stun:{}""#, "a".repeat(n));
        let server = format!(r#"{{"urls":[{url},{url},{url},{url}]}}"#);
        config("A", 1_800_000_000, &std::iter::repeat_n(server, 8).collect::<Vec<_>>().join(","))
    };
    let (over, under) = (big(244), big(243));
    assert!(over.len() > MAX_ICE_CONFIG && under.len() <= MAX_ICE_CONFIG, "{} {}", over.len(), under.len());
    assert!(signed(&under, "A", NOW).is_ok(), "just under 8,192 bytes");
    assert_eq!(signed(&over, "A", NOW).unwrap_err(), CallError::Refused, "over 8,192 bytes");
    let cases = [
        ("non-ASCII in a URL", one(r#"{"urls":["stun:é"]}"#)),
        ("DEL in a URL", one("{\"urls\":[\"stun:a\u{7f}\"]}")),
        ("DEL in a username", one("{\"urls\":[\"turn:t\"],\"username\":\"u\u{7f}\",\"credential\":\"c\"}")),
        ("DEL in a credential", one("{\"urls\":[\"turn:t\"],\"username\":\"u\",\"credential\":\"c\u{7f}\"}")),
        ("a credential of 513 bytes", one(&format!(r#"{{"urls":["turn:t"],"username":"u","credential":"{}"}}"#, "c".repeat(513)))),
        ("an empty credential", one(r#"{"urls":["turn:t"],"username":"u","credential":""}"#)),
        ("exp past 2^40", config("A", (1 << 40) + 1, "")),
    ];
    for (name, text) in &cases {
        assert_eq!(signed(text, "A", NOW).unwrap_err(), CallError::Refused, "{name}");
    }
    assert!(signed(&one(&format!(r#"{{"urls":["turn:t"],"username":"u","credential":"{}"}}"#, "c".repeat(512))), "A", NOW).is_ok(), "a credential of 512 bytes");
    assert!(signed(&config("A", 1 << 40, ""), "A", NOW).is_ok(), "exp at 2^40");
    assert_eq!(signed(&config("", 1_800_000_000, ""), "", NOW).unwrap_err(), CallError::Refused, "an empty call_id");
}

/// `Parties` prints neither key.
#[test]
fn parties_print_no_key() {
    let p = Parties { caller: [0xab; IK_SIZE], callee: [0xcd; IK_SIZE] };
    assert_eq!(format!("{p:?}"), "Parties { .. }");
}
