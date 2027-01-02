// Links are cloned into slices so each case reads as a chain.
#![allow(clippy::cloned_ref_to_slice_refs)]

use super::*;
use crate::suite::vectors::{b64, hex, load, seed};

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn pk(n: u8) -> [u8; 32] {
    key(n).verifying_key().to_bytes()
}

fn link(a: u8, b: u8) -> RelayLink {
    RelayLink::create(&key(a), &key(b)).unwrap()
}

/// `relay_links` read from a message's text, as the session reads it.
fn links_of(array: &str) -> Result<Vec<RelayLink>, RelayLinkError> {
    let body = format!("{{\"relay_links\":{array}}}");
    let o = strict_json::parse_object(body.as_bytes()).map_err(form)?;
    parse_links(&o.array("relay_links").map_err(|_| RelayLinkError::Malformed)?, 2)
}

fn array(ls: &[RelayLink]) -> String {
    format!("[{}]", ls.iter().map(RelayLink::marshal).collect::<Vec<_>>().join(","))
}

#[test]
fn a_link_round_trips_and_verifies() {
    let l = link(1, 2);
    assert_eq!(l.old_key(), &pk(1));
    assert_eq!(l.new_key(), &pk(2));
    let back = links_of(&array(&[l.clone()])).unwrap();
    assert_eq!(back, vec![l.clone()]);
    assert_eq!(back[0].marshal(), l.marshal());
    l.verify().unwrap();
    assert_eq!(RelayLink::create(&key(1), &key(1)).err(), Some(RelayLinkError::Unlinked));
}

#[test]
fn a_chain_must_join_end_to_end_without_repeats() {
    let (a, b, c) = (link(1, 2), link(2, 3), link(3, 4));
    verify_chain(&pk(1), &pk(4), &[a.clone(), b.clone(), c.clone()]).unwrap();
    for (name, first, last, chain) in [
        ("empty", pk(1), pk(1), vec![]),
        ("wrong start", pk(2), pk(4), vec![a.clone(), b.clone(), c.clone()]),
        ("wrong end", pk(1), pk(3), vec![a.clone(), b.clone(), c.clone()]),
        ("a break", pk(1), pk(4), vec![a.clone(), c.clone()]),
        ("back to the first key", pk(1), pk(1), vec![a.clone(), link(2, 1)]),
    ] {
        assert_eq!(verify_chain(&first, &last, &chain), Err(RelayLinkError::Unlinked), "{name}");
    }
    let long: Vec<_> = (1..=33).map(|i| link(i, i + 1)).collect();
    verify_chain(&pk(1), &pk(33), &long[..32]).unwrap();
    assert_eq!(verify_chain(&pk(1), &pk(34), &long), Err(RelayLinkError::Unlinked));
    assert_eq!(links_of(&array(&long)).err(), Some(RelayLinkError::Unlinked));
    assert_eq!(links_of("[]").err(), Some(RelayLinkError::Unlinked));
}

#[test]
fn a_signature_by_the_wrong_label_is_refused() {
    let (o, n) = (key(1), key(2));
    let m = message(&pk(1), &pk(2));
    let l = RelayLink {
        old: pk(1),
        new: pk(2),
        sig_old: sign::sign(&o, crate::suite::LABEL_ROTATE, &m),
        sig_new: sign::sign(&n, crate::suite::LABEL_ROTATE, &m),
    };
    assert_eq!(l.verify(), Err(RelayLinkError::Unlinked));
}

/// What this module answers each case of the vault's `relay_rotate.json`
/// (vettid-vault `vms/handshake`, VAULT-MESSAGING §3.4.1 rule U). Every case
/// in the file must be named here, so a new one fails until it is read.
fn expected(name: &str) -> Result<(), RelayLinkError> {
    match name {
        "single" | "chain" | "chain_32" => Ok(()),
        "form_duplicate_member" => Err(RelayLinkError::Malformed),
        "form_v_string" | "form_v_float" | "form_non_canonical_base64" | "form_url_alphabet" | "form_key_31_bytes" | "wrong_signature"
        | "wrong_sig_new" | "first_not_sender" | "announced_not_last" | "identity_label" | "old_equals_new" | "repeated_key"
        | "repeated_key_later" | "v_2" | "suite_1" | "v_2_later_link" | "v_missing" | "suite_missing" | "no_links"
        | "broken_chain" | "too_many" => Err(RelayLinkError::Unlinked),
        _ => panic!("a case this test doesn't know: {name}"),
    }
}

#[test]
fn the_vaults_relay_rotate_vectors() {
    let v = load("relay_rotate");
    let keys: Vec<SigningKey> = v["keys"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, k)| {
            assert_eq!(k["index"].as_u64(), Some(i as u64));
            let s = seed(&k["seed_hex"]);
            assert_eq!(s, [0xb0 + i as u8; 32], "seed {i}");
            let key = SigningKey::from_bytes(&s);
            assert_eq!(key.verifying_key().to_bytes().to_vec(), b64(&k["pk_b64"]), "pk {i}");
            key
        })
        .collect();
    assert_eq!(keys.len(), 34);
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 25);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let want = expected(name);
        assert_eq!(want.is_ok(), c["valid"].as_bool().unwrap(), "{name}: valid");
        let first: [u8; 32] = b64(&c["first_b64"]).try_into().unwrap();
        let last: [u8; 32] = b64(&c["announced_b64"]).try_into().unwrap();
        let text = match c.get("relay_links_json") {
            Some(t) => {
                let refusal = c["refusal"].as_str().unwrap();
                assert_eq!(refusal, if want == Err(RelayLinkError::Malformed) { "malformed" } else { "relay_unlinked" }, "{name}: refusal");
                t.as_str().unwrap().to_owned()
            }
            None => c["relay_links"].to_string(),
        };
        let got = links_of(&text).and_then(|ls| {
            // Where links parse, the signed bytes are the file's, link by link.
            let signed: Vec<Vec<u8>> = c["signed_bytes_hex"].as_array().unwrap().iter().map(hex).collect();
            for (l, s) in ls.iter().zip(&signed) {
                let mut m = LABEL_RELAY_ROTATE.as_bytes().to_vec();
                m.extend_from_slice(&message(l.old_key(), l.new_key()));
                assert_eq!(&m, s, "{name}: signed bytes");
            }
            verify_chain(&first, &last, &ls)?;
            // A valid chain marshals back to the file's links.
            let back: serde_json::Value = serde_json::from_str(&array(&ls)).unwrap();
            assert_eq!(back, c["relay_links"], "{name}: marshal");
            Ok(())
        });
        assert_eq!(got, want, "{name}");
    }
}
