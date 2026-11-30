//! `pair-code.json` (vettid-vault `testdata/vectors`), and the input,
//! relay and salt-list rules.

use super::*;
use crate::suite::vectors;
use std::sync::Mutex;

/// The derivations need 256 MiB each: tests that run them take turns.
static ARGON: Mutex<()> = Mutex::new(());

fn s(v: &serde_json::Value) -> &str {
    v.as_str().unwrap()
}

fn at(v: &serde_json::Value) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s(v)).unwrap().with_timezone(&Utc)
}

fn code(v: &serde_json::Value) -> Code {
    normalize(s(v)).unwrap()
}

fn salts(v: &serde_json::Value) -> Vec<Salt> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|e| Salt { salt_id: s(&e["salt_id"]).into(), epoch: e["epoch"].as_i64().unwrap(), nonce: vectors::b64(&e["nonce"]) })
        .collect()
}

/// The derivations, byte for byte: s_r, salt_id, pw, tag (agent and
/// desktop), x, k_w and aad; the blob opened to the bundle, for the agent
/// and the desktop; the relay with a port.
#[test]
fn pair_code_vector() {
    let _g = ARGON.lock().unwrap();
    let v = vectors::load("pair-code");
    assert_eq!(
        v["argon2id"],
        serde_json::json!({"version": 19, "t": ARGON_TIME, "m_kib": ARGON_MEMORY_KIB, "p": ARGON_THREADS, "len": KEY_SIZE})
    );
    let c = code(&v["code"]);
    assert_eq!(normalize(s(&v["display"])).unwrap(), c);
    let r = s(&v["r"]);
    let nonce = vectors::b64(&v["nonce_b64"]);
    let sr = salt_r(r, v["epoch"].as_i64().unwrap(), &nonce);
    assert_eq!(sr.to_vec(), vectors::hex(&v["s_r_hex"]));
    assert_eq!(salt_id(&sr), s(&v["salt_id"]));
    assert_eq!(pw("lookup", "a", r, c.as_bytes()).to_vec(), vectors::hex(&v["pw_lookup_hex"]));
    assert_eq!(pw("key", "a", r, c.as_bytes()).to_vec(), vectors::hex(&v["pw_key_hex"]));

    let mut mem = Memory::reserve().unwrap();
    assert_eq!(tag(Purpose::Agent, r, &c, &sr, &mut mem).unwrap().to_vec(), vectors::b64(&v["tag_b64"]));
    assert_eq!(tag(Purpose::Desktop, r, &c, &sr, &mut mem).unwrap().to_vec(), vectors::b64(&v["tag_desktop_b64"]));
    let sc = vectors::b64(&v["s_c_b64"]);
    let xa = x(Purpose::Agent, r, &c, &sc, &mut mem).unwrap();
    assert_eq!(xa.to_vec(), vectors::hex(&v["x_hex"]));
    let kw = k_w(&xa);
    assert_eq!(kw.to_vec(), vectors::hex(&v["k_w_hex"]));
    let claim = s(&v["claim_id"]);
    assert!(valid_claim_id(claim));
    assert_eq!(aad("a", r, claim, &sc), vectors::hex(&v["aad_hex"]));
    let now = at(&v["created"]);
    let blob = vectors::b64(&v["blob_b64"]);
    assert_eq!(blob[..XNONCE_SIZE].to_vec(), vectors::b64(&v["blob_nonce_b64"]));
    let b = open(&kw, Purpose::Agent, r, claim, &sc, &blob, now).unwrap();
    assert_eq!(b.marshal().unwrap(), s(&v["bundle_json"]));
    assert_eq!(b.kind, Purpose::Agent);
    // The PUT body carries what the redeem answers.
    assert_eq!(vectors::b64(&v["put_body"]["blob"]), blob);
    assert_eq!(vectors::b64(&v["put_body"]["salt"]), sc);
    assert_eq!(s(&v["put_body"]["salt_id"]), s(&v["salt_id"]));

    // The desktop's own claim.
    let d = &v["desktop"];
    assert_eq!(s(&d["purpose"]), "d");
    let xd = x(Purpose::Desktop, r, &c, &sc, &mut mem).unwrap();
    assert_eq!(xd.to_vec(), vectors::hex(&d["x_hex"]));
    let kwd = k_w(&xd);
    assert_eq!(kwd.to_vec(), vectors::hex(&d["k_w_hex"]));
    assert_eq!(aad("d", r, claim, &sc), vectors::hex(&d["aad_hex"]));
    let bd = open(&kwd, Purpose::Desktop, r, claim, &sc, &vectors::b64(&d["blob_b64"]), now).unwrap();
    assert_eq!(bd.marshal().unwrap(), s(&d["bundle_json"]));
    assert_eq!(bd.kind, Purpose::Desktop);
    // The agent's blob is not the desktop's.
    assert_eq!(open(&kw, Purpose::Desktop, r, claim, &sc, &blob, now).unwrap_err(), OpenError::Open);

    // A relay with a port.
    let w = &v["with_port"];
    let rp = s(&w["r"]);
    let srp = salt_r(rp, v["epoch"].as_i64().unwrap(), &nonce);
    assert_eq!(srp.to_vec(), vectors::hex(&w["s_r_hex"]));
    assert_eq!(salt_id(&srp), s(&w["salt_id"]));
    assert_eq!(pw("lookup", "a", rp, c.as_bytes()).to_vec(), vectors::hex(&w["pw_lookup_hex"]));
    assert_eq!(tag(Purpose::Agent, rp, &c, &srp, &mut mem).unwrap().to_vec(), vectors::b64(&w["tag_b64"]));
}

/// Each `not_open` case changes one input, and the blob doesn't open.
#[test]
fn pair_code_not_open() {
    let _g = ARGON.lock().unwrap();
    let v = vectors::load("pair-code");
    let now = at(&v["created"]);
    let mut mem = Memory::reserve().unwrap();
    for case in v["not_open"].as_array().unwrap() {
        let name = s(&case["name"]);
        let pick = |k: &str, d: &str| case.get(k).map(|x| s(x).to_string()).unwrap_or_else(|| s(&v[d]).to_string());
        let c = normalize(&pick("code", "code")).unwrap();
        let r = pick("r", "r");
        let purpose = if pick("purpose", "purpose") == "d" { Purpose::Desktop } else { Purpose::Agent };
        let claim = pick("claim_id", "claim_id");
        let sc = vectors::b64(&serde_json::Value::String(pick("salt_b64", "s_c_b64")));
        let blob = vectors::b64(&serde_json::Value::String(pick("blob_b64", "blob_b64")));
        let xk = x(purpose, &r, &c, &sc, &mut mem).unwrap();
        let got = open(&k_w(&xk), purpose, &r, &claim, &sc, &blob, now);
        assert_eq!(got.map(|_| ()), Err(OpenError::Open), "{name}");
    }
}

/// The input rule, case by case, and the removed set exactly.
#[test]
fn normalize_vectors() {
    let v = vectors::load("pair-code");
    for case in v["normalize"].as_array().unwrap() {
        let input = s(&case["input"]);
        let got = normalize(input);
        match case.get("error").map(s) {
            None => assert_eq!(got.unwrap().as_bytes(), s(&case["code"]).as_bytes(), "{input:?}"),
            Some("bad_symbol") => assert_eq!(got.unwrap_err(), CodeError::BadSymbol, "{input:?}"),
            Some("not_a_code") => assert_eq!(got.unwrap_err(), CodeError::NotACode, "{input:?}"),
            Some(e) => panic!("unknown error {e}"),
        }
    }
    let want: Vec<u32> =
        v["removed"].as_array().unwrap().iter().map(|x| u32::from_str_radix(&s(x)[2..], 16).unwrap()).collect();
    let mut have = REMOVED.to_vec();
    have.sort_unstable();
    assert_eq!(have, want, "the removed set");
    for c in 0..=0x10FFFFu32 {
        if let Some(ch) = char::from_u32(c) {
            assert_eq!(is_removed(ch), want.contains(&c), "U+{c:04X}");
        }
    }
}

/// Characters whose low byte is in the alphabet are still refused: the
/// ASCII check comes before anything takes a byte of them (U+0141 is 0x41
/// 'A' truncated; U+0532 is '2'; U+FF2B, a fullwidth K, is 0x2B).
#[test]
fn non_ascii_is_refused_whatever_its_low_byte() {
    for input in ["K7QM-4XP\u{0141}", "K7QM-4XP\u{0532}", "\u{FF2B}7QM-4XPZ"] {
        assert_eq!(normalize(input).unwrap_err(), CodeError::BadSymbol, "{input:?}");
    }
}

#[test]
fn code_is_not_printed() {
    let c = normalize("K7QM-4XPZ").unwrap();
    assert_eq!(format!("{c:?}"), "Code(..)");
    assert_eq!(format!("{:?}", Memory::reserve().unwrap()), "Memory(..)");
}

/// The relay's base URL: canonical forms and refusals.
#[test]
fn relay_form_vectors() {
    let v = vectors::load("pair-code");
    for case in v["relay_forms"].as_array().unwrap() {
        let input = s(&case["input"]);
        if case.get("refused").and_then(|x| x.as_bool()) == Some(true) {
            assert_eq!(canonical_relay(input), Err(RelayError), "{input:?}");
        } else {
            assert_eq!(canonical_relay(input).as_deref(), Ok(s(&case["r"])), "{input:?}");
        }
    }
}

/// The salt list's checks, each case with its reason.
#[test]
fn salt_list_vectors() {
    let v = vectors::load("pair-code");
    let r = s(&v["r"]);
    for case in v["salt_lists"].as_array().unwrap() {
        let name = s(&case["name"]);
        let mut seen = HashMap::new();
        if let Some(list) = case.get("seen") {
            for e in list.as_array().unwrap() {
                seen.insert(e["epoch"].as_i64().unwrap(), vectors::b64(&e["nonce"]));
            }
        }
        let got = check_salts(r, &salts(&case["salts"]), at(&case["now"]), &seen);
        if case["valid"].as_bool().unwrap() {
            let got = got.unwrap_or_else(|e| panic!("{name}: {e:?}"));
            for e in &got {
                assert_eq!(salt_id(&e.s_r), e.salt_id, "{name}");
            }
        } else {
            let want = match s(&case["reason"]) {
                "count" => SaltRefused::Count,
                "nonce_size" => SaltRefused::NonceSize,
                "epoch_twice" => SaltRefused::EpochTwice,
                "salt_id" => SaltRefused::SaltId,
                "clock" => SaltRefused::Clock,
                "nonce_changed" => SaltRefused::NonceChanged,
                x => panic!("unknown reason {x}"),
            };
            assert_eq!(got, Err(want), "{name}");
        }
    }
}

#[test]
fn claim_ids() {
    assert!(valid_claim_id("q4f7m2xk5n3p6r7t2v4w6y7z3a"));
    assert!(!valid_claim_id("q4f7m2xk5n3p6r7t2v4w6y7z3b"), "low bits set");
    assert!(!valid_claim_id("Q4f7m2xk5n3p6r7t2v4w6y7z3a"), "upper case");
    assert!(!valid_claim_id("q4f7m2xk5n3p6r7t2v4w6y7z3"), "25 characters");
    assert!(!valid_claim_id("q4f7m2xk5n3p6r7t2v4w6y7z31"), "a 1");
}

/// A bad purpose, code, salt or relay is refused before anything runs.
#[test]
fn derivation_inputs() {
    let _g = ARGON.lock().unwrap();
    let mut mem = Memory::reserve().unwrap();
    let c = normalize("K7QM4XPZ").unwrap();
    let r = "https://relay.vettid.org";
    assert_eq!(tag(Purpose::App, r, &c, &[0; 16], &mut mem).unwrap_err(), DeriveError::Input);
    assert_eq!(x(Purpose::Desktop, r, &c, &[0; 15], &mut mem).unwrap_err(), DeriveError::Input);
    assert_eq!(x(Purpose::Desktop, "https://Relay.vettid.org", &c, &[0; 16], &mut mem).unwrap_err(), DeriveError::Input);
    assert_eq!(x(Purpose::Desktop, "relay.vettid.org", &c, &[0; 16], &mut mem).unwrap_err(), DeriveError::Input);
}

/// A claim id not in the relay's form is refused by `open` before the
/// blob is tried, even when the blob was sealed for exactly that id.
#[test]
fn open_refuses_a_claim_id_out_of_form() {
    use crate::suite::aead::seal_x;
    let v = vectors::load("pair-code");
    let r = s(&v["r"]);
    let sc = vectors::b64(&v["s_c_b64"]);
    let kw: [u8; 32] = vectors::hex(&v["desktop"]["k_w_hex"]).try_into().unwrap();
    let now = at(&v["created"]);
    let json = s(&v["desktop"]["bundle_json"]);
    for bad in ["Q4F7M2XK5N3P6R7T2V4W6Y7Z3A", "q4f7m2xk5n3p6r7t2v4w6y7z3b", "q4f7m2xk5n3p6r7t2v4w6y7z3"] {
        assert!(!valid_claim_id(bad), "{bad}");
        let nonce = [7u8; XNONCE_SIZE];
        let mut blob = nonce.to_vec();
        blob.extend_from_slice(&seal_x(&kw, &nonce, &aad("d", r, bad, &sc), json.as_bytes()).unwrap());
        assert_eq!(open(&kw, Purpose::Desktop, r, bad, &sc, &blob, now).unwrap_err(), OpenError::Open, "{bad}");
    }
}

/// A list checked a while ago is checked again by the clock: still in
/// its window a few minutes on, not two hours on.
#[test]
fn a_list_is_still_listed_only_in_its_window() {
    let v = vectors::load("pair-code");
    let r = s(&v["r"]);
    let now = at(&v["created"]);
    let ep = epoch(now);
    let nonce = vec![0xa0u8; NONCE_SIZE];
    let list = vec![Salt { salt_id: salt_id(&salt_r(r, ep, &nonce)), epoch: ep, nonce }];
    let checked = check_salts(r, &list, now, &Default::default()).unwrap();
    assert!(still_listed(&checked, now + chrono::TimeDelta::minutes(10)));
    assert!(!still_listed(&checked, now + chrono::TimeDelta::hours(3)));
    assert!(!still_listed(&[], now));
}

/// The bundle rules after opening: another kind, `remote` true, expired.
#[test]
fn bundle_rules() {
    use crate::suite::aead::seal_x;
    let v = vectors::load("pair-code");
    let r = s(&v["r"]);
    let claim = s(&v["claim_id"]);
    let sc = vectors::b64(&v["s_c_b64"]);
    let kw: [u8; 32] = vectors::hex(&v["desktop"]["k_w_hex"]).try_into().unwrap();
    let now = at(&v["created"]);
    let json = s(&v["desktop"]["bundle_json"]).to_string();
    let seal = |j: &str| {
        let nonce = [7u8; XNONCE_SIZE];
        let mut b = nonce.to_vec();
        b.extend_from_slice(&seal_x(&kw, &nonce, &aad("d", r, claim, &sc), j.as_bytes()).unwrap());
        b
    };
    assert!(open(&kw, Purpose::Desktop, r, claim, &sc, &seal(&json), now).is_ok());
    let remote = json.replace("\"remote\":false", "\"remote\":true");
    assert_ne!(remote, json);
    assert_eq!(open(&kw, Purpose::Desktop, r, claim, &sc, &seal(&remote), now).unwrap_err(), OpenError::Bundle);
    let agent = json.replace("\"kind\":\"desktop\"", "\"kind\":\"agent\"");
    assert_ne!(agent, json);
    assert_eq!(open(&kw, Purpose::Desktop, r, claim, &sc, &seal(&agent), now).unwrap_err(), OpenError::Bundle);
    assert_eq!(open(&kw, Purpose::Desktop, r, claim, &sc, &seal("{}"), now).unwrap_err(), OpenError::Bundle);
    let b = open(&kw, Purpose::Desktop, r, claim, &sc, &seal(&json), now).unwrap();
    assert_eq!(open(&kw, Purpose::Desktop, r, claim, &sc, &seal(&json), b.exp).unwrap_err(), OpenError::Expired);
    let mut short = seal(&json);
    short.truncate(XNONCE_SIZE + TAG_SIZE - 1);
    assert_eq!(open(&kw, Purpose::Desktop, r, claim, &sc, &short, now).unwrap_err(), OpenError::Open);
}

#[test]
fn epochs() {
    let t = |s: &str| DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc);
    assert_eq!(epoch(t("2026-03-31T12:00:00Z")), 493044);
    assert_eq!(epoch(t("2026-03-31T12:59:59Z")), 493044);
    assert_eq!(epoch(t("1969-12-31T23:59:59Z")), -1);
}
