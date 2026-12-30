// Links are cloned into slices so each case reads as a chain.
#![allow(clippy::cloned_ref_to_slice_refs)]

use super::*;
use crate::suite::kem::PrivateKey as KemPrivateKey;

fn ik(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn kem(n: u8) -> KemPublicKey {
    KemPrivateKey::from_seed(&[n; 32]).unwrap().public().clone()
}

fn link(from: u8, to: u8) -> Rotation {
    Rotation::create(&ik(from), &ik(to), &kem(to)).unwrap()
}

fn pk(n: u8) -> [u8; 32] {
    ik(n).verifying_key().to_bytes()
}

/// A name, the stored ik, the links followed, the notice's links.
type ChainCase = (&'static str, [u8; 32], Vec<Rotation>, Vec<Rotation>);

type Alter<'a> = Box<dyn Fn(&mut Raw) + 'a>;

/// A statement built field by field, for altered copies.
struct Raw {
    v: u64,
    suite: u64,
    old_ik: Vec<u8>,
    new_ik: Vec<u8>,
    new_kem: Vec<u8>,
    sig_old: Vec<u8>,
    sig_new: Vec<u8>,
}

impl Raw {
    fn of(r: &Rotation) -> Self {
        Self { v: 1, suite: 2, old_ik: r.old_ik.to_vec(), new_ik: r.new_ik.to_vec(), new_kem: r.new_kem.as_bytes().to_vec(), sig_old: r.sig_old.to_vec(), sig_new: r.sig_new.to_vec() }
    }

    fn json(&self) -> String {
        Builder::new()
            .uint("v", self.v)
            .uint("suite", self.suite)
            .base64("old_ik", &self.old_ik)
            .base64("new_ik", &self.new_ik)
            .base64("new_kem", &self.new_kem)
            .base64("sig_old", &self.sig_old)
            .base64("sig_new", &self.sig_new)
            .finish()
    }
}

fn notice(links: &[Rotation]) -> String {
    let arr = format!("[{}]", links.iter().map(Rotation::marshal).collect::<Vec<_>>().join(","));
    Builder::new().raw("rotation", &links.last().unwrap().marshal()).raw("rotations", &arr).finish()
}

#[test]
fn a_statement_round_trips_and_verifies() {
    let r = link(1, 2);
    let back = Rotation::parse(&r.marshal()).unwrap();
    assert_eq!(back.marshal(), r.marshal());
    assert!(back.verify().is_ok());
    assert_eq!(back.old_ik(), &pk(1));
    assert_eq!(back.new_ik(), &pk(2));
    assert!(back.new_kem().ct_eq(&kem(2)));
    // The signatures are over the label and m, by both keys.
    let m = message(&pk(1), &pk(2), &kem(2));
    assert!(sign::verify(&ik(1).verifying_key(), "vettid/vms/2/rotate", &m, &back.sig_old).is_ok());
    assert!(sign::verify(&ik(2).verifying_key(), "vettid/vms/2/rotate", &m, &back.sig_new).is_ok());
    assert_eq!(Rotation::create(&ik(1), &ik(1), &kem(1)).err(), Some(RotationError::Signature));
}

#[test]
fn a_statement_is_parsed_strictly() {
    let good = Raw::of(&link(1, 2));
    let cases: Vec<(&str, Alter)> = vec![
        ("v 2", Box::new(|r| r.v = 2)),
        ("v 0", Box::new(|r| r.v = 0)),
        ("suite 1", Box::new(|r| r.suite = 1)),
        ("suite 3", Box::new(|r| r.suite = 3)),
        ("suite 258", Box::new(|r| r.suite = 258)),
        ("short old_ik", Box::new(|r| r.old_ik.truncate(31))),
        ("long new_ik", Box::new(|r| r.new_ik.push(0))),
        ("short new_kem", Box::new(|r| r.new_kem.truncate(1215))),
        ("short sig_old", Box::new(|r| r.sig_old.truncate(63))),
        ("long sig_new", Box::new(|r| r.sig_new.push(0))),
    ];
    for (name, alter) in cases {
        let mut r = Raw::of(&link(1, 2));
        alter(&mut r);
        assert_eq!(Rotation::parse(&r.json()).err(), Some(RotationError::Body), "{name}");
    }
    // An old_ik that isn't a point on the curve.
    let bad = (0u8..=255).map(|b| [b; 32]).find(|b| VerifyingKey::from_bytes(b).is_err()).unwrap();
    let mut r = Raw::of(&link(1, 2));
    r.old_ik = bad.to_vec();
    assert_eq!(Rotation::parse(&r.json()).err(), Some(RotationError::Body));
    // Missing members, and wrong types.
    let json = good.json();
    for name in ["v", "suite", "old_ik", "new_ik", "new_kem", "sig_old", "sig_new"] {
        let o = strict_json::parse_object(json.as_bytes()).unwrap();
        let mut b = Builder::new();
        for n in o.names().filter(|n| *n != name) {
            b = b.raw(n, o.get(n).unwrap());
        }
        assert_eq!(Rotation::parse(&b.finish()).err(), Some(RotationError::Body), "without {name}");
    }
    for (from, to) in [(r#""v":1"#, r#""v":"1""#), (r#""suite":2"#, r#""suite":2.0"#)] {
        assert_eq!(Rotation::parse(&json.replacen(from, to, 1)).err(), Some(RotationError::Body), "{to}");
    }
    // Not base64 in canonical form.
    let unpadded = json.replacen("=\"", "\"", 1);
    assert_ne!(unpadded, json);
    assert_eq!(Rotation::parse(&unpadded).err(), Some(RotationError::Body));
    assert_eq!(Rotation::parse("[]").err(), Some(RotationError::Body));
    // Another member is ignored, as the vault's parser ignores it.
    let extra = json.replacen('{', r#"{"note":"x","#, 1);
    assert!(Rotation::parse(&extra).unwrap().verify().is_ok());
}

#[test]
fn a_statement_verifies_only_with_both_signatures() {
    let r = link(1, 2);
    let other = link(1, 3);
    let cases: Vec<(&str, Alter)> = vec![
        ("sig_old flipped", Box::new(|x| x.sig_old[0] ^= 1)),
        ("sig_new flipped", Box::new(|x| x.sig_new[5] ^= 1)),
        ("signatures swapped", Box::new(|x| std::mem::swap(&mut x.sig_old, &mut x.sig_new))),
        ("new_kem replaced", Box::new(|x| x.new_kem = kem(9).as_bytes().to_vec())),
        ("new_ik replaced", Box::new(|x| x.new_ik = pk(3).to_vec())),
        ("sig_new from another statement", Box::new(|x| x.sig_new = other.sig_new.to_vec())),
    ];
    for (name, alter) in cases {
        let mut x = Raw::of(&r);
        alter(&mut x);
        assert_eq!(Rotation::parse(&x.json()).unwrap().verify().err(), Some(RotationError::Signature), "{name}");
    }
    // Signed under another label.
    let m = message(&pk(1), &pk(2), &kem(2));
    let mut x = Raw::of(&r);
    x.sig_old = sign::sign(&ik(1), "vettid/vms/2/epoch", &m).to_vec();
    x.sig_new = sign::sign(&ik(2), "vettid/vms/2/epoch", &m).to_vec();
    assert_eq!(Rotation::parse(&x.json()).unwrap().verify().err(), Some(RotationError::Signature));
    // old_ik = new_ik, signed by that key.
    let m = message(&pk(1), &pk(1), &kem(2));
    let s = sign::sign(&ik(1), LABEL_ROTATE, &m).to_vec();
    let same = Raw { v: 1, suite: 2, old_ik: pk(1).to_vec(), new_ik: pk(1).to_vec(), new_kem: kem(2).as_bytes().to_vec(), sig_old: s.clone(), sig_new: s };
    assert_eq!(Rotation::parse(&same.json()).unwrap().verify().err(), Some(RotationError::Signature));
}

#[test]
fn a_notice_carries_one_link_or_the_chain() {
    let (a, b) = (link(1, 2), link(2, 3));
    let one = Builder::new().raw("rotation", &a.marshal()).finish();
    assert_eq!(parse_notice(&one).unwrap().iter().map(Rotation::marshal).collect::<Vec<_>>(), [a.marshal()]);
    let empty = Builder::new().raw("rotation", &a.marshal()).raw("rotations", "[]").finish();
    assert_eq!(parse_notice(&empty).unwrap().len(), 1);
    let both = notice(&[a.clone(), b.clone()]);
    assert_eq!(parse_notice(&both).unwrap().iter().map(Rotation::marshal).collect::<Vec<_>>(), [a.marshal(), b.marshal()]);
    // `rotation` must be the chain's last link.
    let off = Builder::new().raw("rotation", &a.marshal()).raw("rotations", &format!("[{},{}]", a.marshal(), b.marshal())).finish();
    assert_eq!(parse_notice(&off).err(), Some(RotationError::Body));
    // At most 32 links.
    let many: Vec<Rotation> = (1..=33).map(|i| link(i, i + 1)).collect();
    assert_eq!(parse_notice(&notice(&many)).err(), Some(RotationError::Body));
    assert_eq!(parse_notice(&notice(&many[..32])).unwrap().len(), 32);
    // Not a notice.
    for bad in ["{}", r#"{"rotation":1}"#, &Builder::new().raw("rotation", &a.marshal()).raw("rotations", "{}").finish(), &Builder::new().raw("rotation", &a.marshal()).raw("rotations", "[1]").finish()] {
        assert_eq!(parse_notice(bad).err(), Some(RotationError::Body), "{bad}");
    }
}

fn followed(f: Option<Followed>) -> ([u8; 32], Vec<String>) {
    let f = f.expect("followed");
    (f.ik, f.links.iter().map(Rotation::marshal).collect())
}

#[test]
fn a_chain_is_followed_from_the_stored_key() {
    let (a, b, c) = (link(1, 2), link(2, 3), link(3, 4));
    // One link.
    let f = follow(&pk(1), &[], &[a.clone()]).unwrap().unwrap();
    assert_eq!(f.ik, pk(2));
    assert!(f.kem.ct_eq(&kem(2)));
    // Three in a row, from nothing followed.
    let (ik, links) = followed(follow(&pk(1), &[], &[a.clone(), b.clone(), c.clone()]).unwrap());
    assert_eq!(ik, pk(4));
    assert_eq!(links, [a.marshal(), b.marshal(), c.marshal()]);
    // The chain since an earlier epoch: the links already followed are
    // skipped, the rest appended.
    let f = follow(&pk(2), &[a.clone()], &[a.clone(), b.clone(), c.clone()]).unwrap().unwrap();
    assert!(f.kem.ct_eq(&kem(4)), "the last link's kem");
    let (ik, links) = followed(Some(f));
    assert_eq!(ik, pk(4));
    assert_eq!(links, [b.marshal(), c.marshal()]);
    // Everything already followed: nothing to do.
    assert!(follow(&pk(3), &[a.clone(), b.clone()], &[a.clone(), b.clone()]).unwrap().is_none());
    assert!(follow(&pk(3), &[a.clone(), b.clone()], &[b.clone()]).unwrap().is_none());
}

#[test]
fn a_chain_that_does_not_follow_is_refused() {
    let (a, b, c) = (link(1, 2), link(2, 3), link(3, 4));
    let cases: Vec<ChainCase> = vec![
        ("starts elsewhere", pk(1), vec![], vec![b.clone()]),
        ("a gap", pk(1), vec![], vec![a.clone(), c.clone()]),
        ("skipped links ending elsewhere", pk(3), vec![a.clone()], vec![a.clone(), c.clone()]),
        ("the stored key behind the skipped links", pk(2), vec![a.clone(), b.clone()], vec![a.clone(), b.clone()]),
        ("skipped links that don't join", pk(3), vec![a.clone(), b.clone(), link(5, 6)], vec![link(5, 6), b.clone()]),
        ("back to the key paired with", pk(2), vec![a.clone()], vec![link(2, 1)]),
        ("back to a key within the notice", pk(1), vec![], vec![a.clone(), link(2, 1)]),
        ("back to an earlier key", pk(3), vec![a.clone(), b.clone()], vec![link(3, 2)]),
        ("back to a key only the notice held", pk(1), vec![], vec![a.clone(), b.clone(), link(3, 2)]),
        ("a followed link's new key and kem from another key", pk(2), vec![a.clone()], vec![Rotation::create(&ik(5), &ik(2), &kem(2)).unwrap()]),
        ("the stored key's own link again, another kem", pk(2), vec![a.clone()], vec![Rotation::create(&ik(1), &ik(2), &kem(9)).unwrap()]),
    ];
    for (name, stored, known, links) in cases {
        assert_eq!(follow(&stored, &known, &links).err(), Some(RotationError::Chain), "{name}");
    }
    assert_eq!(follow(&pk(1), &[], &[]).err(), Some(RotationError::Body));
    let many: Vec<Rotation> = (1..=33).map(|i| link(i, i + 1)).collect();
    assert_eq!(follow(&pk(1), &[], &many).err(), Some(RotationError::Body));
    assert_eq!(followed(follow(&pk(1), &[], &many[..32]).unwrap()).0, pk(33));
}

#[test]
fn every_link_must_verify() {
    let (a, b) = (link(1, 2), link(2, 3));
    let mut x = Raw::of(&b);
    x.sig_new[0] ^= 1;
    let bad = Rotation::parse(&x.json()).unwrap();
    assert_eq!(follow(&pk(1), &[], &[a.clone(), bad.clone()]).err(), Some(RotationError::Signature));
    // A skipped link too.
    let mut x = Raw::of(&a);
    x.sig_old[0] ^= 1;
    let bad_a = Rotation::parse(&x.json()).unwrap();
    assert_eq!(follow(&pk(2), &[a.clone()], &[bad_a, b.clone()]).err(), Some(RotationError::Signature));
}

#[test]
fn a_second_successor_is_a_conflict_before_anything_else() {
    let (a, b) = (link(1, 2), link(2, 3));
    let conflict = |old: u8, first: u8, second: u8| Some(RotationError::Conflict(Conflict { old_ik: pk(old), first: pk(first), second: pk(second) }));
    // Against a link followed: the key paired with, or a later one.
    assert_eq!(follow(&pk(2), &[a.clone()], &[link(1, 5)]).err(), conflict(1, 2, 5));
    assert_eq!(follow(&pk(3), &[a.clone(), b.clone()], &[link(2, 5)]).err(), conflict(2, 3, 5));
    // Within one notice.
    assert_eq!(follow(&pk(1), &[], &[a.clone(), link(1, 5)]).err(), conflict(1, 2, 5));
    // Before the chain rules (it would also not start at the stored key),
    // and before another link's bad signature.
    let mut x = Raw::of(&link(3, 4));
    x.sig_old[0] ^= 1;
    let bad = Rotation::parse(&x.json()).unwrap();
    assert_eq!(follow(&pk(3), &[a.clone(), b.clone()], &[bad, link(1, 5)]).err(), conflict(1, 2, 5));
    // A forged second successor (its signatures fail) is no conflict.
    let mut x = Raw::of(&link(1, 5));
    x.sig_old[0] ^= 1;
    let forged = Rotation::parse(&x.json()).unwrap();
    assert_eq!(follow(&pk(2), &[a.clone()], &[forged.clone()]).err(), Some(RotationError::Signature));
    assert_eq!(follow(&pk(1), &[], &[a.clone(), forged]).err(), Some(RotationError::Signature), "in the same notice");
    // The same successor again is none.
    assert!(follow(&pk(2), &[a.clone()], &[a.clone()]).unwrap().is_none());
    // Nothing in the error's Debug but its kind.
    assert_eq!(format!("{:?}", conflict(1, 2, 5).unwrap()), "Conflict");
}
