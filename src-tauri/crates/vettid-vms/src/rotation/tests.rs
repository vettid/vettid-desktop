// Links are cloned into slices so each case reads as a chain.
#![allow(clippy::cloned_ref_to_slice_refs)]

use super::*;
use crate::suite::kem::PrivateKey as KemPrivateKey;

pub(crate) fn ik(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

pub(crate) fn kem(n: u8) -> KemPublicKey {
    KemPrivateKey::from_seed(&[n; 32]).unwrap().public().clone()
}

pub(crate) fn link(from: u8, to: u8) -> Rotation {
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

/// The keys at `stored` (its kem is `kem(stored)`), with `known` followed.
fn at(stored: u8, known: &[Rotation]) -> VaultKeys {
    if known.is_empty() {
        VaultKeys::paired(pk(stored), kem(stored))
    } else {
        VaultKeys::load(known[0].old_ik, pk(stored), kem(stored), known.to_vec()).unwrap()
    }
}

fn outcome(stored: u8, known: &[Rotation], links: &[Rotation]) -> Result<Option<VaultKeys>, RotationError> {
    at(stored, known).follow(&[], links).outcome
}

fn chain_of(k: &VaultKeys) -> Vec<String> {
    k.chain().iter().map(Rotation::marshal).collect()
}

fn marshal(links: &[Rotation]) -> Vec<String> {
    links.iter().map(Rotation::marshal).collect()
}

#[test]
fn stored_keys_are_checked_when_loaded() {
    let (a, b) = (link(1, 2), link(2, 3));
    let k = VaultKeys::load(pk(1), pk(3), kem(3), vec![a.clone(), b.clone()]).unwrap();
    assert_eq!(k.paired_ik(), &pk(1));
    assert_eq!(VaultKeys::load(pk(1), pk(1), kem(1), vec![]).unwrap().paired_ik(), &pk(1));
    assert_eq!(VaultKeys::paired(pk(1), kem(1)).paired_ik(), &pk(1));
    let mut bad = Raw::of(&b);
    bad.sig_new[0] ^= 1;
    type LoadCase = (&'static str, [u8; 32], [u8; 32], KemPublicKey, Vec<Rotation>, RotationError);
    let cases: Vec<LoadCase> = vec![
        ("not ending at ik", pk(1), pk(2), kem(3), vec![a.clone(), b.clone()], RotationError::Chain),
        ("not ending at kem", pk(1), pk(3), kem(9), vec![a.clone(), b.clone()], RotationError::Chain),
        ("its first links lost", pk(1), pk(3), kem(3), vec![b.clone()], RotationError::Chain),
        ("no links, another key than the one paired with", pk(1), pk(2), kem(2), vec![], RotationError::Chain),
        ("a gap", pk(1), pk(4), kem(4), vec![a.clone(), link(3, 4)], RotationError::Chain),
        ("a repeated key", pk(1), pk(1), kem(1), vec![a.clone(), link(2, 1)], RotationError::Chain),
        ("a link that doesn't verify", pk(1), pk(3), kem(3), vec![a.clone(), Rotation::parse(&bad.json()).unwrap()], RotationError::Signature),
    ];
    for (name, paired, ik, kem, chain, e) in cases {
        assert_eq!(VaultKeys::load(paired, ik, kem, chain).err(), Some(e), "{name}");
    }
    // Why the key paired with is stored apart from the chain: from the
    // chain [2 → 3] alone, key 1 is unknown and a return to it is
    // followed. With 1 stored as the key paired with, that chain is
    // refused at load (above).
    assert!(VaultKeys::load(pk(2), pk(3), kem(3), vec![b.clone()]).unwrap().follow(&[], &[link(3, 1)]).outcome.is_ok());
}

#[test]
fn a_chain_is_followed_from_the_stored_key() {
    let (a, b, c) = (link(1, 2), link(2, 3), link(3, 4));
    // One link.
    let k = outcome(1, &[], &[a.clone()]).unwrap().unwrap();
    assert_eq!(k.ik(), &pk(2));
    assert!(k.kem().ct_eq(&kem(2)));
    assert_eq!(chain_of(&k), marshal(&[a.clone()]));
    // Three in a row, from nothing followed.
    let k = outcome(1, &[], &[a.clone(), b.clone(), c.clone()]).unwrap().unwrap();
    assert_eq!(k.ik(), &pk(4));
    assert_eq!(chain_of(&k), marshal(&[a.clone(), b.clone(), c.clone()]));
    // The chain since an earlier epoch: the links already followed are
    // skipped, the rest appended.
    let k = outcome(2, &[a.clone()], &[a.clone(), b.clone(), c.clone()]).unwrap().unwrap();
    assert!(k.kem().ct_eq(&kem(4)), "the last link's kem");
    assert_eq!(chain_of(&k), marshal(&[a.clone(), b.clone(), c.clone()]));
    // 32 links, some of them already followed.
    let many: Vec<Rotation> = (1..=32).map(|i| link(i, i + 1)).collect();
    let k = outcome(6, &many[..5], &many).unwrap().unwrap();
    assert_eq!(k.ik(), &pk(33));
    assert_eq!(k.chain().len(), 32);
    // The key paired with stays, over notices in turn, and what follow
    // gives loads again.
    let k1 = at(1, &[]).follow(&[], &[link(1, 2)]).outcome.unwrap().unwrap();
    let k2 = k1.follow(&[], &[link(2, 3)]).outcome.unwrap().unwrap();
    assert_eq!(k2.paired_ik(), &pk(1));
    let again = VaultKeys::load(*k2.paired_ik(), *k2.ik(), k2.kem().clone(), k2.chain().to_vec()).unwrap();
    assert_eq!(again.ik(), &pk(3));
    // Followed again from what it gave.
    assert!(k.follow(&[], &[many[31].clone()]).outcome.unwrap().is_none());
}

#[test]
fn a_late_copy_of_a_notice_gives_nothing() {
    let (a, b, c) = (link(1, 2), link(2, 3), link(3, 4));
    // Followed to key 3; then the notice that brought key 2 arrives.
    for late in [vec![a.clone()], vec![a.clone(), b.clone()], vec![b.clone()]] {
        let f = at(3, &[a.clone(), b.clone()]).follow(&[], &late);
        assert!(f.outcome.unwrap().is_none(), "{} links", late.len());
        assert!(f.seen.is_empty());
    }
    // The seen list is given back as it was.
    let f = at(3, &[a.clone(), b.clone()]).follow(&[c.clone()], &[a.clone()]);
    assert!(f.outcome.unwrap().is_none());
    assert_eq!(marshal(&f.seen), marshal(&[c.clone()]));
    // Followed links that don't join are no late copy.
    assert_eq!(outcome(4, &[a.clone(), b.clone(), c.clone()], &[a.clone(), c.clone()]).err(), Some(RotationError::Chain));
}

#[test]
fn a_chain_that_does_not_follow_is_refused() {
    let (a, b, c) = (link(1, 2), link(2, 3), link(3, 4));
    let cases: Vec<ChainCase> = vec![
        ("starts elsewhere", pk(1), vec![], vec![b.clone()]),
        ("a gap", pk(1), vec![], vec![a.clone(), c.clone()]),
        ("followed links, then a link from elsewhere", pk(3), vec![a.clone(), b.clone()], vec![a.clone(), link(5, 6)]),
        ("followed links ending behind the stored key, then more", pk(3), vec![a.clone(), b.clone()], vec![a.clone(), c.clone()]),
        ("back to the key paired with", pk(2), vec![a.clone()], vec![link(2, 1)]),
        ("back to a key within the notice", pk(1), vec![], vec![a.clone(), link(2, 1)]),
        ("back to a key only the notice held", pk(1), vec![], vec![a.clone(), b.clone(), link(3, 2)]),
        ("back to an earlier key", pk(3), vec![a.clone(), b.clone()], vec![link(3, 2)]),
        ("the stored key's own link again, another kem", pk(2), vec![a.clone()], vec![Rotation::create(&ik(1), &ik(2), &kem(9)).unwrap()]),
        ("a followed link's new key and kem from another key", pk(2), vec![a.clone()], vec![Rotation::create(&ik(5), &ik(2), &kem(2)).unwrap()]),
        ("leading links never followed", pk(2), vec![], vec![a.clone(), b.clone()]),
    ];
    for (name, stored, known, links) in cases {
        let k = match known.last() {
            None => VaultKeys::paired(stored, kem(1)),
            Some(last) => VaultKeys::load(known[0].old_ik, stored, last.new_kem.clone(), known.clone()).unwrap(),
        };
        assert_eq!(k.follow(&[], &links).outcome.err(), Some(RotationError::Chain), "{name}");
    }
    assert_eq!(outcome(1, &[], &[]).err(), Some(RotationError::Body));
    let many: Vec<Rotation> = (1..=33).map(|i| link(i, i + 1)).collect();
    assert_eq!(outcome(1, &[], &many).err(), Some(RotationError::Body));
    assert_eq!(outcome(1, &[], &many[..32]).unwrap().unwrap().ik(), &pk(33));
}

#[test]
fn every_link_must_verify() {
    let (a, b) = (link(1, 2), link(2, 3));
    let mut x = Raw::of(&b);
    x.sig_new[0] ^= 1;
    let bad = Rotation::parse(&x.json()).unwrap();
    assert_eq!(outcome(1, &[], &[a.clone(), bad.clone()]).err(), Some(RotationError::Signature));
    // A skipped link too.
    let mut x = Raw::of(&a);
    x.sig_old[0] ^= 1;
    let bad_a = Rotation::parse(&x.json()).unwrap();
    assert_eq!(outcome(2, &[a.clone()], &[bad_a, b.clone()]).err(), Some(RotationError::Signature));
    // A small-order key, and S ≥ L: verify_strict refuses both.
    let small = {
        let mut b = [0u8; 32];
        b[0] = 1; // the identity point
        b
    };
    let mut x = Raw::of(&a);
    x.new_ik = small.to_vec();
    assert_eq!(Rotation::parse(&x.json()).unwrap().verify().err(), Some(RotationError::Signature));
    let mut x = Raw::of(&a);
    // S = s + L, the same signature but S out of range.
    let l: [u8; 32] = [0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
    let mut carry = 0u16;
    for (s, l) in x.sig_old[32..].iter_mut().zip(l) {
        let t = *s as u16 + l as u16 + carry;
        *s = t as u8;
        carry = t >> 8;
    }
    assert_eq!(Rotation::parse(&x.json()).unwrap().verify().err(), Some(RotationError::Signature));
}

#[test]
fn a_non_canonical_key_is_refused() {
    // y = p + 1 (2^255 − 18), the encoding of y = 1 plus p: not canonical.
    let mut y = [0xffu8; 32];
    y[0] = 0xee;
    y[31] = 0x7f;
    let mut x = Raw::of(&link(1, 2));
    x.old_ik = y.to_vec();
    let r = Rotation::parse(&x.json()).and_then(|r| r.verify());
    assert!(matches!(r, Err(RotationError::Body | RotationError::Signature)), "{r:?}");
    let mut x = Raw::of(&link(1, 2));
    x.new_ik = y.to_vec();
    let r = Rotation::parse(&x.json()).and_then(|r| r.verify());
    assert!(matches!(r, Err(RotationError::Body | RotationError::Signature)), "{r:?}");
}

fn conflict(old: u8, first: u8, second: u8) -> Option<RotationError> {
    Some(RotationError::Conflict(Conflict { old_ik: pk(old), first: pk(first), second: pk(second) }))
}

#[test]
fn a_second_successor_of_the_vaults_key_is_a_conflict() {
    let (a, b) = (link(1, 2), link(2, 3));
    // Against a link followed: the key paired with, or a later one.
    assert_eq!(outcome(2, &[a.clone()], &[link(1, 5)]).err(), conflict(1, 2, 5));
    assert_eq!(outcome(3, &[a.clone(), b.clone()], &[link(2, 5)]).err(), conflict(2, 3, 5));
    // Before the chain rules (it doesn't start at the stored key either).
    assert_eq!(outcome(3, &[a.clone(), b.clone()], &[link(1, 5), link(5, 6)]).err(), conflict(1, 2, 5));
    // A forged second successor (its signatures fail) is no conflict.
    let mut x = Raw::of(&link(1, 5));
    x.sig_old[0] ^= 1;
    let forged = Rotation::parse(&x.json()).unwrap();
    assert_eq!(outcome(2, &[a.clone()], &[forged.clone()]).err(), Some(RotationError::Signature));
    // The same successor again is none.
    assert!(outcome(2, &[a.clone()], &[a.clone()]).unwrap().is_none());
    assert_eq!(format!("{:?}", conflict(1, 2, 5).unwrap()), "Conflict");
}

#[test]
fn a_second_successor_of_a_key_not_the_vaults_is_no_conflict() {
    // X → Y, then X → Z, from made-up keys: refused, not a conflict, and
    // neither is kept (7 is no key of the vault's, nor reached from one).
    let k = at(1, &[]);
    let f = k.follow(&[], &[link(7, 8)]);
    assert_eq!(f.outcome.err(), Some(RotationError::Chain));
    assert!(f.seen.is_empty());
    let f = k.follow(&f.seen, &[link(7, 9)]);
    assert_eq!(f.outcome.err(), Some(RotationError::Chain));
    assert!(f.seen.is_empty());
    // Nor within one notice.
    let f = k.follow(&[], &[link(7, 8), link(7, 9)]);
    assert_eq!(f.outcome.err(), Some(RotationError::Chain));
    assert!(f.seen.is_empty());
    // A stored seen link of such a key is dropped, and can't make one.
    let f = k.follow(&[link(7, 8)], &[link(7, 9)]);
    assert_eq!(f.outcome.err(), Some(RotationError::Chain));
    assert!(f.seen.is_empty());
    // Nor a key reached only through links that aren't the vault's:
    // 7 → 8 stored, then 6 → 7, 7 → 9.
    let f = k.follow(&[link(7, 8)], &[link(6, 7), link(7, 9)]);
    assert_eq!(f.outcome.err(), Some(RotationError::Chain));
    assert!(f.seen.is_empty());
}

#[test]
fn every_valid_link_is_judged_whatever_else_is_wrong() {
    let a = link(1, 2);
    // A bad signature first, then a second successor of key 1.
    let f = at(2, &[a.clone()]).follow(&[], &[forged(3, 4), link(1, 5)]);
    assert_eq!(f.outcome.err(), conflict(1, 2, 5));
    // A gap, then one.
    assert_eq!(outcome(2, &[a.clone()], &[link(6, 7), link(1, 5)]).err(), conflict(1, 2, 5));
    // A repeated key, then one.
    let f = at(1, &[]).follow(&[], &[link(1, 2), link(2, 1), link(1, 5)]);
    assert_eq!(f.outcome.err(), conflict(1, 2, 5));
    assert_eq!(marshal(&f.seen), marshal(&[link(1, 2), link(2, 1)]));
    // Two successors of one key within one notice.
    assert_eq!(outcome(1, &[], &[a.clone(), link(1, 5)]).err(), conflict(1, 2, 5));
    // Over two deliveries: at key 1, 4 → 2, 1 → 3 is refused (a gap) but
    // 1 → 3 kept as seen; then 1 → 4 is a conflict.
    let k = at(1, &[]);
    let f = k.follow(&[], &[link(4, 2), link(1, 3)]);
    assert_eq!(f.outcome.err(), Some(RotationError::Chain));
    assert_eq!(marshal(&f.seen), marshal(&[link(1, 3)]));
    assert_eq!(k.follow(&f.seen, &[link(1, 4)]).outcome.err(), conflict(1, 3, 4));
    // A link that doesn't verify counts for nothing, before or after.
    let f = k.follow(&[], &[forged(1, 3), link(1, 4)]);
    assert_eq!(f.outcome.err(), Some(RotationError::Signature));
    assert_eq!(marshal(&f.seen), marshal(&[link(1, 4)]));
}

fn forged(from: u8, to: u8) -> Rotation {
    let mut x = Raw::of(&link(from, to));
    x.sig_old[0] ^= 1;
    Rotation::parse(&x.json()).unwrap()
}

#[test]
fn a_seen_successor_counts_once_the_key_is_the_vaults() {
    let k = at(1, &[]);
    // 1 → 2 and 2 → 3 come in a notice refused for a later fault: 1 is the
    // vault's and 2 is reached from it, so both are kept.
    let f = k.follow(&[], &[link(1, 2), link(2, 3), forged(3, 4)]);
    assert_eq!(f.outcome.err(), Some(RotationError::Signature));
    let seen = f.seen;
    assert_eq!(marshal(&seen), marshal(&[link(1, 2), link(2, 3)]));
    // Then 1 → 2, 2 → 4: 2 becomes the vault's, and 2 → 4 a conflict.
    let f = k.follow(&seen, &[link(1, 2), link(2, 4)]);
    assert_eq!(f.outcome.err(), conflict(2, 3, 4));
    assert_eq!(marshal(&f.seen), marshal(&seen), "kept as they were");
    // Over two deliveries: a stored 1 → 2, 2 → 3 make 2 the vault's, so
    // 2 → 4 alone is a conflict, not a broken chain.
    assert_eq!(k.follow(&seen, &[link(2, 4)]).outcome.err(), conflict(2, 3, 4));
    // And 1 → 5 is one at once.
    assert_eq!(k.follow(&seen, &[link(1, 5)]).outcome.err(), conflict(1, 2, 5));
    // Followed, they are dropped.
    let f = k.follow(&seen, &[link(1, 2)]);
    assert_eq!(f.outcome.unwrap().unwrap().ik(), &pk(2));
    assert_eq!(marshal(&f.seen), marshal(&[link(2, 3)]), "1 → 2 followed");
    let f = k.follow(&seen, &[link(1, 2), link(2, 3)]);
    assert_eq!(f.outcome.unwrap().unwrap().ik(), &pk(3));
    assert!(f.seen.is_empty(), "both followed");
    // A stored link that doesn't verify is not taken, nor given back.
    let f = k.follow(&[link(1, 2), forged(2, 3)], &[link(1, 2), link(2, 4)]);
    assert_eq!(f.outcome.unwrap().unwrap().ik(), &pk(4));
    assert!(f.seen.is_empty());
}

#[test]
fn a_successor_of_a_key_not_yet_the_vaults_is_not_kept() {
    // At key 1, a notice 2 → 3: 2 is neither the vault's nor reached from
    // one of its keys by a kept link, so 2 → 3 is not kept (as the vault's
    // seenRelevant). A later 1 → 2, 2 → 4 is then followed: nothing
    // recorded said 2 had another successor.
    let k = at(1, &[]);
    let f = k.follow(&[], &[link(2, 3)]);
    assert_eq!(f.outcome.err(), Some(RotationError::Chain));
    assert!(f.seen.is_empty());
    let f = k.follow(&f.seen, &[link(1, 2), link(2, 4)]);
    assert_eq!(f.outcome.unwrap().unwrap().ik(), &pk(4));
}

#[test]
fn observing_follows_nothing_and_keeps_the_links_as_seen() {
    let k = at(1, &[]);
    // Links follow can take are kept as seen against the keys as they are.
    let f = k.observe(&[], &[link(1, 2), link(2, 3)]);
    assert!(f.outcome.unwrap().is_none());
    assert_eq!(marshal(&f.seen), marshal(&[link(1, 2), link(2, 3)]));
    // A conflict or a fault refuses as in follow.
    let seen = f.seen;
    assert_eq!(k.observe(&seen, &[link(1, 5)]).outcome.err(), conflict(1, 2, 5));
    assert_eq!(k.observe(&[], &[forged(1, 2)]).outcome.err(), Some(RotationError::Signature));
    // A late copy: nothing new to keep.
    let k2 = at(2, &[link(1, 2)]);
    let f = k2.observe(&[], &[link(1, 2)]);
    assert!(f.outcome.unwrap().is_none());
    assert!(f.seen.is_empty());
}

#[test]
fn seen_links_are_bounded_and_kept_in_order() {
    let k = at(1, &[]);
    // Stored out of order: 2 → 3 is reached through 1 → 2, after it.
    let f = k.follow(&[link(2, 3), link(1, 2)], &[forged(1, 2)]);
    assert_eq!(marshal(&f.seen), marshal(&[link(1, 2), link(2, 3)]));
    // A refused body still gives the list back.
    let f = k.follow(&[link(1, 2)], &[]);
    assert_eq!(f.outcome.err(), Some(RotationError::Body));
    assert_eq!(marshal(&f.seen), marshal(&[link(1, 2)]));
    // One per old_ik: the first stays.
    let f = k.follow(&[link(1, 2), link(1, 3)], &[forged(1, 2)]);
    assert_eq!(marshal(&f.seen), marshal(&[link(1, 2)]));
    // At most MAX_SEEN: of 34 stored, the first 32 are taken; then 1 → 2
    // is followed, and 31 are left.
    let many: Vec<Rotation> = (1..=34).map(|i| link(i, i + 1)).collect();
    assert_eq!(marshal(&k.follow(&many, &[forged(1, 2)]).seen), marshal(&many[..32]));
    let f = k.follow(&many, &[link(1, 2)]);
    assert_eq!(f.outcome.unwrap().unwrap().ik(), &pk(2));
    assert_eq!(marshal(&f.seen), marshal(&many[1..32]), "past the cap, not recorded");
    // Full: a new one is not recorded either.
    // 34 is reached (33 → 34 is kept) and has no successor, but the
    // list is full.
    let f = at(2, &[link(1, 2)]).follow(&many[1..33], &[link(34, 35), forged(35, 36)]);
    assert_eq!(f.outcome.err(), Some(RotationError::Signature));
    assert_eq!(marshal(&f.seen), marshal(&many[1..33]));
    // Not recorded, so not judged against either: two successors of 34
    // in one notice, past the cap, are no conflict (as the vault's).
    // Filling the list takes links signed by the vault's keys, so it is
    // no way in for anyone without one.
    let f = at(2, &[link(1, 2)]).follow(&many[1..33], &[link(34, 35), link(34, 36)]);
    assert_eq!(f.outcome.err(), Some(RotationError::Chain));
    assert_eq!(marshal(&f.seen), marshal(&many[1..33]));
    let f = at(2, &[link(1, 2)]).follow(&many[1..32], &[link(33, 34), forged(34, 35)]);
    assert_eq!(f.seen.len(), MAX_SEEN, "with a place, it is");
}

#[test]
fn sizes_are_checked_before_parsing() {
    let a = link(1, 2);
    let padded = a.marshal().replacen('{', &format!("{{\"pad\":\"{}\",", "x".repeat(MAX_STATEMENT_BYTES)), 1);
    assert_eq!(Rotation::parse(&padded).err(), Some(RotationError::Body));
    let many: Vec<Rotation> = (1..=32).map(|i| link(i, i + 1)).collect();
    let n = notice(&many);
    assert!(n.len() <= MAX_NOTICE_BYTES, "{} bytes", n.len());
    let big = n.replacen('{', &format!("{{\"pad\":\"{}\",", "x".repeat(MAX_NOTICE_BYTES)), 1);
    assert_eq!(parse_notice(&big).err(), Some(RotationError::Body));
    // Duplicate members, and `rotations: null`.
    let dup = a.marshal().replacen('{', r#"{"v":1,"#, 1);
    assert_eq!(Rotation::parse(&dup).err(), Some(RotationError::Body));
    let null = Builder::new().raw("rotation", &a.marshal()).raw("rotations", "null").finish();
    assert_eq!(parse_notice(&null).err(), Some(RotationError::Body));
}

/// What this module answers each case of the vault's `identity_rotate.json`
/// (vettid-vault `vms/handshake`, VAULT-MESSAGING §3.4, §3.4.1). Every case
/// in the file must be named here, so a new one fails until it is read.
fn expected(name: &str) -> Result<(), RotationError> {
    match name {
        "single" | "chain" | "missed_links" | "chain_32" => Ok(()),
        "wrong_sig_old" | "wrong_sig_new" | "signatures_swapped" | "relay_label" | "old_equals_new" => Err(RotationError::Signature),
        "sig_old_missing" | "sig_new_missing" | "v_2" | "suite_1" | "too_many" => Err(RotationError::Body),
        "wrong_start" | "broken_chain" | "back_to_earlier_key" | "unfollowed_leading_links" => Err(RotationError::Chain),
        // Against a link followed; in "conflict", the second statement
        // after the first was followed.
        "conflict" | "conflict_after_known" => Err(RotationError::Conflict(Conflict { old_ik: [0; 32], first: [0; 32], second: [0; 32] })),
        _ => panic!("a case this test doesn't know: {name}"),
    }
}

fn statements(v: &serde_json::Value) -> Vec<String> {
    v.as_array().expect("an array").iter().map(|s| s.to_string()).collect()
}

#[test]
fn the_vaults_identity_rotate_vectors() {
    use crate::suite::vectors::{b64, hex, load, seed};
    let v = load("identity_rotate");
    // The keys, from their seeds.
    let keys: Vec<(SigningKey, KemPublicKey)> = v["keys"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, k)| {
            assert_eq!(k["index"].as_u64(), Some(i as u64));
            let ik = SigningKey::from_bytes(&seed(&k["ik_seed_hex"]));
            assert_eq!(ik.verifying_key().to_bytes().to_vec(), b64(&k["ik_b64"]), "ik {i}");
            let kem = KemPrivateKey::from_seed(&seed(&k["kem_seed_hex"])).unwrap().public().clone();
            assert_eq!(kem.as_bytes().to_vec(), b64(&k["kem_b64"]), "kem {i}");
            (ik, kem)
        })
        .collect();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 20);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let want = expected(name);
        let start: [u8; 32] = b64(&c["start_ik_b64"]).try_into().unwrap();
        assert_eq!(start, keys[c["start_ik_index"].as_u64().unwrap() as usize].0.verifying_key().to_bytes(), "{name}: start");
        let raw = match c.get("rotation_json") {
            Some(j) => vec![j.as_str().unwrap().to_owned()],
            None => statements(&c["rotations"]),
        };
        let parsed: Result<Vec<Rotation>, _> = raw.iter().map(|r| Rotation::parse(r)).collect();
        let links = match parsed {
            Ok(links) => links,
            Err(e) => {
                assert_eq!(Err(e), want, "{name}: parse");
                assert_eq!(c["valid"], false, "{name}");
                continue;
            }
        };
        // m, as the vault made it.
        let msgs = c["messages_hex"].as_array().unwrap();
        assert_eq!(msgs.len(), links.len(), "{name}");
        for (l, m) in links.iter().zip(msgs) {
            assert_eq!(message(&l.old_ik, &l.new_ik, &l.new_kem), hex(m), "{name}: m");
        }
        let known: Vec<Rotation> = c.get("known").map(|k| statements(k).iter().map(|r| Rotation::parse(r).unwrap()).collect()).unwrap_or_default();
        let start_kem = keys[c["start_ik_index"].as_u64().unwrap() as usize].1.clone();
        let held = if known.is_empty() { VaultKeys::paired(start, start_kem) } else { VaultKeys::load(known[0].old_ik, start, start_kem, known.clone()).unwrap() };
        let got = held.follow(&[], &links).outcome;
        // The same links as a notice carries them.
        let body = Builder::new().raw("rotation", raw.last().unwrap()).raw("rotations", &format!("[{}]", raw.join(","))).finish();
        let from_notice = parse_notice(&body).and_then(|n| held.follow(&[], &n).outcome);
        assert_eq!(from_notice.as_ref().err(), got.as_ref().err(), "{name}: as a notice");
        assert_eq!(from_notice.ok().flatten().map(|k| k.ik().to_owned()), got.as_ref().ok().cloned().flatten().map(|k| k.ik().to_owned()), "{name}: as a notice");
        if let Some(second) = c.get("second_statement") {
            // The first is followed; the second, valid, from the same key, is a conflict.
            let f = got.unwrap().unwrap();
            assert_eq!(f.ik().to_vec(), b64(&c["library_final_ik_b64"]), "{name}");
            let second = Rotation::parse(&second.to_string()).unwrap();
            assert!(second.verify().is_ok(), "{name}: a valid second successor");
            let e = f.follow(&[], &[second.clone()]).outcome.unwrap_err();
            assert!(matches!(&e, RotationError::Conflict(x) if x.old_ik == start && &x.first == f.ik() && &x.second == second.new_ik()), "{name}");
            assert!(matches!(want, Err(RotationError::Conflict(_))), "{name}");
            // In one notice too.
            let e = held.follow(&[], &[links[0].clone(), second.clone()]).outcome.unwrap_err();
            assert!(matches!(&e, RotationError::Conflict(x) if x.old_ik == start && &x.first == f.ik()), "{name}: in one notice");
            continue;
        }
        match want {
            Ok(()) => {
                assert_eq!(c["valid"], true, "{name}");
                let f = got.unwrap().unwrap_or_else(|| panic!("{name}: nothing followed"));
                assert_eq!(f.ik().to_vec(), b64(&c["final_ik_b64"]), "{name}: ik");
                assert_eq!(f.kem().as_bytes().to_vec(), b64(&c["final_kem_b64"]), "{name}: kem");
                assert_eq!(f.chain().len(), known.len() + links.len() - known.len(), "{name}: the chain");
            }
            Err(RotationError::Conflict(_)) => {
                assert_eq!(c["valid"], false, "{name}");
                let k = &known[0];
                assert!(matches!(got, Err(RotationError::Conflict(x)) if x.old_ik == k.old_ik && x.first == k.new_ik && x.second == links[0].new_ik), "{name}");
            }
            Err(e) => {
                assert_eq!(c["valid"], false, "{name}");
                assert!(c.get("final_ik_b64").is_none(), "{name}");
                assert_eq!(got.err(), Some(e), "{name}");
            }
        }
    }
}
