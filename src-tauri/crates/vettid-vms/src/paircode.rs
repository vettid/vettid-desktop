//! Short pairing codes for desktops and agents (VAULT-MESSAGING 0.94.1
//! §6.7.2; RELAY-PROTOCOL §6.9.1): the redeeming side.
//!
//! The member types the 8-character code the phone shows. This module
//! normalizes it, checks the relay's hourly lookup salts, derives the
//! lookup tags and the blob key with Argon2id (RFC 9106, version 0x13,
//! t = 3, m = 256 MiB, p = 1, 32 bytes), and opens the blob as the claim it
//! was made for. It mirrors the vault's `vms/paircode` and is checked
//! against its `pair-code.json` vectors.
//!
//! The code, `pw`, `x` and `k_w` are secrets: they are wiped when dropped
//! and never printed (`Debug` shows nothing of them). Nothing here logs.

use std::collections::HashMap;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chrono::{DateTime, Utc};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::invite::Bundle;
use crate::handshake::Purpose;
use crate::suite::aead::open_x;
use crate::suite::{KEY_SIZE, TAG_SIZE, XNONCE_SIZE};

/// ENROLLMENT-CODES §3.1's alphabet: no 0, 1, I, L or O.
pub const ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";
/// The code's number of symbols (31^8, about 39.6 bits).
pub const LENGTH: usize = 8;

/// The two derivations' parameters, fixed with the code's version 1.
pub const ARGON_TIME: u32 = 3;
pub const ARGON_MEMORY_KIB: u32 = 256 * 1024;
pub const ARGON_THREADS: u32 = 1;
/// The size of `s_r` and of `s_c`.
pub const SALT_SIZE: usize = 16;
/// A lookup salt's relay nonce.
pub const NONCE_SIZE: usize = 16;

const LABEL_SALT: &str = "vettid/pair-code/1/salt";
const LABEL_PW: &str = "vettid/pair-code/1/";
const LABEL_KEY: &str = "vettid/pair-code/1/key";
const LABEL_BUNDLE: &str = "vettid/pair-code/1/bundle";

/// The salt list's window: listed from 2 minutes before its hour until 10
/// minutes after it ends, checked with 120 s of clock skew.
pub const HOUR: i64 = 3600;
const LIST_BEFORE: i64 = 120;
const LIST_AFTER: i64 = 600;
pub const SKEW: i64 = 120;
/// The most entries a list may have.
pub const MAX_SALTS: usize = 2;

/// Why an input is not a usable code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeError {
    /// Not 8 characters once spaces and hyphens are removed: read it as a
    /// link instead.
    NotACode,
    /// 8 characters, but one is outside the alphabet ("codes never
    /// contain 0, 1, I, L or O"). Refused before anything is derived or
    /// sent.
    BadSymbol,
}

/// A normalized code: the 8 ASCII bytes, wiped when dropped. Compared only
/// in tests (not in constant time).
#[derive(Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct Code(Zeroizing<[u8; LENGTH]>);

impl Code {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0[..]
    }
}

impl std::fmt::Debug for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Code(..)")
    }
}

/// The characters the input rule removes (0.94.1): the ASCII tab, LF and
/// CR; Unicode 15.0's Zs and Pd; the minus sign U+2212; and U+00AD,
/// U+200B, U+200E, U+200F, U+2060 and U+FEFF. Nothing else. The vault's
/// list, pinned by the vectors' `removed`.
const REMOVED: &[u32] = &[
    // ASCII tab, LF, CR
    0x0009, 0x000A, 0x000D, // Zs (Unicode 15.0, 17)
    0x0020, 0x00A0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A,
    0x202F, 0x205F, 0x3000, // Pd (Unicode 15.0, 26)
    0x002D, 0x058A, 0x05BE, 0x1400, 0x1806, 0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2E17, 0x2E1A, 0x2E3A,
    0x2E3B, 0x2E40, 0x2E5D, 0x301C, 0x3030, 0x30A0, 0xFE31, 0xFE32, 0xFE58, 0xFE63, 0xFF0D, 0x10EAD,
    // the minus sign (Sm)
    0x2212, // soft hyphen, zero width space, LRM, RLM, word joiner, BOM
    0x00AD, 0x200B, 0x200E, 0x200F, 0x2060, 0xFEFF,
];

/// Whether the input rule removes `c`.
pub fn is_removed(c: char) -> bool {
    REMOVED.contains(&(c as u32))
}

/// The input rule (0.94.1 §6.7.2), in its order: remove the [`is_removed`]
/// characters; if 8 code points remain it is a code: refuse it if any is
/// not ASCII (before any case mapping), then upper-case the ASCII and
/// refuse any character outside the alphabet; otherwise it is not a code
/// (the caller parses the original input as a link).
pub fn normalize(input: &str) -> Result<Code, CodeError> {
    // Sized up front, so that no reallocation leaves an unwiped copy.
    let mut kept: Zeroizing<Vec<char>> = Zeroizing::new(Vec::with_capacity(input.chars().count()));
    kept.extend(input.chars().filter(|c| !is_removed(*c)));
    if kept.len() != LENGTH {
        return Err(CodeError::NotACode);
    }
    let mut out = Zeroizing::new([0u8; LENGTH]);
    for (i, c) in kept.iter().enumerate() {
        // Only ASCII is upper-cased: a non-ASCII character is refused
        // before any case mapping (a full mapping turns U+017F into S).
        if !c.is_ascii() {
            return Err(CodeError::BadSymbol);
        }
        // Checked, not truncated: a second guard on the ASCII check.
        let b = u8::try_from(u32::from(*c)).map_err(|_| CodeError::BadSymbol)?.to_ascii_uppercase();
        if !ALPHABET.contains(&b) {
            return Err(CodeError::BadSymbol);
        }
        out[i] = b;
    }
    Ok(Code(out))
}

/// Whether `code` is 8 symbols of the alphabet, already normalized.
pub fn valid_code(code: &[u8]) -> bool {
    code.len() == LENGTH && code.iter().all(|b| ALPHABET.contains(b))
}

/// A relay base URL a code can't use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayError;

/// The canonical form of a relay's base URL (§6.7.2): `https://`, the
/// host in lower case, then `:port` only when it is not 443, with no
/// path and no trailing slash. A bare host or `host:port` gets
/// `https://`. Refused: a path, a query, a fragment, user information, an
/// IP literal, a non-ASCII host (an internationalized name only as
/// `xn--`), and any scheme other than https.
pub fn canonical_relay(s: &str) -> Result<String, RelayError> {
    if s.is_empty() || s.len() > 2048 || s.chars().any(|c| matches!(c, ' ' | '\t' | '\r' | '\n' | '\\')) {
        return Err(RelayError);
    }
    let rest = match s.find("://") {
        Some(i) => {
            if !s[..i].eq_ignore_ascii_case("https") {
                return Err(RelayError);
            }
            &s[i + 3..]
        }
        None => s,
    };
    // The authority, then at most the empty path "/".
    let authority = match rest.find('/') {
        Some(i) if &rest[i..] == "/" => &rest[..i],
        Some(_) => return Err(RelayError),
        None => rest,
    };
    if authority.is_empty() || authority.contains(['?', '#', '@', '[', ']', '%']) {
        return Err(RelayError);
    }
    let (host, port) = match authority.rfind(':') {
        Some(i) => (&authority[..i], Some(&authority[i + 1..])),
        None => (authority, None),
    };
    if !dns_name(host) {
        return Err(RelayError);
    }
    let mut out = format!("https://{}", host.to_ascii_lowercase());
    if let Some(p) = port {
        let n: u32 = p.parse().map_err(|_| RelayError)?;
        if !(1..=65535).contains(&n) || n.to_string() != p {
            return Err(RelayError);
        }
        if n != 443 {
            out.push(':');
            out.push_str(p);
        }
    }
    Ok(out)
}

/// A DNS name in ASCII: labels of letters, digits and hyphens, 1 to 63
/// bytes, not starting or ending with a hyphen, at most 253 bytes, and a
/// last label that is not a number (WHATWG reads 127.1 or 0x7f.1 as an
/// IPv4 address).
fn dns_name(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = h.split('.').collect();
    for l in &labels {
        let b = l.as_bytes();
        if b.is_empty() || b.len() > 63 || b[0] == b'-' || b[b.len() - 1] == b'-' {
            return false;
        }
        if !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-') {
            return false;
        }
    }
    !numeric_label(labels[labels.len() - 1])
}

/// A label WHATWG's host parser reads as a number: all decimal digits, or
/// 0x / 0X followed by hex digits (0x alone is 0).
fn numeric_label(l: &str) -> bool {
    let hex = l.len() >= 2 && (l.starts_with("0x") || l.starts_with("0X"));
    let digits = if hex { &l[2..] } else { l };
    if !hex && digits.is_empty() {
        return false;
    }
    digits.bytes().all(|c| c.is_ascii_digit() || (hex && c.is_ascii_hexdigit()))
}

/// The hour of `t`: floor(unix time / 3600).
pub fn epoch(t: DateTime<Utc>) -> i64 {
    t.timestamp().div_euclid(HOUR)
}

/// The hour's lookup salt: the first 16 bytes of
/// SHA-256("vettid/pair-code/1/salt" || 0x00 || r || 0x00 || epoch (8
/// bytes big-endian) || 0x00 || nonce).
pub fn salt_r(r: &str, epoch: i64, nonce: &[u8]) -> [u8; SALT_SIZE] {
    let mut h = Sha256::new();
    h.update(LABEL_SALT.as_bytes());
    h.update([0]);
    h.update(r.as_bytes());
    h.update([0]);
    h.update((epoch as u64).to_be_bytes());
    h.update([0]);
    h.update(nonce);
    let d = h.finalize();
    d[..SALT_SIZE].try_into().expect("16 of 32 bytes")
}

/// The lowercase hex of `s_r`'s first 4 bytes.
pub fn salt_id(sr: &[u8; SALT_SIZE]) -> String {
    sr[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// One entry of the relay's salt list, as listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Salt {
    pub salt_id: String,
    pub epoch: i64,
    pub nonce: Vec<u8>,
}

/// An entry that passed [`check_salts`], with `s_r` recomputed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedSalt {
    pub salt_id: String,
    pub epoch: i64,
    pub nonce: Vec<u8>,
    pub s_r: [u8; SALT_SIZE],
}

/// Why a salt list was refused, as the vault records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaltRefused {
    /// None, or more than 2 entries.
    Count,
    /// A nonce that is not 16 bytes.
    NonceSize,
    /// Two entries for one epoch.
    EpochTwice,
    /// A `salt_id` that doesn't recompute.
    SaltId,
    /// An epoch outside its listing window by this computer's clock: the
    /// one refusal shown with the clock text.
    Clock,
    /// An epoch seen before with another nonce.
    NonceChanged,
}

/// Check a relay's salt list for `r` by this computer's clock `now`, and
/// refuse the whole list on any failure (§6.7.2). `seen` holds the nonces
/// of epochs already seen in this pairing; it is not updated.
pub fn check_salts(r: &str, list: &[Salt], now: DateTime<Utc>, seen: &HashMap<i64, Vec<u8>>) -> Result<Vec<CheckedSalt>, SaltRefused> {
    if list.is_empty() || list.len() > MAX_SALTS {
        return Err(SaltRefused::Count);
    }
    if list.iter().any(|e| e.nonce.len() != NONCE_SIZE) {
        return Err(SaltRefused::NonceSize);
    }
    let mut out: Vec<CheckedSalt> = Vec::with_capacity(list.len());
    for e in list {
        if out.iter().any(|o| o.epoch == e.epoch) {
            return Err(SaltRefused::EpochTwice);
        }
        let s_r = salt_r(r, e.epoch, &e.nonce);
        if salt_id(&s_r) != e.salt_id {
            return Err(SaltRefused::SaltId);
        }
        out.push(CheckedSalt { salt_id: e.salt_id.clone(), epoch: e.epoch, nonce: e.nonce.clone(), s_r });
    }
    if out.iter().any(|e| !in_window(e.epoch, now)) {
        return Err(SaltRefused::Clock);
    }
    if out.iter().any(|e| seen.get(&e.epoch).is_some_and(|n| *n != e.nonce)) {
        return Err(SaltRefused::NonceChanged);
    }
    Ok(out)
}

/// Whether every salt of a list [`check_salts`] passed is still in its
/// listing window at `now`: a list checked before a slow step (the
/// mailbox's registration can retry for minutes) is checked again just
/// before anything is derived from it.
pub fn still_listed(salts: &[CheckedSalt], now: DateTime<Utc>) -> bool {
    !salts.is_empty() && salts.iter().all(|e| in_window(e.epoch, now))
}

/// Whether `epoch`'s listing window, widened by the skew on both sides,
/// holds `now`.
fn in_window(epoch: i64, now: DateTime<Utc>) -> bool {
    if !(0..=(1i64 << 62) / HOUR).contains(&epoch) {
        return false;
    }
    let start = epoch * HOUR;
    let t = now.timestamp();
    t >= start - LIST_BEFORE - SKEW && t <= start + HOUR + LIST_AFTER + SKEW
}

/// The role's `t` (§6.4): what the derivations bind.
fn purpose_letter(p: Purpose) -> Option<&'static str> {
    match p {
        Purpose::Agent => Some("a"),
        Purpose::Desktop => Some("d"),
        _ => None,
    }
}

/// `pw(l) = "vettid/pair-code/1/" || l || 0x00 || purpose || 0x00 || r ||
/// 0x00 || code`. It holds 0x00 bytes, and is passed on as bytes with its
/// length, never as a NUL-terminated string.
fn pw(label: &str, purpose: &str, r: &str, code: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut b = Zeroizing::new(Vec::with_capacity(LABEL_PW.len() + label.len() + purpose.len() + r.len() + code.len() + 3));
    b.extend_from_slice(LABEL_PW.as_bytes());
    b.extend_from_slice(label.as_bytes());
    b.push(0);
    b.extend_from_slice(purpose.as_bytes());
    b.push(0);
    b.extend_from_slice(r.as_bytes());
    b.push(0);
    b.extend_from_slice(code);
    b
}

/// Why a derivation didn't run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeriveError {
    /// The 256 MiB couldn't be allocated: nothing ran.
    Memory,
    /// A bad purpose, code, relay or salt (a caller's error).
    Input,
}

/// The 256 MiB of Argon2id blocks one derivation needs, allocated once and
/// used for each derivation in turn (never two at once). Allocated with a
/// fallible reservation, so too little memory is an error, not an abort.
/// Wiped after each run and when dropped.
pub struct Memory(Vec<Block>);

impl Memory {
    /// Reserve the blocks, or [`DeriveError::Memory`].
    pub fn reserve() -> Result<Self, DeriveError> {
        let n = ARGON_MEMORY_KIB as usize; // one 1 KiB block per KiB
        let mut v: Vec<Block> = Vec::new();
        v.try_reserve_exact(n).map_err(|_| DeriveError::Memory)?;
        v.resize(n, Block::new());
        Ok(Self(v))
    }

    fn wipe(&mut self) {
        for b in self.0.iter_mut() {
            b.zeroize();
        }
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl std::fmt::Debug for Memory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Memory(..)")
    }
}

/// A 32-byte derived secret, wiped when dropped.
pub type Key32 = Zeroizing<[u8; KEY_SIZE]>;

fn derive(label: &str, purpose: Purpose, r: &str, code: &Code, salt: &[u8], mem: &mut Memory) -> Result<Key32, DeriveError> {
    let p = purpose_letter(purpose).ok_or(DeriveError::Input)?;
    if !valid_code(code.as_bytes()) || salt.len() != SALT_SIZE || canonical_relay(r).as_deref() != Ok(r) {
        return Err(DeriveError::Input);
    }
    let params = Params::new(ARGON_MEMORY_KIB, ARGON_TIME, ARGON_THREADS, Some(KEY_SIZE)).map_err(|_| DeriveError::Input)?;
    let pw = pw(label, p, r, code.as_bytes());
    let mut out = Zeroizing::new([0u8; KEY_SIZE]);
    let res = Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into_with_memory(&pw, salt, &mut out[..], &mut mem.0[..]);
    mem.wipe();
    res.map_err(|_| DeriveError::Input)?;
    Ok(out)
}

/// The lookup tag: Argon2id(pw("lookup"), s_r, P).
pub fn tag(purpose: Purpose, r: &str, code: &Code, s_r: &[u8; SALT_SIZE], mem: &mut Memory) -> Result<Key32, DeriveError> {
    derive("lookup", purpose, r, code, s_r, mem)
}

/// `x` = Argon2id(pw("key"), s_c, P).
pub fn x(purpose: Purpose, r: &str, code: &Code, s_c: &[u8], mem: &mut Memory) -> Result<Key32, DeriveError> {
    derive("key", purpose, r, code, s_c, mem)
}

/// `k_w` = HKDF-SHA-256(ikm = x, salt = "", info = "vettid/pair-code/1/key", L = 32).
pub fn k_w(x: &[u8; KEY_SIZE]) -> Key32 {
    let mut k = Zeroizing::new([0u8; KEY_SIZE]);
    Hkdf::<Sha256>::new(None, x).expand(LABEL_KEY.as_bytes(), &mut k[..]).expect("32 bytes is a valid HKDF-SHA-256 length");
    k
}

/// `aad = "vettid/pair-code/1/bundle" || 0x00 || purpose || 0x00 || r ||
/// 0x00 || claim_id || 0x00 || s_c`.
pub fn aad(purpose: &str, r: &str, claim_id: &str, s_c: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(LABEL_BUNDLE.len() + purpose.len() + r.len() + claim_id.len() + s_c.len() + 4);
    b.extend_from_slice(LABEL_BUNDLE.as_bytes());
    b.push(0);
    b.extend_from_slice(purpose.as_bytes());
    b.push(0);
    b.extend_from_slice(r.as_bytes());
    b.push(0);
    b.extend_from_slice(claim_id.as_bytes());
    b.push(0);
    b.extend_from_slice(s_c);
    b
}

/// Whether `id` is a code claim id: 128 bits as 26 lowercase unpadded
/// base32 characters, in the canonical spelling (the last character's two
/// low bits zero).
pub fn valid_claim_id(id: &str) -> bool {
    const B32: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
    if id.len() != 26 {
        return false;
    }
    let mut bits: u32 = 0;
    for (i, c) in id.bytes().enumerate() {
        let Some(v) = B32.iter().position(|x| *x == c) else { return false };
        if i == 25 {
            bits = v as u32;
        }
    }
    // 26 × 5 = 130 bits for 128: the last symbol's two low bits are padding.
    bits & 0b11 == 0
}

/// Why a redeemed claim didn't give a bundle. Every one is shown as "That
/// code didn't work".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// The blob didn't open as this claim (or a bad claim id, salt or
    /// relay).
    Open,
    /// It opened, but the bundle breaks §6.4's rules: a malformed bundle,
    /// another kind, `remote` true.
    Bundle,
    /// The bundle's `exp` has passed.
    Expired,
}

/// Open a redeemed claim's blob as the claim it was made for, and read
/// the bundle under §6.4's rules: `kind` matches `purpose`, `remote` is
/// false, and `exp` has not passed at `now`.
pub fn open(k_w: &[u8; KEY_SIZE], purpose: Purpose, r: &str, claim_id: &str, s_c: &[u8], blob: &[u8], now: DateTime<Utc>) -> Result<Bundle, OpenError> {
    let p = purpose_letter(purpose).ok_or(OpenError::Open)?;
    if canonical_relay(r).as_deref() != Ok(r) || !valid_claim_id(claim_id) || s_c.len() != SALT_SIZE || blob.len() < XNONCE_SIZE + TAG_SIZE {
        return Err(OpenError::Open);
    }
    let nonce: &[u8; XNONCE_SIZE] = blob[..XNONCE_SIZE].try_into().expect("checked length");
    let json = open_x(k_w, nonce, &aad(p, r, claim_id, s_c), &blob[XNONCE_SIZE..]).map_err(|_| OpenError::Open)?;
    let b = Bundle::parse(&json).map_err(|_| OpenError::Bundle)?;
    if b.kind != purpose || b.remote {
        return Err(OpenError::Bundle);
    }
    if now >= b.exp {
        return Err(OpenError::Expired);
    }
    Ok(b)
}

#[cfg(test)]
mod tests;
