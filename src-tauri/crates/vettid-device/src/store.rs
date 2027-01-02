//! What a paired (or pairing) device keeps, and how it is stored.
//!
//! [`DeviceState`] holds the device's keys (as seeds), its vault's record
//! and token, and the session epoch. It is secret through and through:
//! its serialized form is too, and only a [`Persist`] implementation that
//! protects it may hold it. This crate has none for release builds: a
//! real key store (Windows DPAPI or Credential Manager, the platform
//! keyring) comes with the app's storage work; until then a release build
//! has nothing to persist with, and so can't pair. The plain-file store
//! (`dev_store`) is for development builds only.

use std::collections::BTreeMap;

use chrono::{DateTime, TimeDelta, Utc};
use ed25519_dalek::VerifyingKey;
use vettid_vms::envelope::{format_ts, parse_ts, Inner, Mode};
use vettid_vms::handshake::{EpochState, Policy, RelayAddr, ResponderState, Role, EPOCH_ID_SIZE};
use vettid_vms::strict_json::{self, Builder, Object};
use vettid_vms::suite::kem::PublicKey;
use vettid_vms::suite::kid::Kid;
use vettid_vms::relay_link::{RelayLink, MAX_RELAY_LINKS};
use vettid_vms::rotation::{Conflict, Rotation, VaultKeys, MAX_SEEN};
use vettid_vms::suite::EK_SIZE;
use zeroize::Zeroizing;

/// A stored direction: key, `recipient_kid`, `sender_kid`.
type Direction = (Zeroizing<[u8; 32]>, Kid, Kid);

/// The stored format's version. 2 adds the vault's identity links (§3.4):
/// a build that reads only 1 refuses it rather than drop them on its next
/// write. Version 1 reads as a store from before them. 3 adds activation on
/// confirmation (§6.3.1): the current epoch's confirmation, the confirmed
/// epoch, when `hs.confirm` was last queued, and each waiting rekey's base
/// epoch. Versions 1 and 2 read with the current epoch unconfirmed, no
/// confirmed epoch, no `hs.confirm` queued yet, and every waiting rekey
/// based on the current epoch (the only one a rekey was answered from).
/// 4 adds the vault's relay links (§3.4.1 rule U): the earlier relay keys
/// with their followed links and cut-offs, the relay links kept as seen,
/// and a relay conflict. Versions 1 to 3 read with none of them.
pub const STATE_VERSION: u64 = 4;

/// A store's failure. Carries no stored content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// Reading or writing failed.
    Io,
    /// What was read isn't a device state this build understands.
    Corrupt,
    /// The vault's keys as stored don't check (`VaultKeys::load`): the
    /// chain doesn't start at the key paired with, or doesn't verify, join
    /// or end at the vault's key. Never read as freshly paired: the device
    /// stops, and is paired again.
    VaultKeys,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Io => "device store: read or write failed",
            Self::Corrupt => "device store: unreadable state",
            Self::VaultKeys => "device store: the vault's keys don't check",
        })
    }
}

impl std::error::Error for StoreError {}

/// Where the serialized [`DeviceState`] lives. The bytes are secret: an
/// implementation must protect them at rest (encrypt them, or keep them
/// in the platform's key store) and must make `save` atomic.
pub trait Persist {
    /// Replace the stored state with `data`, durably, before returning.
    fn save(&mut self, data: &[u8]) -> Result<(), StoreError>;
    /// The stored state, if any.
    fn load(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError>;
    /// Remove the stored state.
    fn clear(&mut self) -> Result<(), StoreError>;
}

/// Where the pairing stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// The handshake is done; the owner hasn't approved yet.
    Pending,
    /// `device.paired` arrived and checked out.
    Paired,
}

/// One deposit to the vault waiting in the outbox: an envelope already
/// sealed, deposited on the vault token held when it is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxEntry {
    /// What it is (the inner `type`), for diagnosis and replacement.
    pub kind: String,
    /// The sealed envelope (ciphertext).
    pub payload: Vec<u8>,
    pub created: DateTime<Utc>,
    /// Its inner `exp`, if any: after it, it is dropped unsent.
    pub exp: Option<DateTime<Utc>>,
    /// For an `hs.resp`: the inner id of the `hs.init` it answers, recorded
    /// as handled only once the relay has taken it.
    pub re: Option<String>,
    /// A deposit of it failed in a way after which it may have been
    /// stored (`possibly_delivered`): from then on, if it leaves unsent
    /// it is "may have been sent", never "not sent". Stored with it,
    /// always; an entry stored without it (by an earlier build) reads as
    /// `true`, since nothing says it wasn't.
    pub maybe_stored: bool,
}

/// A relay key of the vault's that this device followed it away from
/// (§3.4.1 rule U): the key is the link's `old`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlierRelay {
    /// The followed link from this key to the next one.
    pub link: RelayLink,
    /// The relay `msg_id` of the update that followed it: a message
    /// deposited with this key is before the cut-off when its `msg_id` is
    /// smaller (one mailbox; ids are ULIDs, so they compare as strings).
    pub cut_off: String,
}

/// A second successor of one of the vault's relay keys (§3.4.1 rule C).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayConflict {
    /// The key with two successors.
    pub old: [u8; 32],
    /// The successor recorded first, followed or seen: it stays.
    pub first: [u8; 32],
    /// The other successor: refused.
    pub second: [u8; 32],
}

/// What this device knows of its vault.
#[derive(Debug, Clone)]
pub struct VaultRecord {
    /// The vault's identity key now: the one paired with, or the last one
    /// followed (§3.4).
    pub ik: VerifyingKey,
    pub kem: PublicKey,
    pub relay: RelayAddr,
    /// The vault's identity key at pairing; `chain` starts there.
    pub paired_ik: [u8; 32],
    /// The identity links followed since pairing, in order, ending at `ik`
    /// and `kem`.
    pub chain: Vec<Rotation>,
    /// The links kept as seen (§3.4.1 rule C), as [`VaultKeys::follow`]
    /// gave them last.
    pub seen_links: Vec<Rotation>,
    /// A second successor of one of the vault's keys (§3.4.1 rule C): kept
    /// until the member acts (it never clears by itself); the first
    /// successor stays.
    pub conflict: Option<Conflict>,
    /// When a rekey was first refused for its identity or its links since
    /// the last one established (§6.5): 24 hours on, the vault's keys are
    /// stale ([`crate::session::Session::vault_keys_stale`]).
    pub rekey_refused_since: Option<DateTime<Utc>>,
    /// The `ts` of the message that last moved the vault's keys (a notice
    /// or a rekey's `hs.init`): an `hs.init` under a former key with an
    /// earlier `ts` is late. `None` in a store from before it: every one
    /// counts as newer.
    pub keys_moved_ts: Option<DateTime<Utc>>,
    /// The relay keys followed away from, oldest first, at most
    /// [`MAX_RELAY_LINKS`]: their links join and end at `relay.pk`.
    pub relay_earlier: Vec<EarlierRelay>,
    /// The valid relay links kept as seen (§3.4.1 rule C), at most
    /// [`MAX_RELAY_LINKS`].
    pub relay_seen: Vec<RelayLink>,
    /// A second successor of one of the vault's relay keys: kept until the
    /// member acts; the first successor stays.
    pub relay_conflict: Option<RelayConflict>,
}

impl VaultRecord {
    /// The record a pairing makes: no links yet.
    pub fn paired(ik: VerifyingKey, kem: PublicKey, relay: RelayAddr) -> Self {
        Self {
            paired_ik: ik.to_bytes(),
            ik,
            kem,
            relay,
            chain: Vec::new(),
            seen_links: Vec::new(),
            conflict: None,
            rekey_refused_since: None,
            keys_moved_ts: None,
            relay_earlier: Vec::new(),
            relay_seen: Vec::new(),
            relay_conflict: None,
        }
    }

    /// The earlier relay keys check: at most [`MAX_RELAY_LINKS`], each
    /// link verifies, each starts where the one before ended, the last
    /// ends at `relay.pk`, no key twice, and each cut-off is a relay
    /// `msg_id`, in order; at most [`MAX_RELAY_LINKS`] seen links, each
    /// valid.
    pub fn check_relay(&self) -> Result<(), StoreError> {
        let bad = Err(StoreError::Corrupt);
        if self.relay_earlier.len() > MAX_RELAY_LINKS || self.relay_seen.len() > MAX_RELAY_LINKS {
            return bad;
        }
        let pk = self.relay.pk.to_bytes();
        if let Some(first) = self.relay_earlier.first() {
            let links: Vec<RelayLink> = self.relay_earlier.iter().map(|e| e.link.clone()).collect();
            if vettid_vms::relay_link::verify_chain(first.link.old_key(), &pk, &links).is_err() {
                return bad;
            }
        }
        let mut last: Option<&str> = None;
        for e in &self.relay_earlier {
            if !vettid_relay::client::valid_msg_id(&e.cut_off) || last.is_some_and(|l| l > e.cut_off.as_str()) {
                return bad;
            }
            last = Some(&e.cut_off);
        }
        if self.relay_seen.iter().any(|l| l.verify().is_err()) {
            return bad;
        }
        Ok(())
    }


    /// The vault's keys, checked ([`VaultKeys::load`]).
    pub fn keys(&self) -> Result<VaultKeys, StoreError> {
        VaultKeys::load(self.paired_ik, self.ik.to_bytes(), self.kem.clone(), self.chain.clone()).map_err(|_| StoreError::VaultKeys)
    }
}

/// Everything the device keeps. Secret; `Debug` prints the phase only. A
/// clone is as secret (its keys wipe themselves too).
#[derive(Clone)]
pub struct DeviceState {
    pub ik_seed: Zeroizing<[u8; 32]>,
    pub kem_seed: Zeroizing<[u8; 32]>,
    pub relay_seed: Zeroizing<[u8; 32]>,
    /// This device's relay base URL (its mailbox is there).
    pub relay_url: String,
    pub vault: VaultRecord,
    /// The token this device deposits to its vault with: the request
    /// token of `hs.resp` while pending, then the standing token of
    /// `device.paired`.
    pub vault_token: Zeroizing<String>,
    pub vault_token_exp: DateTime<Utc>,
    /// When the standing token this device minted for the vault expires.
    pub issued_exp: DateTime<Utc>,
    pub phase: Phase,
    /// The end of the pairing window (10 minutes after `hs.init`, §6.7).
    pub pairing_deadline: DateTime<Utc>,
    pub device_id: Option<String>,
    pub vault_id: Option<String>,
    pub epoch: EpochState,
    /// (§6.3.1) A message other than `hs.fin` came under `epoch`, or it is
    /// a pairing's first epoch.
    pub epoch_confirmed: bool,
    /// (§6.3.1) The confirmed epoch while `epoch` is not (receive key and
    /// `rk`), and when it was first superseded.
    pub confirmed: Option<(EpochState, DateTime<Utc>)>,
    /// (§6.3.1) The confirmed epoch's id once its keys are deleted (48
    /// days); never beside `confirmed`.
    pub confirmed_gone: Option<[u8; EPOCH_ID_SIZE]>,
    /// (§6.3.1) When `hs.confirm` was last queued, for "`hs.confirm`
    /// again" 12 days later.
    pub confirm_queued_at: Option<DateTime<Utc>>,
    /// Previous epochs (receive key only) and when each is deleted (§6.5:
    /// 16 days).
    pub retired: Vec<(EpochState, DateTime<Utc>)>,
    /// Rekeys answered and waiting for `hs.fin` (§6.5), each with the inner
    /// id of the `hs.init` it answers and the id of the epoch it was
    /// answered from.
    pub awaiting: Vec<(ResponderState, String, [u8; EPOCH_ID_SIZE])>,
    /// Relay `msg_id`s handled, and when (§8.2, kept 16 days).
    pub seen: BTreeMap<String, DateTime<Utc>>,
    /// Inner `id`s handled from the vault, and until when they are kept
    /// (§8.2).
    pub seen_inner: BTreeMap<String, DateTime<Utc>>,
    /// Deposits to the vault not yet accepted by the relay, in order.
    pub outbox: Vec<OutboxEntry>,
    /// Requests sent and waiting for their response, and until when
    /// (stored, so a restart doesn't drop the answers).
    pub asked: BTreeMap<String, DateTime<Utc>>,
    /// The `type` of each waiting request (its response must have it).
    pub asked_kinds: BTreeMap<String, String>,
    /// The vault's mailbox refused this device (`token_revoked`, and no
    /// other token to send under, §8.6), or the vault said it was
    /// unlinked: nothing more is sent.
    pub refused: bool,
    /// (§8.6) The tokens the relay refused (`token_revoked`), by `jti`,
    /// each kept until its `exp`: none is deposited under again, or taken
    /// again from the vault. A held token found here is a refusal not yet
    /// settled (a restart or a failed collect came between): it is settled
    /// before the next deposit.
    pub refused_tokens: BTreeMap<String, DateTime<Utc>>,
    /// The vault's `device.unlinked` arrived, with its `reason` (empty if
    /// none): the device was removed, and the app erases its state.
    pub unlinked: Option<String>,
    /// Events that change this device's state (`device.unlinked`), stored
    /// before their ack and kept until the app has handled them, in order.
    /// An `identity.rotate` an earlier build kept here is followed and
    /// taken out at open.
    pub inbox: Vec<Inner>,
    /// This device's last `device.session.end` while it waits for its
    /// answer (§6.8 "Ending"): no `device.session.request` goes out until
    /// it is settled, also after a restart (see `access`).
    pub access_end: Option<PendingEnd>,
    /// Not stored: the stored `access_end` didn't read, and was taken as an
    /// end that names no session with its attempts spent (it still holds
    /// requests back, and settles through `vault.status`). The app may log
    /// that this happened; nothing here logs.
    pub access_end_unreadable: bool,
}

/// A `device.session.end` sent and not yet answered (§6.8). `Debug` shows
/// only the start of its ids.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingEnd {
    /// Its inner `id` (a retry reuses it, §8.6).
    pub id: String,
    /// The session it names, if any.
    pub session_id: Option<String>,
    /// How many times it was sent under this `id`.
    pub attempts: u32,
}

impl std::fmt::Debug for PendingEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingEnd")
            .field("id", &short_id(&self.id))
            .field("session_id", &self.session_id.as_deref().map(short_id))
            .field("attempts", &self.attempts)
            .finish()
    }
}

/// The start of an id, for `Debug`: at most 6 printable ASCII characters,
/// and `..` when there was more.
pub(crate) fn short_id(id: &str) -> String {
    let mut out: String = id.chars().filter(|c| c.is_ascii_graphic()).take(6).collect();
    if id.len() > out.len() {
        out.push_str("..");
    }
    out
}

/// The most attempts a stored [`PendingEnd`] may record.
const MAX_STORED_ATTEMPTS: u64 = 255;

/// The stored `access_end`, if present: `Err` if it doesn't read.
fn parse_access_end(raw: &str) -> Result<PendingEnd, StoreError> {
    let c = corrupt;
    let e = strict_json::parse_object(raw.as_bytes()).map_err(c)?;
    if e.names().any(|n| !["id", "session_id", "attempts"].contains(&n)) {
        return Err(StoreError::Corrupt);
    }
    let id = e.string("id").map_err(c)?;
    let session_id = e.opt_string("session_id").map_err(c)?;
    if id.is_empty() || session_id.as_ref().is_some_and(String::is_empty) {
        return Err(StoreError::Corrupt);
    }
    Ok(PendingEnd { id, session_id, attempts: e.uint("attempts", 0, MAX_STORED_ATTEMPTS).map_err(c)? as u32 })
}

/// What an unreadable stored `access_end` is taken as: an end that names
/// no session, its attempts spent. It still holds requests back, and
/// settles through `vault.status` (its id is never sent: past its
/// attempts, a new end gets a new id).
fn unreadable_end() -> PendingEnd {
    let id = vettid_vms::envelope::new_ulid(chrono::Utc::now()).unwrap_or_else(|_| "unreadable".into());
    PendingEnd { id, session_id: None, attempts: crate::access::END_ATTEMPTS }
}

impl std::fmt::Debug for DeviceState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceState").field("phase", &self.phase).finish_non_exhaustive()
    }
}

fn role_name(r: Role) -> &'static str {
    match r {
        Role::Initiator => "initiator",
        Role::Responder => "responder",
    }
}

fn direction(key: &[u8; 32], recipient: Kid, sender: Kid) -> Zeroizing<String> {
    Zeroizing::new(
        Builder::with_capacity(160)
            .base64("key", key)
            .string("recipient_kid", &hex::encode(recipient.0))
            .string("sender_kid", &hex::encode(sender.0))
            .finish(),
    )
}

/// The room one stored epoch takes, at most.
const EPOCH_JSON: usize = 1024;

/// An epoch's stored form (secret).
fn epoch_json(e: &EpochState) -> Zeroizing<String> {
    let mut eb = Builder::with_capacity(EPOCH_JSON)
        .base64("id", &e.id)
        .string("role", role_name(e.role))
        .uint("suite", u64::from(e.suite))
        .uint("max_age_secs", e.policy.max_age.num_seconds().max(0) as u64)
        .uint("max_messages", e.policy.max_messages)
        .string("created", &format_ts(e.created))
        .bool("active", e.active);
    if let Some((k, r, s)) = &e.send {
        eb = eb.raw("send", &direction(k, *r, *s));
    }
    eb = eb.raw("recv", &direction(&e.recv.0, e.recv.1, e.recv.2));
    if let Some(rk) = &e.rk {
        eb = eb.base64("rk", &rk[..]);
    }
    Zeroizing::new(eb.uint("last_seq", e.last_seq).uint("sent", e.sent).uint("received", e.received).finish())
}

fn corrupt<E>(_: E) -> StoreError {
    StoreError::Corrupt
}

fn key32(o: &Object<'_>, n: &str) -> Result<Zeroizing<[u8; 32]>, StoreError> {
    let b = Zeroizing::new(o.base64(n, Some(32)).map_err(corrupt)?);
    Ok(Zeroizing::new(b[..].try_into().expect("checked length")))
}

fn time(o: &Object<'_>, n: &str) -> Result<DateTime<Utc>, StoreError> {
    parse_ts(&o.string(n).map_err(corrupt)?).ok_or(StoreError::Corrupt)
}

fn verifying(o: &Object<'_>, n: &str) -> Result<VerifyingKey, StoreError> {
    let b: [u8; 32] = o.base64(n, Some(32)).map_err(corrupt)?.try_into().map_err(corrupt)?;
    VerifyingKey::from_bytes(&b).map_err(corrupt)
}

/// An epoch from its stored form, at nesting `level`.
fn parse_epoch(e: &Object<'_>, level: usize) -> Result<EpochState, StoreError> {
    let c = corrupt;
    let dir = |name: &str| -> Result<Option<Direction>, StoreError> {
        if !e.has(name) {
            return Ok(None);
        }
        let d = e.object(name, level + 1).map_err(c)?;
        let kid = |n: &str| Kid::parse_hex(&d.string(n).map_err(c)?).ok_or(StoreError::Corrupt);
        Ok(Some((key32(&d, "key")?, kid("recipient_kid")?, kid("sender_kid")?)))
    };
    Ok(EpochState {
        id: e.base64("id", Some(16)).map_err(c)?.try_into().map_err(|_| StoreError::Corrupt)?,
        role: match e.string("role").map_err(c)?.as_str() {
            "initiator" => Role::Initiator,
            "responder" => Role::Responder,
            _ => return Err(StoreError::Corrupt),
        },
        suite: e.uint("suite", 2, 255).map_err(c)? as u8,
        policy: Policy {
            max_age: TimeDelta::seconds(e.uint("max_age_secs", 0, i64::MAX as u64).map_err(c)? as i64),
            max_messages: e.uint("max_messages", 0, strict_json::MAX_SAFE_INTEGER).map_err(c)?,
        },
        created: time(e, "created")?,
        active: e.bool("active").map_err(c)?,
        send: dir("send")?,
        recv: dir("recv")?.ok_or(StoreError::Corrupt)?,
        rk: if e.has("rk") { Some(key32(e, "rk")?) } else { None },
        last_seq: e.uint("last_seq", 0, strict_json::MAX_SAFE_INTEGER).map_err(c)?,
        sent: e.uint("sent", 0, strict_json::MAX_SAFE_INTEGER).map_err(c)?,
        received: e.uint("received", 0, strict_json::MAX_SAFE_INTEGER).map_err(c)?,
    })
}

/// The elements of the array `n` (absent: none), each parsed by `f`.
fn list<T>(o: &Object<'_>, n: &str, f: impl Fn(&Object<'_>) -> Result<T, StoreError>) -> Result<Vec<T>, StoreError> {
    if o.get(n).is_none() {
        return Ok(Vec::new());
    }
    o.array(n)
        .map_err(corrupt)?
        .into_iter()
        .map(|raw| {
            let e = strict_json::parse_object(raw.as_bytes()).map_err(corrupt)?;
            f(&e)
        })
        .collect()
}

impl DeviceState {
    /// Room enough for the stored form, so its builders never move their
    /// buffer (#100: a move is wiped, but costs a copy and a wipe).
    fn capacity(&self) -> usize {
        let outbox: usize = self.outbox.iter().map(|o| o.payload.len() * 4 / 3 + o.kind.len() + 96).sum();
        let kinds: usize = self.asked_kinds.iter().map(|(k, v)| k.len() + v.len() + 8).sum();
        let epochs = (2 + self.retired.len() + self.awaiting.len()) * (EPOCH_JSON + 256);
        // Stored as a JSON string: escaping at most doubles compact JSON
        // (it holds no raw control characters; U+2028 is 3 bytes, 6 escaped).
        let inbox: usize = self.inbox.iter().map(|i| (i.body.len() + i.id.len() + i.kind.len() + 512) * 2 + 32).sum();
        let unlinked = self.unlinked.as_ref().map_or(0, |r| r.len() * 6 + 32);
        let links = (self.vault.chain.len() + self.vault.seen_links.len()) * 2560 + (self.vault.relay_earlier.len() + self.vault.relay_seen.len()) * 512 + 256;
        let end = self.access_end.as_ref().map_or(0, |p| (p.id.len() + p.session_id.as_ref().map_or(0, String::len)) * 6 + 96);
        16 * 1024
            + self.vault_token.len()
            + outbox
            + kinds
            + epochs
            + inbox
            + unlinked
            + links
            + end
            + (self.seen.len() + self.seen_inner.len() + self.asked.len()) * 64
            + self.refused_tokens.keys().map(|k| k.len() * 6 + 48).sum::<usize>()
    }

    /// The stored form: strict JSON, secret (wiped when dropped).
    pub fn to_json(&self) -> Zeroizing<String> {
        let epoch = epoch_json(&self.epoch);
        // Each list's parts, kept (and wiped) until the list is built.
        let retired_parts: Vec<Zeroizing<String>> = self
            .retired
            .iter()
            .map(|(e, until)| Zeroizing::new(Builder::with_capacity(EPOCH_JSON + 96).raw("epoch", &epoch_json(e)).string("until", &format_ts(*until)).finish()))
            .collect();
        let awaiting_parts: Vec<Zeroizing<String>> = self
            .awaiting
            .iter()
            .map(|(r, init, base)| {
                Zeroizing::new(
                    Builder::with_capacity(EPOCH_JSON + 256 + init.len())
                        .raw("pending", &epoch_json(&r.pending))
                        .base64("th", &r.th[..])
                        .base64("verify_ik", r.verify_ik.as_bytes())
                        .base64("sender", r.sender.as_bytes())
                        .string("since", &format_ts(r.since))
                        .string("init", init)
                        .base64("base", base)
                        .finish(),
                )
            })
            .collect();
        let join = |parts: &[Zeroizing<String>]| {
            let mut out = Zeroizing::new(String::with_capacity(parts.iter().map(|p| p.len() + 1).sum::<usize>() + 2));
            out.push('[');
            for (i, p) in parts.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(p);
            }
            out.push(']');
            out
        };
        // Each inbox event as a JSON string, so its body's nesting doesn't
        // add to the state's (the parser's depth limit would refuse it).
        let inbox_parts: Vec<Zeroizing<String>> = self
            .inbox
            .iter()
            .filter_map(|i| {
                // The session inboxes only events that marshal.
                let m = i.marshal(Mode::Session);
                debug_assert!(m.is_ok(), "an inbox event marshals");
                let m = Zeroizing::new(m.ok()?);
                Some(Zeroizing::new(Builder::with_capacity(m.len() * 2 + 16).string("inner", &m).finish()))
            })
            .collect();
        let (retired, awaiting, inbox) = (join(&retired_parts), join(&awaiting_parts), join(&inbox_parts));
        let relay = Builder::new()
            .string("url", &self.vault.relay.url)
            .string("mailbox", &self.vault.relay.mailbox)
            .base64("pk", self.vault.relay.pk.as_bytes())
            .finish();
        let statements = |l: &[Rotation]| format!("[{}]", l.iter().map(Rotation::marshal).collect::<Vec<_>>().join(","));
        let mut vault = Builder::new()
            .base64("ik", self.vault.ik.as_bytes())
            .base64("kem", self.vault.kem.as_bytes())
            .raw("relay", &relay)
            .base64("paired_ik", &self.vault.paired_ik)
            .raw("chain", &statements(&self.vault.chain))
            .raw("seen_links", &statements(&self.vault.seen_links));
        if let Some(c) = &self.vault.conflict {
            let c = Builder::new().base64("old_ik", &c.old_ik).base64("first", &c.first).base64("second", &c.second).finish();
            vault = vault.raw("conflict", &c);
        }
        if let Some(t) = self.vault.keys_moved_ts {
            vault = vault.string("keys_moved_ts", &format_ts(t));
        }
        if let Some(t) = self.vault.rekey_refused_since {
            vault = vault.string("rekey_refused_since", &format_ts(t));
        }
        let earlier: Vec<String> = self.vault.relay_earlier.iter().map(|e| Builder::new().raw("link", &e.link.marshal()).string("cut_off", &e.cut_off).finish()).collect();
        let relay_links = |l: &[RelayLink]| format!("[{}]", l.iter().map(RelayLink::marshal).collect::<Vec<_>>().join(","));
        vault = vault.raw("relay_earlier", &format!("[{}]", earlier.join(","))).raw("relay_seen", &relay_links(&self.vault.relay_seen));
        if let Some(c) = &self.vault.relay_conflict {
            let c = Builder::new().base64("old", &c.old).base64("first", &c.first).base64("second", &c.second).finish();
            vault = vault.raw("relay_conflict", &c);
        }
        let vault = vault.finish();
        let times = |m: &BTreeMap<String, DateTime<Utc>>| {
            m.iter().fold(Builder::with_capacity(m.len() * 64 + 16), |b, (k, t)| b.string(k, &format_ts(*t))).finish()
        };
        let outbox: Vec<String> = self
            .outbox
            .iter()
            .map(|o| {
                let mut b = Builder::new().string("kind", &o.kind).base64("payload", &o.payload).string("created", &format_ts(o.created));
                if let Some(e) = o.exp {
                    b = b.string("exp", &format_ts(e));
                }
                if let Some(re) = &o.re {
                    b = b.string("re", re);
                }
                b.bool("maybe_stored", o.maybe_stored).finish()
            })
            .collect();
        let mut b = Builder::with_capacity(self.capacity())
            .uint("v", STATE_VERSION)
            .base64("ik_seed", &self.ik_seed[..])
            .base64("kem_seed", &self.kem_seed[..])
            .base64("relay_seed", &self.relay_seed[..])
            .string("relay_url", &self.relay_url)
            .raw("vault", &vault)
            .string("vault_token", &self.vault_token)
            .string("vault_token_exp", &format_ts(self.vault_token_exp))
            .string("issued_exp", &format_ts(self.issued_exp))
            .string("phase", match self.phase {
                Phase::Pending => "pending",
                Phase::Paired => "paired",
            })
            .string("pairing_deadline", &format_ts(self.pairing_deadline));
        if let Some(d) = &self.device_id {
            b = b.string("device_id", d);
        }
        if let Some(v) = &self.vault_id {
            b = b.string("vault_id", v);
        }
        if let Some(r) = &self.unlinked {
            b = b.string("unlinked", r);
        }
        if let Some(p) = &self.access_end {
            let mut e = Builder::new().string("id", &p.id);
            if let Some(s) = &p.session_id {
                e = e.string("session_id", s);
            }
            b = b.raw("access_end", &e.uint("attempts", u64::from(p.attempts)).finish());
        }
        b = b.raw("epoch", &epoch).bool("epoch_confirmed", self.epoch_confirmed);
        if let Some((e, since)) = &self.confirmed {
            let c = Zeroizing::new(Builder::with_capacity(EPOCH_JSON + 96).raw("epoch", &epoch_json(e)).string("since", &format_ts(*since)).finish());
            b = b.raw("confirmed", &c);
        }
        if let Some(id) = &self.confirmed_gone {
            b = b.base64("confirmed_gone", id);
        }
        if let Some(t) = self.confirm_queued_at {
            b = b.string("confirm_queued_at", &format_ts(t));
        }
        let capacity = self.capacity();
        let out = Zeroizing::new(
            b.raw("retired", &retired)
                .raw("awaiting", &awaiting)
                .raw("seen", &times(&self.seen))
                .raw("seen_inner", &times(&self.seen_inner))
                .raw("outbox", &format!("[{}]", outbox.join(",")))
                .raw("asked", &times(&self.asked))
                .raw(
                    "asked_kinds",
                    &self.asked_kinds.iter().fold(Builder::with_capacity(self.asked_kinds.len() * 64 + 16), |b, (k, v)| b.string(k, v)).finish(),
                )
                .bool("refused", self.refused)
                .raw("refused_tokens", &times(&self.refused_tokens))
                .raw("inbox", &inbox)
                .finish(),
        );
        // The estimate held, so the builder never moved its buffer (a move
        // would be wiped; this checks the estimate, not safety).
        debug_assert!(out.len() <= capacity, "state of {} bytes, capacity {capacity}", out.len());
        out
    }

    /// Read the stored form back.
    pub fn from_json(data: &[u8]) -> Result<Self, StoreError> {
        let c = |_| StoreError::Corrupt;
        let o = strict_json::parse_object(data).map_err(c)?;
        let version = o.uint("v", 1, STATE_VERSION).map_err(c)?;
        let seed = |o: &Object<'_>, n: &str| -> Result<Zeroizing<[u8; 32]>, StoreError> {
            let b = Zeroizing::new(o.base64(n, Some(32)).map_err(c)?);
            Ok(Zeroizing::new(b[..].try_into().expect("checked length")))
        };
        let ts = |o: &Object<'_>, n: &str| parse_ts(&o.string(n).map_err(c)?).ok_or(StoreError::Corrupt);
        // A map of id to time; absent (a state stored before F2) is empty.
        let times = |o: &Object<'_>, n: &str| -> Result<BTreeMap<String, DateTime<Utc>>, StoreError> {
            if !o.has(n) {
                return Ok(BTreeMap::new());
            }
            let m = o.object(n, 1).map_err(c)?;
            m.names()
                .map(|k| {
                    let t = strict_json::as_string(m.get(k).expect("a name of m")).map_err(c)?;
                    Ok((k.to_string(), parse_ts(&t).ok_or(StoreError::Corrupt)?))
                })
                .collect()
        };
        let vk = |o: &Object<'_>, n: &str| -> Result<VerifyingKey, StoreError> {
            let b: [u8; 32] = o.base64(n, Some(32)).map_err(c)?.try_into().map_err(|_| StoreError::Corrupt)?;
            VerifyingKey::from_bytes(&b).map_err(|_| StoreError::Corrupt)
        };
        let v = o.object("vault", 1).map_err(c)?;
        let r = v.object("relay", 2).map_err(c)?;
        let relay = RelayAddr { url: r.string("url").map_err(c)?, mailbox: r.string("mailbox").map_err(c)?, pk: vk(&r, "pk")? };
        relay.validate().map_err(|_| StoreError::Corrupt)?;
        let ik = vk(&v, "ik")?;
        let kem = PublicKey::parse(&v.base64("kem", Some(EK_SIZE)).map_err(c)?).map_err(|_| StoreError::Corrupt)?;
        const LINK_FIELDS: [&str; 6] = ["paired_ik", "chain", "seen_links", "conflict", "rekey_refused_since", "keys_moved_ts"];
        let vault = if version == 1 {
            // From before the links: none of their fields, and the key now
            // is the one paired with.
            if LINK_FIELDS.iter().any(|n| v.has(n)) {
                return Err(StoreError::Corrupt);
            }
            VaultRecord::paired(ik, kem, relay)
        } else {
            // The key paired with is never made up: without it, the links
            // can't be checked.
            if !v.has("paired_ik") {
                return Err(StoreError::VaultKeys);
            }
            let k32 = |o: &Object<'_>, n: &str| -> Result<[u8; 32], StoreError> { o.base64(n, Some(32)).map_err(c)?.try_into().map_err(|_| StoreError::Corrupt) };
            let links = |n: &str| -> Result<Vec<Rotation>, StoreError> {
                let raw = v.array(n).map_err(c)?;
                raw.iter().map(|r| Rotation::parse(r).map_err(|_| StoreError::Corrupt)).collect()
            };
            let conflict = match v.get("conflict") {
                None => None,
                Some(_) => {
                    let x = v.object("conflict", 2).map_err(c)?;
                    Some(Conflict { old_ik: k32(&x, "old_ik")?, first: k32(&x, "first")?, second: k32(&x, "second")? })
                }
            };
            let ts = |n: &str| -> Result<Option<DateTime<Utc>>, StoreError> {
                match v.opt_string(n).map_err(c)? {
                    None => Ok(None),
                    Some(t) => Ok(Some(parse_ts(&t).ok_or(StoreError::Corrupt)?)),
                }
            };
            let rekey_refused_since = ts("rekey_refused_since")?;
            let keys_moved_ts = ts("keys_moved_ts")?;
            let seen_links = links("seen_links")?;
            if seen_links.len() > MAX_SEEN {
                return Err(StoreError::Corrupt);
            }
            VaultRecord {
                ik,
                kem,
                relay,
                paired_ik: k32(&v, "paired_ik")?,
                chain: links("chain")?,
                seen_links,
                conflict,
                rekey_refused_since,
                keys_moved_ts,
                relay_earlier: Vec::new(),
                relay_seen: Vec::new(),
                relay_conflict: None,
            }
        };
        let mut vault = vault;
        const RELAY_FIELDS: [&str; 3] = ["relay_earlier", "relay_seen", "relay_conflict"];
        if version < 4 {
            // From before the relay links: none of their fields.
            if RELAY_FIELDS.iter().any(|n| v.has(n)) {
                return Err(StoreError::Corrupt);
            }
        } else {
            // v is at level 2: its arrays' elements at 3, a link in one at 4.
            let link = |raw: &str, level: usize| RelayLink::parse(raw, level).map_err(|_| StoreError::Corrupt);
            vault.relay_earlier = v
                .array("relay_earlier")
                .map_err(c)?
                .iter()
                .map(|raw| {
                    let e = strict_json::as_object(raw, 3).map_err(c)?;
                    Ok(EarlierRelay { link: link(e.get("link").ok_or(StoreError::Corrupt)?, 4)?, cut_off: e.string("cut_off").map_err(c)? })
                })
                .collect::<Result<_, StoreError>>()?;
            vault.relay_seen = v.array("relay_seen").map_err(c)?.iter().map(|raw| link(raw, 3)).collect::<Result<_, _>>()?;
            if v.has("relay_conflict") {
                let x = v.object("relay_conflict", 2).map_err(c)?;
                let k = |n: &str| -> Result<[u8; 32], StoreError> { x.base64(n, Some(32)).map_err(c)?.try_into().map_err(|_| StoreError::Corrupt) };
                vault.relay_conflict = Some(RelayConflict { old: k("old")?, first: k("first")?, second: k("second")? });
            }
        }
        // Checked as it is read, as the identity links are.
        vault.check_relay()?;
        // Checked as it is read: a chain that doesn't check is never used.
        vault.keys()?;
        let epoch = parse_epoch(&o.object("epoch", 1).map_err(c)?, 1)?;
        // §6.3.1's fields: none before version 3, and its confirmation
        // always from 3 on.
        const CONFIRM_FIELDS: [&str; 4] = ["epoch_confirmed", "confirmed", "confirmed_gone", "confirm_queued_at"];
        let (epoch_confirmed, confirmed, confirmed_gone, confirm_queued_at) = if version < 3 {
            if CONFIRM_FIELDS.iter().any(|n| o.has(n)) {
                return Err(StoreError::Corrupt);
            }
            (false, None, None, None)
        } else {
            let confirmed = match o.get("confirmed") {
                None => None,
                Some(_) => {
                    let x = o.object("confirmed", 1).map_err(c)?;
                    Some((parse_epoch(&x.object("epoch", 2).map_err(c)?, 2)?, time(&x, "since")?))
                }
            };
            let queued = match o.opt_string("confirm_queued_at").map_err(c)? {
                None => None,
                Some(t) => Some(parse_ts(&t).ok_or(StoreError::Corrupt)?),
            };
            let gone = if o.has("confirmed_gone") {
                Some(o.base64("confirmed_gone", Some(EPOCH_ID_SIZE)).map_err(c)?.try_into().map_err(|_| StoreError::Corrupt)?)
            } else {
                None
            };
            (o.bool("epoch_confirmed").map_err(c)?, confirmed, gone, queued)
        };
        // Absent (a state stored before F3) is none.
        let retired = list(&o, "retired", |r| Ok((parse_epoch(&r.object("epoch", 1).map_err(c)?, 1)?, time(r, "until")?)))?;
        let awaiting = list(&o, "awaiting", |r| {
            let state = ResponderState {
                pending: parse_epoch(&r.object("pending", 1).map_err(c)?, 1)?,
                th: key32(r, "th")?,
                verify_ik: verifying(r, "verify_ik")?,
                sender: verifying(r, "sender")?,
                since: time(r, "since")?,
            };
            // Before version 3, a rekey was answered only from the current
            // epoch.
            let base = if version < 3 {
                if r.has("base") {
                    return Err(StoreError::Corrupt);
                }
                epoch.id
            } else {
                r.base64("base", Some(EPOCH_ID_SIZE)).map_err(c)?.try_into().map_err(|_| StoreError::Corrupt)?
            };
            Ok((state, r.string("init").map_err(c)?, base))
        })?;
        // Before version 3, a waiting answer means an hs.init came under the
        // current epoch, which §6.3.1 counts as confirming it (as this
        // version does, before it answers): read as confirmed, so at its
        // hs.fin the current epoch is kept as the confirmed one. With none
        // waiting nothing shows it: unconfirmed, until the vault's next
        // message under it.
        let epoch_confirmed = epoch_confirmed || (version < 3 && !awaiting.is_empty());
        // Absent (a state stored before access sessions) is none. One that
        // doesn't read is not dropped (that would lift the ordering rule it
        // enforces), nor does it make the whole state corrupt.
        let (access_end, access_end_unreadable) = match o.get("access_end") {
            None => (None, false),
            Some(raw) => match parse_access_end(raw) {
                Ok(p) => (Some(p), false),
                Err(_) => (Some(unreadable_end()), true),
            },
        };
        Ok(DeviceState {
            ik_seed: seed(&o, "ik_seed")?,
            kem_seed: seed(&o, "kem_seed")?,
            relay_seed: seed(&o, "relay_seed")?,
            relay_url: o.string("relay_url").map_err(c)?,
            vault,
            vault_token: Zeroizing::new(o.string("vault_token").map_err(c)?),
            vault_token_exp: ts(&o, "vault_token_exp")?,
            issued_exp: ts(&o, "issued_exp")?,
            phase: match o.string("phase").map_err(c)?.as_str() {
                "pending" => Phase::Pending,
                "paired" => Phase::Paired,
                _ => return Err(StoreError::Corrupt),
            },
            pairing_deadline: ts(&o, "pairing_deadline")?,
            device_id: o.opt_string("device_id").map_err(c)?,
            vault_id: o.opt_string("vault_id").map_err(c)?,
            epoch,
            epoch_confirmed,
            confirmed,
            confirmed_gone,
            confirm_queued_at,
            retired,
            awaiting,
            seen: times(&o, "seen")?,
            seen_inner: times(&o, "seen_inner")?,
            outbox: match o.get("outbox") {
                None => Vec::new(),
                Some(_) => o
                    .array("outbox")
                    .map_err(c)?
                    .into_iter()
                    .map(|raw| {
                        let e = strict_json::parse_object(raw.as_bytes()).map_err(c)?;
                        let exp = match e.opt_string("exp").map_err(c)? {
                            Some(x) => Some(parse_ts(&x).ok_or(StoreError::Corrupt)?),
                            None => None,
                        };
                        let re = e.opt_string("re").map_err(c)?;
                        let maybe_stored = if e.has("maybe_stored") { e.bool("maybe_stored").map_err(c)? } else { true };
                        Ok(OutboxEntry { kind: e.string("kind").map_err(c)?, payload: e.base64("payload", None).map_err(c)?, created: ts(&e, "created")?, exp, re, maybe_stored })
                    })
                    .collect::<Result<Vec<_>, StoreError>>()?,
            },
            asked: times(&o, "asked")?,
            asked_kinds: if o.has("asked_kinds") {
                let m = o.object("asked_kinds", 1).map_err(c)?;
                m.names()
                    .map(|k| Ok((k.to_string(), strict_json::as_string(m.get(k).expect("a name of m")).map_err(c)?)))
                    .collect::<Result<BTreeMap<_, _>, StoreError>>()?
            } else {
                BTreeMap::new()
            },
            // An unlinked device is refused, whatever was stored.
            refused: o.has("unlinked") || if o.has("refused") { o.bool("refused").map_err(c)? } else { false },
            unlinked: o.opt_string("unlinked").map_err(c)?,
            // Absent (a state stored before §8.6's round) is none; a refused
            // state then names its held token at open (see `Session::open`).
            refused_tokens: times(&o, "refused_tokens")?,
            // An inbox entry this build can't read is dropped, rather than
            // lose the keys with a state refused as corrupt.
            inbox: o
                .array("inbox")
                .unwrap_or_default()
                .into_iter()
                .filter_map(|raw| {
                    let e = strict_json::parse_object(raw.as_bytes()).ok()?;
                    let inner = Zeroizing::new(e.string("inner").ok()?);
                    Inner::parse(inner.as_bytes(), Mode::Session).ok()
                })
                .collect(),
            access_end,
            access_end_unreadable,
        })
    }

    /// Save to `store`.
    pub fn save(&self, store: &mut impl Persist) -> Result<(), StoreError> {
        store.save(self.to_json().as_bytes())
    }

    /// The paired device, if there is one. A stored state that is still
    /// pending (an app that stopped mid-pairing) is **not** a pairing: it
    /// is removed, keys included, and `None` returned. Use this, not
    /// [`DeviceState::load`], to decide whether the desktop is paired.
    pub fn load_paired(store: &mut impl Persist) -> Result<Option<Self>, StoreError> {
        match Self::load(store)? {
            Some(s) if s.phase == Phase::Paired => Ok(Some(s)),
            Some(_) => {
                store.clear()?;
                Ok(None)
            }
            None => Ok(None),
        }
    }

    /// Load from `store`, if anything is stored, **pending or paired**: see
    /// [`DeviceState::load_paired`].
    pub fn load(store: &mut impl Persist) -> Result<Option<Self>, StoreError> {
        match store.load()? {
            Some(data) => Ok(Some(Self::from_json(&data)?)),
            None => Ok(None),
        }
    }
}

/// An in-memory store, for tests.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct MemStore {
    pub data: Option<Zeroizing<Vec<u8>>>,
    pub saves: usize,
}

#[cfg(test)]
impl Persist for MemStore {
    fn save(&mut self, data: &[u8]) -> Result<(), StoreError> {
        self.data = Some(Zeroizing::new(data.to_vec()));
        self.saves += 1;
        Ok(())
    }
    fn load(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        Ok(self.data.clone())
    }
    fn clear(&mut self) -> Result<(), StoreError> {
        self.data = None;
        Ok(())
    }
}
