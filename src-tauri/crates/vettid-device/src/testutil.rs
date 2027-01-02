//! Test helpers: an in-memory relay with fault injection, a ticking clock,
//! and a test vault written from VAULT-MESSAGING §6.3/§6.4/§6.7 with the
//! vault's test keys.

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, TimeDelta, Utc};
use ed25519_dalek::SigningKey;
use vettid_relay::auth::{encode_key, mailbox_id};
use vettid_relay::client::{DepositError, Limits, Message, PairCodeSalt, RedeemedClaim, Registration, RelayError};
use vettid_relay::token::Token;
use vettid_vms::envelope::{new_ulid, open_sealed, Envelope, Inner, Mode, Sealer};
use vettid_vms::handshake::{
    check_sas_commit, epoch_ctx, sas, sign_fin, sign_resp, th, th1, verify_fin, verify_resp, Epoch, Fin, Init, Principal, Purpose, RelayAddr,
    Resp, Role, Schedule, POLICY_VAULT_TO_DEVICE, TYPE_FIN, TYPE_INIT, TYPE_RESP,
};
use vettid_vms::invite::{Bundle, Kind, Qr};
use vettid_vms::strict_json::Builder;
use vettid_vms::suite::aead::{fresh_nonce, seal_x};
use vettid_vms::suite::kem::PrivateKey;
use vettid_vms::rotation::Rotation;
use vettid_vms::suite::kid::ANONYMOUS;
use vettid_vms::suite::{LABEL_BUNDLE, LABEL_HS_KE, LABEL_HS_KS};
use zeroize::Zeroizing;

use crate::pairing::*;
use crate::store::{Persist, StoreError};
use crate::transport::Transport;
use crate::store::MemStore;
use crate::token::mint_for_vault;

pub(crate) const URL: &str = "https://relay.vettid.org";

/// A relay in memory: mailboxes and claims, no token checks, and a log of
/// what happened, in order.
#[derive(Default)]
pub(crate) struct Relay {
    pub(crate) mailboxes: HashMap<String, Vec<Message>>,
    pub(crate) claims: HashMap<String, Vec<u8>>,
    pub(crate) fetches: usize,
    pub(crate) log: Vec<String>,
    /// The relay offers short pairing codes (its registration says so).
    pub(crate) pair_codes: bool,
    /// The pair-code salt list it answers.
    pub(crate) pair_salts: Vec<PairCodeSalt>,
    /// Live code claims: the tag, its salt id, and the claim.
    pub(crate) code_claims: Vec<([u8; 32], String, RedeemedClaim)>,
    /// The desktop's registrations.
    pub(crate) registers: usize,
    /// Salt-list reads and redeems seen, and the tags of every redeem.
    pub(crate) salt_reads: usize,
    pub(crate) redeems: usize,
    pub(crate) redeemed_tags: Vec<Vec<(String, [u8; 32])>>,
}

/// How long the fake relay's lease keeps a message handed out and not
/// acked from the next collect ([`Faults::lease`]).
pub(crate) const LEASE: std::time::Duration = std::time::Duration::from_secs(60);

/// Failures to inject into one party's relay calls.
#[derive(Default)]
pub(crate) struct Faults {
    /// Fail this many collects (retryable).
    pub(crate) collects: usize,
    /// Fail this many acks (retryable).
    pub(crate) acks: usize,
    /// Fail the deposit with this index (0-based), certainly undelivered.
    pub(crate) deposit: Option<usize>,
    /// Fail this many deposits temporarily (no connection: not delivered).
    pub(crate) temporary: usize,
    /// Answer every deposit token_revoked.
    pub(crate) revoked: bool,
    /// Answer token_revoked to every deposit under one of these tokens
    /// (§8.6: a refusal names one token).
    pub(crate) revoked_tokens: Vec<String>,
    /// Answer every deposit token_expired (a token past its end).
    pub(crate) expired: bool,
    /// ... after an earlier attempt of the same call that may have been
    /// stored (a retry): `possibly_delivered`.
    pub(crate) revoked_after_retry: bool,
    /// The next this many deposits are cut off after they were sent
    /// (`Transport`, possibly delivered).
    pub(crate) cut: u64,
    /// The deposit numbered this (counting `deposits_seen`) never ends:
    /// in flight until the caller is cancelled (or the app killed).
    pub(crate) hang_at: Option<usize>,
    /// Answer this many deposits 429 quota_exceeded.
    pub(crate) quota: usize,
    /// An empty collect waits its full `wait` (tokio time), as the relay's
    /// long-poll does; off by default, so other tests don't wait.
    pub(crate) long_poll: bool,
    /// Answer this many deposits 503 (the relay's own failure).
    pub(crate) server_errors: usize,
    /// Answer this many deposits 429 rate_limited, without retry_after.
    pub(crate) rate_limited: usize,
    /// Answer this many deposits, then this many collects, 401
    /// timestamp_stale (#107), with the relay's `Date` given.
    pub(crate) clock_deposits: usize,
    pub(crate) clock_collects: usize,
    pub(crate) clock_date: Option<i64>,
    pub(crate) deposits_seen: usize,
    /// Take this many deposits, then answer them as a transport failure
    /// (`possibly_delivered`): stored at the relay, the answer lost.
    pub(crate) lost_answers: usize,
    /// The same for the deposit numbered this (counting `deposits_seen`).
    pub(crate) lost_at: Option<usize>,
    /// Answer the pair-code salt list, or the redeem, with this error.
    pub(crate) salts_error: Option<RelayError>,
    pub(crate) redeem_error: Option<RelayError>,
    /// Answer every collect as made from a collect numbered this
    /// (`collect_since`, [`crate::order`]), as a pump answering from its
    /// queue does.
    pub(crate) collect_started: Option<u64>,
    /// Answer every collect with no `since` (a pump's queue after a
    /// failure or a wake: nothing known about the relay now).
    pub(crate) no_since: bool,
    /// Stamp collects with this clock, not the system's (as the session's
    /// own clock: the app's are one clock).
    pub(crate) stamp_clock: Option<Offset>,
    /// Each deposit takes this long (tokio time) before it is answered.
    pub(crate) deposit_takes: Option<std::time::Duration>,
    /// A deposit's answered attempt is signed this long after the call
    /// (a retry), on `stamp_clock` (else the system
    /// clock), and `deposit_signed` says so.
    pub(crate) answer_signed_after: Option<std::time::Duration>,
    /// Move this clock on by this many seconds at the next registration
    /// (a registration that took that long).
    pub(crate) register_takes: Option<(Arc<AtomicI64>, i64)>,
    /// The same at the next collect (a collect that took that long).
    pub(crate) collect_takes: Option<(Arc<AtomicI64>, i64)>,
    /// As the real relay (§6.3): a message handed out and not acked comes
    /// again only after [`LEASE`]. Off by default.
    pub(crate) lease: bool,
    /// Collects made (counted at the call), and after how many more the
    /// next one never returns.
    pub(crate) collects_seen: usize,
    pub(crate) hang_collect_after: Option<usize>,
    hang: bool,
    pub(crate) leased: HashMap<String, tokio::time::Instant>,
    /// What the transport says, as a pump would, of its newest collect
    /// (came back full) and its last unanswered one.
    pub(crate) newest_full: bool,
    pub(crate) failed_at: Option<tokio::time::Instant>,
}

#[derive(Clone)]
pub(crate) struct Mem {
    pub(crate) relay: Arc<Mutex<Relay>>,
    pub(crate) key: SigningKey,
    pub(crate) name: &'static str,
    pub(crate) faults: Arc<Mutex<Faults>>,
}

impl Mem {
    pub(crate) fn mailbox(&self) -> String {
        mailbox_id(&self.key.verifying_key())
    }
}

impl Transport for Mem {
    async fn deposit_signed(&self, base: &str, mailbox: &str, token: &Token, payload: &[u8]) -> Result<(String, Option<vettid_relay::client::Signed>), DepositError> {
        let (after, clock) = {
            let f = self.faults.lock().unwrap();
            (f.answer_signed_after, f.stamp_clock.clone())
        };
        let Some(d) = after else {
            return self.deposit(base, mailbox, token, payload).await.map(|id| (id, None));
        };
        tokio::time::sleep(d).await;
        let wall = clock.map_or_else(Utc::now, |c| c.now());
        let signed = vettid_relay::client::Signed { wall, mono: tokio::time::Instant::now() };
        self.deposit(base, mailbox, token, payload).await.map(|id| (id, Some(signed)))
    }
    async fn register(&self, _base: &str) -> Result<Registration, RelayError> {
        if let Some((ticks, secs)) = self.faults.lock().unwrap().register_takes.take() {
            ticks.fetch_add(secs, Ordering::SeqCst);
        }
        if self.name == "desktop" {
            self.relay.lock().unwrap().registers += 1;
        }
        self.relay.lock().unwrap().mailboxes.entry(self.mailbox()).or_default();
        let pair_codes = self.relay.lock().unwrap().pair_codes;
        Ok(Registration { mailbox_id: self.mailbox(), limits: Limits { pair_codes, ..Limits::default() }, created: true })
    }
    async fn deposit(&self, _base: &str, mailbox: &str, token: &Token, payload: &[u8]) -> Result<String, DepositError> {
        let takes = self.faults.lock().unwrap().deposit_takes;
        if let Some(d) = takes {
            tokio::time::sleep(d).await;
        }
        let hang = {
            let f = self.faults.lock().unwrap();
            f.hang_at == Some(f.deposits_seen)
        };
        if hang {
            std::future::pending::<()>().await;
        }
        let n = {
            let mut f = self.faults.lock().unwrap();
            let n = f.deposits_seen;
            f.deposits_seen += 1;
            if f.deposit == Some(n) {
                let error = RelayError::Relay { status: 400, code: "bad_request".into(), retry_after: None, quota: None };
                return Err(DepositError { error, possibly_delivered: false });
            }
            if f.expired {
                let error = RelayError::Relay { status: 401, code: "token_expired".into(), retry_after: None, quota: None };
                return Err(DepositError { error, possibly_delivered: false });
            }
            if f.revoked || f.revoked_tokens.iter().any(|t| t == token.as_str()) {
                let error = RelayError::Relay { status: 403, code: "token_revoked".into(), retry_after: None, quota: None };
                return Err(DepositError { error, possibly_delivered: f.revoked_after_retry });
            }
            if f.quota > 0 {
                f.quota -= 1;
                let error = RelayError::Relay { status: 429, code: "quota_exceeded".into(), retry_after: Some(600), quota: Some("mailbox".into()) };
                return Err(DepositError { error, possibly_delivered: false });
            }
            if f.temporary > 0 {
                f.temporary -= 1;
                return Err(DepositError { error: RelayError::Connect, possibly_delivered: false });
            }
            if f.cut > 0 {
                f.cut -= 1;
                return Err(DepositError { error: RelayError::Transport, possibly_delivered: true });
            }
            if f.server_errors > 0 {
                f.server_errors -= 1;
                let error = RelayError::Relay { status: 503, code: "unavailable".into(), retry_after: None, quota: None };
                return Err(DepositError { error, possibly_delivered: false });
            }
            if f.rate_limited > 0 {
                f.rate_limited -= 1;
                let error = RelayError::Relay { status: 429, code: "rate_limited".into(), retry_after: None, quota: None };
                return Err(DepositError { error, possibly_delivered: false });
            }
            if f.clock_deposits > 0 {
                f.clock_deposits -= 1;
                return Err(DepositError { error: RelayError::ClockSkew { server_date: f.clock_date }, possibly_delivered: false });
            }
            n
        };
        let id = new_ulid(Utc::now()).unwrap();
        let mut r = self.relay.lock().unwrap();
        r.log.push(format!("{} deposit", self.name));
        let Some(mb) = r.mailboxes.get_mut(mailbox) else {
            let error = RelayError::Relay { status: 404, code: "mailbox_unknown".into(), retry_after: None, quota: None };
            return Err(DepositError { error, possibly_delivered: false });
        };
        mb.push(Message { msg_id: id.clone(), deposited_at: "t".into(), sender: encode_key(&self.key.verifying_key()), jti: None, payload: payload.to_vec() });
        drop(r);
        let mut f = self.faults.lock().unwrap();
        if f.lost_at == Some(n) {
            return Err(DepositError { error: RelayError::Transport, possibly_delivered: true });
        }
        if f.lost_answers > 0 {
            f.lost_answers -= 1;
            return Err(DepositError { error: RelayError::Transport, possibly_delivered: true });
        }
        Ok(id)
    }
    /// Every waiting message, up to `max`, each time: unless
    /// [`Faults::lease`] is on, there is no lease, so an unacked message
    /// comes back on the next collect (and `max` or more unacked messages
    /// would hide the rest).
    async fn collect_since(&self, base: &str, wait: u64, max: u32) -> Result<(Vec<Message>, Option<crate::order::Stamp>), RelayError> {
        let (started, no_since, clock) = {
            let f = self.faults.lock().unwrap();
            (f.collect_started, f.no_since, f.stamp_clock.clone())
        };
        // Stamped as the call is signed, as `collect_at_call` does.
        let at = crate::order::Stamp::at(clock.map_or_else(Utc::now, |c| c.now()));
        let r = self.collect(base, wait, max).await;
        r.map(|m| (m, if no_since { None } else { Some(crate::order::Stamp { n: started.unwrap_or(at.n), ..at }) }))
    }
    async fn collect(&self, _base: &str, wait: u64, max: u32) -> Result<Vec<Message>, RelayError> {
        let long_poll = {
            let mut f = self.faults.lock().unwrap();
            if let Some((ticks, secs)) = f.collect_takes.take() {
                ticks.fetch_add(secs, Ordering::SeqCst);
            }
            f.collects_seen += 1;
            if let Some(n) = f.hang_collect_after.as_mut() {
                if *n == 0 {
                    f.hang = true;
                } else {
                    *n -= 1;
                }
            }
            if f.collects > 0 {
                f.collects -= 1;
                return Err(RelayError::Transport);
            }
            if f.clock_collects > 0 {
                f.clock_collects -= 1;
                return Err(RelayError::ClockSkew { server_date: f.clock_date });
            }
            f.long_poll
        };
        if std::mem::take(&mut self.faults.lock().unwrap().hang) {
            std::future::pending::<()>().await;
        }
        if long_poll && self.relay.lock().unwrap().mailboxes.get(&self.mailbox()).is_none_or(|m| m.is_empty()) {
            tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
        }
        let all: Vec<Message> = self.relay.lock().unwrap().mailboxes.get(&self.mailbox()).cloned().unwrap_or_default();
        let msgs: Vec<Message> = {
            let mut f = self.faults.lock().unwrap();
            if f.lease {
                let now = tokio::time::Instant::now();
                let out: Vec<Message> = all.into_iter().filter(|m| f.leased.get(&m.msg_id).is_none_or(|u| *u <= now)).take(max as usize).collect();
                for m in &out {
                    f.leased.insert(m.msg_id.clone(), now + LEASE);
                }
                out
            } else {
                all.into_iter().take(max as usize).collect()
            }
        };
        if msgs.is_empty() {
            tokio::task::yield_now().await;
        }
        Ok(msgs)
    }
    fn newest_full(&self) -> bool {
        self.faults.lock().unwrap().newest_full
    }
    fn failed_at(&self) -> Option<tokio::time::Instant> {
        self.faults.lock().unwrap().failed_at
    }
    async fn ack(&self, _base: &str, msg_id: &str) -> Result<(), RelayError> {
        {
            let mut f = self.faults.lock().unwrap();
            if f.acks > 0 {
                f.acks -= 1;
                return Err(RelayError::Transport);
            }
        }
        let mut r = self.relay.lock().unwrap();
        r.log.push(format!("{} ack", self.name));
        if let Some(mb) = r.mailboxes.get_mut(&self.mailbox()) {
            mb.retain(|m| m.msg_id != msg_id);
        }
        Ok(())
    }
    async fn get_claim(&self, _base: &str, claim_id: &str) -> Result<Vec<u8>, RelayError> {
        let mut r = self.relay.lock().unwrap();
        r.fetches += 1;
        r.claims.remove(claim_id).ok_or(RelayError::Relay { status: 404, code: "claim_unknown".into(), retry_after: None, quota: None })
    }
    async fn pair_code_salts(&self, _base: &str) -> Result<Vec<PairCodeSalt>, RelayError> {
        if let Some(e) = self.faults.lock().unwrap().salts_error.clone() {
            self.relay.lock().unwrap().salt_reads += 1;
            return Err(e);
        }
        let mut r = self.relay.lock().unwrap();
        r.salt_reads += 1;
        r.log.push("pair-code salts".into());
        Ok(r.pair_salts.clone())
    }
    async fn pair_code_redeem(&self, _base: &str, tags: &[(String, Zeroizing<[u8; 32]>)]) -> Result<RedeemedClaim, RelayError> {
        let fault = self.faults.lock().unwrap().redeem_error.clone();
        let mut r = self.relay.lock().unwrap();
        r.redeems += 1;
        r.redeemed_tags.push(tags.iter().map(|(id, t)| (id.clone(), **t)).collect());
        r.log.push("pair-code redeem".into());
        if let Some(e) = fault {
            return Err(e);
        }
        let hit = r.code_claims.iter().position(|(t, id, _)| tags.iter().any(|(sid, tag)| sid == id && **tag == *t));
        match hit {
            Some(i) => Ok(r.code_claims.remove(i).2),
            None => Err(RelayError::Relay { status: 404, code: "code_unknown".into(), retry_after: None, quota: None }),
        }
    }
}

/// A store that logs its saves into the relay's log, to check the order.
pub(crate) struct LoggingStore {
    pub(crate) inner: MemStore,
    pub(crate) relay: Arc<Mutex<Relay>>,
}

impl Persist for LoggingStore {
    fn save(&mut self, data: &[u8]) -> Result<(), StoreError> {
        self.relay.lock().unwrap().log.push("save".into());
        self.inner.save(data)
    }
    fn load(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        self.inner.load()
    }
    fn clear(&mut self) -> Result<(), StoreError> {
        self.relay.lock().unwrap().log.push("clear".into());
        self.inner.clear()
    }
}

/// A clock that moves one second per reading (so every wait ends), offset
/// from real time by `offset` seconds.
#[derive(Clone)]
pub(crate) struct Ticking {
    pub(crate) start: DateTime<Utc>,
    pub(crate) ticks: Arc<AtomicI64>,
}

impl Ticking {
    pub(crate) fn new() -> Self {
        Self::offset(0)
    }
    pub(crate) fn offset(secs: i64) -> Self {
        Ticking { start: Utc::now() + TimeDelta::seconds(secs), ticks: Arc::new(AtomicI64::new(0)) }
    }
}

impl Clock for Ticking {
    fn now(&self) -> DateTime<Utc> {
        self.start + TimeDelta::seconds(self.ticks.fetch_add(1, Ordering::SeqCst))
    }
}

/// A wall clock that runs with tokio's clock (paused or not), plus an
/// offset a test can step: a step, unlike [`Ticking`]'s own ticks, is the
/// only way it moves apart from the monotonic clock. Give it to
/// [`Faults::stamp_clock`] too, so collects are stamped with it.
#[derive(Clone)]
pub(crate) struct Offset {
    start: (DateTime<Utc>, tokio::time::Instant),
    secs: Arc<AtomicI64>,
}

impl Default for Offset {
    fn default() -> Self {
        Offset { start: (Utc::now(), tokio::time::Instant::now()), secs: Arc::default() }
    }
}

impl Offset {
    pub(crate) fn step_to(&self, secs: i64) {
        self.secs.store(secs, Ordering::SeqCst);
    }
}

impl Clock for Offset {
    fn now(&self) -> DateTime<Utc> {
        let ran = TimeDelta::from_std(self.start.1.elapsed()).unwrap_or_default();
        self.start.0 + ran + TimeDelta::seconds(self.secs.load(Ordering::SeqCst))
    }
}

/// A state's stored form as version 3 wrote it: `v` 3, and without
/// version 4's relay fields (which must then be empty).
pub(crate) fn v3_of(json: &str) -> String {
    let out = json.replacen(r#""v":4"#, r#""v":3"#, 1).replacen(r#","relay_earlier":[],"relay_seen":[]"#, "", 1);
    assert!(!out.contains("relay_earlier") && !out.contains("relay_seen") && !out.contains("relay_conflict"), "a state with relay links has no version 3 form");
    out
}

pub(crate) fn keys() -> serde_json::Value {
    serde_json::from_str(include_str!("../../vettid-vms/tests/vectors/keys.json")).unwrap()
}

pub(crate) fn seed(v: &serde_json::Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

/// The vault's side, from the spec.
pub(crate) struct Vault {
    pub(crate) mem: Mem,
    pub(crate) kem: PrivateKey,
    pub(crate) ik: SigningKey,
    pub(crate) handshake: Option<(Schedule, Epoch, Init, [u8; 32])>,
    /// A rekey this vault started: its ephemeral key, `hs.init` and `K_s`.
    pub(crate) rekey: Option<(PrivateKey, Vec<u8>, Zeroizing<[u8; 32]>)>,
    /// The epoch before the last rekey.
    pub(crate) old: Option<Epoch>,
    /// A hint to plant in a code bundle (a vault never sends one).
    pub(crate) code_hint: Option<String>,
    /// The `rotations` its rekey `hs.init` carries (S8).
    pub(crate) rotations: Vec<Rotation>,
    /// The desktop's upkeep (§6.3.1 `hs.confirm`, §10.2 `device.features`),
    /// set aside by [`Vault::next`] and [`Vault::waiting`] as a vault takes
    /// it without answering, in the order it came.
    pub(crate) upkeep: Mutex<Vec<Inner>>,
    /// The `features` of the last rekey `hs.resp` the desktop sent.
    pub(crate) resp_features: Option<Vec<String>>,
    /// How far ahead of the real time this vault's session messages are
    /// stamped: set with the desktop's clock, when a test moves it on.
    pub(crate) ahead: TimeDelta,
    /// Epochs this vault gave up (§6.3.1 `B`): it opens nothing under them,
    /// but recognizes the desktop's upkeep there, which a vault drops.
    pub(crate) given_up: Vec<Epoch>,
    /// The `ts` of the last session message this vault sealed.
    pub(crate) last_ts: Option<DateTime<Utc>>,
    /// The `ts` of its last rekey `hs.init`.
    pub(crate) init_ts: Option<DateTime<Utc>>,
}

impl Vault {
    pub(crate) fn new(relay: &Arc<Mutex<Relay>>) -> Self {
        let k = keys();
        let v = &k["vault"];
        let mem = Mem { relay: relay.clone(), key: SigningKey::from_bytes(&seed(&v["relay_seed_hex"])), name: "vault", faults: Default::default() };
        relay.lock().unwrap().mailboxes.entry(mem.mailbox()).or_default();
        Vault {
            mem,
            kem: PrivateKey::from_seed(&seed(&v["kem_seed_hex"])).unwrap(),
            ik: SigningKey::from_bytes(&seed(&v["ik_seed_hex"])),
            handshake: None,
            rekey: None,
            old: None,
            code_hint: None,
            rotations: Vec::new(),
            upkeep: Mutex::new(Vec::new()),
            resp_features: None,
            ahead: TimeDelta::zero(),
            given_up: Vec::new(),
            last_ts: None,
            init_ts: None,
        }
    }

    /// This vault's time: the real time plus [`Vault::ahead`].
    pub(crate) fn now(&self) -> DateTime<Utc> {
        Utc::now() + self.ahead
    }

    /// `payload` opened on copies of this vault's epochs (so the epochs
    /// themselves are untouched), and whether it was under one it gave up.
    fn peek(&self, payload: &[u8]) -> Option<(Inner, bool)> {
        let env = Envelope::parse(payload).ok()?;
        if env.mode() != Mode::Session {
            return None;
        }
        let kept = self.handshake.as_ref().map(|h| &h.1).into_iter().chain(self.old.as_ref()).map(|e| (e, false));
        for (e, given_up) in kept.chain(self.given_up.iter().map(|e| (e, true))) {
            if let Ok(i) = Epoch::restore(e.snapshot()).open(&env) {
                return Some((i, given_up));
            }
        }
        None
    }

    /// `payload` opened, if it is the desktop's upkeep (`hs.confirm`,
    /// `device.features`); `Some` too, for anything under an epoch this
    /// vault gave up, which it drops.
    fn upkeep_of(&self, payload: &[u8]) -> Option<Inner> {
        let (i, given_up) = self.peek(payload)?;
        (given_up || [crate::session::HS_CONFIRM, crate::session::DEVICE_FEATURES].contains(&i.kind.as_str())).then_some(i)
    }

    /// Everything waiting in the vault's mailbox, which must all be the
    /// desktop's upkeep, taken with what [`Vault::next`] set aside before,
    /// in order.
    pub(crate) async fn upkeep_now(&self) -> Vec<Inner> {
        for m in self.mem.collect(URL, 0, 64).await.unwrap() {
            self.mem.ack(URL, &m.msg_id).await.unwrap();
            let (i, _) = self.peek(&m.payload).expect("a message of this vault's");
            // The relay token's own upkeep, after a long wait, is taken too.
            if [RELAY_TOKEN_ISSUED_TYPE, RELAY_TOKEN_REFRESH_TYPE].contains(&i.kind.as_str()) {
                continue;
            }
            assert!(self.upkeep_of(&m.payload).is_some(), "only upkeep waits: {}", i.kind);
            self.upkeep.lock().unwrap().push(i);
        }
        std::mem::take(&mut *self.upkeep.lock().unwrap())
    }

    /// The desktop's upkeep set aside so far, by `type`, taken.
    pub(crate) fn take_upkeep(&self) -> Vec<String> {
        std::mem::take(&mut *self.upkeep.lock().unwrap()).into_iter().map(|i| i.kind).collect()
    }

    /// Rotate this vault's identity (§3.4) to a key from `n`: returns the
    /// link, and takes the new keys from now on.
    pub(crate) fn rotate(&mut self, n: u8) -> Rotation {
        let ik = SigningKey::from_bytes(&[n; 32]);
        let kem = PrivateKey::from_seed(&[n; 32]).unwrap();
        let link = Rotation::create(&self.ik, &ik, kem.public()).unwrap();
        self.ik = ik;
        self.kem = kem;
        link
    }

    pub(crate) fn principal(&self) -> Principal {
        Principal {
            ik: self.ik.verifying_key(),
            kem: self.kem.public().clone(),
            relay: RelayAddr { url: URL.into(), mailbox: self.mem.mailbox(), pk: self.mem.key.verifying_key() },
        }
    }

    /// A pairing code: the bundle sealed as a claim, and its link.
    pub(crate) fn invite(&self, kind: Kind, exp: DateTime<Utc>, hint: Option<&str>) -> String {
        let bundle = Bundle {
            kind: kind.purpose(),
            invite_id: new_ulid(Utc::now()).unwrap(),
            remote: false,
            vault: self.principal(),
            token: "v4.public.b3Blbi10b2tlbg".into(),
            exp: DateTime::from_timestamp(exp.timestamp(), 0).unwrap(),
            hint_name: hint.map(str::to_string),
            service: false,
        };
        let key = [7u8; 32];
        let nonce = fresh_nonce().unwrap();
        let mut blob = nonce.to_vec();
        blob.extend(seal_x(&key, &nonce, LABEL_BUNDLE.as_bytes(), bundle.marshal().unwrap().as_bytes()).unwrap());
        use sha2::Digest;
        let hash: [u8; 32] = sha2::Sha256::digest(&blob).into();
        let claim_id = "claimaaaaaaaaaaaaaaaaaaaaa".to_string();
        self.mem.relay.lock().unwrap().claims.insert(claim_id.clone(), blob);
        let qr = Qr { kind, relay: URL.into(), claim_id, hash, key: Zeroizing::new(key), exp: bundle.exp.timestamp() as u64 };
        qr.link().unwrap()
    }

    /// A short code pairing (VAULT-MESSAGING §6.7.2), made as the vault
    /// makes it at `now`: the hour's salt listed at the relay, the tag and
    /// the blob sealed under the code, the claim stored. The relay offers
    /// codes from then on. Returns the code as the phone shows it.
    pub(crate) fn code_invite(&self, code: &str, now: DateTime<Utc>) -> String {
        let ep = vettid_vms::paircode::epoch(now);
        self.code_invite_listed(code, now, &[ep], ep)
    }

    /// [`Vault::code_invite`] with the relay listing the salts of `listed`
    /// (one or two hours) and the claim made under `under`'s.
    pub(crate) fn code_invite_listed(&self, code: &str, now: DateTime<Utc>, listed: &[i64], under: i64) -> String {
        use vettid_vms::paircode;
        let c = paircode::normalize(code).unwrap();
        let nonce_of = |e: i64| vec![(e & 0xff) as u8; 16];
        let salts: Vec<PairCodeSalt> = listed
            .iter()
            .map(|e| PairCodeSalt { salt_id: paircode::salt_id(&paircode::salt_r(URL, *e, &nonce_of(*e))), epoch: *e, nonce: nonce_of(*e) })
            .collect();
        let s_r = paircode::salt_r(URL, under, &nonce_of(under));
        let sid = paircode::salt_id(&s_r);
        let mut mem = paircode::Memory::reserve().unwrap();
        let tag = paircode::tag(Purpose::Desktop, URL, &c, &s_r, &mut mem).unwrap();
        let s_c = vec![0xa1u8; 16];
        let x = paircode::x(Purpose::Desktop, URL, &c, &s_c, &mut mem).unwrap();
        let kw = paircode::k_w(&x);
        let claim_id = "q4f7m2xk5n3p6r7t2v4w6y7z3a".to_string();
        let bundle = Bundle {
            kind: Purpose::Desktop,
            invite_id: new_ulid(Utc::now()).unwrap(),
            remote: false,
            vault: self.principal(),
            token: "v4.public.b3Blbi10b2tlbg".into(),
            exp: DateTime::from_timestamp(now.timestamp() + 600, 0).unwrap(),
            hint_name: self.code_hint.clone(),
            service: false,
        };
        let bnonce = fresh_nonce().unwrap();
        let mut blob = bnonce.to_vec();
        blob.extend(seal_x(&kw, &bnonce, &paircode::aad("d", URL, &claim_id, &s_c), bundle.marshal().unwrap().as_bytes()).unwrap());
        let mut r = self.mem.relay.lock().unwrap();
        r.pair_codes = true;
        r.pair_salts = salts;
        r.code_claims.push((*tag, sid, RedeemedClaim { claim_id, salt: s_c, blob, expires_at: String::new() }));
        paircode::normalize(code).map(|_| code.to_string()).unwrap()
    }

    pub(crate) async fn next(&self) -> Message {
        loop {
            let msgs = self.mem.collect(URL, 0, 1).await.unwrap();
            if let Some(m) = msgs.into_iter().next() {
                self.mem.ack(URL, &m.msg_id).await.unwrap();
                if let Some(i) = self.upkeep_of(&m.payload) {
                    self.upkeep.lock().unwrap().push(i);
                    continue;
                }
                return m;
            }
        }
    }

    /// Answer the desktop's hs.init with hs.resp (§6.3), as the vault does.
    pub(crate) async fn answer_init(&mut self) {
        let m = self.next().await;
        let env = Envelope::parse(&m.payload).unwrap();
        let (padded, ctx) = open_sealed(&env, &self.kem).unwrap();
        let mut ks = [0u8; 32];
        ctx.export(LABEL_HS_KS.as_bytes(), &mut ks).unwrap();
        let init = Init::parse(&Inner::decode(&padded, Mode::Sealed).unwrap().body).unwrap();
        assert_eq!(init.purpose, Purpose::Desktop);
        let mut sealer = Sealer::new(&init.eph, ANONYMOUS).unwrap();
        let mut ke = [0u8; 32];
        sealer.export(LABEL_HS_KE.as_bytes(), &mut ke).unwrap();
        let t = th(&m.payload, sealer.header());
        let sched = Schedule::derive(&ks, &ke, th1(&m.payload), t);
        let n_r = [5u8; 32];
        let (request, _) = mint_for_vault(&self.mem.key, URL, &init.from.relay.pk, Utc::now(), 0).unwrap();
        let resp = Resp { token: Some(request.into_string()), reconnect_token: None, suite: 2, sas_nonce: Some(n_r), sig: sign_resp(&self.ik, &t) };
        let inner = Inner {
            id: new_ulid(Utc::now()).unwrap(),
            kind: TYPE_RESP.into(),
            ts: Utc::now(),
            seq: None,
            response: None,
            exp: None,
            features: None,
            body: Zeroizing::new(resp.marshal(Purpose::Desktop).unwrap()),
        };
        let out = sealer.seal(&inner.encode(Mode::Sealed).unwrap()).unwrap();
        self.mem.deposit(URL, &init.from.relay.mailbox, &Token::from_received("x".into()), &out).await.unwrap();
        let epoch = Epoch::new(&sched, Role::Responder, 2, POLICY_VAULT_TO_DEVICE, Utc::now());
        self.handshake = Some((sched, epoch, init, n_r));
    }

    /// Check hs.fin as §6.3 says, and return the SAS the vault computes.
    pub(crate) async fn check_fin(&mut self) -> String {
        let m = self.next().await;
        let (sched, epoch, init, n_r) = self.handshake.as_mut().unwrap();
        let inner = epoch.open(&Envelope::parse(&m.payload).unwrap()).unwrap();
        assert_eq!(inner.kind, TYPE_FIN);
        let fin = Fin::parse(&inner.body, Purpose::Desktop).unwrap();
        verify_fin(&init.from.ik, &sched.th, &fin.sig).unwrap();
        let n_i = fin.sas_nonce.unwrap();
        assert!(check_sas_commit(&init.sas_commit.unwrap(), &n_i));
        sas(sched, &n_i, &n_r[..]).unwrap()
    }

    /// `kind` with `body`, sealed under the handshake's epoch.
    pub(crate) fn seal(&mut self, kind: &str, body: String) -> Vec<u8> {
        // At the inner's precision (milliseconds), as the desktop reads it.
        let now = vettid_vms::envelope::parse_ts(&vettid_vms::envelope::format_ts(self.now())).unwrap();
        self.last_ts = Some(now);
        let (_, epoch, _, _) = self.handshake.as_mut().unwrap();
        epoch.activate(now);
        let mut inner = Inner { id: new_ulid(now).unwrap(), kind: kind.into(), ts: now, seq: None, response: None, exp: None, features: None, body: Zeroizing::new(body) };
        epoch.seal(&mut inner).unwrap()
    }

    pub(crate) fn device_mailbox(&self) -> String {
        self.handshake.as_ref().unwrap().2.from.relay.mailbox.clone()
    }

    /// Send `kind` with `body` to the desktop from the vault's relay key.
    pub(crate) async fn send(&mut self, kind: &str, body: String) {
        let env = self.seal(kind, body);
        let to = self.device_mailbox();
        self.mem.deposit(URL, &to, &Token::from_received("x".into()), &env).await.unwrap();
    }

    pub(crate) fn paired_body(&self, device_relay: &ed25519_dalek::VerifyingKey) -> String {
        let (standing, _) = mint_for_vault(&self.mem.key, URL, device_relay, Utc::now(), 0).unwrap();
        Builder::new()
            .string("device_id", "dev-1")
            .string("role", "desktop")
            .string("vault_id", "vault-1")
            .string("token", standing.as_str())
            .finish()
    }

    pub(crate) fn device_relay_key(&self) -> ed25519_dalek::VerifyingKey {
        self.handshake.as_ref().unwrap().2.from.relay.pk
    }

    /// Deposit `env` as it is to the desktop, from the vault's relay key.
    pub(crate) async fn deposit_raw(&self, env: &[u8]) {
        let to = self.device_mailbox();
        self.mem.deposit(URL, &to, &Token::from_received("x".into()), env).await.unwrap();
    }

    /// Start a rekey (§6.2, §6.5), as the vault does on an unlock: an
    /// `hs.init` of purpose rekey under the current epoch, deposited.
    /// Returns its envelope.
    pub(crate) async fn start_rekey(&mut self) -> Vec<u8> {
        self.start_rekey_edited(|b| b).await
    }

    /// [`Vault::start_rekey`] with its `hs.init` body changed by `edit`
    /// before it is sealed.
    pub(crate) async fn start_rekey_edited(&mut self, edit: impl FnOnce(String) -> String) -> Vec<u8> {
        let principal = self.principal();
        let (_, epoch, _, _) = self.handshake.as_mut().unwrap();
        let ks = epoch.snapshot().rk.expect("the current epoch's rk");
        let eph = PrivateKey::generate().unwrap();
        let body = Init {
            purpose: Purpose::Rekey,
            ctx: epoch_ctx(&epoch.id()),
            from: principal,
            eph: eph.public().clone(),
            token: None,
            reconnect_token: None,
            suites: vec![2],
            profile: None,
            sas_commit: None,
            rotations: self.rotations.clone(),
        }
        .marshal()
        .unwrap();
        let env = self.seal(TYPE_INIT, edit(body));
        self.init_ts = self.last_ts;
        self.deposit_raw(&env).await;
        self.rekey = Some((eph, env.clone(), ks));
        env
    }

    /// Take the desktop's `hs.resp` from the vault's mailbox, check it as
    /// §6.3 says, switch to the new epoch (the old one is kept in `old`),
    /// and return `hs.fin`, sealed in it but not deposited.
    pub(crate) async fn finish_rekey(&mut self) -> Vec<u8> {
        let m = self.next().await;
        let (eph, init_env, ks) = self.rekey.take().expect("a rekey started");
        let env = Envelope::parse(&m.payload).unwrap();
        let (padded, ctx) = open_sealed(&env, &eph).unwrap();
        let mut ke = [0u8; 32];
        ctx.export(LABEL_HS_KE.as_bytes(), &mut ke).unwrap();
        let inner = Inner::decode(&padded, Mode::Sealed).unwrap();
        assert_eq!(inner.kind, TYPE_RESP);
        let resp = Resp::parse(&inner.body, Purpose::Rekey).unwrap();
        let t = th(&init_env, env.header());
        let device_ik = self.handshake.as_ref().unwrap().2.from.ik;
        verify_resp(&device_ik, &t, &resp.sig).unwrap();
        let sched = Schedule::derive(&ks, &ke, th1(&init_env), t);
        self.resp_features = inner.features.clone();
        let now = self.now();
        let mut epoch = Epoch::new(&sched, Role::Initiator, 2, POLICY_VAULT_TO_DEVICE, now);
        epoch.activate(now);
        let body = Fin { sig: sign_fin(&self.ik, &t), sas_nonce: None }.marshal(Purpose::Rekey).unwrap();
        let mut fin = Inner { id: new_ulid(now).unwrap(), kind: TYPE_FIN.into(), ts: now, seq: None, response: None, exp: None, features: None, body: Zeroizing::new(body) };
        let out = epoch.seal(&mut fin).unwrap();
        let old = std::mem::replace(&mut self.handshake.as_mut().unwrap().1, epoch);
        self.old = Some(old);
        out
    }

    /// How many messages wait in the vault's mailbox.
    pub(crate) fn waiting(&self) -> usize {
        let msgs = self.mem.relay.lock().unwrap().mailboxes.get(&self.mem.mailbox()).cloned().unwrap_or_default();
        msgs.iter().filter(|m| self.upkeep_of(&m.payload).is_none()).count()
    }

    /// How many messages wait in the desktop's mailbox.
    pub(crate) fn device_waiting(&self) -> usize {
        self.mem.relay.lock().unwrap().mailboxes.get(&self.device_mailbox()).map_or(0, Vec::len)
    }
}

const RELAY_TOKEN_ISSUED_TYPE: &str = "relay.token.issued";
const RELAY_TOKEN_REFRESH_TYPE: &str = "relay.token.refresh";

/// A paired store's `device.features` (§10.2, queued at the approval),
/// taken out as if it had gone: the tests that count the outbox start
/// from an empty one.
pub(crate) fn features_sent(store: &mut impl Persist) {
    let mut state = crate::store::DeviceState::load(store).unwrap().unwrap();
    assert_eq!(state.outbox.iter().map(|o| o.kind.as_str()).collect::<Vec<_>>(), [crate::session::DEVICE_FEATURES]);
    state.outbox.clear();
    state.save(store).unwrap();
}

pub(crate) fn setup() -> (Arc<Mutex<Relay>>, Vault, Arc<Mutex<Faults>>) {
    let relay = Arc::new(Mutex::new(Relay::default()));
    let vault = Vault::new(&relay);
    (relay, vault, Default::default())
}

pub(crate) fn mem(relay: &Arc<Mutex<Relay>>, faults: &Arc<Mutex<Faults>>) -> impl FnOnce(SigningKey) -> Mem {
    let (relay, faults) = (relay.clone(), faults.clone());
    move |key| Mem { relay, key, name: "desktop", faults }
}

/// Up to the SAS: the code, the handshake, and both sides' SAS.
pub(crate) async fn handshake_done(
    relay: &Arc<Mutex<Relay>>,
    vault: &mut Vault,
    faults: &Arc<Mutex<Faults>>,
    store: &mut impl Persist,
    clock: Ticking,
) -> Pairing<Mem, Ticking> {
    let code = vault.invite(Kind::Desktop, Utc::now() + TimeDelta::minutes(10), Some("Al's vault"));
    let (pairing, ()) = tokio::join!(start(&code, URL, "Work laptop", mem(relay, faults), store, clock), vault.answer_init());
    let pairing = pairing.unwrap();
    assert_eq!(pairing.sas(), vault.check_fin().await, "both sides show the same code");
    pairing
}

