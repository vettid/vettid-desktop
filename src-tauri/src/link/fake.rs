//! A fake vault and relay for testing the [`Link`] (tests only): a paired
//! device's state made by hand, the vault's side of its session epoch, and
//! a transport that answers `vault.status` from that side, or refuses the
//! device (`token_revoked`) on request. It can also lock (it then answers
//! nothing, as a locked vault collects nothing, VAULT-MESSAGING §12.1),
//! hold (`owner_check` in its status, `owner_check_required` answers), send
//! `vault.locking` and `vault.held`, and go out of reach. Its clock is
//! monotonic: each message it stamps is at least 1 ms after the one before
//! (#90). Every key here is TEST-ONLY.

use std::sync::{Arc, Mutex};

use chrono::{DateTime, TimeDelta, Utc};
use ed25519_dalek::SigningKey;
use vettid_device::pairing::SystemClock;
use vettid_device::pump::Pumped;
use vettid_device::session::Session;
use vettid_device::access::Access;
use vettid_device::store::{DeviceState, PendingEnd, Phase, VaultRecord};
use vettid_device::transport::Transport;
use vettid_relay::auth::{encode_key, mailbox_id};
use vettid_relay::client::{DepositError, Message, PairCodeSalt, RedeemedClaim, Registration, RelayError};
use vettid_relay::token::Token;
use vettid_vms::envelope::{format_ts, new_ulid, parse_ts, Envelope, Inner, Response, Status};
use vettid_vms::handshake::{Epoch, RelayAddr, Role, Schedule, POLICY_VAULT_TO_DEVICE};
use vettid_vms::strict_json::Builder;
use vettid_vms::suite::kem::PrivateKey;
use zeroize::Zeroizing;

use super::Link;
use crate::credential::device_store;

const VAULT_RELAY: &str = "https://relay.example.test";

/// The `unlock_id` the fake vault opens with (TEST-ONLY).
pub(crate) const UNLOCK_1: &str = "0123456789abcdef0123456789abcdef";

/// How the fake vault treats `device.session.end`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum EndMode {
    /// Answer `ok {}` and end the session.
    Answer,
    /// Never answer, and change nothing.
    Silent,
    /// Never answer; an end that names a session (the resend under a new
    /// id) finds this newer session granted meanwhile.
    Replace(String, DateTime<Utc>),
}

struct State {
    /// The vault's side of the session epoch.
    epoch: Epoch,
    /// An empty collect waits its `wait` or for the next message, as the
    /// relay's long-poll does (off: it answers at once).
    long_poll: bool,
    /// Woken by every message put in the device's mailbox.
    landed: Arc<tokio::sync::Notify>,
    vault_relay: SigningKey,
    /// What the device's mailbox holds.
    mailbox: Vec<Message>,
    /// The session `vault.status` names.
    session: Option<(String, DateTime<Utc>)>,
    /// Refuse every deposit with `token_revoked`.
    revoked: bool,
    /// Refuse the deposits under these tokens with `token_revoked` (§8.6).
    revoked_tokens: Vec<String>,
    end_mode: EndMode,
    /// `vault.status` has no `session` member (a vault before 0.41.0).
    absent: bool,
    /// What answering `device.session.request` brings: a grant of this
    /// session, or (`deny`) a denial.
    on_request: Option<(String, DateTime<Utc>)>,
    deny: bool,
    collects: usize,
    waits: Vec<u64>,
    /// Each collect first waits this long (a stalled relay).
    stall: Option<std::time::Duration>,
    /// Each deposit first waits this long.
    deposit_stall: Option<std::time::Duration>,
    ack_stall: Option<std::time::Duration>,
    /// Deposits are refused for this computer's clock (`timestamp_stale`).
    clock_skew: bool,
    /// Scripted answers by request type: `Ok(body)` or `Err(code)`.
    answers: std::collections::HashMap<String, Result<String, String>>,
    /// The inner id and exp of each of those.
    asked_ids: Vec<(String, Option<DateTime<Utc>>)>,
    n: u64,
    /// The `unlock_id` `vault.status` names (written as is, so a test can
    /// give a malformed one); `None`: no member (a vault before release L).
    unlock_id: Option<String>,
    /// `vault.status`'s `owner_check` member, raw JSON; `None`: no member.
    owner_check: Option<String>,
    /// Locked: deposits are taken by the relay, and nothing is answered.
    locked: bool,
    /// Held: requests other than `vault.status` and `device.session.end`
    /// are answered `owner_check_required` (§3.6.3).
    held: bool,
    /// Out of reach: every deposit and collect fails to connect.
    offline: bool,
    /// Every deposit is refused for now (`503`), while collects work.
    deposits_fail: bool,
    /// The type of every message the relay took from the device.
    deposited: Vec<String>,
    /// The inner id of each of those.
    deposited_ids: Vec<String>,
    /// The last `ts` this vault put on a message.
    last_ts: DateTime<Utc>,
    /// What happens once the next `device.session.request` is answered.
    after_request: Option<AfterRequest>,
    /// How long after its answer a session request lapses (its `exp`):
    /// 5 minutes unless a test sets it (#49).
    request_window: Option<TimeDelta>,
}

/// What the fake vault does once it has answered a request for a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AfterRequest {
    /// Lock, with its notice ([`FakeVault::lock_vault`]).
    Lock,
    /// Enter the hold, with a `vault.held` of this body.
    Hold(String),
}

/// An `owner_check` member with `state`, `hold` and a deadline an hour
/// ago (or ahead, for `ok`), plus `extra` members (raw, after a comma).
pub(crate) fn owner_check(state: &str, hold: bool, extra: &str) -> String {
    let deadline = if state == "ok" { Utc::now() + TimeDelta::hours(1) } else { Utc::now() - TimeDelta::hours(1) };
    let comma = if extra.is_empty() { "" } else { "," };
    format!(
        r#"{{"state":"{state}","deadline":"{}","interval_seconds":86400,"failures":0,"hold":{hold}{comma}{extra}}}"#,
        format_ts(deadline)
    )
}

impl State {
    /// See [`FakeVault::lock_vault`].
    fn lock_now(&mut self, reason: Option<&str>) -> DateTime<Utc> {
        let mut b = Builder::new();
        if let Some(id) = &self.unlock_id {
            b = b.string("unlock_id", id);
        }
        if let Some(r) = reason {
            b = b.string("reason", r);
        }
        let mut m = self.inner("vault.locking", None, b.finish());
        m.exp = Some(m.ts + TimeDelta::seconds(60));
        let ts = m.ts;
        self.send(m);
        self.locked = true;
        ts
    }

    /// The vault's clock: now, but at least 1 ms after the last message it
    /// stamped (#90), so two of its messages never share a `ts` by chance.
    /// In whole milliseconds, as on the wire.
    fn now(&mut self) -> DateTime<Utc> {
        let wire = parse_ts(&format_ts(Utc::now())).expect("a wire ts");
        let t = wire.max(self.last_ts + TimeDelta::milliseconds(1));
        self.last_ts = t;
        t
    }

    /// Put an inner message from the vault in the device's mailbox.
    fn send(&mut self, mut inner: Inner) {
        self.last_ts = self.last_ts.max(inner.ts);
        let payload = self.epoch.seal(&mut inner).expect("seal");
        self.n += 1;
        self.mailbox.push(Message {
            msg_id: format!("m{}", self.n),
            deposited_at: String::new(),
            sender: encode_key(&self.vault_relay.verifying_key()),
            jti: None,
            payload,
        });
        self.landed.notify_waiters();
    }

    /// A message stamped by the vault's clock.
    fn inner(&mut self, kind: &str, response: Option<Response>, body: String) -> Inner {
        let ts = self.now();
        Self::inner_at(kind, response, body, ts)
    }

    fn inner_at(kind: &str, response: Option<Response>, body: String, ts: DateTime<Utc>) -> Inner {
        Inner { id: new_ulid(ts).expect("ulid"), kind: kind.into(), ts, seq: None, response, exp: None, features: None, body: Zeroizing::new(body) }
    }

    fn session_body(id: &str, exp: DateTime<Utc>) -> String {
        Builder::new().string("session_id", id).string("expires_at", &format_ts(exp)).finish()
    }

    fn status_body(&self) -> String {
        let mut b = Builder::new();
        if let Some(id) = &self.unlock_id {
            b = b.string("unlock_id", id);
        }
        if let Some(oc) = &self.owner_check {
            b = b.raw("owner_check", oc);
        }
        if !self.absent {
            b = match &self.session {
                None => b.raw("session", "null"),
                Some((id, exp)) => b.raw("session", &Self::session_body(id, *exp)),
            };
        }
        b.finish()
    }
}

/// The fake vault, shared with its transport.
impl<T: Transport, C: vettid_device::pairing::Clock> Link<T, C> {
    /// A test's own `vault.status` read: on a failure, says the read's
    /// error and the store's own (a save that failed, and why), so a
    /// failure on a busy machine tells what it was.
    pub(crate) async fn read_status_in_test(&mut self) {
        let started = std::time::Instant::now();
        if let Err(e) = self.read_status().await {
            panic!("vault.status: {e:?} after {:?}; the store's error: {:?}", started.elapsed(), self.store.take_failure());
        }
    }
}

/// How long a link over the fake vault waits for an answer (the app: 30 s).
/// A request the vault leaves unanswered on purpose (an end it ignores)
/// waits this long; one it answers must be answered within it even on a
/// busy machine, where 1 s was too short for `vault.status`.
pub(crate) const FAKE_ANSWER_WAIT: TimeDelta = TimeDelta::seconds(3);

#[derive(Clone)]
pub(crate) struct FakeVault(Arc<Mutex<State>>);

impl FakeVault {
    /// A paired device in `dir` (its state saved through the device store
    /// with test keys) and its open [`Link`] against this vault.
    pub(crate) fn paired(dir: &std::path::Path) -> (FakeVault, Link<FakeVault, SystemClock>) {
        Self::paired_with(dir, false)
    }

    /// [`FakeVault::paired`], its session as if the app had been running
    /// [`vettid_device::session::DRAIN_AFTER`]: a short batch proves the mailbox read to its end
    /// (§8.6 settles a refusal at once). A fresh one waits that long.
    pub(crate) fn paired_running(dir: &std::path::Path) -> (FakeVault, Link<FakeVault, SystemClock>) {
        let (vault, mut link) = Self::paired(dir);
        link.session.opened_earlier_for_tests(vettid_device::session::DRAIN_AFTER);
        (vault, link)
    }

    /// [`FakeVault::paired`], with a `device.session.end` stored unanswered
    /// by an earlier run if `end_pending`.
    pub(crate) fn paired_with(dir: &std::path::Path, end_pending: bool) -> (FakeVault, Link<FakeVault, SystemClock>) {
        Self::paired_with_vault(dir, end_pending, |_| {})
    }

    /// [`FakeVault::paired_with`], with the stored vault record changed by
    /// `edit` first (its identity links, a conflict, a refusal time).
    pub(crate) fn paired_with_vault(dir: &std::path::Path, end_pending: bool, edit: impl FnOnce(&mut VaultRecord)) -> (FakeVault, Link<FakeVault, SystemClock>) {
        let now = Utc::now();
        let sched = Schedule::derive(&[1; 32], &[2; 32], [3; 32], [4; 32]);
        let (mut device, mut vault) = (
            Epoch::new(&sched, Role::Initiator, 2, POLICY_VAULT_TO_DEVICE, now),
            Epoch::new(&sched, Role::Responder, 2, POLICY_VAULT_TO_DEVICE, now),
        );
        device.activate(now);
        vault.activate(now);
        let vault_relay = SigningKey::from_bytes(&[9; 32]);
        let vault_ik = SigningKey::from_bytes(&[8; 32]);
        let kem = PrivateKey::from_seed(&[7; 32]).expect("kem");
        let state = DeviceState {
            ik_seed: Zeroizing::new([5; 32]),
            kem_seed: Zeroizing::new([6; 32]),
            relay_seed: Zeroizing::new([4; 32]),
            relay_url: VAULT_RELAY.into(),
            vault: {
                let mut v = VaultRecord::paired(
                    vault_ik.verifying_key(),
                    kem.public().clone(),
                    RelayAddr { url: VAULT_RELAY.into(), mailbox: mailbox_id(&vault_relay.verifying_key()), pk: vault_relay.verifying_key() },
                );
                edit(&mut v);
                v
            },
            vault_token: Zeroizing::new("test-token".into()),
            vault_token_exp: now + TimeDelta::days(20),
            issued_exp: now + TimeDelta::days(20),
            phase: Phase::Paired,
            pairing_deadline: now,
            device_id: Some("dev-1".into()),
            vault_id: Some("vault-1".into()),
            epoch: device.snapshot(),
            epoch_confirmed: true,
            confirmed: None,
            confirmed_gone: None,
            confirm_queued_at: None,
            retired: Vec::new(),
            awaiting: Vec::new(),
            seen: Default::default(),
            seen_inner: Default::default(),
            outbox: Vec::new(),
            asked: Default::default(),
            asked_kinds: Default::default(),
            refused: false,
            refused_tokens: Default::default(),
            unlinked: None,
            inbox: Vec::new(),
            access_end: end_pending.then(|| PendingEnd { id: new_ulid(now).expect("ulid"), session_id: None, attempts: 1 }),
            access_end_unreadable: false,
        };
        let mut store = device_store::tests::store_for_tests(dir);
        state.save(&mut store).expect("save");
        let fake = FakeVault(Arc::new(Mutex::new(State {
            epoch: vault,
            long_poll: false,
            landed: Arc::default(),
            vault_relay,
            mailbox: Vec::new(),
            session: None,
            revoked: false,
            revoked_tokens: Vec::new(),
            end_mode: EndMode::Answer,
            absent: false,
            on_request: None,
            deny: false,
            collects: 0,
            waits: Vec::new(),
            stall: None,
            deposit_stall: None,
            ack_stall: None,
            clock_skew: false,
            answers: std::collections::HashMap::new(),
            asked_ids: Vec::new(),
            n: 0,
            unlock_id: Some(UNLOCK_1.into()),
            owner_check: Some(owner_check("ok", false, "")),
            locked: false,
            held: false,
            offline: false,
            deposits_fail: false,
            deposited: Vec::new(),
            deposited_ids: Vec::new(),
            last_ts: now - TimeDelta::minutes(1),
            after_request: None,
            request_window: None,
        })));
        let t = fake.clone();
        let session = Session::open(&mut store, move |_| t, SystemClock).expect("open").expect("paired");
        let mut link = Link::new(session, store);
        link.access = Access::with_timeout(FAKE_ANSWER_WAIT);
        // Its tests are not the sweep's: this vault answers no call.list
        // unless a test scripts one.
        link.calls.skip_sweep();
        (fake, link)
    }

    /// [`FakeVault::paired`], collecting through one task ([`Pumped`],
    /// DD5) over a vault whose collects long-poll.
    pub(crate) fn pumped(dir: &std::path::Path) -> (FakeVault, Link<Pumped<FakeVault>, SystemClock>) {
        let (fake, link) = Self::paired(dir);
        fake.lock().long_poll = true;
        let Link { store, .. } = link;
        let t = fake.clone();
        let mut link = Link::open_with(store, move |_| t).map_err(|e| e.0).expect("open").expect("paired");
        link.access = Access::with_timeout(FAKE_ANSWER_WAIT);
        link.calls.skip_sweep();
        (fake, link)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    /// The session `vault.status` names from now on.
    pub(crate) fn set_session(&self, s: Option<(&str, DateTime<Utc>)>) {
        self.lock().session = s.map(|(id, t)| (id.to_string(), t));
    }

    /// Refuse every deposit from now on; with `unlink`, first put a
    /// `device.unlinked` in the device's mailbox.
    pub(crate) fn revoke(&self, unlink: bool) {
        let mut s = self.lock();
        s.revoked = true;
        if unlink {
            let m = s.inner("device.unlinked", None, "{}".into());
            s.send(m);
        }
        s.collects = 0;
    }

    /// Refuse the deposits under `token` from now on (§8.6: a refusal names
    /// one token). The device's first token is `test-token`.
    pub(crate) fn revoke_token(&self, token: &str) {
        let mut s = self.lock();
        s.revoked_tokens.push(token.into());
        s.collects = 0;
    }

    /// A new standing token for the device, signed by the vault's relay
    /// key, put in the device's mailbox as `relay.token.issued`; returned.
    pub(crate) fn issue_token(&self) -> String {
        let vault_relay = SigningKey::from_bytes(&[9; 32]);
        let device_relay = SigningKey::from_bytes(&[4; 32]).verifying_key();
        let (token, _) = vettid_device::token::mint_for_vault(&vault_relay, VAULT_RELAY, &device_relay, Utc::now(), 0).expect("mint");
        let body = vettid_vms::strict_json::Builder::new().string("kind", "standing").string("token", token.as_str()).finish();
        let mut s = self.lock();
        let m = s.inner("relay.token.issued", None, body);
        s.send(m);
        token.as_str().to_string()
    }

    /// Put a vault event, stamped `ts`, in the device's mailbox.
    pub(crate) fn event(&self, kind: &str, body: &str, ts: DateTime<Utc>) {
        let m = State::inner_at(kind, None, body.into(), ts);
        self.lock().send(m);
    }

    /// Put a vault event stamped by the vault's clock in the mailbox, with
    /// `exp` (an ephemeral type needs one, §8.5); returns its `ts`.
    pub(crate) fn event_now(&self, kind: &str, body: &str, exp: Option<DateTime<Utc>>) -> DateTime<Utc> {
        let mut s = self.lock();
        let mut m = s.inner(kind, None, body.into());
        m.exp = exp;
        let ts = m.ts;
        s.send(m);
        ts
    }

    /// Answer the next `device.session.request`, then grant `session` (and
    /// name it in `vault.status`).
    pub(crate) fn grant_on_request(&self, session: (&str, DateTime<Utc>)) {
        self.lock().on_request = Some((session.0.to_string(), session.1));
    }

    /// Answer the next `device.session.request`, then deny it.
    pub(crate) fn deny_on_request(&self) {
        self.lock().deny = true;
    }

    /// How `device.session.end` is treated from now on.
    pub(crate) fn end_mode(&self, m: EndMode) {
        self.lock().end_mode = m;
    }

    /// `vault.status` without its `session` member from now on.
    pub(crate) fn absent_session_member(&self) {
        self.lock().absent = true;
    }

    /// The `unlock_id` `vault.status` names from now on (`None`: none).
    pub(crate) fn set_unlock_id(&self, id: Option<&str>) {
        self.lock().unlock_id = id.map(str::to_string);
    }

    /// `vault.status`'s `owner_check` from now on (raw; `None`: none).
    /// [`owner_check`] makes one.
    pub(crate) fn set_owner_check(&self, oc: Option<String>) {
        self.lock().owner_check = oc;
    }

    /// Hold: `owner_check` `held` in `vault.status`, with `extra` members,
    /// and every request but `vault.status` and `device.session.end`
    /// answered `owner_check_required` (§3.6.3). `false`: back to `ok`.
    pub(crate) fn hold(&self, on: bool, extra: &str) {
        let mut s = self.lock();
        s.held = on;
        s.owner_check = Some(if on { owner_check("held", true, extra) } else { owner_check("ok", false, "") });
    }

    /// Lock: send `vault.locking {unlock_id, reason?}` naming the current
    /// unlock (exp 60 s ahead, §10.2), then answer nothing. Returns the
    /// notice's `ts`.
    pub(crate) fn lock_vault(&self, reason: Option<&str>) -> DateTime<Utc> {
        self.lock().lock_now(reason)
    }

    /// Lock without a notice (the vault skipped it, or it expired before
    /// it was collected): answer nothing from now on.
    pub(crate) fn lock_silently(&self) {
        self.lock().locked = true;
    }

    /// Unlock under a new `unlock_id`: answering again.
    pub(crate) fn unlock(&self, id: &str) {
        let mut s = self.lock();
        s.locked = false;
        s.unlock_id = Some(id.into());
    }

    /// What happens once the next `device.session.request` is answered.
    pub(crate) fn after_request(&self, a: AfterRequest) {
        self.lock().after_request = Some(a);
    }

    /// Session requests lapse `window` after their answer (their `exp`).
    pub(crate) fn request_window(&self, window: TimeDelta) {
        self.lock().request_window = Some(window);
    }

    /// Deposits refused for now with a `503` (`true`), collects still
    /// answered; or back (`false`).
    pub(crate) fn fail_deposits(&self, on: bool) {
        self.lock().deposits_fail = on;
    }

    /// Out of reach (`true`) or back (`false`).
    pub(crate) fn offline(&self, on: bool) {
        self.lock().offline = on;
    }

    /// How many collects since [`FakeVault::revoke`].
    pub(crate) fn collects(&self) -> usize {
        self.lock().collects
    }

    /// Answer every request of type `kind` with `a`: `Ok(body)` or
    /// `Err(code)`.
    pub(crate) fn answer(&self, kind: &str, a: Result<&str, &str>) {
        self.lock().answers.insert(kind.to_string(), a.map(str::to_string).map_err(str::to_string));
    }

    /// Answer requests of `kind` no more: they are taken and left unanswered.
    pub(crate) fn unanswer(&self, kind: &str) {
        self.lock().answers.remove(kind);
    }

    /// The inner ids of the messages of `kind` the relay took, each once, in
    /// order (a retry under the same id is the same message to the vault,
    /// §8.2).
    pub(crate) fn deposited_ids(&self, kind: &str) -> Vec<String> {
        let s = self.lock();
        let mut out: Vec<String> = Vec::new();
        for (k, i) in s.deposited.iter().zip(&s.deposited_ids) {
            if k == kind && !out.contains(i) {
                out.push(i.clone());
            }
        }
        out
    }

    /// Make each deposit wait `d` first.
    pub(crate) fn stall_deposits(&self, d: Option<std::time::Duration>) {
        self.lock().deposit_stall = d;
    }

    /// Make each ack wait `d` first.
    pub(crate) fn stall_acks(&self, d: Option<std::time::Duration>) {
        self.lock().ack_stall = d;
    }

    /// Refuse deposits for this computer's clock.
    pub(crate) fn refuse_clock(&self, on: bool) {
        self.lock().clock_skew = on;
    }

    /// Make each collect wait `d` first (`None`: answer at once).
    pub(crate) fn stall(&self, d: Option<std::time::Duration>) {
        self.lock().stall = d;
    }

    /// The inner id and exp of each scripted request answered.
    pub(crate) fn asked_ids(&self) -> Vec<(String, Option<DateTime<Utc>>)> {
        self.lock().asked_ids.clone()
    }

    /// The `wait` of every collect so far.
    pub(crate) fn waits(&self) -> Vec<u64> {
        self.lock().waits.clone()
    }

    /// The type of every message the relay took from the device.
    pub(crate) fn deposited(&self) -> Vec<String> {
        self.lock().deposited.clone()
    }
}

impl Transport for FakeVault {
    async fn register(&self, _base: &str) -> Result<Registration, RelayError> {
        Err(RelayError::Invalid)
    }

    async fn deposit(&self, _base: &str, _mailbox: &str, token: &Token, payload: &[u8]) -> Result<String, DepositError> {
        let stall = self.lock().deposit_stall;
        if let Some(d) = stall {
            tokio::time::sleep(d).await;
        }
        let mut s = self.lock();
        if s.clock_skew {
            return Err(DepositError { error: RelayError::ClockSkew { server_date: Some(0) }, possibly_delivered: false });
        }
        if s.offline {
            return Err(DepositError { error: RelayError::Connect, possibly_delivered: false });
        }
        if s.deposits_fail {
            let error = RelayError::Relay { status: 503, code: "unavailable".into(), retry_after: None, quota: None };
            return Err(DepositError { error, possibly_delivered: false });
        }
        if s.revoked || s.revoked_tokens.iter().any(|t| t == token.as_str()) {
            let error = RelayError::Relay { status: 403, code: "token_revoked".into(), retry_after: None, quota: None };
            return Err(DepositError { error, possibly_delivered: false });
        }
        let env = Envelope::parse(payload).expect("an envelope");
        let inner = s.epoch.open(&env).expect("under the session epoch");
        s.deposited.push(inner.kind.clone());
        s.deposited_ids.push(inner.id.clone());
        s.n += 1;
        let taken = format!("d{}", s.n);
        if s.locked {
            // A locked vault collects nothing (§12.1): it waits at the relay.
            return Ok(taken);
        }
        let ok = |inner: &Inner| Some(Response { re: inner.id.clone(), status: Status::Ok });
        if inner.response.is_none() && s.held && !["vault.status", "device.session.end"].contains(&inner.kind.as_str()) {
            let refused = Some(Response { re: inner.id.clone(), status: Status::Error { code: "owner_check_required".into(), message: None } });
            let answer = s.inner(&inner.kind, refused, "{}".into());
            s.send(answer);
            return Ok(taken);
        }
        if inner.response.is_none() {
            if let Some(a) = s.answers.get(&inner.kind).cloned() {
                s.asked_ids.push((inner.id.clone(), inner.exp));
                let answer = match a {
                    Ok(body) => s.inner(&inner.kind, ok(&inner), body),
                    Err(code) => s.inner(&inner.kind, Some(Response { re: inner.id.clone(), status: Status::Error { code, message: None } }), "{}".into()),
                };
                s.send(answer);
                return Ok(taken);
            }
        }
        if inner.response.is_none() && inner.kind == "vault.status" {
            let body = s.status_body();
            let answer = s.inner("vault.status", ok(&inner), body);
            s.send(answer);
        }
        if inner.response.is_none() && inner.kind == "device.session.end" {
            match s.end_mode.clone() {
                EndMode::Answer => {
                    let answer = s.inner("device.session.end", ok(&inner), "{}".into());
                    s.send(answer);
                    s.session = None;
                }
                EndMode::Silent => {}
                EndMode::Replace(id, exp) => {
                    if inner.body.contains("session_id") {
                        s.session = Some((id, exp));
                    }
                }
            }
        }
        if inner.response.is_none() && inner.kind == "device.session.request" {
            let now = s.now();
            let window = s.request_window.unwrap_or(TimeDelta::minutes(5));
            let body = Builder::new().string("request_id", "req-1").string("exp", &format_ts(now + window)).finish();
            let answer = State::inner_at("device.session.request", ok(&inner), body, now);
            s.send(answer);
            if let Some((id, exp)) = s.on_request.take() {
                let grant = s.inner("device.session.granted", None, State::session_body(&id, exp));
                s.send(grant);
                s.session = Some((id, exp));
            }
            if std::mem::take(&mut s.deny) {
                let denial = s.inner("device.session.ended", None, "{\"reason\":\"denied\"}".into());
                s.send(denial);
            }
            match s.after_request.take() {
                Some(AfterRequest::Lock) => {
                    s.lock_now(None);
                }
                Some(AfterRequest::Hold(body)) => {
                    let held = s.inner("vault.held", None, body);
                    s.send(held);
                    s.held = true;
                    s.owner_check = Some(owner_check("held", true, ""));
                }
                None => {}
            }
        }
        Ok(taken)
    }

    async fn collect_since(&self, base: &str, wait: u64, max: u32) -> Result<(Vec<Message>, Option<vettid_device::order::Stamp>), RelayError> {
        vettid_device::transport::collect_at_call(self.collect(base, wait, max)).await
    }
    async fn collect(&self, _base: &str, wait_secs: u64, _max: u32) -> Result<Vec<Message>, RelayError> {
        // A relay that really stalls: the wait yields, as a network call's
        // does.
        let stall = self.lock().stall;
        if let Some(d) = stall {
            tokio::time::sleep(d).await;
        }
        let (long_poll, landed) = {
            let mut s = self.lock();
            if s.clock_skew {
                return Err(RelayError::ClockSkew { server_date: Some(0) });
            }
            if s.offline {
                return Err(RelayError::Connect);
            }
            s.collects += 1;
            s.waits.push(wait_secs);
            (s.long_poll, s.landed.clone())
        };
        if long_poll {
            let n = landed.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if self.lock().mailbox.is_empty() {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(wait_secs), n).await;
            }
        }
        Ok(std::mem::take(&mut self.lock().mailbox))
    }

    async fn ack(&self, _base: &str, _msg_id: &str) -> Result<(), RelayError> {
        let stall = self.lock().ack_stall;
        if let Some(d) = stall {
            tokio::time::sleep(d).await;
        }
        Ok(())
    }

    async fn get_claim(&self, _base: &str, _claim_id: &str) -> Result<Vec<u8>, RelayError> {
        Err(RelayError::Invalid)
    }

    async fn pair_code_salts(&self, _base: &str) -> Result<Vec<PairCodeSalt>, RelayError> {
        Err(RelayError::Invalid)
    }

    async fn pair_code_redeem(&self, _base: &str, _tags: &[(String, zeroize::Zeroizing<[u8; 32]>)]) -> Result<RedeemedClaim, RelayError> {
        Err(RelayError::Invalid)
    }
}
