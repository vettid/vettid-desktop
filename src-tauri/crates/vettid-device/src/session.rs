//! The session engine of a paired desktop (VAULT-MESSAGING §8), as the
//! vault's Go device client runs it (`client.poll`, `pollPersist`,
//! `handle`, `sendFull`, `queueLocked`, `flushOutboxLocked`, `maintain`):
//!
//! - **Sending** ([`Session::send`], [`Session::resend`],
//!   [`Session::request`], [`Session::reply`]): the message is sealed in
//!   the session's epoch (which assigns its `seq`), put in the outbox,
//!   **stored**, then deposited; `Ok` means stored. What the relay hasn't
//!   accepted stays in the outbox and is deposited again on the next send
//!   or poll, also after a restart; the vault dedupes a resend by its
//!   inner `id` (§8.2). An application retry reuses the inner id
//!   ([`Session::resend`], §8.6). Ephemeral types and `vault.lock` never
//!   enter the stored outbox (§8.5, §8.6): [`Session::send_once`] deposits
//!   them once, from memory. Nor do the [`memory_only`] types:
//!   `message.send`, whose body is message plaintext, which the desktop
//!   plan keeps off disk and out of `device.enc` (DESKTOP-REWORK-PLAN
//!   Phase 5, 5.1), and `call.start`, `call.update` and `call.answer`,
//!   which carry a call's SDP (CALLS-PLAN §14.5, exit test DT21 "Nothing
//!   stored": no SDP in the app's data folder). A `call.answer` (an event)
//!   goes with [`Session::send_once`]. A response to any of them (a
//!   `reply_unsupported`) carries no SDP and goes as usual. A memory-only request is
//!   deposited once from memory, as VAULT-MESSAGING §8.6 has a device
//!   deposit a request (the `quota_exceeded` row of its error table, the
//!   paragraph "A device" (0.88.8): "a request (§8.1) ... deposited once,
//!   outside the outbox, under the held token; they are not held"); §8.4
//!   gives no ordering guarantee ("No global or causal order is
//!   provided"), so it may pass stored entries. Only its id and the
//!   epoch's `seq` are stored, and a retry under its id is the caller's.
//! - **Receiving** ([`Session::poll`]): collect a batch; for each message,
//!   the relay `msg_id` dedupe, the vault's relay key as sender (§6.3), the
//!   epoch's keys, the freshness rules by type class (§8.4, §8.5), the
//!   inner `id` dedupe, and for a response, a request still waiting for it
//!   (§8.1; the waiting requests are stored, so a restart doesn't lose
//!   their answers). The engine answers the token messages itself (§7.2);
//!   every other message goes to the caller. The batch's effects are
//!   **stored before any message is acked** (§8.3); if storing fails,
//!   nothing is acked, everything rolls back, and the relay delivers the
//!   batch again.
//! - **Tokens** (§7.2): a fresh standing token for the vault when the one
//!   this device issued has less than 10 days left, and a refresh request
//!   when the vault's token to this device has less than 3.
//! - **A refused token** (`token_revoked`, §8.6) names that token: it is
//!   marked refused (stored, by its `jti`, until its `exp`), the mailbox
//!   is collected once at once (`wait=0`) and handled as always, and if a
//!   token not refused is held then, the refused deposit goes once more
//!   under it, with the same inner id (an outbox entry: the same sealed
//!   envelope), while its `exp` hasn't passed. With none, or that one
//!   refused too, the device is **refused**: nothing more is sent, but it
//!   keeps collecting, where a `device.unlinked` may still wait, and a
//!   later token it takes from the vault clears the refusal (never one the
//!   vault's `device.unlinked` made). A token marked refused is never
//!   deposited under, or taken, again. A collect that fails decides
//!   nothing: the round goes on at the next deposit or the next collect,
//!   also after a restart.
//! - **A message without `re` of a type the caller doesn't know** must be
//!   answered with `unsupported_type` (§5.3): the caller does that with
//!   [`Session::reply_unsupported`].
//!
//! - **Rekeys** (§6.5), which the vault starts on every unlock and every 7
//!   days; this device only answers them, as the vault's device client
//!   does (`handle`, `handleRekey`, `pruneAwaiting`):
//!   - an `hs.init` under the current epoch is answered once: its
//!     `hs.resp` goes into the stored outbox, tagged with the `hs.init`'s
//!     inner id, and that id counts as handled only once the relay has
//!     taken the `hs.resp` (§6.3: one `hs.resp` per `hs.init`). A
//!     retransmitted `hs.init` is skipped while its answer is queued, and
//!     after;
//!   - the waiting responders are stored (at most [`MAX_AWAITING`]; the
//!     oldest is aborted), and aborted after 16 days. Aborting one takes its
//!     `hs.resp` out of the outbox if it is still there, and an `hs.resp`
//!     that leaves the outbox unsent (refused, evicted, expired) aborts its
//!     responder. A responder aborted at the cap **after** its `hs.resp`
//!     went out can strand that rekey (the vault would finish an epoch this
//!     device no longer holds the keys of); that is safe while the vault
//!     starts a new rekey only after the last one has ended, as it does;
//!   - **a message of the new epoch before its `hs.fin` is left unacked,
//!     and not marked seen** (§6.3, 0.23.0): the relay delivers it again
//!     once `hs.fin` has established the epoch. So is an `hs.fin` refused
//!     only because its `ts` is ahead of this device's clock
//!     (`ClockFuture`): only the vault can make it, and it doesn't send it
//!     again. **This is stricter than the vault's Go device client**, which
//!     acks and drops it; other clients should do the same as here;
//!   - `hs.fin` (once `sig_I` verifies) makes the new epoch current: the
//!     old one's send key and `rk` are deleted, and its receive key is
//!     kept 16 days for late messages. An `hs.fin` or `hs.resp` that
//!     arrives again later is ignored.
//!
//! - **The stored inbox**: events that change this device's state
//!   ([`INBOX_TYPES`]: `device.unlinked`) are stored in
//!   the same batch, before their ack, and [`Session::poll`] returns each
//!   of them (again after every restart) until the caller calls
//!   [`Session::handled`]. At most [`INBOX_CAP`]: past it, such an event is
//!   left unacked (the relay keeps it) rather than dropped. Other events
//!   are acked, then returned, so a crash before the caller acts on them
//!   loses them. Inbox events come first in what a poll returns, and they
//!   are returned even when the relay can't be reached. An event left
//!   unacked over the cap is kept only as long as the relay keeps it and
//!   its epoch's receive key lasts (16 days); `device.unlinked` is never
//!   held back by the cap.
//! - **`device.unlinked`** (§7.4, §8.6): the device is refused at once
//!   (nothing more is sent, the outbox is dropped and reported, waiting
//!   rekeys end, and a [`Session::request`] in progress returns `Refused`)
//!   and [`Session::unlinked`] says so from then on, with the reason. A
//!   later one, any other inbox event (also those already waiting), and
//!   any `identity.rotate`, is acked and dropped: the app never acts on a
//!   removed device. **The reason comes from the vault: the app maps it to
//!   the known values (none for a plain unlink, `transferred`,
//!   `replaced`, `vault_deleted`) and never shows it raw.** The engine **doesn't erase**
//!   anything: the app decides, by the reason, what to erase and what to
//!   tell the person (§6.7.1; §12.5 adds a confirmation for
//!   `vault_deleted` on a phone). The app checks [`Session::unlinked`]
//!   after [`Session::open`]. (`token_revoked` alone only refuses: it
//!   offers an erase, never makes one, §8.6.)
//!
//! - **The vault's identity rotation** (§3.4, `vettid_vms::rotation`):
//!   - only links in a message opened under the vault's session count;
//!   - an `identity.rotate` is followed as it arrives (not through the
//!     inbox, whose body limit a notice of 8 links or more passes): the new
//!     `ik`, `kem`, chain, seen links and any conflict are stored with the
//!     batch, before its ack. One an earlier build kept in the inbox is
//!     followed at [`Session::open`], before any rekey is judged;
//!   - a rekey `hs.init`'s `rotations` (S8) are resolved in memory, and
//!     the whole `hs.init` judged under the key they lead to; only then are
//!     the keys kept, with the answer, and `from.kem` must be the last
//!     link's KEM key. A refused one moves no key; its valid links are kept
//!     as seen, and a conflict recorded, once the checks that don't depend
//!     on them pass. The links are taken at the answer, not at `hs.fin`
//!     (an `identity.rotate` with the same links is followed at once
//!     anyway). That is safe because of the next rule;
//!   - whenever the vault's `ik` moves, every answer waiting for its
//!     `hs.fin` that is pinned to another key ends, with its queued
//!     `hs.resp` (also at open, for one stored): an `hs.fin` signed by a
//!     former key, from an old copy of the vault, never establishes;
//!   - a conflict (rule C, between a vault and its own device: nothing
//!     suspends) keeps the first successor and refuses the other;
//!     [`Session::vault_conflict`] says so until the member acts;
//!   - rekeys refused for the vault's identity, or for `rotations` that
//!     can't be read, for 24 hours with none established:
//!     [`Session::vault_keys_stale`]. A late `hs.init` under a former key
//!     of the vault's own chain that leads nowhere new (its `ts` before
//!     that of the message that moved the keys) is refused without
//!     starting that clock; a newer one starts it. A refusal time ahead of the clock (set back)
//!     is brought back to now at open and at each poll;
//!   - other refusals give fixed codes ([`Session::take_rotation_refusals`]);
//!   - a stored chain that doesn't check fails [`Session::open`]
//!     (`StoreError::VaultKeys`): never read as freshly paired.
//!
//! Not yet done: `seq` gap tracking (a receiver may use `seq` to see gaps
//! and order one sender's messages for display, §8.4; nothing reads it
//! here yet).

use chrono::{DateTime, TimeDelta, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use vettid_relay::auth::decode_key;
use vettid_relay::client::{DepositError, Message, RelayError, Signed};
use vettid_relay::token::Token;
use vettid_vms::envelope::{new_ulid, Envelope, EnvelopeError, Inner, Mode, Response, Status, MAX_CLOCK_SKEW_FUTURE};
use vettid_vms::handshake::{
    answer_rekey_following, Epoch, HandshakeError, Keyring, KeyringState, RekeyConfig, Responder, ResponderState, Under, EPOCH_ID_SIZE,
    POLICY_VAULT_TO_DEVICE, RECEIVE_KEY_RETENTION, TYPE_FIN, TYPE_INIT, TYPE_RESP,
};
use vettid_vms::rotation::{parse_notice, Conflict, Followed, Rotation, RotationError};
use vettid_vms::strict_json::{self, Builder};
use zeroize::Zeroizing;

use crate::order::{Stamp, CLOCK_TOLERANCE};
use crate::pairing::Clock;
use crate::store::{DeviceState, OutboxEntry, PendingEnd, Persist, StoreError};
use crate::token::{check_from_vault, handle_of, mint_for_vault};
use crate::transport::Transport;

/// How long relay `msg_id`s and durable inner `id`s are kept (§8.2).
pub const SEEN_KEEP: TimeDelta = TimeDelta::days(16);
/// How long an ephemeral message's inner `id` is kept, at least (§8.5).
pub const EPHEMERAL_KEEP: TimeDelta = TimeDelta::minutes(10);
/// How long a request waits for its response to be accepted (the vault
/// caches responses 24 h, §8.2).
pub const ASKED_KEEP: TimeDelta = TimeDelta::hours(24);
/// How long an outbox entry is tried: the vault refuses durable messages
/// older than 16 days (§8.4).
pub const OUTBOX_MAX_AGE: TimeDelta = TimeDelta::days(16);
/// The most outbox entries kept; past it, the oldest is dropped (and
/// reported).
pub const OUTBOX_CAP: usize = 64;
/// Re-issue the vault's standing token when this much of it is left.
pub const REISSUE_BELOW: TimeDelta = TimeDelta::days(10);
/// Ask the vault for a fresh token when this much of ours is left.
pub const REFRESH_BELOW: TimeDelta = TimeDelta::days(3);
/// How often a refresh request may be repeated.
const REFRESH_EVERY: TimeDelta = TimeDelta::hours(1);
/// An interactive request's default timeout (§8.1).
pub const REQUEST_TIMEOUT: TimeDelta = TimeDelta::seconds(30);
/// The longest long-poll wait per collect.
const POLL_WAIT_SECS: i64 = 25;
/// The most messages one collect asks for: the pump's, so that a short
/// batch means the same for both.
const POLL_MAX: u32 = crate::pump::COLLECT_MAX;
/// RELAY-PROTOCOL §6.3 "A short batch": after a collect attempt that
/// failed or went unanswered (and from the start, which knows nothing of
/// the run before), a short batch shows the mailbox read to its end only
/// from a collect that started the visibility timeout (60 s at
/// vettid-relay; the session doesn't read the mailbox's own), plus the
/// longest wait ([`POLL_WAIT_SECS`]), plus 5 s, later. An empty answer to a
/// waiting collect may rest on a look up to 5 minutes earlier
/// (vettid-relay's default), so that is added too.
pub const DRAIN_AFTER: std::time::Duration = std::time::Duration::from_secs(300 + 60 + POLL_WAIT_SECS as u64 + 5);
/// Backoff before the outbox is tried again after a temporary failure.
const OUTBOX_BACKOFF: TimeDelta = TimeDelta::seconds(5);
const OUTBOX_MAX_BACKOFF: TimeDelta = TimeDelta::minutes(5);
/// After a failed collect, the next poll waits a random time up to this,
/// doubling to [`COLLECT_MAX_BACKOFF`] (full jitter; #81): a relay out of
/// reach isn't asked several times a second.
const COLLECT_BACKOFF: std::time::Duration = std::time::Duration::from_secs(1);
const COLLECT_MAX_BACKOFF: std::time::Duration = std::time::Duration::from_secs(30);

/// The ephemeral types of §8.5: they need `exp`, have no age limit, and
/// are deduped in memory only; every other type is durable.
pub const EPHEMERAL_TYPES: &[&str] =
    &["call.ice", "call.ringing", "call.keepalive", "location.update", "presence.ping", "presence.pong", "presence.result", "vault.locking"];

/// Whether `kind` is durable (§8.5).
pub fn durable(kind: &str) -> bool {
    !EPHEMERAL_TYPES.contains(&kind)
}

/// Whether `kind` may wait in the stored outbox: not an ephemeral type,
/// not `vault.lock`, which "MUST NOT" be put in an outbox that outlives
/// the attempt (§8.6), and not a [`memory_only`] request.
pub fn outbox_allowed(kind: &str) -> bool {
    durable(kind) && kind != "vault.lock" && !memory_only(kind)
}

/// Whether `kind`'s body never reaches the store: a request whose body is
/// message plaintext (`message.send`, §10.5), and the call messages that
/// carry an SDP ([`MEMORY_ONLY_REQUESTS`], [`MEMORY_ONLY_EVENTS`]). For
/// `message.send`: the desktop
/// plan's rule that message plaintext is never written to disk or to
/// `device.enc` (DESKTOP-REWORK-PLAN Phase 5, 5.1). It is sealed and
/// deposited once from memory, as VAULT-MESSAGING §8.6 has a device
/// deposit a request (the `quota_exceeded` row of its error table, the
/// paragraph "A device" (0.88.8): "a request (§8.1) ... deposited once,
/// outside the outbox, under the held token; they are not held"; §8.4
/// gives no ordering guarantee). Its id is armed and stored (not its
/// body), so a late answer is still taken, and a retry under that id
/// ([`Session::request_again`]) is the caller's.
pub fn memory_only(kind: &str) -> bool {
    MEMORY_ONLY_REQUESTS.contains(&kind) || MEMORY_ONLY_EVENTS.contains(&kind)
}

/// The [`memory_only`] requests: `message.send` (message plaintext),
/// `call.start` and `call.update` (a call's SDP; CALLS-PLAN §14.5, DT21).
pub const MEMORY_ONLY_REQUESTS: &[&str] = &["message.send", "call.start", "call.update"];

/// The [`memory_only`] events: `call.answer` (a call's SDP). Deposited
/// once from memory by [`Session::send_once`]; a durable type, so its
/// `exp` is optional. One that may have arrived (`MaybeSent`) is never
/// sent again: a repeat has a new id, and the vault would end the call
/// for this device (`unavailable`).
pub const MEMORY_ONLY_EVENTS: &[&str] = &["call.answer"];

/// The longest `exp` ahead of now a `vault.lock` may carry (§8.6).
pub const VAULT_LOCK_MAX_EXP: TimeDelta = TimeDelta::seconds(60);

/// The event types that change this device's state: stored in the inbox
/// until the app has handled them. (`identity.rotate` is followed here, as
/// it arrives: [`IDENTITY_ROTATE`].)
#[cfg(not(test))]
pub const INBOX_TYPES: &[&str] = &["device.unlinked"];
/// In tests, also `test.inbox`: the inbox's rules (its cap, its body limit,
/// a restart) with an event that, unlike `device.unlinked`, isn't terminal.
#[cfg(test)]
pub const INBOX_TYPES: &[&str] = &["device.unlinked", "test.inbox"];
/// The vault's identity rotation (§3.4): followed as it arrives, its result
/// stored with the batch, before its ack.
pub const IDENTITY_ROTATE: &str = "identity.rotate";
/// How long rekeys may keep being refused for the vault's identity or its
/// links before [`Session::vault_keys_stale`] says so: the vault rekeys at
/// an unlock and every 7 days, and a rekey carries the whole chain (S8),
/// so one refused for it doesn't settle by itself.
pub const VAULT_KEYS_STALE_AFTER: TimeDelta = TimeDelta::hours(24);
/// At most this many refusal codes are kept until taken
/// ([`Session::take_rotation_refusals`]).
pub const MAX_ROTATION_REFUSALS: usize = 32;
/// The most events the inbox holds; past it, one more is left unacked.
pub const INBOX_CAP: usize = 64;
/// The largest body an inbox event may have; a larger one is left unacked,
/// like one over the cap (a `device.unlinked` still unlinks, kept with its
/// reason only).
pub const INBOX_MAX_BODY: usize = 16 * 1024;
/// The longest `reason` kept; a longer one (or one not printable ASCII) is
/// kept as empty.
const MAX_REASON: usize = 64;
const DEVICE_UNLINKED: &str = "device.unlinked";

/// The most rekeys waiting for `hs.fin` at once; past it, the oldest is
/// aborted. The vault starts a new one only when the last is done or
/// abandoned.
pub const MAX_AWAITING: usize = 8;

const RELAY_TOKEN_ISSUED: &str = "relay.token.issued";
/// (§6.3.1) This device's confirmation of the vault's newest epoch: body
/// `{}`, under that epoch, durable, never answered.
pub const HS_CONFIRM: &str = "hs.confirm";
/// (§10.2) The capabilities this device implements, sent after each epoch
/// it activates.
pub const DEVICE_FEATURES: &str = "device.features";
/// (§10.8) The capability names this device implements, sorted: the inner
/// `features` of every message it sends its vault, and `device.features`'
/// list. Only what is implemented: `relay_follow` comes with the vault's
/// new relay address.
pub const FEATURES: &[&str] = &["hs_confirm"];
/// (§6.3.1) `hs.confirm` again, 12 days after the last one queued while
/// the current epoch is unconfirmed (the relay TTL less 2 days; never
/// scaled).
pub const CONFIRM_AGAIN: TimeDelta = TimeDelta::days(12);
/// (§6.3.1) `hs.confirm` again for a batch holding a message under the
/// confirmed epoch: at most this often.
pub const CONFIRM_SPACING: std::time::Duration = std::time::Duration::from_secs(60);
const RELAY_TOKEN_REFRESH: &str = "relay.token.refresh";
/// (§8.6) At most this many refused tokens are remembered (each until its
/// `exp`); past it, the one that ends first goes (never the held one).
pub const REFUSED_TOKENS_KEEP: usize = 16;
/// (§8.6) A round's collect reads on while batches come back full, up to
/// this many batches; past it the round stays open and decides nothing.
pub const ROUND_BATCHES: usize = 4;
/// (§8.6) A waiting request's pause between two polls that leave a round
/// open (nothing heard after the refusal yet).
const ROUND_PAUSE: std::time::Duration = std::time::Duration::from_secs(1);
/// The outbox label of a refresh request (its reply is labelled
/// `relay.token.refresh`): only the newest of each is worth sending.
const REFRESH_REQUEST: &str = "relay.token.refresh?";

/// `token_revoked` (§8.6): the relay refused the token a deposit went
/// under.
fn revoked(e: &RelayError) -> bool {
    matches!(e, RelayError::Relay { code, .. } if code == "token_revoked")
}

/// How a deposit from memory went ([`Session::deposit_vault`]).
enum Deposited {
    /// The relay's answer to the last try: never `token_revoked`.
    Answer(Result<(String, Option<Signed>), DepositError>),
    /// Not sent (again): the device is refused (`Refused`), the round's
    /// collect failed (decides nothing), the message's `exp` passed, or a
    /// store error. `last`: the refusal of the last try, if one was made.
    Stopped { why: SessionError, last: Option<RelayError> },
}

/// One collect's outcome ([`Session::collect_batch`]): the messages for the
/// caller, and the relay's error if the collect didn't get through (the
/// messages are then the stored inbox events not yet returned).
struct Collected {
    events: Vec<Inner>,
    failed: Option<RelayError>,
    /// The relay answered a collect that started after the refusal that
    /// opened a §8.6 round (none cut off at a deadline: that heard nothing).
    heard: bool,
    /// The batch came back full: more may wait behind it.
    full: bool,
    /// A short batch that proves the mailbox read to its end (`all`, see
    /// [`DRAIN_AFTER`]): fresh, and started long enough after the start
    /// and the last collect that failed or went unanswered.
    drained: bool,
    /// The relay handed out a message (even one not heard after the
    /// refusal: a pump's queue).
    any: bool,
}

impl Collected {
    /// Whether it settles a §8.6 round: heard, and the mailbox read to
    /// its end (a newer token can't wait behind it, nor be hidden by the
    /// lease of a collect whose answer was lost: RELAY-PROTOCOL §6.3 "A
    /// short batch").
    fn settles(&self) -> bool {
        self.heard && self.drained
    }
}

/// Why a session operation failed. Carries no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    /// The vault's mailbox refused this device (`token_revoked`): it has
    /// been unlinked. Nothing more is sent; polling still collects.
    Refused,
    /// A relay call failed.
    Relay(RelayError),
    /// A deposit from memory ([`Session::send_once`]) failed in a way after
    /// which it may have been stored (`possibly_delivered`): neither sent
    /// nor not sent. The caller must not show it as sent. Calling
    /// `send_once` again sends a new message (a new inner id), which the
    /// vault can't tell from this one.
    MaybeSent(RelayError),
    /// The state couldn't be stored, and what the operation changed rolled
    /// back: nothing was acked. What was deposited before the store failed
    /// stays deposited: a flush stops at the entry it couldn't record (it
    /// stays queued, marked as maybe stored if it was deposited), and a
    /// refusal that couldn't be recorded is met again at the next call.
    Store(StoreError),
    /// Sealing failed.
    Seal(HandshakeError),
    /// A request had no response within its timeout.
    TimedOut,
    /// This type may not wait in the stored outbox (an ephemeral type, or
    /// `vault.lock`): use [`Session::send_once`]. A [`memory_only`] request
    /// goes only as a request, a memory-only event only by `send_once`.
    NotQueueable,
    /// `send_once` takes an ephemeral type with an `exp` in the future, or
    /// `vault.lock` with an `exp` at most 60 s ahead (§8.5, §8.6).
    BadExp,
}

impl SessionError {
    /// The relay refused this computer's clock (`timestamp_stale`, #107):
    /// `Some`, with the relay's `Date` (Unix seconds) if it gave one.
    /// SECURITY: that date is for telling the person only.
    pub fn clock_skew(&self) -> Option<Option<i64>> {
        match self {
            Self::Relay(RelayError::ClockSkew { server_date }) | Self::MaybeSent(RelayError::ClockSkew { server_date }) => Some(*server_date),
            _ => None,
        }
    }
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused => f.write_str("session: this device was removed from the vault"),
            Self::Relay(e) => write!(f, "session: {e}"),
            Self::MaybeSent(e) => write!(f, "session: may have been sent: {e}"),
            Self::Store(e) => write!(f, "session: {e}"),
            Self::Seal(e) => write!(f, "session: {e}"),
            Self::TimedOut => f.write_str("session: no response in time"),
            Self::NotQueueable => f.write_str("session: this message type is sent once, not queued"),
            Self::BadExp => f.write_str("session: this message type needs a valid exp"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<StoreError> for SessionError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<RelayError> for SessionError {
    fn from(e: RelayError) -> Self {
        Self::Relay(e)
    }
}

/// What [`Session::send_call_once`] may send: the call engine's two
/// messages that go once, from memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallSend {
    Answer,
    Keepalive,
}

/// What [`Session::send_call_request`] may send: the call driver's
/// requests, each once from memory, never waited for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallRequest {
    /// `call.start`.
    Start,
    /// `call.update`.
    Update,
    /// `call.list` (the vault's level, the sweep of stale calls).
    List,
    /// `connection.get` (the other member of a call).
    Connection,
}

/// A paired desktop's session with its vault. `Debug` prints nothing
/// secret.
pub struct Session<T: Transport, C: Clock> {
    transport: T,
    clock: C,
    state: DeviceState,
    /// The current epoch and the previous ones' receive keys.
    keys: Keyring,
    /// Rekeys answered, waiting for `hs.fin`, oldest first.
    awaiting: Vec<Waiting>,
    /// Inbox events already returned by this session (after a restart,
    /// all of them are returned again).
    returned: std::collections::HashSet<String>,
    relay_key: SigningKey,
    /// Messages for the caller not yet returned (from inside `request`).
    /// Their batch is already stored and acked: they aren't dropped by an
    /// error here, but a crash before the caller acts loses them.
    held: Vec<Inner>,
    /// Messages of a new epoch that came before its `hs.fin`, unacked: in
    /// memory only, at most [`DEFERRED_KEEP`], handled again after the
    /// next batch (which may bring the `hs.fin`), so one that overtook it
    /// doesn't wait for its lease. Dropped unacked with the session (the
    /// relay delivers them again); one past the cap is left to its lease.
    deferred: Vec<Message>,
    /// Outbox entries dropped without delivery (evicted, refused by the
    /// relay for good, or expired), by `type`, until taken.
    dropped: Vec<String>,
    /// Outbox entries removed after a failure after which they may have
    /// been stored (`possibly_delivered`), by `type`, until taken.
    maybe_sent: Vec<String>,
    /// Something changed that must be stored with the batch.
    dirty: bool,
    /// The outbox isn't tried before this (a backoff, or the relay's
    /// `retry_after`, §8.6): no send or poll moves it earlier. `None`: no
    /// hold. A monotonic instant, not this session's clock (#105): the hold
    /// is a span of time, and a wall clock set back would otherwise stop
    /// the outbox for about the size of the step.
    hold_until: Option<tokio::time::Instant>,
    /// The hold came only from failing to reach the relay (a connect or
    /// transport error, no `retry_after`), or from the relay refusing this
    /// computer's clock (#107): released once a collect gets through (#86).
    /// A hold from the relay's own answer (a 5xx, a 429) is kept, so the
    /// outbox backoff still spaces those out.
    hold_releasable: bool,
    /// The relay refused this computer's clock (#107): `Some` after its
    /// last signed call was refused as `timestamp_stale`, with how far this
    /// clock seemed to be from the relay's (seconds, local minus relay) when
    /// the answer had a `Date`. Cleared by the next signed call the relay
    /// takes. In memory only. SECURITY: display only, never used to adjust
    /// a timestamp or a check.
    clock_refused: Option<Option<i64>>,
    /// The newest signed call the relay took from this clock (#107): a
    /// deposit, or a collect counted as evidence after the last refusal,
    /// stamped when it was signed. It confirms the clock only while the
    /// clock is still the one it was signed with ([`Stamp::holds`]): a step,
    /// noticed or not, ends it. Judged in one place, `flush`, which then
    /// trusts this clock to give up on an outbox entry stamped ahead of it.
    /// Cleared by a refusal.
    clock_seen: Option<Stamp>,
    /// See [`COLLECT_BACKOFF`].
    collect_backoff: std::time::Duration,
    /// The last collect failed: the next one doesn't long-poll (`wait`
    /// 0), so a held outbox goes out as soon as the relay is back, not a
    /// long-poll later (#86, lead review).
    probe_next: bool,
    /// A collect since this session started got through, left nothing
    /// waiting at the relay (fewer than [`POLL_MAX`] messages, and so did
    /// the relay collect behind it: a full batch may still hide a rekey),
    /// started [`DRAIN_AFTER`] or more after the session opened and after
    /// the last collect attempt that failed or went unanswered, and was
    /// stored: only then are the vault's keys judged
    /// ([`Session::vault_keys_stale`]). Never cleared.
    collected_all: bool,
    /// When this session opened (monotonic).
    opened: tokio::time::Instant,
    /// When this session's last own collect attempt that failed, or was
    /// cut off unanswered at a request's deadline, ended.
    unsure_at: Option<tokio::time::Instant>,
    /// The [`crate::order`] numbers of the last collect that failed, the
    /// last refused clock, and the outbox hold that a collect may lift:
    /// only a collect that started after each counts for it.
    fail_n: Option<u64>,
    clock_n: Option<u64>,
    hold_n: Option<u64>,
    /// (§8.6) The [`crate::order`] number of the last refusal that opened a
    /// round in this process: only a collect that started after it may
    /// settle the round (none: opened before this process, so any).
    round_n: Option<u64>,
    /// (§8.6) The `jti` of the token taken while a round was open in this
    /// process: the round's one more try, whose first refusal is final.
    /// Ended once the relay takes a deposit under it, or another token is
    /// taken. In memory only: after a restart, a refusal of that token
    /// opens a round of its own (each round needs a newer token, so they
    /// end).
    round_try: Option<String>,
    /// (§8.6) The vault's `relay.token.refresh` request kept unacked while
    /// refused: only the newest is kept, an older one is acked (it is the
    /// same ask). `kept_refresh_now`: [`Session::handle`] just kept one.
    kept_refresh: Option<String>,
    kept_refresh_now: bool,
    outbox_backoff: TimeDelta,
    refresh_sent: Option<tokio::time::Instant>,
    /// The requests this session sent lately (newest last, at most
    /// [`TRACKED_KEEP`]), for [`Session::last_request_reached`]. In memory
    /// only.
    tracked: Vec<Tracked>,
    /// The inner id of the last [`Session::request`] or
    /// [`Session::request_again`].
    last_request: Option<String>,
    /// Why identity links or a rekey's identity were refused, as fixed
    /// codes with no keys, until taken ([`Session::take_rotation_refusals`]).
    rotation_refusals: Vec<&'static str>,
    /// When `hs.confirm` was last queued for a message under the confirmed
    /// epoch ([`CONFIRM_SPACING`]). In memory only, monotonic.
    confirm_spaced: Option<tokio::time::Instant>,
    /// This batch held a message under the confirmed epoch while the
    /// current one is unconfirmed (§6.3.1): `hs.confirm` again at its end.
    confirmed_heard: bool,
}

/// How many sent requests [`Session`] tracks.
const TRACKED_KEEP: usize = 16;

/// How many messages of a new epoch [`Session`] keeps for after its
/// `hs.fin`.
pub const DEFERRED_KEEP: usize = 32;

/// A request this session sent: when the relay took its envelope (a
/// deposit answered `ok`, not a "possibly delivered"; its
/// [`crate::order`] number, taken after the answer), and whether a collect
/// that started after that got through.
struct Tracked {
    id: String,
    payload: Vec<u8>,
    deposited_at: Option<u64>,
    collected_after: bool,
}

impl<T: Transport, C: Clock> std::fmt::Debug for Session<T, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").field("epoch", self.keys.current()).field("outbox", &self.state.outbox.len()).finish_non_exhaustive()
    }
}

/// A rekey answered and waiting for `hs.fin`.
struct Waiting {
    responder: Responder,
    /// The inner id of the `hs.init` it answers (its `hs.resp` in the
    /// outbox carries it as `re`).
    init: String,
    /// The epoch it was answered from: it may establish only while that is
    /// the current or the confirmed epoch (§6.3.1).
    base: [u8; EPOCH_ID_SIZE],
}

/// Stored times fitted to `now`, so that a clock that went back (it was
/// fast when they were stored) leaves the state readable instead of
/// refused: a retired receive key is kept at most the retention from now,
/// and a waiting rekey counts as answered no later than now. The time the
/// confirmed epoch was superseded is left as it is (the keyring takes it
/// ahead of the clock): moved back, its keys would go early once the clock
/// is right again.
fn fit_ring(mut ring: KeyringState, now: DateTime<Utc>) -> KeyringState {
    for (_, until) in &mut ring.retired {
        *until = (*until).min(now + RECEIVE_KEY_RETENTION);
    }
    ring
}

fn fit_waiting((mut r, init, base): (ResponderState, String, [u8; EPOCH_ID_SIZE]), now: DateTime<Utc>) -> Result<Waiting, HandshakeError> {
    r.since = r.since.min(now);
    Ok(Waiting { responder: Responder::restore(r, now)?, init, base })
}

/// What the engine keeps across an operation, to roll back if storing
/// fails.
struct Checkpoint {
    dirty: bool,
    state: DeviceState,
    rotation_refusals: usize,
    keys: KeyringState,
    awaiting: Vec<(ResponderState, String, [u8; EPOCH_ID_SIZE])>,
    refresh_sent: Option<tokio::time::Instant>,
    confirm_spaced: Option<tokio::time::Instant>,
    dropped: usize,
    maybe_sent: usize,
}

impl<T: Transport, C: Clock> Session<T, C> {
    /// The paired device's session, if the desktop is paired
    /// ([`DeviceState::load_paired`]: a pending state is removed).
    /// `make_transport` gets this device's relay key.
    pub fn open(store: &mut impl Persist, make_transport: impl FnOnce(SigningKey) -> T, clock: C) -> Result<Option<Self>, SessionError> {
        let Some(mut state) = DeviceState::load_paired(store)? else { return Ok(None) };
        // The head of the stored queue may have been in flight when the
        // last run ended (killed mid-deposit): it may have been stored.
        // Only the head: a flush saves after each entry the relay took.
        if let Some(head) = state.outbox.first_mut() {
            head.maybe_stored = true;
        }
        let relay_key = SigningKey::from_bytes(&state.relay_seed);
        let now = clock.now();
        let ring = fit_ring(
            KeyringState { current: state.epoch.clone(), current_confirmed: state.epoch_confirmed, confirmed: state.confirmed.clone(), confirmed_gone: state.confirmed_gone, retired: state.retired.clone() },
            now,
        );
        let keys = Keyring::restore(ring, now).map_err(|_| StoreError::Corrupt)?;
        // Keys past their keep went at restore: stored now, so they leave
        // the disk too.
        let pruned = keys.snapshot().retired.len() != state.retired.len() || keys.confirmed().is_none() != state.confirmed.is_none();
        let awaiting = state.awaiting.iter().cloned().map(|w| fit_waiting(w, now)).collect::<Result<Vec<_>, _>>().map_err(|_| StoreError::Corrupt)?;
        // At most the newest MAX_AWAITING.
        let mut s = Session {
            transport: make_transport(relay_key.clone()),
            clock,
            state,
            keys,
            awaiting,
            returned: Default::default(),
            relay_key,
            held: Vec::new(),
            deferred: Vec::new(),
            dropped: Vec::new(),
            maybe_sent: Vec::new(),
            dirty: false,
            hold_until: None,
            hold_releasable: false,
            clock_refused: None,
            clock_seen: None,
            collect_backoff: COLLECT_BACKOFF,
            probe_next: false,
            collected_all: false,
            opened: tokio::time::Instant::now(),
            unsure_at: None,
            fail_n: None,
            clock_n: None,
            hold_n: None,
            round_n: None,
            round_try: None,
            kept_refresh: None,
            kept_refresh_now: false,
            outbox_backoff: OUTBOX_BACKOFF,
            refresh_sent: None,
            tracked: Vec::new(),
            last_request: None,
            rotation_refusals: Vec::new(),
            confirm_spaced: None,
            confirmed_heard: false,
        };
        // At most the newest MAX_AWAITING, the others aborted (their queued
        // hs.resp taken out of the outbox).
        s.trim_awaiting();
        // An identity.rotate an earlier build kept in the inbox is followed
        // now, before any rekey is judged, and taken out; and a refusal time
        // ahead of the clock (set back since) is brought back to now. Both
        // stored at once.
        let followed = s.follow_stored_notices();
        // §8.6: a refusal stored by an earlier build, which named no token.
        let marked = s.migrate_stored_refusal(now);
        // A waiting answer pinned to another key than the vault's now
        // (§3.4): its hs.fin must not establish.
        let ik = s.state.vault.ik;
        s.abort_waiting(|w| w.responder.verify_ik() != &ik);
        // A waiting answer from an epoch that is neither current nor
        // confirmed any more (§6.3.1) mustn't establish either.
        s.abort_stale_bases();
        if (pruned | followed | marked | s.refused_since_not_ahead(now) | s.confirm_queued_not_ahead(now) | s.dirty) && s.save(store).is_err() {
            // Not stored now: it stays dirty and goes with the next batch.
            // Until then the stored inbox still holds the notices, so a
            // restart follows them again. A refused save mustn't fail the
            // unlock (Windows refuses one now and then).
            s.dirty = true;
        }
        Ok(Some(s))
    }

    /// Abort the oldest waiting rekeys past [`MAX_AWAITING`].
    fn trim_awaiting(&mut self) {
        while self.awaiting.len() > MAX_AWAITING {
            let oldest = self.awaiting[0].init.clone();
            self.abort_waiting(|w| w.init == oldest);
        }
    }

    /// An outbox entry that leaves unsent (evicted, refused for good,
    /// expired, the device refused or unlinked): reported as not sent, or
    /// as "may have been sent" if a deposit of it may have been stored
    /// ([`OutboxEntry::maybe_stored`]); and if it is an `hs.resp`, its
    /// rekey can't be finished and stops waiting (the `hs.init` is left to
    /// be answered again).
    ///
    /// An `hs.resp` that may have been stored is treated as taken: the
    /// vault may be finishing that rekey, so its `hs.init` counts as
    /// handled and the rekey keeps waiting for its `hs.fin`. That includes
    /// one never sent that was the stored head after a restart (see
    /// `open`). If the vault never got it, it starts a new rekey: a new
    /// `hs.init` (a new id) is answered, and establishing it ends this one
    /// (as does the cap of [`MAX_AWAITING`]).
    fn lost(&mut self, e: OutboxEntry) {
        // An hs.confirm that surely never went no longer counts as queued:
        // the next maintain queues one again (§6.3.1).
        // The next one waits a minute from now (see `maintain`).
        if e.kind == HS_CONFIRM && !e.maybe_stored {
            self.state.confirm_queued_at = None;
            self.confirm_spaced = Some(tokio::time::Instant::now());
        }
        if e.maybe_stored {
            if let Some(init) = e.re {
                let until = self.clock.now() + SEEN_KEEP;
                self.state.seen_inner.insert(init, until);
            }
            self.maybe_sent.push(e.kind);
        } else {
            if let Some(init) = &e.re {
                self.abort_waiting(|w| w.init == *init);
            }
            self.dropped.push(e.kind);
        }
    }

    /// `token_revoked`: this device is refused from now on, and what waits
    /// in the outbox leaves unsent but the vault's upkeep answers
    /// ([`Session::lose_outbox_but_upkeep`]) (reported, see [`Session::lost`]), with
    /// `in_flight` (a message from memory that may have been stored) as
    /// "may have been sent"; then stored. If that can't be stored, all of
    /// it rolls back (nothing reported twice) and the refusal is met again
    /// at the next call.
    fn refuse(&mut self, store: &mut impl Persist, in_flight: Option<String>) -> Result<(), StoreError> {
        let cp = self.checkpoint();
        self.state.refused = true;
        self.lose_outbox_but_upkeep();
        self.maybe_sent.extend(in_flight);
        if let Err(e) = self.save(store) {
            self.rollback(cp);
            return Err(e);
        }
        Ok(())
    }

    /// The held token's handle for §8.6: its `jti`.
    fn held_jti(&self) -> String {
        handle_of(&self.state.vault_token, &self.state.vault.relay.pk)
    }

    /// Whether the token held now was refused (§8.6). Not yet `refused`:
    /// a round not settled (a restart or a failed collect came between),
    /// settled before anything is deposited.
    fn held_refused(&self) -> bool {
        self.state.refused_tokens.contains_key(&self.held_jti())
    }

    /// (§8.6) Refused, or a round open (the held token refused), and not
    /// removed: the vault's `hs.init` and its `relay.token.refresh`
    /// request, which it doesn't send again, are left for a later token
    /// (unacked, unseen). Answered now, they would be dropped with the
    /// outbox if the round ends refused.
    fn holds_back(&self) -> bool {
        (self.state.refused || self.held_refused()) && self.state.unlinked.is_none()
    }

    /// TESTS ONLY (`test-util`, refused in release builds): this session
    /// as if opened `by` earlier, for another crate's tests of an app that
    /// has been running. Only the start moves: failures, the transport's
    /// and whether a batch proves the mailbox read to its end are judged
    /// as always.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn opened_earlier_for_tests(&mut self, by: std::time::Duration) {
        self.opened = self.opened.checked_sub(by).expect("a clock past `by`");
    }

    /// Whether the held token is the round's one more try (§8.6).
    fn held_is_round_try(&self) -> bool {
        self.round_try.as_ref().is_some_and(|j| *j == self.held_jti())
    }

    /// Step 1 of §8.6's round: the held token is marked refused, and that
    /// stored. If it can't be, it rolls back, and the next deposit under
    /// the token, refused again, marks it then.
    fn mark_refused(&mut self, store: &mut impl Persist) -> Result<(), StoreError> {
        let cp = self.checkpoint();
        self.mark_held_refused();
        if let Err(e) = self.save(store) {
            self.rollback(cp);
            return Err(e);
        }
        self.round_n = Some(crate::order::next());
        Ok(())
    }

    /// The held token marked refused (in memory).
    fn mark_held_refused(&mut self) {
        let jti = self.held_jti();
        self.state.refused_tokens.insert(jti, self.state.vault_token_exp);
        self.prune_refused_tokens(self.clock.now());
    }

    /// The held token refused on the round's one more try (§8.6): marked
    /// too, and the device refused, stored together.
    fn refuse_token(&mut self, store: &mut impl Persist) -> Result<(), StoreError> {
        let cp = self.checkpoint();
        self.mark_held_refused();
        if let Err(e) = self.refuse(store, None) {
            self.rollback(cp);
            return Err(e);
        }
        Ok(())
    }

    /// Refused tokens past their `exp` are forgotten (the relay refuses
    /// them anyway), and past [`REFUSED_TOKENS_KEEP`] the one that ends
    /// first; never the held one, which keeps its round open also past its
    /// `exp`. Whether any went.
    fn prune_refused_tokens(&mut self, now: DateTime<Utc>) -> bool {
        let before = self.state.refused_tokens.len();
        let held = self.held_jti();
        self.state.refused_tokens.retain(|k, exp| *exp > now || *k == held);
        while self.state.refused_tokens.len() > REFUSED_TOKENS_KEEP {
            let Some(first) = self.state.refused_tokens.iter().filter(|(k, _)| **k != held).min_by_key(|(_, exp)| **exp).map(|(k, _)| k.clone()) else { break };
            self.state.refused_tokens.remove(&first);
        }
        self.state.refused_tokens.len() != before
    }

    /// At open: a state refused by an earlier build (`refused`, not
    /// unlinked, no token marked) doesn't say which token was refused. That
    /// build also took later tokens while refused, so the held one may be
    /// one never refused. The refusal is lifted and nothing is marked: the
    /// next deposit decides, by §8.6's round (a refused one starts it).
    /// `device.unlinked` stays final. Expired marks are forgotten. Whether
    /// that changed the state.
    fn migrate_stored_refusal(&mut self, now: DateTime<Utc>) -> bool {
        let mut changed = self.prune_refused_tokens(now);
        if self.state.refused && self.state.unlinked.is_none() && self.state.refused_tokens.is_empty() {
            self.state.refused = false;
            changed = true;
        }
        changed
    }

    /// After a collect that got through (§8.6, step 4): the held token is
    /// still one refused, so none other came, and the device is refused.
    fn refuse_if_held_refused(&mut self, store: &mut impl Persist) -> Result<(), StoreError> {
        if !self.state.refused && self.held_refused() {
            self.refuse(store, None)?;
        }
        Ok(())
    }

    /// Steps 2 and 4 of §8.6's round, for the held token, refused: the
    /// mailbox collected at once (`wait=0`), and on while the batch comes
    /// back full, up to [`ROUND_BATCHES`] batches; handled as always, and
    /// what it brings for the caller held for the next poll. `Ok` with a
    /// token not refused held now (taken as the round's one more try);
    /// `Err(Refused)` with none, the mailbox read to its end (the device
    /// refused, stored). Nothing decided, the token still marked: a
    /// collect that fails (its error), or one that heard nothing after the
    /// refusal, or the mailbox still full at the cap (`TimedOut`).
    async fn settle_refused(&mut self, store: &mut impl Persist) -> Result<(), SessionError> {
        for _ in 0..ROUND_BATCHES {
            let got = self.collect_batch(store, 0, None).await?;
            let (settles, full, any) = (got.settles(), got.full, got.any);
            // Held at once (the inbox events not yet returned first, as a
            // poll returns them): an operation cancelled at the next
            // collect loses none of them.
            let mut b = self.unreturned();
            b.extend(got.events);
            self.held.append(&mut b);
            if let Some(e) = got.failed {
                return Err(e.into());
            }
            if self.state.refused {
                return Err(SessionError::Refused);
            }
            if !self.held_refused() {
                return Ok(());
            }
            if settles {
                return match self.refuse(store, None) {
                    Ok(()) => Err(SessionError::Refused),
                    Err(e) => Err(e.into()),
                };
            }
            // Not settled (not heard after the refusal, or the mailbox not
            // yet proved read to its end): once more if it brought
            // something (a pump's queue); with nothing at all, stop.
            if !full && !any {
                break;
            }
        }
        Err(SessionError::TimedOut)
    }

    /// A deposit to the vault from memory (`env`, sealed from an inner
    /// message whose `exp` is `exp`), by §8.6's round: a round left open
    /// is settled first. A `token_revoked` marks the token and collects
    /// once; under a token not refused then, `env` goes once more (the same
    /// inner id: the vault handles it once). Never past `exp` after a
    /// round's collect, checked before each deposit that follows one. A refusal of the round's one more try is
    /// final. Returns how it went, and whether a try may have been stored.
    async fn deposit_vault(&mut self, store: &mut impl Persist, env: &[u8], exp: Option<DateTime<Utc>>) -> (Deposited, bool) {
        let mut maybe = false;
        let mut last: Option<RelayError> = None;
        // A round's collect came before this deposit (time passed).
        let mut collected = false;
        if !self.state.refused && self.held_refused() {
            if let Err(why) = self.settle_refused(store).await {
                return (Deposited::Stopped { why, last: None }, false);
            }
            collected = true;
        }
        loop {
            // Past its exp after a round's collect: not sent (again), as an
            // outbox entry past it. (Without one, the caller decided: a
            // retry may go within its margin past `exp`.)
            if collected && exp.is_some_and(|x| self.clock.now() > x) {
                let why = last.clone().map_or(SessionError::BadExp, SessionError::Relay);
                return (Deposited::Stopped { why, last }, maybe);
            }
            let to = self.state.vault.relay.clone();
            let token = Token::from_received(self.state.vault_token.to_string());
            let signed = Stamp::at(self.clock.now());
            let sent = self.transport.deposit_signed(&to.url, &to.mailbox, &token, env).await;
            self.note_clock(sent.as_ref().map(|(_, at)| signed.signed_at(*at)).map_err(|d| &d.error));
            let d = match sent {
                Err(d) if revoked(&d.error) => d,
                other => {
                    if other.is_ok() {
                        self.round_try_spent();
                    }
                    return (Deposited::Answer(other), maybe);
                }
            };
            maybe |= d.possibly_delivered;
            last = Some(d.error);
            // Refused on the round's one more try: the device is refused.
            if self.held_is_round_try() {
                let why = match self.refuse_token(store) {
                    Ok(()) => SessionError::Refused,
                    Err(e) => e.into(),
                };
                return (Deposited::Stopped { why, last }, maybe);
            }
            if let Err(e) = self.mark_refused(store) {
                return (Deposited::Stopped { why: e.into(), last }, maybe);
            }
            if let Err(why) = self.settle_refused(store).await {
                return (Deposited::Stopped { why, last }, maybe);
            }
            collected = true;
        }
    }

    /// A deposit the relay took under the held token: if it was a round's
    /// one more try, the round is over.
    fn round_try_spent(&mut self) {
        self.round_try = None;
    }

    /// The outbox waits a backoff (at least `wait`), doubled for the next
    /// time; `releasable`: lifted early once a collect gets through.
    fn hold_outbox(&mut self, wait: Option<TimeDelta>, releasable: bool) {
        // The backoff part with jitter (half fixed, half random), so
        // desktops that failed together don't retry together (§7.2).
        let own = TimeDelta::from_std(equal_jitter(self.outbox_backoff.to_std().unwrap_or_default())).unwrap_or(self.outbox_backoff);
        let hold = wait.map_or(own, |w| w.max(own)).to_std().unwrap_or_default();
        self.hold_until = Some(tokio::time::Instant::now() + hold);
        self.hold_releasable = releasable;
        self.hold_n = Some(crate::order::next());
        self.outbox_backoff = (self.outbox_backoff * 2).min(OUTBOX_MAX_BACKOFF);
    }

    /// The outbox's head leaves unsent without a deposit (expired, or
    /// stamped too far ahead), recorded as one step: rolled back if it
    /// can't be stored, so it isn't reported twice.
    fn drop_head(&mut self, store: &mut impl Persist, e: OutboxEntry) -> Result<(), SessionError> {
        let cp = self.checkpoint();
        self.state.outbox.remove(0);
        self.lost(e);
        if let Err(err) = self.save(store) {
            self.rollback(cp);
            return Err(err.into());
        }
        Ok(())
    }

    /// (§8.6) A refusal a later token may clear: the outbox leaves unsent
    /// (reported), except the answers the vault waits for and doesn't ask
    /// again: each waiting `hs.resp`, and the newest token for the vault of
    /// each kind (a `relay.token.issued`, and an answer to its
    /// `relay.token.refresh`: the vault takes that one only while it
    /// remembers the request). They go once a token clears the refusal;
    /// `device.unlinked` drops them too.
    fn lose_outbox_but_upkeep(&mut self) {
        let newest_issued = self.state.outbox.iter().rposition(|e| e.kind == RELAY_TOKEN_ISSUED);
        let newest_answer = self.state.outbox.iter().rposition(|e| e.kind == RELAY_TOKEN_REFRESH);
        for (i, e) in std::mem::take(&mut self.state.outbox).into_iter().enumerate() {
            if e.kind == TYPE_RESP || Some(i) == newest_issued || Some(i) == newest_answer {
                self.state.outbox.push(e);
            } else {
                self.lost(e);
            }
        }
    }

    /// Every entry of the outbox leaves unsent (see [`Session::lost`]).
    fn lose_outbox(&mut self) {
        for e in std::mem::take(&mut self.state.outbox) {
            self.lost(e);
        }
    }

    /// The vault's identity key this device was paired with (§6.7): the key
    /// it names its own member by in a call and verifies ICE configurations
    /// under: the paired key, or the last one followed (§3.4).
    pub fn vault_ik(&self) -> [u8; 32] {
        self.state.vault.ik.to_bytes()
    }

    /// A second successor of one of the vault's keys (§3.4.1 rule C): two
    /// copies of the vault are rotating. The first successor stays, the
    /// other was refused. Kept across restarts; it never clears by itself.
    /// The app shows a lasting warning ("Replace your vault's keys").
    pub fn vault_conflict(&self) -> Option<&Conflict> {
        self.state.vault.conflict.as_ref()
    }

    /// Rekeys have been refused for the vault's identity or its links for
    /// [`VAULT_KEYS_STALE_AFTER`] with none established since: this device
    /// can't confirm the vault's keys, and the app tells the member (pair
    /// again). Judged by the clock now, so a caller asks on a timer, and
    /// only once this session has read the mailbox to its end
    /// (`collected_all`: a device that reaches nothing, or hasn't read its
    /// mailbox to the end, may still have the rekey that fixes it). Not
    /// while the repair is under way: an answer to a rekey under the
    /// vault's current identity, less than [`VAULT_KEYS_STALE_AFTER`] old,
    /// waits for its `hs.fin`. An established rekey clears it.
    pub fn vault_keys_stale(&self) -> bool {
        let now = self.clock.now();
        let current = self.vault_ik();
        let repairing = self.awaiting.iter().any(|w| !w.responder.is_done() && w.responder.verify_ik().as_bytes() == &current && now - w.responder.since() < VAULT_KEYS_STALE_AFTER);
        self.collected_all && !repairing && self.state.vault.rekey_refused_since.is_some_and(|t| now - t >= VAULT_KEYS_STALE_AFTER)
    }

    /// Why identity links, or a rekey's identity, were refused since the
    /// last call: fixed codes (`rotation.body`, `rotation.signature`,
    /// `rotation.chain`, `rotation.conflict`, `rotation.identity`,
    /// `rotation.load`), with no keys, for the app's log.
    pub fn take_rotation_refusals(&mut self) -> Vec<&'static str> {
        std::mem::take(&mut self.rotation_refusals)
    }

    /// Keep a refusal code for [`Session::take_rotation_refusals`]: at most
    /// [`MAX_ROTATION_REFUSALS`] until taken, the later ones dropped.
    fn note_refusal(&mut self, code: &'static str) {
        if self.rotation_refusals.len() < MAX_ROTATION_REFUSALS {
            self.rotation_refusals.push(code);
        }
    }

    /// Follow the links of an `identity.rotate` (§3.4) opened under the
    /// vault's session: the new keys, chain, seen links and any conflict go
    /// into the state, stored with the batch before the ack.
    fn follow_notice(&mut self, body: &str, ts: DateTime<Utc>) {
        let Ok(keys) = self.state.vault.keys() else {
            // Checked when read; kept as it is rather than replaced.
            self.note_refusal("rotation.load");
            return;
        };
        let links = match parse_notice(body) {
            Ok(l) => l,
            Err(e) => {
                self.note_refusal(refusal_code(&e));
                return;
            }
        };
        let f = keys.follow(&self.state.vault.seen_links, &links);
        self.keep_followed(f, true, ts);
    }

    /// What [`VaultKeys::follow`](vettid_vms::rotation::VaultKeys::follow)
    /// gave: the seen links and a conflict always; the keys only when
    /// `take_keys` (a refused rekey moves none).
    fn keep_followed(&mut self, f: Followed, take_keys: bool, ts: DateTime<Utc>) {
        self.state.vault.seen_links = f.seen;
        self.dirty = true;
        match f.outcome {
            Ok(Some(k)) if take_keys => {
                // Verified in follow, so it decodes.
                let Ok(ik) = VerifyingKey::from_bytes(k.ik()) else { return };
                self.state.vault.ik = ik;
                self.state.vault.kem = k.kem().clone();
                self.state.vault.chain = k.chain().to_vec();
                self.state.vault.keys_moved_ts = Some(ts);
                // Every waiting answer pinned to another key ends, with its
                // queued hs.resp: an hs.fin signed by a former key (an old
                // copy of the vault) must not establish an epoch.
                self.abort_waiting(|w| w.responder.verify_ik() != &ik);
            }
            Ok(_) => {}
            Err(e) => {
                if let RotationError::Conflict(c) = &e {
                    // The first one recorded stays.
                    self.state.vault.conflict.get_or_insert_with(|| c.clone());
                }
                self.note_refusal(refusal_code(&e));
            }
        }
    }

    /// The first refused rekey's time, never ahead of `now` (a clock set
    /// back must not hold the stale message off for good): the earlier of
    /// the two. Says whether it changed.
    fn refused_since_not_ahead(&mut self, now: DateTime<Utc>) -> bool {
        match self.state.vault.rekey_refused_since {
            Some(t) if t > now => {
                self.state.vault.rekey_refused_since = Some(now);
                self.dirty = true;
                true
            }
            _ => false,
        }
    }

    /// A rekey refused for the vault's identity at `now`: the clock toward
    /// "stale" starts, or keeps its first time, never ahead of `now`.
    fn note_rekey_refused(&mut self, now: DateTime<Utc>) {
        self.state.vault.rekey_refused_since = Some(self.state.vault.rekey_refused_since.map_or(now, |t| t.min(now)));
        self.dirty = true;
    }

    /// Follow the `identity.rotate` events an earlier build kept in the
    /// inbox, in order, and take them out. Says whether there were any.
    fn follow_stored_notices(&mut self) -> bool {
        let notices: Vec<Inner> = self.state.inbox.iter().filter(|e| e.kind == IDENTITY_ROTATE).cloned().collect();
        if notices.is_empty() {
            return false;
        }
        self.state.inbox.retain(|e| e.kind != IDENTITY_ROTATE);
        if self.state.unlinked.is_none() {
            for n in &notices {
                self.follow_notice(&n.body, n.ts);
            }
        }
        self.dirty = true;
        true
    }

    /// The device id the vault assigned.
    pub fn device_id(&self) -> Option<&str> {
        self.state.device_id.as_deref()
    }

    /// Whether the vault has refused this device.
    pub fn is_refused(&self) -> bool {
        self.state.refused
    }

    /// `Some(reason)` once the vault's `device.unlinked` has arrived (the
    /// reason is empty if it gave none): this device was removed, and the
    /// app erases its state and says so.
    pub fn unlinked(&self) -> Option<&str> {
        self.state.unlinked.as_deref()
    }

    /// The inbox events waiting to be handled, in order (also those already
    /// returned by a poll): for an app that lost track after a failed
    /// handle.
    pub fn pending_inbox(&self) -> &[Inner] {
        &self.state.inbox
    }

    /// The caller has acted on the inbox event `id`: it is removed, and
    /// that is stored. Unknown ids are ignored.
    pub fn handled(&mut self, store: &mut impl Persist, id: &str) -> Result<(), SessionError> {
        let Some(i) = self.state.inbox.iter().position(|e| e.id == id) else { return Ok(()) };
        let cp = self.checkpoint();
        self.state.inbox.remove(i);
        if let Err(e) = self.save(store) {
            self.rollback(cp);
            return Err(e.into());
        }
        self.returned.remove(id);
        Ok(())
    }

    /// This device's `device.session.end` waiting for its answer, if any
    /// (stored; see [`crate::access`]).
    pub fn access_end(&self) -> Option<&PendingEnd> {
        self.state.access_end.as_ref()
    }

    /// Whether the stored unanswered end didn't read when this session
    /// opened, and was taken as an end of everything with its attempts
    /// spent (see [`DeviceState::access_end_unreadable`]). For the app to
    /// log; it carries no stored value.
    pub fn access_end_unreadable(&self) -> bool {
        self.state.access_end_unreadable
    }

    /// Record (or clear) the unanswered `device.session.end`, and store it.
    pub(crate) fn set_access_end(&mut self, store: &mut impl Persist, end: Option<PendingEnd>) -> Result<(), SessionError> {
        let cp = self.checkpoint();
        self.state.access_end = end;
        if let Err(e) = self.save(store) {
            self.rollback(cp);
            return Err(e.into());
        }
        Ok(())
    }

    /// A new inner `id` (a ULID by this session's clock).
    pub(crate) fn new_id(&self) -> Result<String, SessionError> {
        new_ulid(self.clock.now()).map_err(|e| SessionError::Seal(HandshakeError::Suite(e)))
    }

    /// How many deposits wait in the outbox.
    pub fn outbox_len(&self) -> usize {
        self.state.outbox.len()
    }

    /// The `type`s of outbox entries dropped without delivery since the
    /// last call (evicted at the cap, refused by the relay for good, or
    /// expired): the caller tells the person they weren't sent. Kept in
    /// memory only: if the app is killed between the save and this call,
    /// the report is lost (the entries are gone from the stored queue).
    pub fn take_dropped(&mut self) -> Vec<String> {
        std::mem::take(&mut self.dropped)
    }

    /// Drop the outbox entries of `kind` still waiting to be sent, and
    /// report them (as [`Session::take_dropped`] does). For a request whose
    /// wait has ended (#107, lead decision a): sent later, it would reach
    /// the owner as a stale prompt for something the person was told
    /// failed. Returns how many were dropped.
    pub fn withdraw_held(&mut self, store: &mut impl Persist, kind: &str) -> Result<usize, SessionError> {
        if !self.state.outbox.iter().any(|e| e.kind == kind) {
            return Ok(0);
        }
        let cp = self.checkpoint();
        let (held, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.state.outbox).into_iter().partition(|e| e.kind == kind);
        self.state.outbox = keep;
        let n = held.len();
        for e in held {
            self.lost(e);
        }
        // Reported only once stored: otherwise all of it rolls back.
        if let Err(e) = self.save(store) {
            self.rollback(cp);
            return Err(e.into());
        }
        Ok(n)
    }

    /// Whether the relay refused this computer's clock on this session's
    /// last signed call (#107): `None` if not; `Some(offset)` if it did,
    /// with how far this clock seemed to be from the relay's (seconds, local
    /// minus relay) when that is known. For telling the person only.
    pub fn clock_refused(&self) -> Option<Option<i64>> {
        self.clock_refused
    }

    /// Follow one signed relay call's outcome for [`Session::clock_refused`]:
    /// `None` for a success (the relay took the clock), else its error.
    /// Other errors leave it as it was: they say nothing about the clock.
    fn note_clock(&mut self, outcome: Result<Stamp, &RelayError>) {
        match outcome {
            Ok(at) => {
                self.clock_refused = None;
                if self.clock_seen.is_none_or(|c| at.n > c.n) {
                    self.clock_seen = Some(at);
                }
            }
            Err(RelayError::ClockSkew { server_date }) => {
                // SECURITY: display only; the relay's `Date` adjusts nothing.
                let offset = server_date.map(|d| self.clock.now().timestamp() - d);
                self.clock_refused = Some(offset);
                self.clock_seen = None;
                self.clock_n = Some(crate::order::next());
            }
            Err(_) => {}
        }
    }

    /// Whether the relay has taken a signed call from this clock as it is
    /// now (`clock_seen`, #107).
    #[cfg(test)]
    fn clock_confirmed(&self) -> bool {
        self.clock_confirmed_at(Stamp::at(self.clock.now()))
    }

    /// The same, at `now`: a sample of this clock, its wall time taken with
    /// its monotonic time.
    fn clock_confirmed_at(&self, now: Stamp) -> bool {
        self.clock_seen.is_some_and(|s| s.holds_at(now))
    }

    /// The `type`s of outbox entries whose deposit failed in a way after
    /// which they may have been stored, since the last call: the caller can
    /// show them as "may have been sent" (the vault dedupes a resend). Kept
    /// in memory only, as [`Session::take_dropped`]'s.
    pub fn take_maybe_sent(&mut self) -> Vec<String> {
        std::mem::take(&mut self.maybe_sent)
    }

    /// Take the messages for the caller that a [`Session::request`] collected
    /// while it waited for its answer (the next [`Session::poll`] would
    /// return them first), without collecting more: for a caller that only
    /// sends requests and must not wait on a long-poll to see them.
    pub fn take_held(&mut self) -> Vec<Inner> {
        std::mem::take(&mut self.held)
    }

    /// The last collect from the relay failed (it couldn't be reached, or
    /// answered with an error); false once one gets through, and before
    /// any. A request that timed out with this false reached the relay,
    /// and its answer didn't come: a locked vault collects nothing
    /// (§12.1), so that is not the relay's failure (VAULT-LOCK-PLAN §3.1).
    pub fn relay_failed(&self) -> bool {
        self.probe_next
    }

    /// A collect that gets through would change something now: the last
    /// failed ([`Session::relay_failed`]), or the outbox waits on a hold
    /// that such a collect lifts (a relay out of reach). For a caller
    /// that collects only when asked ([`Session::tend`]).
    pub fn awaits_relay(&self) -> bool {
        self.probe_next || (self.hold_releasable && self.hold_until.is_some_and(|h| h > tokio::time::Instant::now()))
    }

    /// Whether the relay took the last [`Session::request`] (or
    /// [`Session::request_again`]) and a collect got through after that:
    /// the evidence that a request left unanswered reached the relay, and
    /// the vault didn't answer it (a locked vault collects nothing,
    /// §12.1). False while it waits in the outbox (a hold after a 429 or a
    /// 5xx, a deposit that failed), when its deposit was only "possibly
    /// delivered", and before a collect after it (VAULT-LOCK-PLAN §3.1).
    /// The inner id of the last request sent (stored in the outbox), if
    /// its send got that far: then it goes with the next exchange even if
    /// its wait failed, and a retry should use [`Session::request_again`].
    pub fn last_request_id(&self) -> Option<&str> {
        self.last_request.as_deref()
    }

    pub fn last_request_reached(&self) -> bool {
        let Some(id) = &self.last_request else { return false };
        self.tracked.iter().any(|t| t.id == *id && t.deposited_at.is_some() && t.collected_after)
    }

    fn own_pk(&self) -> VerifyingKey {
        self.relay_key.verifying_key()
    }

    fn awaiting_states(&self) -> Vec<(ResponderState, String, [u8; EPOCH_ID_SIZE])> {
        self.awaiting.iter().filter_map(|w| Some((w.responder.snapshot().ok()?, w.init.clone(), w.base))).collect()
    }

    /// Stop waiting for the rekeys answered from an epoch that is neither
    /// the current nor the confirmed one (§6.3.1): their `hs.fin` would take
    /// this device back to an epoch it has given up.
    fn abort_stale_bases(&mut self) {
        let current = self.keys.current().id();
        let confirmed = self.keys.confirmed_id();
        self.abort_waiting(|w| w.base != current && Some(w.base) != confirmed);
    }

    /// A message other than `hs.fin` opened under the current epoch
    /// (§6.3.1): it is confirmed; the confirmed epoch before it is retired,
    /// and the answers made from that one stop waiting.
    fn confirm_current(&mut self) -> bool {
        let now = self.clock.now();
        if !self.keys.confirm(now) {
            return false;
        }
        self.dirty = true;
        self.abort_stale_bases();
        true
    }

    /// `hs.confirm` and `device.features` (§6.3.1, §10.2) sealed in
    /// `epoch`, the one an `hs.fin` just established, as outbox entries.
    fn confirm_entries(&self, epoch: &mut Epoch, now: DateTime<Utc>) -> Result<[OutboxEntry; 2], SessionError> {
        let mut confirm = self.inner(None, HS_CONFIRM, "{}".into(), None, None)?;
        let mut features = self.inner(None, DEVICE_FEATURES, features_body(), None, None)?;
        let entry = |kind: &str, payload: Vec<u8>, exp| OutboxEntry { kind: kind.into(), payload, created: now, exp, re: None, maybe_stored: false };
        Ok([
            entry(HS_CONFIRM, epoch.seal(&mut confirm).map_err(SessionError::Seal)?, confirm.exp),
            entry(DEVICE_FEATURES, epoch.seal(&mut features).map_err(SessionError::Seal)?, features.exp),
        ])
    }

    /// Whether an `hs.confirm` to the vault is still in the outbox.
    fn confirm_queued(&self) -> bool {
        self.state.outbox.iter().any(|o| o.kind == HS_CONFIRM)
    }

    /// Queue `hs.confirm` under the current epoch (§6.3.1), and note when.
    fn queue_confirm(&mut self) {
        let Ok(i) = self.inner(None, HS_CONFIRM, "{}".into(), None, None) else { return };
        if self.queue(HS_CONFIRM, i).is_ok() {
            self.state.confirm_queued_at = Some(self.clock.now());
        }
    }

    /// A stored `hs.confirm` time ahead of the clock (set back since) is
    /// brought back to now, so the 12 days aren't held back for good (as
    /// the refusal time). Says whether it changed.
    fn confirm_queued_not_ahead(&mut self, now: DateTime<Utc>) -> bool {
        match self.state.confirm_queued_at {
            Some(t) if t > now => {
                self.state.confirm_queued_at = Some(now);
                self.dirty = true;
                true
            }
            _ => false,
        }
    }

    /// Stop waiting for the rekeys `drop` picks: each is aborted, and its
    /// `hs.resp`, if still queued, is taken out of the outbox (an answer
    /// whose keys are gone must not go out).
    fn abort_waiting(&mut self, drop: impl Fn(&Waiting) -> bool) {
        let mut gone = Vec::new();
        self.awaiting.retain_mut(|w| {
            if drop(w) {
                w.responder.abort();
                gone.push(std::mem::take(&mut w.init));
                false
            } else {
                true
            }
        });
        if !gone.is_empty() {
            self.state.outbox.retain(|o| o.re.as_ref().is_none_or(|re| !gone.contains(re)));
            self.dirty = true;
        }
    }

    fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            state: self.state.clone(),
            keys: self.keys.snapshot(),
            awaiting: self.awaiting_states(),
            refresh_sent: self.refresh_sent,
            confirm_spaced: self.confirm_spaced,
            dropped: self.dropped.len(),
            maybe_sent: self.maybe_sent.len(),
            rotation_refusals: self.rotation_refusals.len(),
            dirty: self.dirty,
        }
    }

    fn rollback(&mut self, c: Checkpoint) {
        let now = self.clock.now();
        self.state = c.state;
        // The snapshots, fitted to the clock (which may have gone back),
        // restore: they were taken from a valid keyring and responders.
        // Should one not, the session keeps what it has rather than lose
        // keys.
        let (retired, confirmed) = (c.keys.retired.len(), c.keys.confirmed.is_some());
        let restored = Keyring::restore(fit_ring(c.keys, now), now);
        debug_assert!(restored.is_ok(), "a keyring snapshot restores");
        // Keys the restore pruned again (past their keep) are stored with
        // the next batch, even an empty one.
        let mut pruned = false;
        if let Ok(k) = restored {
            let snap = k.snapshot();
            pruned = snap.retired.len() < retired || (confirmed && snap.confirmed.is_none());
            self.keys = k;
        }
        let waiting: Result<Vec<_>, _> = c.awaiting.into_iter().map(|w| fit_waiting(w, now)).collect();
        debug_assert!(waiting.is_ok(), "a responder snapshot restores");
        if let Ok(w) = waiting {
            self.awaiting = w;
        }
        self.refresh_sent = c.refresh_sent;
        // An hs.confirm queued for this batch wasn't stored: the batch
        // again may queue it at once.
        self.confirm_spaced = c.confirm_spaced;
        self.dropped.truncate(c.dropped);
        self.maybe_sent.truncate(c.maybe_sent);
        self.rotation_refusals.truncate(c.rotation_refusals);
        // Dirty as it was before the batch: a change a failed save left
        // unstored (at open, say) still goes with the next one.
        self.dirty = c.dirty || pruned;
    }

    /// Prune what has outlived its keep, then store.
    fn save(&mut self, store: &mut impl Persist) -> Result<(), StoreError> {
        let now = self.clock.now();
        self.state.seen.retain(|_, t| now - *t <= SEEN_KEEP);
        self.state.seen_inner.retain(|_, until| *until >= now);
        self.state.asked.retain(|_, until| *until >= now);
        let asked = &self.state.asked;
        self.state.asked_kinds.retain(|id, _| asked.contains_key(id));
        let ring = self.keys.snapshot();
        self.state.epoch = ring.current;
        self.state.epoch_confirmed = ring.current_confirmed;
        self.state.confirmed = ring.confirmed;
        self.state.confirmed_gone = ring.confirmed_gone;
        self.state.retired = ring.retired;
        self.state.awaiting = self.awaiting_states();
        self.state.save(store)?;
        self.dirty = false;
        Ok(())
    }

    /// Seal `inner` and put it in the outbox under `label` (not stored or
    /// sent yet). A token entry replaces a waiting one of its label: only
    /// the newest is worth sending; the one replaced isn't reported, on
    /// purpose (it is the device's own upkeep, and the newer one carries
    /// it). Past the cap the oldest is evicted and reported.
    fn queue(&mut self, label: &str, mut inner: Inner) -> Result<(), SessionError> {
        let env = self.keys.current_mut().seal(&mut inner).map_err(SessionError::Seal)?;
        if [RELAY_TOKEN_ISSUED, REFRESH_REQUEST].contains(&label) {
            self.state.outbox.retain(|o| o.kind != label);
        }
        self.push_outbox(OutboxEntry { kind: label.to_string(), payload: env, created: self.clock.now(), exp: inner.exp, re: None, maybe_stored: false });
        Ok(())
    }

    /// Put an entry at the end of the outbox; past the cap the oldest is
    /// evicted and reported.
    fn push_outbox(&mut self, entry: OutboxEntry) {
        self.state.outbox.push(entry);
        while self.state.outbox.len() > OUTBOX_CAP {
            let evicted = self.state.outbox.remove(0);
            self.lost(evicted);
        }
        self.dirty = true;
    }

    fn inner(&self, id: Option<&str>, kind: &str, body: String, response: Option<Response>, exp: Option<DateTime<Utc>>) -> Result<Inner, SessionError> {
        let now = self.clock.now();
        let id = match id {
            Some(id) => id.to_string(),
            None => new_ulid(now).map_err(|e| SessionError::Seal(HandshakeError::Suite(e)))?,
        };
        Ok(Inner { id, kind: kind.into(), ts: now, seq: None, response, exp, features: Some(features()), body: Zeroizing::new(body) })
    }

    /// Arm a request's id for its response, until the earlier of
    /// [`ASKED_KEEP`] and its `exp` plus the clock skew. Stored with the
    /// state, so a restart doesn't drop the answer.
    fn arm(&mut self, id: &str, kind: &str, exp: Option<DateTime<Utc>>) {
        let mut until = self.clock.now() + ASKED_KEEP;
        if let Some(e) = exp {
            until = until.min(e + MAX_CLOCK_SKEW_FUTURE);
        }
        self.state.asked.insert(id.to_string(), until);
        self.state.asked_kinds.insert(id.to_string(), kind.to_string());
        self.dirty = true;
    }

    /// Queue, store, then try to deposit. `Ok` once stored: a deposit that
    /// fails for now stays in the outbox, and one dropped is reported by
    /// [`Session::take_dropped`]. `Refused` if the vault's mailbox turns
    /// out to refuse this device.
    async fn send_inner(&mut self, store: &mut impl Persist, inner: Inner, request: bool) -> Result<String, SessionError> {
        if self.state.refused {
            return Err(SessionError::Refused);
        }
        // A response to a memory-only type carries no SDP: it goes as
        // usual.
        if !outbox_allowed(&inner.kind) && !(inner.response.is_some() && memory_only(&inner.kind)) {
            if request && MEMORY_ONLY_REQUESTS.contains(&inner.kind.as_str()) {
                return self.request_once(store, inner).await;
            }
            return Err(SessionError::NotQueueable);
        }
        let (id, exp, kind) = (inner.id.clone(), inner.exp, inner.kind.clone());
        let cp = self.checkpoint();
        self.queue(&kind, inner)?;
        if request {
            self.arm(&id, &kind, exp);
        }
        if let Err(e) = self.save(store) {
            self.rollback(cp);
            return Err(e.into());
        }
        if request {
            // Stored: from here it goes with the next exchange, even if
            // the deposit below is cut off (Session::last_request_id).
            self.last_request = Some(id.clone());
            // Queued last: its envelope is the outbox's last entry.
            if let Some(entry) = self.state.outbox.last() {
                self.tracked.retain(|t| t.id != id);
                self.tracked.push(Tracked { id: id.clone(), payload: entry.payload.clone(), deposited_at: None, collected_after: false });
                if self.tracked.len() > TRACKED_KEEP {
                    self.tracked.remove(0);
                }
            }
        }
        // Stored: a temporary failure or a store error after the deposit
        // doesn't change the answer. Only a refusal does: the device was
        // removed, and this message won't go (it is reported as dropped).
        match self.flush(store).await {
            Err(SessionError::Refused) => Err(SessionError::Refused),
            _ => Ok(id),
        }
    }

    /// A [`memory_only`] request: sealed (the epoch assigns its `seq`), its
    /// id armed, and that stored, never its body; then the stored outbox
    /// goes, in order, and this request is deposited once from memory.
    /// `Ok` once the relay took it. If the relay may have taken it
    /// (`possibly_delivered`) it is still [`Session::last_request_id`], so
    /// the caller can retry it under its id; one certainly not taken
    /// leaves nothing to retry. Not held by the outbox's backoff (§8.6: a
    /// device's request is "not held").
    async fn request_once(&mut self, store: &mut impl Persist, mut inner: Inner) -> Result<String, SessionError> {
        let (id, exp, kind) = (inner.id.clone(), inner.exp, inner.kind.clone());
        let cp = self.checkpoint();
        let env = self.keys.current_mut().seal(&mut inner).map_err(SessionError::Seal)?;
        // SECURITY: the plaintext body is wiped here; only the sealed
        // envelope stays, in memory.
        drop(inner);
        self.arm(&id, &kind, exp);
        if let Err(e) = self.save(store) {
            self.rollback(cp);
            return Err(e.into());
        }
        if let Err(SessionError::Refused) = self.flush(store).await {
            return Err(SessionError::Refused);
        }
        // From the deposit's start it may reach the relay: a caller whose
        // wait is cut off during it keeps it under its id.
        self.last_request = Some(id.clone());
        self.tracked.retain(|t| t.id != id);
        self.tracked.push(Tracked { id: id.clone(), payload: env.clone(), deposited_at: None, collected_after: false });
        if self.tracked.len() > TRACKED_KEEP {
            self.tracked.remove(0);
        }
        let (sent, maybe) = self.deposit_vault(store, &env, exp).await;
        match &sent {
            Deposited::Answer(Ok(_)) => {
                if let Some(t) = self.tracked.iter_mut().find(|t| t.id == id) {
                    t.deposited_at = Some(crate::order::next());
                }
            }
            // Certainly not taken, by any try: nothing to retry.
            Deposited::Answer(Err(d)) if !d.possibly_delivered && !maybe => {
                self.last_request = None;
                self.tracked.retain(|t| t.id != id);
            }
            Deposited::Stopped { .. } if !maybe => {
                self.last_request = None;
                self.tracked.retain(|t| t.id != id);
            }
            _ => {}
        }
        match sent {
            Deposited::Answer(Ok(_)) => Ok(id),
            Deposited::Answer(Err(d)) if (d.possibly_delivered || maybe) && !d.error.retryable() => Ok(id),
            Deposited::Answer(Err(d)) => Err(SessionError::Relay(d.error)),
            // As in `send_once`: a try that may have been stored is
            // reported so.
            Deposited::Stopped { why: SessionError::Refused, .. } => {
                if maybe {
                    self.maybe_sent.push(kind.clone());
                }
                Err(SessionError::Refused)
            }
            // A try may have been stored: its id stays armed for the answer.
            Deposited::Stopped { .. } if maybe => Ok(id),
            Deposited::Stopped { why, .. } => Err(why),
        }
    }

    /// Send an event or a request of `kind` with `body` (a JSON object),
    /// with a new inner id; returns it. See [`Session::resend`] for a
    /// retry. A request's response arrives through [`Session::poll`] (or
    /// use [`Session::request`]).
    pub async fn send(&mut self, store: &mut impl Persist, kind: &str, body: &str, request: bool) -> Result<String, SessionError> {
        let inner = self.inner(None, kind, body.to_string(), None, None)?;
        self.send_inner(store, inner, request).await
    }

    /// Send again with the same inner `id` (an application retry, §8.6):
    /// the vault answers it from its cache instead of acting twice, and a
    /// request's id is armed again for that answer.
    pub async fn resend(&mut self, store: &mut impl Persist, id: &str, kind: &str, body: &str, request: bool) -> Result<String, SessionError> {
        let inner = self.inner(Some(id), kind, body.to_string(), None, None)?;
        self.send_inner(store, inner, request).await
    }

    /// The call engine's sends from memory (its contract: `call.answer`
    /// and `call.keepalive` go once, never through the stored outbox), by
    /// [`Session::send_once`]. The type is one of these two by
    /// construction, so a caller outside this file can send no other.
    pub async fn send_call_once(&mut self, store: &mut impl Persist, kind: CallSend, body: &str, exp: Option<DateTime<Utc>>) -> Result<String, SessionError> {
        let kind = match kind {
            CallSend::Answer => crate::call::engine::TYPE_ANSWER,
            CallSend::Keepalive => crate::call::engine::TYPE_KEEPALIVE,
        };
        self.send_once(store, kind, body, exp).await
    }

    /// The call driver's requests (its contract: it waits for no answer
    /// under the link's lock): sealed with `exp`, under `id` if given (a
    /// retransmission, §8.6), its id armed and stored, never its body, and
    /// deposited once from memory, as a [`memory_only`] request is; it
    /// never waits in the stored outbox, so it can't push another entry
    /// out. Its answer comes with a later collect. `Ok` once the relay took
    /// it. [`Session::last_request_id`] says whether it may have gone: `None`
    /// when it surely didn't. The type is one of [`CallRequest`]'s by
    /// construction.
    pub async fn send_call_request(&mut self, store: &mut impl Persist, kind: CallRequest, id: Option<&str>, body: &str, exp: DateTime<Utc>) -> Result<String, SessionError> {
        self.last_request = None;
        if self.state.refused {
            return Err(SessionError::Refused);
        }
        let kind = match kind {
            CallRequest::Start => crate::call::engine::TYPE_START,
            CallRequest::Update => crate::call::engine::TYPE_UPDATE,
            CallRequest::List => crate::call::TYPE_CALL_LIST,
            CallRequest::Connection => crate::call::TYPE_CONNECTION_GET,
        };
        let inner = self.inner(id, kind, body.to_string(), None, Some(exp))?;
        self.request_once(store, inner).await
    }

    /// Store a call's `call.end` (`body`) in the outbox without depositing
    /// it: it goes with the next exchange, in order. For the end of a call
    /// before access ends (CALLS-PLAN §14.2 "Sessions"): the access end is
    /// stored after it, and the two go in that order, with no wait on the
    /// network for the call's end. `Ok` once stored.
    pub fn store_call_end(&mut self, store: &mut impl Persist, body: &str) -> Result<String, SessionError> {
        if self.state.refused {
            return Err(SessionError::Refused);
        }
        let kind = crate::call::engine::TYPE_END;
        let inner = self.inner(None, kind, body.to_string(), None, None)?;
        let id = inner.id.clone();
        let cp = self.checkpoint();
        self.queue(kind, inner)?;
        if let Err(e) = self.save(store) {
            self.rollback(cp);
            return Err(e.into());
        }
        Ok(id)
    }

    /// Deposit an ephemeral message, `vault.lock` or a memory-only event
    /// ([`MEMORY_ONLY_EVENTS`]) once, from memory, not through the stored
    /// outbox (§8.5, §8.6): if it isn't accepted now,
    /// it isn't sent, and the error says so: `MaybeSent` if the deposit
    /// may have been stored all the same (never `Ok`), `Refused` (and the
    /// session refused, as in a flush) on `token_revoked`. The epoch's
    /// `seq` is stored first. Only those types: an ephemeral type needs an `exp` in the
    /// future (§8.5), `vault.lock` one at most 60 seconds ahead (§8.6), and
    /// a memory-only event none or one in the future; they are checked
    /// before anything is sealed. A memory-only event that may have
    /// arrived (`MaybeSent`) counts as sent: never send it again, as a
    /// repeat goes under a new id ([`MEMORY_ONLY_EVENTS`]).
    pub async fn send_once(&mut self, store: &mut impl Persist, kind: &str, body: &str, exp: Option<DateTime<Utc>>) -> Result<String, SessionError> {
        if self.state.refused {
            return Err(SessionError::Refused);
        }
        let now = self.clock.now();
        let exp_ok = match (kind, exp) {
            ("vault.lock", Some(e)) => e > now && e - now <= VAULT_LOCK_MAX_EXP,
            (k, e) if MEMORY_ONLY_EVENTS.contains(&k) => e.is_none_or(|e| e > now),
            (k, Some(e)) if !durable(k) => e > now,
            _ => false,
        };
        if !exp_ok {
            return Err(SessionError::BadExp);
        }
        let mut inner = self.inner(None, kind, body.to_string(), None, exp)?;
        let cp = self.checkpoint();
        let env = self.keys.current_mut().seal(&mut inner).map_err(SessionError::Seal)?;
        if let Err(e) = self.save(store) {
            self.rollback(cp);
            return Err(e.into());
        }
        let (sent, maybe) = self.deposit_vault(store, &env, inner.exp).await;
        match sent {
            Deposited::Answer(Ok(_)) => Ok(inner.id),
            Deposited::Answer(Err(d)) if d.possibly_delivered || maybe => Err(SessionError::MaybeSent(d.error)),
            Deposited::Answer(Err(d)) => Err(SessionError::Relay(d.error)),
            // As in `flush`: this device is refused from now on, and what
            // waits in the outbox leaves unsent; a try that may have been
            // stored is reported so.
            Deposited::Stopped { why: SessionError::Refused, .. } => {
                if maybe {
                    self.maybe_sent.push(inner.kind.clone());
                }
                Err(SessionError::Refused)
            }
            // Not sent again (the round's collect failed, its exp passed,
            // or a store error): the caller still learns that a try may
            // have been stored.
            Deposited::Stopped { last: Some(e), .. } if maybe => Err(SessionError::MaybeSent(e)),
            Deposited::Stopped { why, .. } => Err(why),
        }
    }

    /// Answer `to` (a request from the vault) with `status` and `body`.
    pub async fn reply(&mut self, store: &mut impl Persist, to: &Inner, status: Status, body: &str) -> Result<(), SessionError> {
        let inner = self.inner(None, &to.kind, body.to_string(), Some(Response { re: to.id.clone(), status }), None)?;
        self.send_inner(store, inner, false).await.map(drop)
    }

    /// Answer a request whose `type` the caller doesn't know with
    /// `unsupported_type` (§5.3).
    pub async fn reply_unsupported(&mut self, store: &mut impl Persist, to: &Inner) -> Result<(), SessionError> {
        let status = Status::Error { code: "unsupported_type".into(), message: None };
        self.reply(store, to, status, "{}").await
    }

    /// Send a request and wait for its response, up to `timeout`, polling
    /// meanwhile (temporary relay failures are retried until then); other
    /// messages that arrive are kept for the next [`Session::poll`]. On
    /// `TimedOut` the request stays armed: [`Session::resend`] it with the
    /// same id rather than sending a new one.
    pub async fn request(&mut self, store: &mut impl Persist, kind: &str, body: &str, timeout: TimeDelta) -> Result<Inner, SessionError> {
        self.last_request = None;
        let id = self.send(store, kind, body, true).await?;
        self.last_request = Some(id.clone());
        self.wait_for(store, id, timeout).await
    }

    /// [`Session::request`] with an `exp` `ttl` after now, by this
    /// session's clock (§5.3: "discard the message if it is still
    /// unprocessed after this time"). A copy that waits longer, in this
    /// outbox or at the relay while the vault is locked, is dropped here
    /// unsent, and by the vault unanswered, instead of being acted on late.
    /// The answer is awaited `timeout`, as for [`Session::request`]; a late
    /// one is accepted until `exp` plus the clock skew.
    pub async fn request_expiring(
        &mut self,
        store: &mut impl Persist,
        kind: &str,
        body: &str,
        timeout: TimeDelta,
        ttl: TimeDelta,
    ) -> Result<Inner, SessionError> {
        self.last_request = None;
        let exp = self.clock.now() + ttl;
        let inner = self.inner(None, kind, body.to_string(), None, Some(exp))?;
        let id = self.send_inner(store, inner, true).await?;
        self.last_request = Some(id.clone());
        self.wait_for(store, id, timeout).await
    }

    /// A request with `exp` (§8.5), under `id` if given (an application
    /// retry, §8.6: the vault answers it from its cache), else a new one.
    /// A retry keeps its first `exp`, so it never waits longer than that.
    pub async fn request_at(
        &mut self,
        store: &mut impl Persist,
        id: Option<&str>,
        kind: &str,
        body: &str,
        timeout: TimeDelta,
        exp: DateTime<Utc>,
    ) -> Result<Inner, SessionError> {
        self.last_request = None;
        let inner = self.inner(id, kind, body.to_string(), None, Some(exp))?;
        let id = self.send_inner(store, inner, true).await?;
        self.last_request = Some(id.clone());
        self.wait_for(store, id, timeout).await
    }

    /// [`Session::request`] again under the same inner `id` (an
    /// application retry, §8.6): the vault answers it from its cache
    /// instead of acting twice.
    pub async fn request_again(&mut self, store: &mut impl Persist, id: &str, kind: &str, body: &str, timeout: TimeDelta) -> Result<Inner, SessionError> {
        self.last_request = None;
        let id = self.resend(store, id, kind, body, true).await?;
        self.last_request = Some(id.clone());
        self.wait_for(store, id, timeout).await
    }

    /// Poll until the response to `id` arrives, up to `timeout`.
    async fn wait_for(&mut self, store: &mut impl Persist, id: String, timeout: TimeDelta) -> Result<Inner, SessionError> {
        // It ends at the earlier of this session's clock reaching `timeout`
        // and `timeout` of monotonic time (#106): a clock set back can't
        // stretch the wait, and one set forward ends it early (the safe
        // direction).
        let deadline = self.clock.now() + timeout;
        let mono = tokio::time::Instant::now() + timeout.to_std().unwrap_or_default();
        loop {
            // An answer already collected (a round's collect inside a
            // deposit, §8.6, holds what it brings): taken first.
            if let Some(i) = self.held.iter().position(|m| m.response.as_ref().is_some_and(|r| r.re == id)) {
                return Ok(self.held.remove(i));
            }
            let wall_left = (deadline - self.clock.now()).num_seconds();
            let mono_left = i64::try_from(mono.saturating_duration_since(tokio::time::Instant::now()).as_secs()).unwrap_or(i64::MAX);
            let left = wall_left.min(mono_left).clamp(1, POLL_WAIT_SECS) as u64;
            match self.poll_batch(store, left, Some(mono)).await {
                Ok(mut got) => {
                    if let Some(i) = got.iter().position(|m| m.response.as_ref().is_some_and(|r| r.re == id)) {
                        let answer = got.remove(i);
                        self.held.extend(got);
                        return Ok(answer);
                    }
                    self.held.extend(got);
                }
                Err(SessionError::Relay(e)) if e.retryable() => {}
                Err(e) => return Err(e),
            }
            if self.state.refused {
                // Removed (or refused) meanwhile: no answer will come.
                return Err(SessionError::Refused);
            }
            if self.clock.now() >= deadline || tokio::time::Instant::now() >= mono {
                return Err(SessionError::TimedOut);
            }
            // §8.6: a round its collects can't settle yet: a pause between
            // two, not a run of them.
            if self.held_refused() {
                tokio::time::sleep_until(mono.min(tokio::time::Instant::now() + ROUND_PAUSE)).await;
            }
        }
    }

    /// Deposit the outbox in order on the vault token held now (Go's
    /// `flushOutboxLocked`):
    /// - accepted, or a failure after which it may have been stored (and
    ///   not worth retrying): removed;
    /// - `token_revoked`: this device is refused; the outbox is emptied;
    /// - any 429 (rate limited, or a quota that the vault frees later,
    ///   §8.6), a 5xx, a transport error: it and the rest stay, and the
    ///   outbox waits a backoff;
    /// - `timestamp_stale` (this computer's clock, #107): it and the rest
    ///   stay; the backoff is released once a collect gets through;
    /// - another client error: dropped, and reported;
    /// - older than [`OUTBOX_MAX_AGE`], or past its `exp`: dropped unsent,
    ///   and reported.
    async fn flush(&mut self, store: &mut impl Persist) -> Result<(), SessionError> {
        if self.state.refused {
            return Err(SessionError::Refused);
        }
        if self.state.outbox.is_empty() || self.hold_until.is_some_and(|h| tokio::time::Instant::now() < h) {
            return Ok(());
        }
        // What isn't stored yet (a failed save, a mark left by a cancelled
        // deposit) is stored first: after a kill, the stored queue's head
        // must be the entry that was in flight.
        if self.dirty {
            self.save(store)?;
        }
        // §8.6: a round left open (a restart or a failed collect came
        // between) is settled first.
        if self.held_refused() {
            self.settle_refused(store).await?;
        }
        let mut to = self.state.vault.relay.clone();
        let mut token = Token::from_received(self.state.vault_token.to_string());
        let mut changed = false;
        let mut temporary = None;
        while let Some(mut e) = self.state.outbox.first().cloned() {
            // Each entry is judged at its own turn, after the deposits
            // before it: one sample of this clock, wall and monotonic
            // together, for its age, the confirmation and its deposit's
            // stamp.
            let signed = Stamp::at(self.clock.now());
            let now = signed.wall;
            // #107 (review H1): stamped more than 5 min ahead of this clock.
            // If the relay has taken this clock as it is now
            // (`clock_confirmed`), the entry was stamped while the clock ran
            // ahead: the vault would reject its `ts` (§8.4) after the relay
            // took it, so it would be lost unseen. Dropped here, and
            // reported, once more than 5 min plus the confirmation's
            // tolerance ahead (between the two it waits). Otherwise
            // (review A) it is this clock that may be behind, for now (a
            // dual-boot start before the time sync): neither sent nor
            // dropped; it waits, and is judged once the relay takes a call.
            // The vault's 5 min, not the relay's 90 s: with a clock up to
            // 90 s off, an entry 5 to 6.5 min ahead might still have been
            // taken, but it is reported, never lost unseen (the safe side).
            if e.created - now > MAX_CLOCK_SKEW_FUTURE {
                if !(e.created - now > MAX_CLOCK_SKEW_FUTURE + CLOCK_TOLERANCE && self.clock_confirmed_at(signed)) {
                    break;
                }
                self.drop_head(store, e)?;
                continue;
            }
            if now - e.created > OUTBOX_MAX_AGE || e.exp.is_some_and(|x| now > x) {
                self.drop_head(store, e)?;
                continue;
            }
            // Marked in memory while its deposit is in flight: if the flush
            // is cancelled meanwhile, the entry keeps the mark, and the
            // next save stores it. Taken back only on a certain "not
            // stored" below.
            let (was, was_dirty) = (e.maybe_stored, self.dirty);
            if let Some(f) = self.state.outbox.first_mut() {
                f.maybe_stored = true;
            }
            self.dirty = true;
            let sent = self.transport.deposit_signed(&to.url, &to.mailbox, &token, &e.payload).await;
            self.note_clock(sent.as_ref().map(|(_, at)| signed.signed_at(*at)).map_err(|d| &d.error));
            let taken = match sent {
                Ok(_) => {
                    if let Some(t) = self.tracked.iter_mut().find(|t| t.payload == e.payload) {
                        t.deposited_at = Some(crate::order::next());
                    }
                    // Taken: a round's one more try is spent, and a later
                    // refusal of this token starts a round of its own.
                    self.round_try_spent();
                    true
                }
                Err(d) => {
                    // This entry may have been stored, by an attempt of this
                    // call (a retry) or of an earlier one: it keeps that,
                    // stored with it, whatever comes next. Certainly not
                    // stored by this call: as it was before.
                    let mark = was || d.possibly_delivered;
                    e.maybe_stored = mark;
                    if let Some(f) = self.state.outbox.first_mut() {
                        f.maybe_stored = mark;
                    }
                    if mark != was {
                        changed = true;
                    } else {
                        self.dirty = was_dirty;
                    }
                    match &d.error {
                        // §8.6: this token is refused. On the round's one
                        // more try, the device is; otherwise the token is
                        // marked, the mailbox collected once, and this
                        // entry (the same sealed envelope, so the same
                        // inner id) goes once more under the token held
                        // then. A collect that fails decides nothing: the
                        // entry stays, and nothing goes under this token.
                        err if revoked(err) => {
                            if self.held_is_round_try() {
                                self.refuse_token(store)?;
                                return Err(SessionError::Refused);
                            }
                            self.mark_refused(store)?;
                            self.settle_refused(store).await?;
                            to = self.state.vault.relay.clone();
                            token = Token::from_received(self.state.vault_token.to_string());
                            continue;
                        }
                        RelayError::Relay { status: 429, retry_after, .. } => {
                            let wait = retry_after.map(|s| TimeDelta::seconds(s.min(3600) as i64));
                            temporary = Some((d.error.clone(), wait, false));
                            break;
                        }
                        // #107: this computer's clock, refused by the relay. Not
                        // the message's fault: it and the rest stay, and go out
                        // once a signed call gets through again (the hold is
                        // released then, as for an unreachable relay).
                        RelayError::ClockSkew { .. } => {
                            temporary = Some((d.error.clone(), None, true));
                            break;
                        }
                        err if err.retryable() => {
                            let unreachable = matches!(err, RelayError::Connect | RelayError::Transport);
                            temporary = Some((err.clone(), None, unreachable));
                            break;
                        }
                        // Refused for good: lost, as "may have been sent"
                        // if this or an earlier call may have stored it.
                        _ => false,
                    }
                }
            };
            // Recorded as one step: rolled back if it can't be stored.
            let cp = self.checkpoint();
            self.state.outbox.remove(0);
            // An hs.resp the relay took: its hs.init is handled now, and a
            // retransmission of it is skipped. One that was refused for
            // good is lost (see `lost`).
            if !taken {
                self.lost(e);
            } else if let Some(init) = &e.re {
                self.state.seen_inner.insert(init.clone(), now + SEEN_KEEP);
            }
            // Stored after each deposited entry, so that after a kill only
            // the head of the stored queue can have been in flight (see
            // `open`). One save for an ordinary single message, as before;
            // a backlog pays one per entry. If it fails, the flush stops
            // with the store error and this step rolls back: the entry is
            // the head again, in memory as in the stored queue, marked as
            // maybe stored if it was deposited (nothing reported twice).
            if let Err(err) = self.save(store) {
                self.rollback(cp);
                // Deposited, but not recorded: it goes again, so not at
                // once (a full disk would otherwise send a copy each
                // round). Not lifted by a collect: the store, not the relay.
                self.hold_outbox(None, false);
                return Err(err.into());
            }
            changed = false;
        }
        if changed {
            self.save(store)?;
        }
        match temporary {
            Some((err, wait, unreachable)) => {
                self.hold_outbox(wait, unreachable);
                Err(SessionError::Relay(err))
            }
            None => {
                self.outbox_backoff = OUTBOX_BACKOFF;
                self.hold_releasable = false;
                Ok(())
            }
        }
    }

    /// The messages for the caller: those held from inside
    /// [`Session::request`] if there are any (returned at once, not lost to
    /// an error here), otherwise one collected batch: events and requests
    /// from the vault, and responses to this device's requests. Their
    /// batch is stored and acked before they are returned, so the engine's
    /// own effects survive a crash, but the caller's handling of them does
    /// not (see the module doc). Also deposits the outbox and keeps the tokens fresh. A
    /// refused device still collects (`device.unlinked`, §8.6); check
    /// [`Session::is_refused`].
    pub async fn poll(&mut self, store: &mut impl Persist) -> Result<Vec<Inner>, SessionError> {
        if !self.held.is_empty() {
            return Ok(std::mem::take(&mut self.held));
        }
        self.poll_batch(store, POLL_WAIT_SECS as u64, None).await
    }

    /// [`Session::poll`] without the long-poll: the relay answers at once
    /// with what is waiting (RELAY-PROTOCOL §6.3, `wait=0`). For a caller
    /// that polls on its own timer and must not hold its lock for a wait.
    pub async fn poll_now(&mut self, store: &mut impl Persist) -> Result<Vec<Inner>, SessionError> {
        if !self.held.is_empty() {
            return Ok(std::mem::take(&mut self.held));
        }
        self.poll_batch(store, 0, None).await
    }

    /// The engine's own work of a poll, without a collect: the outbox
    /// deposited (as far as it is due), the relay token reissued or
    /// refreshed when near its end (`maintain`), stored, and the outbox
    /// again for what that queued. For a caller whose collects come from
    /// elsewhere (the link's collect loop with a [`crate::pump::Pumped`]
    /// transport, on a round with nothing queued). `since` is what that
    /// transport's collects prove now (the order number of the last that
    /// got through since its last failure and wake, or none), taken by the
    /// same rules as a poll's own collect. Returns what a poll would hand
    /// on without a batch: the events a request held, then the stored
    /// inbox events not yet returned.
    pub async fn tend(&mut self, store: &mut impl Persist, since: Option<Stamp>) -> Result<Vec<Inner>, SessionError> {
        self.evidence(since);
        match self.flush(store).await {
            Ok(()) | Err(SessionError::Relay(_)) | Err(SessionError::Refused) | Err(SessionError::TimedOut) => {}
            Err(e) => return Err(e),
        }
        self.maintain();
        if self.dirty {
            self.save(store)?;
        }
        match self.flush(store).await {
            Ok(()) | Err(SessionError::Relay(_)) | Err(SessionError::Refused) | Err(SessionError::TimedOut) => {}
            Err(e) => return Err(e),
        }
        let mut out = std::mem::take(&mut self.held);
        out.append(&mut self.unreturned());
        Ok(out)
    }

    /// What an answer made from the collect numbered `since` proves
    /// (`crate::order`): an event counts as answered only through a
    /// collect that started after it. With no `since`, or one from before
    /// the last failure this session saw, nothing: the probe stays. The
    /// clock is confirmed only by a collect after its refusal, the outbox
    /// hold lifted only by one after the hold, and a request counts as
    /// followed by a collect only through one after its deposit. Whether
    /// it is fresh (after the last failure).
    pub fn evidence(&mut self, since: Option<Stamp>) -> bool {
        let after = |n: Option<u64>| since.is_some_and(|s| n.is_none_or(|n| s.n > n));
        let fresh = after(self.fail_n);
        if let Some(s) = since.filter(|_| fresh && after(self.clock_n)) {
            self.note_clock(Ok(s));
        }
        if fresh {
            self.probe_next = false;
        }
        for t in self.tracked.iter_mut() {
            if t.deposited_at.is_some_and(|d| since.is_some_and(|s| s.n > d)) {
                t.collected_after = true;
            }
        }
        if self.hold_releasable && fresh && after(self.hold_n) {
            self.hold_until = None;
            self.outbox_backoff = OUTBOX_BACKOFF;
            self.hold_releasable = false;
        }
        fresh
    }

    /// One poll: flush, collect (at most `wait_secs`, and never past
    /// `deadline`, a waiting request's: a collect still out then is
    /// dropped, and proves nothing), handle, store, ack, flush. What the
    /// first flush's §8.6 round brought comes first, and the collect then
    /// doesn't wait.
    async fn poll_batch(&mut self, store: &mut impl Persist, wait_secs: u64, deadline: Option<tokio::time::Instant>) -> Result<Vec<Inner>, SessionError> {
        // Everything this poll returns waits in `held` from `had` on until
        // it returns: an operation cancelled at an await loses none of it.
        let had = self.held.len();
        match self.flush(store).await {
            Ok(()) | Err(SessionError::Relay(_)) | Err(SessionError::Refused) | Err(SessionError::TimedOut) => {}
            Err(e) => return Err(e),
        }
        let wait_secs = if self.held.len() > had { 0 } else { wait_secs };
        let got = self.collect_batch(store, wait_secs, deadline).await?;
        let settles = got.settles();
        // The inbox events not yet returned (stored, so not lost) come
        // first, then the batch's other events.
        let mut b = self.unreturned();
        b.extend(got.events);
        self.held.append(&mut b);
        if let Some(e) = got.failed {
            let out = self.held.split_off(had.min(self.held.len()));
            return if out.is_empty() { Err(e.into()) } else { Ok(out) };
        }
        // §8.6: a round still open after a collect that settles it (heard
        // after the refusal, the mailbox read to its end) has no other
        // token: the device is refused. A refused device whose batch came
        // back full reads on at once, up to ROUND_BATCHES: a token may wait
        // behind what it keeps unacked.
        if settles {
            self.refuse_if_held_refused(store)?;
        } else if self.state.refused && self.state.unlinked.is_none() && got.full {
            for _ in 1..ROUND_BATCHES {
                let more = self.collect_batch(store, 0, None).await?;
                let mut b = self.unreturned();
                b.extend(more.events);
                self.held.append(&mut b);
                if more.failed.is_some() || !more.full || !self.state.refused {
                    break;
                }
            }
        }
        // Right after a collect the relay took: this clock is confirmed for
        // this flush (#107).
        match self.flush(store).await {
            // What this flush's round brought comes after the batch.
            Ok(()) | Err(SessionError::Relay(_)) | Err(SessionError::Refused) | Err(SessionError::TimedOut) => Ok(self.held.split_off(had.min(self.held.len()))),
            // The batch is stored and acked: its events wait for the next
            // poll rather than be lost to this error.
            Err(e) => Err(e),
        }
    }

    /// One collect (at most `wait_secs`, and never past `deadline`), its
    /// batch handled, stored and acked; no flush. The batch's events, or,
    /// if the collect didn't get through, its error with the stored inbox
    /// events not yet returned (an error alone when there are none).
    async fn collect_batch(&mut self, store: &mut impl Persist, wait_secs: u64, deadline: Option<tokio::time::Instant>) -> Result<Collected, SessionError> {
        let started = tokio::time::Instant::now();
        // §8.6: a round left open is settled by this collect: at once.
        let wait = if self.probe_next || (!self.state.refused && self.held_refused()) { 0 } else { wait_secs };
        let call = self.transport.collect_since(&self.state.relay_url, wait, POLL_MAX);
        let collected = match deadline {
            Some(d) => tokio::time::timeout_at(d, call).await.unwrap_or_else(|_| {
                // Cut off unanswered: what it leased is hidden until its
                // lease ends (§6.3).
                self.unsure_at = Some(tokio::time::Instant::now());
                Ok((Vec::new(), None))
            }),
            None => call.await,
        };
        if let Err(e) = &collected {
            self.note_clock(Err(e));
        }
        let (msgs, since) = match collected {
            Ok(m) => m,
            Err(e) => {
                self.probe_next = true;
                self.fail_n = Some(crate::order::next());
                self.unsure_at = Some(tokio::time::Instant::now());
                // The inbox is local and stored: what wasn't returned yet
                // is returned now, even with the relay out of reach.
                let pending = self.unreturned();
                // #81: before the caller polls again, a wait (full jitter),
                // less the time this collect already took, so it stays
                // within the long-poll time the caller allowed (and a
                // request's deadline). Not when there is something to return.
                if e.retryable() && pending.is_empty() {
                    let asked = match &e {
                        RelayError::Relay { retry_after: Some(s), .. } => std::time::Duration::from_secs(*s),
                        _ => std::time::Duration::ZERO,
                    };
                    // A retry_after longer than this budget is cut to it:
                    // the next poll may come sooner than the relay asked,
                    // which it then answers again (accepted; review L2).
                    let budget = std::time::Duration::from_secs(wait_secs.max(1));
                    let cap = self.collect_backoff.max(asked).min(budget);
                    self.collect_backoff = (self.collect_backoff * 2).min(COLLECT_MAX_BACKOFF);
                    // Never past a waiting request's deadline.
                    let until = tokio::time::Instant::now() + collect_wait(cap, asked.min(budget), started.elapsed());
                    tokio::time::sleep_until(deadline.map_or(until, |d| d.min(until))).await;
                }
                return if pending.is_empty() { Err(e.into()) } else { Ok(Collected { events: pending, failed: Some(e), heard: false, full: false, drained: false, any: false }) };
            }
        };
        // The relay answers again (#81, #86): no more waiting between
        // collects, and an outbox held only by this session's own backoff
        // after transport failures goes out now, not minutes later. A hold
        // the relay asked for (`retry_after`) stays.
        // Reset only after a good long-poll: a relay that answers the probe
        // but fails again keeps backing off (review L1).
        let fresh = self.evidence(since);
        let heard = since.is_some_and(|s| self.round_n.is_none_or(|r| s.n > r));
        let full = msgs.len() >= POLL_MAX as usize || self.transport.newest_full();
        // Read to the end (§6.3 "A short batch"): a short batch, from a
        // relay collect that wasn't full, that got through since the last
        // failure, and started long enough after the start and after the
        // last attempt that failed or went unanswered. `fresh` is implied
        // by that window (a failure sets `fail_n` and `unsure_at` together,
        // and a stamp's number and time are taken together); kept as said
        // plainly.
        let unsure = [Some(self.opened), self.unsure_at, self.transport.failed_at()].into_iter().flatten().max().unwrap_or(self.opened);
        let all = fresh && msgs.len() < POLL_MAX as usize && !self.transport.newest_full() && since.is_some_and(|s| s.mono >= unsure + DRAIN_AFTER);
        if wait > 0 && fresh {
            self.collect_backoff = COLLECT_BACKOFF;
        }
        let cp = self.checkpoint();
        let mut events = Vec::new();
        let mut acks: Vec<String> = Vec::with_capacity(msgs.len());
        // The batch in order. What waited for an hs.fin (kept from
        // earlier batches, then this one's) is handled right after the
        // message that activates the epoch, in the order it came.
        let mut kept = std::mem::take(&mut self.deferred);
        // The token requests kept unacked, the one kept before first.
        let mut kept_refresh: Vec<String> = self.kept_refresh.take().into_iter().collect();
        for m in &msgs {
            let epoch = self.keys.current().id();
            self.kept_refresh_now = false;
            if self.handle(m, &mut events) {
                acks.push(m.msg_id.clone());
            } else if std::mem::take(&mut self.kept_refresh_now) {
                kept_refresh.push(m.msg_id.clone());
            }
            if self.keys.current().id() != epoch {
                kept.append(&mut self.deferred);
                for k in std::mem::take(&mut kept) {
                    if self.handle(&k, &mut events) {
                        acks.push(k.msg_id);
                    }
                }
            }
        }
        // The earlier ones once more (one stamped ahead of this clock may
        // be due now), still before this batch's.
        let new = std::mem::take(&mut self.deferred);
        for k in kept {
            if self.handle(&k, &mut events) {
                acks.push(k.msg_id);
            }
        }
        for m in new {
            if self.deferred.len() < DEFERRED_KEEP && !self.deferred.iter().any(|d| d.msg_id == m.msg_id) {
                self.deferred.push(m);
            }
        }
        self.confirm_for_batch();
        self.maintain();
        if self.dirty {
            if let Err(e) = self.save(store) {
                // Nothing acked: the relay delivers the batch again, once
                // its lease ends. Until then a short batch proves nothing
                // (§8.6: a token in it is hidden), as after a collect that
                // got no answer.
                self.rollback(cp);
                self.unsure_at = Some(tokio::time::Instant::now());
                return Err(e.into());
            }
        }
        // Handled and stored: what a rekey in it changed is known now.
        self.collected_all |= all;
        // Of the token requests kept, the last one stays (a later token
        // answers it at its next delivery); the others are the same ask,
        // acked so the kept ones can't fill a batch. Never the one kept,
        // whatever order the relay brings them in.
        self.kept_refresh = kept_refresh.last().cloned();
        for id in kept_refresh {
            if Some(&id) != self.kept_refresh.as_ref() && !acks.contains(&id) {
                acks.push(id);
            }
        }
        for id in acks {
            // Best effort: what isn't acked comes again, and is a duplicate.
            let _ = self.transport.ack(&self.state.relay_url, &id).await;
        }
        Ok(Collected { events, failed: None, heard, full, drained: all, any: !msgs.is_empty() })
    }

    /// The inbox events this session hasn't returned yet, marked returned.
    fn unreturned(&mut self) -> Vec<Inner> {
        let mut out = Vec::new();
        for e in &self.state.inbox {
            if self.returned.insert(e.id.clone()) {
                out.push(e.clone());
            }
        }
        out
    }

    /// Handle one collected message; what is for the caller goes to
    /// `events`. Anything new marks the state dirty. Returns whether to
    /// ack it: every message but one of a new epoch before its `hs.fin`.
    fn handle(&mut self, m: &Message, events: &mut Vec<Inner>) -> bool {
        if self.state.seen.contains_key(&m.msg_id) {
            return true;
        }
        let now = self.clock.now();
        let was_dirty = self.dirty;
        self.state.seen.insert(m.msg_id.clone(), now);
        self.dirty = true;
        // §6.3: only the vault's relay key may send to this device.
        let vault_pk = self.state.vault.relay.pk;
        let Some(sender) = decode_key(&m.sender).filter(|s| s.as_bytes() == vault_pk.as_bytes()) else { return true };
        let Ok(env) = Envelope::parse(&m.payload) else { return true };
        if env.mode() != Mode::Session {
            return true;
        }
        // Keys past their keep go first, and are stored with this message
        // whatever becomes of it.
        // (The keyring's prune here changes nothing one can see: `open`
        // checks a key's end itself, and `maintain` prunes and stores at
        // the batch's end. Kept so memory holds no key past its keep.)
        let pruned = self.prune_awaiting(now) | self.keys.prune(now);
        let Ok((inner, under)) = self.keys.open(&env, now) else {
            let ack = self.handle_new_epoch(m, &env, &sender, now);
            if !ack {
                // Left as it was: nothing of it is stored (as Go's
                // handleBatch), so its redeliveries don't rewrite the state.
                self.dirty = was_dirty || pruned;
            }
            return ack;
        };
        // §6.3.1: a message other than hs.fin under the current epoch
        // confirms it; one under the confirmed epoch while the current one
        // isn't is confirmed again at the batch's end. Nothing under a
        // retired epoch moves anything.
        // A confirmation is stored whatever becomes of the message (a full
        // inbox leaves it for the relay to deliver again).
        let mut confirmed = false;
        if inner.kind != TYPE_FIN {
            match under {
                Under::Current => confirmed = self.confirm_current(),
                Under::Confirmed => self.confirmed_heard = true,
                Under::Retired => {}
            }
        }
        match inner.kind.as_str() {
            // Refused, or a round open, not removed (§8.6): a later token
            // may clear it, and the vault doesn't send this again. Left
            // unseen and unacked: the relay delivers it again, and it is
            // answered then.
            TYPE_INIT if self.holds_back() => {
                self.state.seen.remove(&m.msg_id);
                self.dirty = was_dirty || pruned || confirmed;
                return false;
            }
            TYPE_INIT => {
                self.handle_rekey(&m.payload, &inner, under, &sender, now);
                return true;
            }
            // A handshake message again (an hs.fin redeposited after its
            // epoch is up): nothing to do. Nor for an hs.confirm, which only
            // a device sends (§6.3.1): acked and dropped, never an event.
            TYPE_RESP | TYPE_FIN | HS_CONFIRM => return true,
            _ => {}
        }
        let ack = self.handle_inner(inner, now, events);
        if !ack {
            // The inbox is full, or a request held back while refused:
            // left for the relay to deliver again.
            self.state.seen.remove(&m.msg_id);
            self.dirty = was_dirty || pruned || confirmed;
        }
        ack
    }

    /// A message no epoch of the keyring opens: an `hs.fin` for a waiting
    /// rekey, a message of its new epoch that came first, or junk.
    fn handle_new_epoch(&mut self, m: &Message, env: &Envelope, sender: &VerifyingKey, now: DateTime<Utc>) -> bool {
        let Some(i) = self.awaiting.iter().position(|w| w.responder.addressed(env)) else { return true };
        // §6.3.1: an answer from an epoch given up since never establishes.
        // Unreachable: every change of the current or confirmed epoch, and
        // open, stop such answers (abort_stale_bases). Kept as a second
        // guard, as it costs nothing.
        let base = self.awaiting[i].base;
        if base != self.keys.current().id() && Some(base) != self.keys.confirmed_id() {
            self.abort_waiting(|w| w.base == base);
            return true;
        }
        match self.awaiting[i].responder.handle_fin(&m.payload, sender, now) {
            Ok(done) => {
                // This answer and the older ones stop waiting (a repeated
                // hs.fin then opens under the new epoch and is ignored);
                // newer ones wait on, unless their epoch is given up below.
                let ended: Vec<String> = self.awaiting[..=i].iter().map(|w| w.init.clone()).collect();
                // §6.3.1, §10.2: hs.confirm and device.features are made
                // first, sealed in the new epoch, so the activation and both
                // are stored in one write, or nothing changes (the vault
                // then keeps the old epoch too, as it activates only at
                // hs.confirm).
                let mut epoch = done.epoch;
                let made = self.confirm_entries(&mut epoch, now);
                // Not made (only a clock that can't make a ULID or a failed
                // random source): not activated; the answer ends, and the
                // vault's next rekey starts again.
                let Ok(entries) = made else {
                    self.abort_waiting(|w| ended.contains(&w.init));
                    return true;
                };
                // handle_fin gives an active epoch, which activate takes.
                let activated = self.keys.activate(epoch, now);
                debug_assert!(activated.is_ok(), "an established rekey activates");
                // The vault's keys are confirmed again.
                self.state.vault.rekey_refused_since = None;
                self.abort_waiting(|w| ended.contains(&w.init));
                // An answer from an epoch now neither current nor confirmed
                // would take this device back (§6.5, §6.3.1). Unreachable
                // today, as an activation keeps every base valid: a
                // confirmed current epoch becomes the confirmed one, and
                // beside an unconfirmed one the confirmed epoch stays. Kept
                // so the rule holds if the keyring's rules change.
                self.abort_stale_bases();
                for e in entries {
                    self.push_outbox(e);
                }
                self.state.confirm_queued_at = Some(now);
                true
            }
            // §6.3 (0.23.0): the new epoch isn't established yet. Leave it
            // unacked and unseen, without handling it: the relay delivers
            // it again after hs.fin. So too an hs.fin refused only because
            // its `ts` is ahead of this device's clock (which may be slow):
            // only the vault can make a message that decrypts under these
            // keys, and the vault doesn't send hs.fin again.
            Err(HandshakeError::Type) | Err(HandshakeError::Envelope(EnvelopeError::ClockFuture)) => {
                self.state.seen.remove(&m.msg_id);
                if self.deferred.len() < DEFERRED_KEEP && !self.deferred.iter().any(|d| d.msg_id == m.msg_id) {
                    self.deferred.push(m.clone());
                }
                false
            }
            // Not a valid hs.fin (forged, stale): the rekey still waits.
            Err(_) => true,
        }
    }

    /// Answer a rekey `hs.init` (§6.5), once: only under the current
    /// epoch, or the confirmed one while it is not current (§6.3.1, "as if
    /// it were current"), and not while it is already answered (its
    /// `hs.resp` queued) or handled.
    fn handle_rekey(&mut self, raw: &[u8], inner: &Inner, under: Under, sender: &VerifyingKey, now: DateTime<Utc>) {
        let Some(base) = self.keys.rekey_base(under) else { return };
        let (base_id, base_suite) = (base.id(), base.suite());
        if self.state.refused {
            return;
        }
        let answered = self.state.seen_inner.contains_key(&inner.id) || self.state.outbox.iter().any(|o| o.re.as_deref() == Some(inner.id.as_str()));
        if answered {
            return;
        }
        let Ok(keys) = self.state.vault.keys() else {
            self.note_refusal("rotation.load");
            return;
        };
        let cfg = RekeyConfig {
            identity: SigningKey::from_bytes(&self.state.ik_seed),
            peer_ik: self.state.vault.ik,
            peer_relay_key: self.state.vault.relay.pk,
            collect_sender: *sender,
            pinned_suite: base_suite,
            policy: POLICY_VAULT_TO_DEVICE,
            id: None,
            features: Some(features()),
            now,
        };
        // §3.4, S8: its rotations are followed in memory, and the whole
        // hs.init judged under the key they lead to; only then is anything
        // kept: the keys with the answer, in the batch that acks it. Seen
        // links and a conflict are kept once the checks that don't depend
        // on the links pass (only then is resolve called); a refused
        // hs.init moves no key.
        let (stored, seen) = (self.state.vault.ik, &self.state.vault.seen_links);
        let mut followed: Option<(Followed, Vec<Rotation>)> = None;
        // An hs.init under a former key of the vault's own chain that
        // leads nowhere new, made before the message that moved the keys
        // (its ts earlier): a late copy, refused, but no sign that this
        // device can't confirm the vault's keys. One made after it is a
        // vault still at that key, and starts the clock (as does any, when
        // that time isn't stored).
        let late = self.state.vault.keys_moved_ts.is_some_and(|t| inner.ts < t);
        let mut former = false;
        let base = self.keys.rekey_base(under).expect("checked above");
        let answered = answer_rekey_following(raw, inner, base, &cfg, |links, from| {
            let is_former = |from: &VerifyingKey| late && *from != stored && keys.is_former(from.as_bytes());
            if links.is_empty() {
                former = is_former(from);
                return Ok((stored, None));
            }
            let f = keys.follow(seen, links);
            let r = match &f.outcome {
                Ok(Some(k)) => VerifyingKey::from_bytes(k.ik()).map(|ik| (ik, Some(k.kem().clone()))).map_err(|_| HandshakeError::Identity),
                Ok(None) => {
                    former = is_former(from);
                    Ok((stored, Some(keys.kem().clone())))
                }
                Err(_) => Err(HandshakeError::Identity),
            };
            followed = Some((f, links.to_vec()));
            r
        });
        let (responder, resp) = match answered {
            Ok(a) => a,
            Err(e) => {
                let by_links = followed.as_ref().is_some_and(|(f, _)| f.outcome.is_err());
                if let Some((f, links)) = followed {
                    // Nothing followed: its valid links are kept as seen
                    // against the keys as they are, a conflict recorded,
                    // and why it was refused given.
                    let mut kept = keys.observe(&self.state.vault.seen_links, &links);
                    if let Err(e) = f.outcome {
                        kept.outcome = Err(e);
                    }
                    self.keep_followed(kept, false, inner.ts);
                }
                // Refused for the vault's identity (its links, or a key
                // this device doesn't hold): the clock toward "stale"
                // starts, if it hasn't.
                // A rekey whose rotations can't be read is refused for them
                // too: this device can't follow the vault's keys.
                let start = match e {
                    HandshakeError::Identity if former => false,
                    HandshakeError::Identity => {
                        if !by_links {
                            self.note_refusal("rotation.identity");
                        }
                        true
                    }
                    HandshakeError::Rotations => {
                        self.note_refusal("rotation.body");
                        true
                    }
                    _ => false,
                };
                if start {
                    self.note_rekey_refused(now);
                }
                return;
            }
        };
        if let Some((f, _)) = followed {
            self.keep_followed(f, true, inner.ts);
        }
        self.push_outbox(OutboxEntry { kind: TYPE_RESP.into(), payload: resp, created: now, exp: None, re: Some(inner.id.clone()), maybe_stored: false });
        self.awaiting.push(Waiting { responder, init: inner.id.clone(), base: base_id });
        self.trim_awaiting();
    }

    /// Abort the rekeys whose `hs.fin` can't come any more (16 days): their
    /// epoch's messages must not stay unacked for it (§6.5). Says whether
    /// any went.
    fn prune_awaiting(&mut self, now: DateTime<Utc>) -> bool {
        let before = self.awaiting.len();
        self.abort_waiting(|w| w.responder.expired(now));
        self.awaiting.len() != before
    }

    /// An opened message of an established epoch, other than a handshake
    /// message. Returns whether to ack it: all but an inbox event that
    /// finds the inbox full.
    fn handle_inner(&mut self, mut inner: Inner, now: DateTime<Utc>, events: &mut Vec<Inner>) -> bool {
        // §8.4, §8.5: by the type's class (an ephemeral type without exp
        // is refused).
        if inner.check_time(now, durable(&inner.kind)).is_err() {
            return true;
        }
        // §8.2, the inner id: a duplicate is dropped, unless it answers a
        // request still waiting (a resent request gets the cached answer).
        let waiting = inner.response.as_ref().is_some_and(|r| self.state.asked.contains_key(&r.re));
        if self.state.seen_inner.contains_key(&inner.id) && !waiting {
            return true;
        }
        // Refused, or a round open, not removed (§8.6): the vault's
        // request for a token, which it doesn't send again, waits for a
        // later token to clear the refusal (not acked, see handle; only
        // the newest is kept, see collect_batch).
        if inner.response.is_none() && inner.kind == RELAY_TOKEN_REFRESH && self.holds_back() {
            self.kept_refresh_now = true;
            return false;
        }
        let for_inbox = inner.response.is_none() && INBOX_TYPES.contains(&inner.kind.as_str());
        let unlinking = for_inbox && inner.kind == DEVICE_UNLINKED;
        if for_inbox && !unlinking {
            // A removed device acts on nothing more.
            if self.state.unlinked.is_some() {
                return true;
            }
            // Too many or too large: left for the relay. (The removal is
            // never held back: it is terminal, and at most one is kept.)
            if self.state.inbox.len() >= INBOX_CAP || inner.body.len() > INBOX_MAX_BODY {
                return false;
            }
        }
        let keep = match inner.exp {
            Some(exp) => (now + EPHEMERAL_KEEP).max(exp + MAX_CLOCK_SKEW_FUTURE),
            // As long as the time check could pass it (a `ts` ahead of now
            // by up to the skew stays fresh that much longer).
            None => now.max(inner.ts) + SEEN_KEEP,
        };
        self.state.seen_inner.insert(inner.id.clone(), keep);
        if inner.response.is_none() && inner.kind == IDENTITY_ROTATE {
            // A removed device acts on nothing more.
            if self.state.unlinked.is_none() {
                self.follow_notice(&inner.body, inner.ts);
            }
            return true;
        }
        if let Some(r) = &inner.response {
            // §8.1: a response to no pending request is dropped, and so is
            // one whose type isn't its request's (a response has its
            // request's type).
            let kind_ok = self.state.asked_kinds.get(&r.re).is_none_or(|k| *k == inner.kind);
            if !kind_ok || self.state.asked.remove(&r.re).is_none() {
                return true;
            }
            self.state.asked_kinds.remove(&r.re);
            if inner.kind == RELAY_TOKEN_REFRESH {
                self.store_vault_token(&inner.body, now);
                return true;
            }
            events.push(inner);
            return true;
        }
        if for_inbox {
            if unlinking {
                if self.state.unlinked.is_some() {
                    return true; // already removed: a later notice adds nothing
                }
                let reason = self.unlink(&inner.body);
                if inner.body.len() > INBOX_MAX_BODY {
                    inner.body = Zeroizing::new(Builder::new().string("reason", &reason).finish());
                }
            }
            // Only what the store can write back (it can't fail for a parsed
            // event; dropped otherwise rather than lose the state).
            // #60: the check's output is the whole inner, body included:
            // wiped, not just dropped.
            if inner.marshal(Mode::Session).map(Zeroizing::new).is_ok() {
                // Returned with the batch, once it is stored and acked.
                self.state.inbox.push(inner);
            }
            return true;
        }
        match inner.kind.as_str() {
            RELAY_TOKEN_ISSUED => self.store_vault_token(&inner.body, now),
            RELAY_TOKEN_REFRESH if self.state.refused => {} // removed: nothing more is sent
            RELAY_TOKEN_REFRESH => {
                // The vault asks for a fresh standing token: answer with one.
                if let Some(body) = self.mint_body(now) {
                    let response = Some(Response { re: inner.id.clone(), status: Status::Ok });
                    if let Ok(reply) = self.inner(None, RELAY_TOKEN_REFRESH, body, response, None) {
                        let _ = self.queue(RELAY_TOKEN_REFRESH, reply);
                    }
                }
            }
            "device.paired" | "device.pair.rejected" => {} // late: the pairing is done
            _ => events.push(inner),
        }
        true
    }

    /// The vault says this device was removed (§7.4): refused from now on,
    /// and what waits in the outbox is dropped and reported. Nothing is
    /// erased here: the app does that, and tells the person.
    fn unlink(&mut self, body: &str) -> String {
        let reason = strict_json::parse_object(body.as_bytes())
            .ok()
            .and_then(|o| o.opt_string("reason").ok().flatten())
            .filter(|r| r.len() <= MAX_REASON && r.bytes().all(|b| b.is_ascii_graphic() || b == b' '))
            .unwrap_or_default();
        self.state.unlinked.get_or_insert(reason.clone());
        // Nothing else waiting in the inbox is acted on any more.
        self.state.inbox.retain(|e| e.kind == DEVICE_UNLINKED);
        self.state.refused = true;
        self.lose_outbox();
        self.abort_waiting(|_| true);
        reason
    }

    /// A fresh standing token for the vault, as a `{kind, token}` body;
    /// records its expiry.
    fn mint_body(&mut self, now: DateTime<Utc>) -> Option<String> {
        let (token, exp) = mint_for_vault(&self.relay_key, &self.state.relay_url, &self.state.vault.relay.pk, now, 0).ok()?;
        self.state.issued_exp = exp;
        self.dirty = true;
        let body = Zeroizing::new(Builder::with_capacity(token.as_str().len() + 64).string("kind", "standing").string("token", token.as_str()).finish());
        Some(body.to_string())
    }

    /// Keep a standing token the vault sent, if it's valid for this device
    /// and lasts longer than the one held (§7.2), or the held one was
    /// refused (§8.6: it is worth nothing). A token refused once is never
    /// taken again. Taking one clears a refusal (§8.6), never one the
    /// vault's `device.unlinked` made.
    fn store_vault_token(&mut self, body: &str, now: DateTime<Utc>) {
        let Ok(o) = strict_json::parse_object(body.as_bytes()) else { return };
        let Ok(token) = o.string("token") else { return };
        match o.opt_string("kind") {
            Ok(None) => {}
            Ok(Some(k)) if k == "standing" => {}
            _ => return,
        }
        let vault_pk = self.state.vault.relay.pk;
        let Ok(exp) = check_from_vault(&token, &vault_pk, &self.own_pk(), now) else { return };
        if self.state.refused_tokens.contains_key(&handle_of(&token, &vault_pk)) {
            return;
        }
        let held_refused = self.held_refused();
        if exp > self.state.vault_token_exp || held_refused {
            let jti = handle_of(&token, &vault_pk);
            // Taken while a round is open (the held token refused, the
            // device not yet): the round's one more try. Any other token
            // taken starts afresh.
            self.round_try = (held_refused && !self.state.refused).then_some(jti);
            self.state.vault_token = Zeroizing::new(token);
            self.state.vault_token_exp = exp;
            self.dirty = true;
            if self.state.refused && self.state.unlinked.is_none() {
                self.state.refused = false;
            }
        }
    }

    /// The token upkeep of §7.2, queued (stored and sent with the batch).
    /// §6.3.1: the batch held a message under the confirmed epoch while the
    /// current one is unconfirmed: `hs.confirm` again, unless one waits in
    /// the outbox or one was queued for this less than a minute ago.
    fn confirm_for_batch(&mut self) {
        let heard = std::mem::take(&mut self.confirmed_heard);
        if !heard || self.keys.current_confirmed() || self.state.refused || self.confirm_queued() {
            return;
        }
        if self.confirm_spaced.is_some_and(|t| t.elapsed() < CONFIRM_SPACING) {
            return;
        }
        self.queue_confirm();
        self.confirm_spaced = Some(tokio::time::Instant::now());
    }

    fn maintain(&mut self) {
        let now = self.clock.now();
        // A clock set back while the app runs: a refusal time, or the last
        // hs.confirm's, ahead of it comes back to now, as at open.
        self.refused_since_not_ahead(now);
        self.confirm_queued_not_ahead(now);
        // Keys past their keep go even while the vault is silent, and are
        // stored with this batch.
        if self.keys.prune(now) {
            self.dirty = true;
        }
        if self.state.refused {
            return;
        }
        // §6.3.1 "hs.confirm again": the current epoch still unconfirmed,
        // 12 days after the last one queued (or none queued yet: a store
        // from before this rule, or one the relay refused for good), and
        // none waiting in the outbox. With none recorded, at most once a
        // minute: one the relay refuses each time (a token past its end)
        // isn't queued again at every round.
        let due = match self.state.confirm_queued_at {
            Some(t) => now - t >= CONFIRM_AGAIN,
            None => self.confirm_spaced.is_none_or(|t| t.elapsed() >= CONFIRM_SPACING),
        };
        if !self.keys.current_confirmed() && !self.confirm_queued() && due {
            self.queue_confirm();
            self.confirm_spaced = Some(tokio::time::Instant::now());
        }
        if self.state.issued_exp - now < REISSUE_BELOW {
            if let Some(body) = self.mint_body(now) {
                if let Ok(i) = self.inner(None, RELAY_TOKEN_ISSUED, body, None, None) {
                    let _ = self.queue(RELAY_TOKEN_ISSUED, i);
                }
            }
        }
        let held_left = self.state.vault_token_exp - now;
        // The spacing between refresh requests is local: monotonic (#106).
        let due = self.refresh_sent.is_none_or(|t| t.elapsed() >= REFRESH_EVERY.to_std().unwrap_or_default());
        if held_left < REFRESH_BELOW && held_left > TimeDelta::zero() && due {
            if let Ok(i) = self.inner(None, RELAY_TOKEN_REFRESH, "{}".into(), None, None) {
                let id = i.id.clone();
                if self.queue(REFRESH_REQUEST, i).is_ok() {
                    self.arm(&id, RELAY_TOKEN_REFRESH, None);
                    self.refresh_sent = Some(tokio::time::Instant::now());
                }
            }
        }
    }
}

/// [`FEATURES`] as an inner `features` list.
pub fn features() -> Vec<String> {
    FEATURES.iter().map(|f| (*f).to_string()).collect()
}

/// `device.features`' body (§10.2): `{"features":[...]}`.
fn features_body() -> String {
    let list: Vec<String> = FEATURES.iter().map(|f| format!("\"{f}\"")).collect();
    format!("{{\"features\":[{}]}}", list.join(","))
}

/// The fixed log code of a refusal of identity links.
fn refusal_code(e: &RotationError) -> &'static str {
    match e {
        RotationError::Body => "rotation.body",
        RotationError::Signature => "rotation.signature",
        RotationError::Chain => "rotation.chain",
        RotationError::Conflict(_) => "rotation.conflict",
    }
}

/// A random wait from 0 up to `cap` (full jitter).
fn jitter(cap: std::time::Duration) -> std::time::Duration {
    use rand::Rng;
    let ms = cap.as_millis() as u64;
    std::time::Duration::from_millis(if ms == 0 { 0 } else { rand::thread_rng().gen_range(0..=ms) })
}

/// Half of `d` fixed and half random: never shorter than `d / 2`.
fn equal_jitter(d: std::time::Duration) -> std::time::Duration {
    d / 2 + jitter(d / 2)
}

/// The wait after a failed collect (#81): at least what the relay asked
/// for (`floor`), otherwise a full-jitter wait up to `cap`; less the time
/// the collect itself already took.
fn collect_wait(cap: std::time::Duration, floor: std::time::Duration, spent: std::time::Duration) -> std::time::Duration {
    jitter(cap).max(floor).min(cap).saturating_sub(spent)
}

#[cfg(test)]
mod tests;
