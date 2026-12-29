//! The relay transport (RELAY-PROTOCOL §6, §7; VAULT-MESSAGING §8.6,
//! §13.6): register, deposit, long-poll collect, ack, the claim fetch, and
//! the short pairing code's salt list and redeem (§6.9.1).
//!
//! - Every authenticated request is signed afresh for each attempt (§4.1).
//! - Retries: `429 rate_limited`, `5xx` and transport errors, with full
//!   jitter from 0.25 s × 2ⁿ capped at 30 s, honouring `retry_after` up to
//!   60 s (§7.2, VM §8.6); a longer `retry_after` ends the attempts. Any
//!   other 4xx, `429 quota_exceeded` and a `429` without a readable code,
//!   is never retried. A claim GET is never retried (§6.9).
//! - Each call accepts only the success status the protocol gives it;
//!   any other (a 3xx included: redirects are off) is `Malformed`.
//! - The User-Agent is `VettID-Desktop` on every request (VM §13.6).
//! - Ids that go into a URL path are checked for shape first.
//! - The base URL must be `https://`. Only this crate's own tests may use
//!   `http://`. The local dev stack's relay is reached over TLS, through
//!   [`RelayClient::new_dev`] (development builds only, `dev-relay`).
//! - Every response body is read with a size cap, checked while reading,
//!   so a hostile or broken relay can't make the client buffer without
//!   bound.
//! - A deposit that fails in a way that may still have delivered it, in
//!   any of its attempts, says so ([`DepositError::possibly_delivered`]):
//!   the caller must neither show it as sent nor assume it wasn't.
//! - Nothing here logs; errors and `Debug` carry no key, signature, token
//!   or payload material.
//! - **Kept connections** (HTTP/1.1 keep-alive, idle up to [`POOL_IDLE`],
//!   TCP keepalive probes after 5 s idle): a short call (register, deposit,
//!   ack, a `wait=0` collect) that could have gone out on a kept
//!   connection and has no answer after [`SECOND_ATTEMPT_AFTER`] gets one
//!   second attempt, signed afresh with the same body, on a new pool of
//!   connections (a network change can leave the kept ones dead without a
//!   word). The first answer of either is the attempt's; the other is
//!   dropped. Never after an answer, at most once per call, and only with
//!   time left before the call's deadline. A deposit sent twice may be
//!   stored twice, under two `msg_id`s: the receiver acts once, by the
//!   inner `id` (VAULT-MESSAGING §8.2, layer 2).

use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::SigningKey;
use serde::Deserialize;

use crate::auth::{self, SignedHeaders};
use crate::token::Token;

/// The User-Agent for every request (VM §13.6).
pub const USER_AGENT: &str = "VettID-Desktop";

/// The longest long-poll wait the relay honours (§6.3).
pub const MAX_WAIT_SECS: u64 = 25;

/// How much longer than its `wait` a long-poll may take before it is
/// treated as a transport failure.
const WAIT_MARGIN: Duration = Duration::from_secs(15);

/// The timeout for a request that doesn't wait.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The most one call may take, all attempts and waits included, except a
/// collect (its wait plus [`WAIT_MARGIN`]): VM §8.1's 30 s for an
/// interactive request. A retry that wouldn't fit is not started.
const CALL_DEADLINE: Duration = Duration::from_secs(30);

/// The most bytes read from an error body, a claim, and any other small
/// answer (register, deposit, ack).
const MAX_ERROR_BODY: usize = 4096;
const MAX_CLAIM_BODY: usize = 1 << 20;
const MAX_SMALL_BODY: usize = 64 << 10;

/// The default `max_payload_bytes` (§6.2): the least a collect is sized
/// for, whatever the relay advertised (a missing or zero limit included).
pub const DEFAULT_MAX_PAYLOAD: usize = 262_144;
const MAX_PAYLOAD_CEILING: usize = 8 << 20;

/// Room for one collected message's JSON besides its base64 payload.
const PER_MESSAGE_OVERHEAD: usize = 1024;

/// The most bytes one collect answer may take, whatever the relay
/// advertises: `max` is lowered to fit.
const MAX_COLLECT_BODY: usize = 64 << 20;

/// The longest `retry_after` waited out within one call; a longer one
/// ends the attempts and is returned to the caller.
const MAX_RETRY_AFTER_SECS: u64 = 60;

/// One collected message's largest size: base64 grows by 4/3. The
/// payload limit counts as at least the default, so a relay that leaves it
/// out, or lowers it after storing larger messages, can't wedge collect.
fn per_message(payload: usize) -> usize {
    payload.clamp(DEFAULT_MAX_PAYLOAD, MAX_PAYLOAD_CEILING).div_ceil(3) * 4 + PER_MESSAGE_OVERHEAD
}

/// `max` (1..=100), lowered so `max` messages fit [`MAX_COLLECT_BODY`].
fn collect_max(max: u32, payload: usize) -> u32 {
    let fit = (MAX_COLLECT_BODY - PER_MESSAGE_OVERHEAD) / per_message(payload);
    max.clamp(1, 100).min(fit.max(1) as u32)
}

/// The largest collect answer for `max` messages of at most `payload`
/// bytes each.
fn collect_limit(max: u32, payload: usize) -> usize {
    (max as usize) * per_message(payload) + PER_MESSAGE_OVERHEAD
}

/// What went wrong. No variant carries key, token or payload material; a
/// relay `message` is kept only for diagnosis and is bounded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayError {
    /// The relay answered with an error body (§7.1).
    Relay {
        status: u16,
        code: String,
        retry_after: Option<u64>,
        quota: Option<String>,
    },
    /// The relay couldn't be reached (DNS, TCP or the TLS handshake):
    /// nothing was sent.
    Connect,
    /// The request was sent, or may have been, but no answer came (the
    /// connection broke, or a timeout).
    Transport,
    /// A response that isn't what the protocol says. Never retried: a
    /// success status counts as the answer, even if its body is broken.
    Malformed,
    /// A success answer larger than this client reads. For a collect, the
    /// relay's limits may have risen since [`RelayClient::register`]:
    /// register again and set [`RelayClient::max_payload_bytes`], or
    /// collect with `max = 1`.
    TooLarge,
    /// A base URL or an id this client refuses to put in a request.
    Invalid,
    /// The relay refused the request's signed timestamp as outside its
    /// freshness window (`401 timestamp_stale`, §4.1: more than 90 s from
    /// the relay's clock). §7.2: treat it as a wrong local clock (#107).
    /// `server_date` is the response's HTTP `Date` (Unix seconds), if it
    /// had a readable one.
    ///
    /// SECURITY: the relay is untrusted. `server_date` is only for telling
    /// the person roughly how far off this computer's clock is. It must
    /// never adjust a timestamp this client sends or any check it makes.
    ClockSkew { server_date: Option<i64> },
}

impl RelayError {
    /// The relay's error code, if it answered with one.
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Relay { code, .. } => Some(code),
            Self::ClockSkew { .. } => Some(TIMESTAMP_STALE),
            _ => None,
        }
    }

    /// Whether the request may be retried unchanged (§7.2): `429`
    /// `rate_limited`, `5xx`, or a transport failure. Never
    /// `quota_exceeded`, a `429` whose code couldn't be read, or another
    /// 4xx.
    pub fn retryable(&self) -> bool {
        match self {
            Self::Relay { status, code, .. } => (*status == 429 && code == "rate_limited") || *status >= 500,
            Self::Connect | Self::Transport => true,
            // Not unchanged: the same clock gives the same refusal. The
            // caller holds what it was sending and tries again later.
            Self::Malformed | Self::TooLarge | Self::Invalid | Self::ClockSkew { .. } => false,
        }
    }

    /// Whether this one attempt may have reached the relay and been stored
    /// before it failed: a transport failure, a `5xx`, or a success answer
    /// that isn't the protocol's. Not a connection that never opened.
    fn may_have_stored(&self) -> bool {
        match self {
            Self::Relay { status, .. } => *status >= 500,
            Self::Transport | Self::Malformed | Self::TooLarge => true,
            // A 401: refused before anything was stored.
            Self::Connect | Self::Invalid | Self::ClockSkew { .. } => false,
        }
    }

    /// Classify a `reqwest` failure: a request that couldn't be built is
    /// ours (`Invalid`), a connection that never opened sent nothing
    /// (`Connect`), anything else may have reached the relay.
    fn from_reqwest(e: &reqwest::Error) -> Self {
        if e.is_builder() {
            Self::Invalid
        } else if e.is_connect() {
            Self::Connect
        } else {
            Self::Transport
        }
    }
}

/// When the attempt that got the answer was signed: the wall time in its
/// signature, and the monotonic time then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signed {
    pub wall: chrono::DateTime<chrono::Utc>,
    pub mono: tokio::time::Instant,
}

/// A failed deposit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositError {
    /// The last attempt's error.
    pub error: RelayError,
    /// Whether the message may have been stored anyway: some attempt
    /// failed after the request may have reached the relay (a transport
    /// failure, a `5xx`, a malformed answer), or the last one found its
    /// one-shot token spent (`409 token_used`, §5.6), perhaps by an earlier
    /// attempt whose answer was lost. The caller must show such a deposit
    /// as unconfirmed, neither sent nor failed (the receiver dedupes a
    /// resend, VM §8.2). `false` only when every attempt was refused.
    pub possibly_delivered: bool,
}

impl std::fmt::Display for DepositError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.possibly_delivered {
            write!(f, "{} (the message may have been delivered)", self.error)
        } else {
            self.error.fmt(f)
        }
    }
}

impl std::error::Error for DepositError {}

/// A call that failed: the last error, and whether any attempt may have
/// been stored.
struct Failure {
    error: RelayError,
    may_have_stored: bool,
}

impl From<Failure> for RelayError {
    fn from(f: Failure) -> Self {
        f.error
    }
}

impl From<RelayError> for Failure {
    fn from(error: RelayError) -> Self {
        Failure { may_have_stored: error.may_have_stored(), error }
    }
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Relay { status, code, .. } => write!(f, "relay: {status} {code}"),
            Self::Connect => f.write_str("relay: could not connect"),
            Self::Transport => f.write_str("relay: the request did not complete"),
            Self::Malformed => f.write_str("relay: malformed response"),
            Self::TooLarge => f.write_str("relay: response too large"),
            Self::Invalid => f.write_str("relay: invalid request"),
            Self::ClockSkew { .. } => f.write_str("relay: 401 timestamp_stale (this computer's clock)"),
        }
    }
}

impl std::error::Error for RelayError {}

/// Whether a relay error `code` or `quota` is one this client passes on:
/// `[a-z_]{1,32}`, so relay text can't inject into a caller's log.
fn valid_code(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
}

/// The §7.1 error body, read leniently: a member of the wrong type is
/// ignored rather than losing the whole body (so a `quota_exceeded` with a
/// fractional `retry_after` still reads as `quota_exceeded`).
fn parse_error(status: u16, body: &[u8]) -> RelayError {
    let v: Option<serde_json::Value> = serde_json::from_slice(body).ok();
    let field = |k: &str| v.as_ref().and_then(|v| v.get(k));
    let code = field("code")
        .and_then(|c| c.as_str())
        .filter(|c| valid_code(c))
        .map_or_else(|| format!("http_{status}"), str::to_string);
    let retry_after = field("retry_after").and_then(|r| {
        r.as_u64().or_else(|| r.as_f64().filter(|f| f.is_finite() && *f >= 0.0).map(|f| f.ceil() as u64))
    });
    let quota = field("quota").and_then(|q| q.as_str()).filter(|q| valid_code(q)).map(str::to_string);
    RelayError::Relay { status, code, retry_after, quota }
}

/// §4.1's code for a signed timestamp outside the relay's window.
pub const TIMESTAMP_STALE: &str = "timestamp_stale";

/// An error answer, with the response's HTTP `Date` if it had one: a
/// `401 timestamp_stale` is [`RelayError::ClockSkew`] (#107), anything
/// else [`parse_error`]'s.
fn classify_error(status: u16, body: &[u8], date: Option<&str>) -> RelayError {
    match parse_error(status, body) {
        RelayError::Relay { status: 401, code, .. } if code == TIMESTAMP_STALE => {
            // SECURITY: display only (see `ClockSkew`).
            let server_date = date.and_then(|d| chrono::DateTime::parse_from_rfc2822(d.trim()).ok()).map(|d| d.timestamp());
            RelayError::ClockSkew { server_date }
        }
        other => other,
    }
}

/// The relay's advertised limits (§6.1). Members this client doesn't know
/// are ignored; a missing one is 0 (unknown).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(default)]
pub struct Limits {
    pub max_payload_bytes: u64,
    pub message_ttl_seconds: u64,
    pub visibility_timeout_seconds: u64,
    pub max_token_lifetime_seconds: u64,
    pub open_token_max_lifetime_seconds: u64,
    pub max_claim_bytes: u64,
    pub claim_ttl_seconds: u64,
    /// The relay offers short pairing codes (§6.9.1, 0.14.0).
    pub pair_codes: bool,
}

/// One entry of the relay's pair-code salt list (§6.9.1), as listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairCodeSalt {
    pub salt_id: String,
    pub epoch: i64,
    pub nonce: Vec<u8>,
}

/// A redeemed code claim (§6.9.1): single fetch, deleted at the relay.
/// `Debug` leaves out the salt and the blob.
#[derive(Clone, PartialEq, Eq)]
pub struct RedeemedClaim {
    pub claim_id: String,
    pub salt: Vec<u8>,
    pub blob: Vec<u8>,
    pub expires_at: String,
}

impl std::fmt::Debug for RedeemedClaim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedeemedClaim").field("claim_id", &self.claim_id).field("blob_len", &self.blob.len()).finish_non_exhaustive()
    }
}

/// Whether `s` is a pair-code salt id: 8 lowercase hex characters.
fn valid_salt_id(s: &str) -> bool {
    s.len() == 8 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// A registration (§6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub mailbox_id: String,
    pub limits: Limits,
    /// `201` (a new mailbox) rather than `200` (already registered).
    pub created: bool,
}

/// A collected message (§6.3). `Debug` leaves out the sender and payload.
#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    pub msg_id: String,
    pub deposited_at: String,
    /// The base64 relay key that signed the deposit. The relay vouches only
    /// for that; the payload's own authentication decides who wrote it.
    pub sender: String,
    /// The deposit token's `jti` (0.4.0); may be absent.
    pub jti: Option<String>,
    pub payload: Vec<u8>,
}

impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Message")
            .field("msg_id", &self.msg_id)
            .field("deposited_at", &self.deposited_at)
            .field("payload_len", &self.payload.len())
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct WireMessage {
    msg_id: String,
    deposited_at: String,
    sender: String,
    jti: Option<String>,
    payload: String,
}

/// Whether `s` is a relay message id: a ULID, 26 Crockford base32
/// characters, upper case, the first at most `7` (128 bits) (§2).
pub fn valid_msg_id(s: &str) -> bool {
    s.len() == 26
        && s.as_bytes()[0] <= b'7'
        && s.bytes().all(|c| c.is_ascii_digit() || (c.is_ascii_uppercase() && !b"ILOU".contains(&c)))
}

/// Whether `s` is a claim id: 26 lowercase base32 characters (§6.9), the
/// same shape as a mailbox id.
pub fn valid_claim_id(s: &str) -> bool {
    auth::valid_mailbox_id(s)
}

/// One request, before signing.
struct Request<'a> {
    method: reqwest::Method,
    path: String,
    query: Option<String>,
    body: Option<Vec<u8>>,
    token: Option<&'a Token>,
    timeout: Duration,
    /// The most bytes of a success body read.
    limit: usize,
    /// The success statuses this call accepts.
    expect: &'static [u16],
    /// The most the whole call may take, retries included.
    deadline: Duration,
    /// A short call: a second attempt on a new connection if a kept one
    /// may be dead (see the module doc).
    second: bool,
}

/// A short call with no answer this long, that could have gone out on a
/// kept connection, gets a second attempt on a new one.
pub const SECOND_ATTEMPT_AFTER: Duration = Duration::from_secs(2);

/// TCP keepalive on every connection: probes after this long idle, ...
const KEEPALIVE_IDLE: Duration = Duration::from_secs(5);
/// ... this far apart, ...
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(1);
/// ... and the connection is closed after this many go unanswered.
const KEEPALIVE_RETRIES: u32 = 3;

type MakeHttp = Box<dyn Fn() -> Result<reqwest::Client, RelayError> + Send + Sync>;

/// The pool of connections a client uses, and when a call on it last
/// finished: until [`POOL_IDLE`] after that, a call may go out on a kept
/// connection.
struct Pool {
    http: reqwest::Client,
    last_done: Option<tokio::time::Instant>,
}

/// How long an idle connection is kept for the next call (reqwest's
/// default is 90 s). Short: one idle longer may be gone without a word
/// (a network change, a load balancer's idle timeout), and a call on it
/// waits for its timeout. The long-poll keeps its own busy.
pub const POOL_IDLE: Duration = Duration::from_secs(20);

/// A client for one relay key (the desktop's mailbox).
pub struct RelayClient {
    base_url: String,
    key: SigningKey,
    pool: std::sync::Mutex<Pool>,
    make: MakeHttp,
    /// New pools made for a second attempt.
    renewals: std::sync::atomic::AtomicU64,
    /// Attempts for retryable failures (at least 1).
    pub max_attempts: u32,
    /// The relay's `max_payload_bytes` (from [`Registration::limits`]),
    /// which sizes the cap on a collect answer. Values below the default
    /// (0 included) count as the default, values above 8 MiB as 8 MiB.
    pub max_payload_bytes: usize,
}

impl std::fmt::Debug for RelayClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayClient").field("base_url", &self.base_url).finish_non_exhaustive()
    }
}

impl RelayClient {
    /// A client for `base_url` (`https://host[:port]`, an optional `/` and
    /// nothing else) signing as `key`.
    pub fn new(base_url: &str, key: SigningKey) -> Result<Self, RelayError> {
        let base_url = check_base_url(base_url, http_allowed())?;
        let make: MakeHttp = Box::new(|| {
            kept(crate::tls::public_builder()?.https_only(!http_allowed())).build().map_err(|_| RelayError::Invalid)
        });
        Self::with(base_url, key, make)
    }

    fn with(base_url: String, key: SigningKey, make: MakeHttp) -> Result<Self, RelayError> {
        let pool = std::sync::Mutex::new(Pool { http: make()?, last_done: None });
        Ok(Self { base_url, key, pool, make, renewals: Default::default(), max_attempts: 3, max_payload_bytes: DEFAULT_MAX_PAYLOAD })
    }

    /// How many new pools a second attempt has made (see the module doc).
    pub fn renewals(&self) -> u64 {
        self.renewals.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn pool(&self) -> std::sync::MutexGuard<'_, Pool> {
        self.pool.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The current pool, and whether a call now could go out on a kept
    /// connection of it.
    fn http(&self) -> (reqwest::Client, bool) {
        let p = self.pool();
        let kept = p.last_done.is_some_and(|d| d.elapsed() < POOL_IDLE);
        (p.http.clone(), kept)
    }

    /// A new pool for the calls from now on; the old one's connections
    /// close as their calls end.
    fn renew(&self) -> Result<reqwest::Client, RelayError> {
        let http = (self.make)()?;
        *self.pool() = Pool { http: http.clone(), last_done: None };
        self.renewals.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(http)
    }

    /// A call has finished with an answer: its connection may be kept
    /// (in the current pool, or in one a second attempt replaced; then
    /// a second attempt goes out where none was needed, which costs only
    /// load).
    fn finished(&self) {
        self.pool().last_done = Some(tokio::time::Instant::now());
    }

    /// **DEVELOPMENT ONLY** (`dev-relay`): a client for the dev stack's
    /// relay, `https://relay.vettid.test` and nothing else, resolved to its
    /// loopback front and trusting only the stack's TEST-ONLY root
    /// ([`crate::dev`]).
    #[cfg(feature = "dev-relay")]
    pub fn new_dev(base_url: &str, key: SigningKey, dev: &crate::dev::DevRelay) -> Result<Self, RelayError> {
        let base_url = check_base_url(base_url, false)?;
        if base_url != crate::dev::DEV_RELAY_URL {
            return Err(RelayError::Invalid);
        }
        let dev = dev.clone();
        let make: MakeHttp = Box::new(move || kept(dev.builder()?).build().map_err(|_| RelayError::Invalid));
        Self::with(base_url, key, make)
    }

    /// This client's mailbox id (§3.2).
    pub fn mailbox_id(&self) -> String {
        auth::mailbox_id(&self.key.verifying_key())
    }

    /// `POST /v1/register` (§6.1). Idempotent: send it at every start.
    pub async fn register(&self) -> Result<Registration, RelayError> {
        #[derive(Deserialize)]
        struct Wire {
            mailbox_id: String,
            #[serde(default)]
            limits: Limits,
        }
        let body = serde_json::json!({ "pubkey": auth::encode_key(&self.key.verifying_key()) });
        let (status, bytes, _) = self
            .send(Request {
                method: reqwest::Method::POST,
                path: "/v1/register".into(),
                query: None,
                body: Some(body.to_string().into_bytes()),
                token: None,
                timeout: REQUEST_TIMEOUT,
                limit: MAX_SMALL_BODY,
                expect: &[200, 201],
                deadline: CALL_DEADLINE,
                second: true,
            })
            .await?;
        let w: Wire = serde_json::from_slice(&bytes).map_err(|_| RelayError::Malformed)?;
        if w.mailbox_id != self.mailbox_id() {
            return Err(RelayError::Malformed);
        }
        Ok(Registration { mailbox_id: w.mailbox_id, limits: w.limits, created: status == 201 })
    }

    /// `POST /v1/mailbox/{mailbox_id}` (§6.2): deposit `payload` with
    /// `token` (a sender-bound or a one-shot open token, §5.6), returning
    /// the relay's `msg_id`. A retried deposit whose first attempt
    /// succeeded leaves a second message (the receiver dedupes, VM §8.2),
    /// or, with an open token, ends in `409 token_used`. On error, see
    /// [`DepositError::possibly_delivered`].
    pub async fn deposit(&self, mailbox_id: &str, token: &Token, payload: &[u8]) -> Result<String, DepositError> {
        self.deposit_signed(mailbox_id, token, payload).await.map(|(id, _)| id)
    }

    /// [`RelayClient::deposit`], and when the attempt the relay took was
    /// signed (a retry, or a second attempt, signs again).
    pub async fn deposit_signed(&self, mailbox_id: &str, token: &Token, payload: &[u8]) -> Result<(String, Signed), DepositError> {
        if !auth::valid_mailbox_id(mailbox_id) {
            return Err(DepositError { error: RelayError::Invalid, possibly_delivered: false });
        }
        #[derive(Deserialize)]
        struct Wire {
            msg_id: String,
        }
        let body = serde_json::json!({ "payload": STANDARD.encode(payload) });
        let (_, bytes, signed) = self
            .send(Request {
                method: reqwest::Method::POST,
                path: format!("/v1/mailbox/{mailbox_id}"),
                query: None,
                body: Some(body.to_string().into_bytes()),
                token: Some(token),
                timeout: REQUEST_TIMEOUT,
                limit: MAX_SMALL_BODY,
                expect: &[201],
                deadline: CALL_DEADLINE,
                second: true,
            })
            .await
            .map_err(|f| {
                let spent = matches!(&f.error, RelayError::Relay { status: 409, code, .. } if code == "token_used");
                DepositError { possibly_delivered: f.may_have_stored || spent, error: f.error }
            })?;
        // A 201 whose body is wrong was stored all the same.
        let stored = |error| DepositError { error, possibly_delivered: true };
        let w: Wire = serde_json::from_slice(&bytes).map_err(|_| stored(RelayError::Malformed))?;
        if !valid_msg_id(&w.msg_id) {
            return Err(stored(RelayError::Malformed));
        }
        Ok((w.msg_id, signed))
    }

    /// `GET /v1/mailbox?wait=…&max=…` (§6.3): long-poll this mailbox.
    /// `wait` is capped at 25 s, and `max` at 100 and at what fits 64 MiB
    /// of the relay's largest messages. Re-issue at once after every
    /// answer, empty ones included.
    pub async fn collect(&self, wait_secs: u64, max: u32) -> Result<Vec<Message>, RelayError> {
        let wait = wait_secs.min(MAX_WAIT_SECS);
        let max = collect_max(max, self.max_payload_bytes);
        #[derive(Deserialize)]
        struct Wire {
            messages: Vec<WireMessage>,
        }
        let (_, bytes, _) = self
            .send(Request {
                method: reqwest::Method::GET,
                path: "/v1/mailbox".into(),
                query: Some(format!("wait={wait}&max={max}")),
                body: None,
                token: None,
                timeout: Duration::from_secs(wait) + WAIT_MARGIN,
                limit: collect_limit(max, self.max_payload_bytes),
                expect: &[200],
                deadline: Duration::from_secs(wait) + WAIT_MARGIN,
                second: wait == 0,
            })
            .await?;
        let w: Wire = serde_json::from_slice(&bytes).map_err(|_| RelayError::Malformed)?;
        if w.messages.len() > max as usize {
            return Err(RelayError::Malformed);
        }
        w.messages
            .into_iter()
            .map(|m| {
                if !valid_msg_id(&m.msg_id) || auth::decode_key(&m.sender).is_none() {
                    return Err(RelayError::Malformed);
                }
                let payload = STANDARD.decode(&m.payload).map_err(|_| RelayError::Malformed)?;
                Ok(Message { msg_id: m.msg_id, deposited_at: m.deposited_at, sender: m.sender, jti: m.jti, payload })
            })
            .collect()
    }

    /// `DELETE /v1/mailbox/{msg_id}` (§6.5): ack. Always `204`.
    pub async fn ack(&self, msg_id: &str) -> Result<(), RelayError> {
        if !valid_msg_id(msg_id) {
            return Err(RelayError::Invalid);
        }
        self.send(Request {
            method: reqwest::Method::DELETE,
            path: format!("/v1/mailbox/{msg_id}"),
            query: None,
            body: None,
            token: None,
            timeout: REQUEST_TIMEOUT,
            limit: MAX_SMALL_BODY,
            expect: &[204],
            deadline: CALL_DEADLINE,
            second: true,
        })
        .await
        .map(|_| ())
        .map_err(RelayError::from)
    }

    /// `GET /v1/claim/{claim_id}` (§6.9): unsigned, and **never retried**:
    /// if the answer is lost the claim is gone, and the owner makes a new
    /// one.
    pub async fn get_claim(&self, claim_id: &str) -> Result<Vec<u8>, RelayError> {
        if !valid_claim_id(claim_id) {
            return Err(RelayError::Invalid);
        }
        let url = format!("{}/v1/claim/{claim_id}", self.base_url);
        let resp = self.http().0.get(url).timeout(REQUEST_TIMEOUT).send().await.map_err(|e| RelayError::from_reqwest(&e))?;
        let (_, bytes) = read_response(resp, MAX_CLAIM_BODY, &[200]).await?;
        Ok(bytes)
    }

    /// `GET /v1/pair-code/salts` (§6.9.1): the hourly lookup salts,
    /// unsigned. The caller checks the list (VAULT-MESSAGING §6.7.2) before
    /// it derives anything. Not retried here.
    pub async fn pair_code_salts(&self) -> Result<Vec<PairCodeSalt>, RelayError> {
        #[derive(Deserialize)]
        struct Entry {
            salt_id: String,
            epoch: i64,
            nonce: String,
        }
        #[derive(Deserialize)]
        struct Wire {
            salts: Vec<Entry>,
        }
        let url = format!("{}/v1/pair-code/salts", self.base_url);
        let resp = self.http().0.get(url).timeout(REQUEST_TIMEOUT).send().await.map_err(|e| RelayError::from_reqwest(&e))?;
        let (_, bytes) = read_response(resp, MAX_SMALL_BODY, &[200]).await?;
        let w: Wire = serde_json::from_slice(&bytes).map_err(|_| RelayError::Malformed)?;
        w.salts
            .into_iter()
            .map(|e| {
                let nonce = STANDARD.decode(e.nonce).map_err(|_| RelayError::Malformed)?;
                Ok(PairCodeSalt { salt_id: e.salt_id, epoch: e.epoch, nonce })
            })
            .collect()
    }

    /// `POST /v1/pair-code/redeem` (§6.9.1), unsigned, sent **once and
    /// never retried**: a redeem that may have been answered spent the
    /// code. Every failure of the code itself is `404 code_unknown`; a
    /// `429`, a `5xx` or a transport error means the relay may not have
    /// redeemed it (except a lost `200`). The tags are search material and
    /// are never logged.
    pub async fn pair_code_redeem(&self, tags: &[(String, zeroize::Zeroizing<[u8; 32]>)]) -> Result<RedeemedClaim, RelayError> {
        #[derive(Deserialize)]
        struct Wire {
            claim_id: String,
            salt: String,
            blob: String,
            expires_at: String,
        }
        if tags.is_empty() || tags.len() > 2 || tags.iter().any(|(id, _)| !valid_salt_id(id)) {
            return Err(RelayError::Invalid);
        }
        // Written by hand into wiped buffers (the salt ids are checked hex,
        // so nothing needs escaping). reqwest gets one copy of the body,
        // which it frees when the request is sent; it isn't wiped.
        let mut body = zeroize::Zeroizing::new(Vec::with_capacity(16 + tags.len() * 80));
        body.extend_from_slice(br#"{"tags":["#);
        for (i, (id, t)) in tags.iter().enumerate() {
            if i > 0 {
                body.push(b',');
            }
            let tag = zeroize::Zeroizing::new(STANDARD.encode(&t[..]));
            body.extend_from_slice(br#"{"salt_id":""#);
            body.extend_from_slice(id.as_bytes());
            body.extend_from_slice(br#"","tag":""#);
            body.extend_from_slice(tag.as_bytes());
            body.extend_from_slice(br#""}"#);
        }
        body.extend_from_slice(b"]}");
        let url = format!("{}/v1/pair-code/redeem", self.base_url);
        let resp = self
            .http()
            .0
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_vec())
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|e| RelayError::from_reqwest(&e))?;
        let (_, bytes) = read_response(resp, MAX_CLAIM_BODY, &[200]).await?;
        let w: Wire = serde_json::from_slice(&bytes).map_err(|_| RelayError::Malformed)?;
        Ok(RedeemedClaim {
            claim_id: w.claim_id,
            salt: STANDARD.decode(w.salt).map_err(|_| RelayError::Malformed)?,
            blob: STANDARD.decode(w.blob).map_err(|_| RelayError::Malformed)?,
            expires_at: w.expires_at,
        })
    }

    /// Send `r`, retrying retryable failures (§7.2), each attempt signed
    /// afresh, within `r.deadline`: each attempt's timeout is cut to the
    /// time left, and a retry whose wait wouldn't leave any is not
    /// started. The failure records whether any attempt may have been
    /// stored, not only the last.
    async fn send(&self, r: Request<'_>) -> Result<(u16, Vec<u8>, Signed), Failure> {
        let attempts = self.max_attempts.max(1);
        let deadline = tokio::time::Instant::now() + r.deadline;
        let mut may_have_stored = false;
        let mut attempt = 0;
        let mut second_left = r.second;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let (result, second_sent) = self.once(&r, r.timeout.min(left), second_left).await;
            // Whichever answered, the other attempt may have been stored.
            may_have_stored |= second_sent;
            second_left &= !second_sent;
            let error = match result {
                Ok(ok) => return Ok(ok),
                Err(e) => e,
            };
            may_have_stored |= error.may_have_stored();
            attempt += 1;
            let wait = match &error {
                RelayError::Relay { retry_after: Some(s), .. } if *s > MAX_RETRY_AFTER_SECS => None,
                e if e.retryable() && attempt < attempts => Some(retry_delay(attempt, e)),
                _ => None,
            };
            // A retry must start with time to spare (1 s) before the deadline.
            let wait = wait.filter(|d| tokio::time::Instant::now() + *d + Duration::from_secs(1) < deadline);
            match wait {
                Some(d) => tokio::time::sleep(d).await,
                None => return Err(Failure { error, may_have_stored }),
            }
        }
    }

    /// One attempt within `timeout`, and with `second`, a second one on a
    /// new pool if the first could have gone out on a kept connection and
    /// has no answer (no status line) after [`SECOND_ATTEMPT_AFTER`], with
    /// at least a second more left: the first answer wins. Also whether a
    /// second attempt was sent.
    async fn once(&self, r: &Request<'_>, timeout: Duration, second: bool) -> (Result<(u16, Vec<u8>, Signed), RelayError>, bool) {
        let (http, kept) = self.http();
        let start = tokio::time::Instant::now();
        let (first, signed) = match self.request(&http, r, timeout) {
            Ok(f) => f,
            Err(e) => return (Err(e), false),
        };
        let first = first.send();
        tokio::pin!(first);
        let late = second && kept && timeout > SECOND_ATTEMPT_AFTER + Duration::from_secs(1);
        let answered = if late {
            tokio::select! {
                a = &mut first => Some((a, signed)),
                () = tokio::time::sleep(SECOND_ATTEMPT_AFTER) => None,
            }
        } else {
            Some((first.as_mut().await, signed))
        };
        let (resp, signed, sent_second) = match answered {
            Some((a, s)) => (a, s, false),
            None => {
                let fresh = match self.renew() {
                    Ok(h) => h,
                    Err(_) => {
                        let a = first.await;
                        return (self.read(a, r, signed).await, false);
                    }
                };
                let left = timeout.saturating_sub(start.elapsed());
                match self.request(&fresh, r, left) {
                    Ok((b, s2)) => {
                        let b = b.send();
                        tokio::select! {
                            a = &mut first => (a, signed, true),
                            b = b => (b, s2, true),
                        }
                    }
                    Err(_) => (first.await, signed, false),
                }
            }
        };
        (self.read(resp, r, signed).await, sent_second)
    }

    /// Read an attempt's answer (see [`read_response`]); one that came
    /// marks its pool as having a kept connection.
    async fn read(&self, resp: Result<reqwest::Response, reqwest::Error>, r: &Request<'_>, signed: Signed) -> Result<(u16, Vec<u8>, Signed), RelayError> {
        let resp = resp.map_err(|e| RelayError::from_reqwest(&e))?;
        let out = read_response(resp, r.limit, r.expect).await;
        self.finished();
        out.map(|(status, bytes)| (status, bytes, signed))
    }

    /// `r` as a request on `http`, signed now, and when.
    fn request(&self, http: &reqwest::Client, r: &Request<'_>, timeout: Duration) -> Result<(reqwest::RequestBuilder, Signed), RelayError> {
        let mut url = format!("{}{}", self.base_url, r.path);
        if let Some(q) = &r.query {
            url.push('?');
            url.push_str(q);
        }
        let body = r.body.clone().unwrap_or_default();
        let at = Signed { wall: chrono::Utc::now(), mono: tokio::time::Instant::now() };
        let signed = SignedHeaders::new(&self.key, r.method.as_str(), &r.path, &body, at.wall);
        let mut req = http.request(r.method.clone(), url).timeout(timeout);
        for (name, value) in signed.pairs() {
            req = req.header(name, value);
        }
        if let Some(token) = r.token {
            // Sensitive: kept out of reqwest's and http's Debug output.
            let mut value = reqwest::header::HeaderValue::from_str(&format!("VettID-Deposit {}", token.as_str()))
                .map_err(|_| RelayError::Invalid)?;
            value.set_sensitive(true);
            req = req.header(reqwest::header::AUTHORIZATION, value);
        }
        if r.body.is_some() {
            req = req.header(reqwest::header::CONTENT_TYPE, "application/json").body(body);
        }
        Ok((req, at))
    }
}

/// A builder with the settings every relay client shares: the
/// User-Agent, no redirects, and its connections' keeping (see the module
/// doc).
fn kept(b: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    b.user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .pool_idle_timeout(POOL_IDLE)
        .tcp_keepalive(KEEPALIVE_IDLE)
        .tcp_keepalive_interval(KEEPALIVE_INTERVAL)
        .tcp_keepalive_retries(KEEPALIVE_RETRIES)
}

/// Read at most `limit` bytes of a body, checking as it arrives: `None` if
/// it is longer (by its declared length, or while reading).
async fn read_capped(resp: &mut reqwest::Response, limit: usize) -> Result<Option<Vec<u8>>, RelayError> {
    if resp.content_length().is_some_and(|n| n > limit as u64) {
        return Ok(None);
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| RelayError::Transport)? {
        if out.len() + chunk.len() > limit {
            return Ok(None);
        }
        out.extend_from_slice(&chunk);
    }
    Ok(Some(out))
}

/// Read a response: a success's body (an `expect`ed status, else
/// `Malformed`; up to `limit` bytes, else `TooLarge`; a body that breaks
/// off is `Malformed`, not retried), or the error body of §7.1 (up to
/// 4 KiB; a longer, cut-off or unparsable one gives the code
/// `http_<status>`).
async fn read_response(mut resp: reqwest::Response, limit: usize, expect: &[u16]) -> Result<(u16, Vec<u8>), RelayError> {
    let status = resp.status().as_u16();
    if status >= 400 {
        // The relay's clock, for a `timestamp_stale` (#107; display only).
        let date = resp.headers().get(reqwest::header::DATE).and_then(|v| v.to_str().ok()).map(str::to_string);
        // An error body that breaks off is still that status, not a
        // transport failure (which would be retried and count as stored).
        let body = read_capped(&mut resp, MAX_ERROR_BODY).await.ok().flatten().unwrap_or_default();
        return Err(classify_error(status, &body, date.as_deref()));
    }
    if !expect.contains(&status) {
        return Err(RelayError::Malformed);
    }
    // The status is the relay's answer: a broken body after it is not a
    // transport failure to retry (a deposit was stored).
    let bytes = read_capped(&mut resp, limit).await.map_err(|_| RelayError::Malformed)?.ok_or(RelayError::TooLarge)?;
    Ok((status, bytes))
}

/// The wait before retry `attempt` (1-based): `retry_after` if the relay
/// gave one (plus up to 250 ms), else full jitter over 0.25 s × 2ⁿ⁻¹,
/// capped at 30 s (VM §8.6).
fn retry_delay(attempt: u32, last: &RelayError) -> Duration {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    if let RelayError::Relay { retry_after: Some(s), .. } = last {
        return Duration::from_secs(*s) + Duration::from_millis(rng.gen_range(0..250));
    }
    let cap_ms = (250u64 << attempt.saturating_sub(1).min(7)).min(30_000);
    Duration::from_millis(rng.gen_range(0..=cap_ms))
}

/// Whether a plain-HTTP relay is allowed: tests, and the dev stack only.
const fn http_allowed() -> bool {
    cfg!(test)
}

/// A relay base URL as an origin (`scheme://host[:port]`): `https`, or
/// `http` when `allow_http`; no user name or password (they'd show in
/// `Debug`), no path but `/` (requests are signed over `/v1/…`), no query
/// or fragment.
fn check_base_url(input: &str, allow_http: bool) -> Result<String, RelayError> {
    let u = reqwest::Url::parse(input).map_err(|_| RelayError::Invalid)?;
    let scheme_ok = u.scheme() == "https" || (allow_http && u.scheme() == "http");
    if !scheme_ok
        || u.host_str().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || !(u.path().is_empty() || u.path() == "/")
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err(RelayError::Invalid);
    }
    Ok(u.origin().ascii_serialization())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::tests::sender;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// #107: a `401 timestamp_stale` is `ClockSkew`, with the response's
    /// `Date` when it reads; never retried, never counted as stored. Other
    /// errors are as before.
    #[test]
    fn timestamp_stale_is_clock_skew() {
        let body = br#"{"code":"timestamp_stale","message":"timestamp outside the freshness window"}"#;
        let e = classify_error(401, body, Some("Fri, 06 Nov 2026 17:00:00 GMT"));
        assert_eq!(e, RelayError::ClockSkew { server_date: Some(1_793_984_400) });
        assert_eq!(e.code(), Some(TIMESTAMP_STALE));
        assert!(!e.retryable() && !e.may_have_stored());
        assert_eq!(classify_error(401, body, None), RelayError::ClockSkew { server_date: None });
        assert_eq!(classify_error(401, body, Some("yesterday")), RelayError::ClockSkew { server_date: None });
        // Another 401, or the code on another status: unchanged.
        let other = br#"{"code":"signature_invalid"}"#;
        assert!(matches!(classify_error(401, other, Some("Fri, 06 Nov 2026 17:00:00 GMT")), RelayError::Relay { status: 401, .. }));
        assert!(matches!(classify_error(400, body, None), RelayError::Relay { status: 400, .. }));
    }

    /// What the stub relay saw of one request.
    #[derive(Debug, Clone)]
    struct Seen {
        method: String,
        target: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl Seen {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
        }
    }

    /// A one-thread HTTP/1.1 stub: answers each connection with the next
    /// scripted `(status, body)` and records what it got.
    fn stub(responses: Vec<(u16, &str)>) -> (String, Arc<Mutex<Vec<Seen>>>) {
        let responses: Vec<(u16, String)> = responses.into_iter().map(|(s, b)| (s, b.to_string())).collect();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for (status, body) in responses {
                let Ok((mut stream, _)) = listener.accept() else { return };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let mut parts = line.split_whitespace();
                let (method, target) = (parts.next().unwrap().to_string(), parts.next().unwrap().to_string());
                let mut headers = Vec::new();
                let mut len = 0usize;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    let h = h.trim_end();
                    if h.is_empty() {
                        break;
                    }
                    let (n, v) = h.split_once(':').unwrap();
                    if n.eq_ignore_ascii_case("content-length") {
                        len = v.trim().parse().unwrap();
                    }
                    headers.push((n.to_string(), v.trim().to_string()));
                }
                let mut req_body = vec![0u8; len];
                reader.read_exact(&mut req_body).unwrap();
                log.lock().unwrap().push(Seen { method, target, headers, body: req_body });
                // Status 0: `body` is the whole raw response.
                let reply = if status == 0 {
                    body
                } else {
                    format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                stream.write_all(reply.as_bytes()).unwrap();
            }
        });
        (format!("http://{addr}"), seen)
    }

    fn client(base: &str) -> RelayClient {
        let mut c = RelayClient::new(base, sender()).unwrap();
        c.max_attempts = 3;
        c
    }

    const MSG_ID: &str = "01JXAMPE00000000000000000A";

    /// Register sends the key it signs with, and checks the mailbox id.
    #[tokio::test]
    async fn register_signs_and_checks_the_mailbox() {
        let mailbox = auth::mailbox_id(&sender().verifying_key());
        let body: &'static str = Box::leak(
            format!(r#"{{"mailbox_id":"{mailbox}","limits":{{"max_payload_bytes":262144,"message_ttl_seconds":1209600,"visibility_timeout_seconds":60,"max_token_lifetime_seconds":34560000,"open_token_max_lifetime_seconds":604800,"max_claim_bytes":16384,"claim_ttl_seconds":604800,"max_blob_bytes":8388608,"future":1}}}}"#)
                .into_boxed_str(),
        );
        let (base, seen) = stub(vec![(201, body)]);
        let reg = client(&base).register().await.unwrap();
        assert!(reg.created);
        assert_eq!(reg.limits.max_payload_bytes, 262_144);
        let s = seen.lock().unwrap()[0].clone();
        assert_eq!((s.method.as_str(), s.target.as_str()), ("POST", "/v1/register"));
        assert_eq!(s.header("user-agent"), Some(USER_AGENT));
        let key = auth::encode_key(&sender().verifying_key());
        assert_eq!(s.header("x-vettid-key"), Some(key.as_str()));
        assert!(String::from_utf8(s.body.clone()).unwrap().contains(&key));
        // The signature is over this exact request.
        let ts = s.header("x-vettid-timestamp").unwrap();
        let want = auth::sign_request(&sender(), "POST", "/v1/register", ts, &auth::body_hash(&s.body));
        assert_eq!(s.header("x-vettid-sig"), Some(STANDARD.encode(want).as_str()));
    }

    /// A deposit carries the token and the base64 payload, and returns the
    /// msg_id.
    #[tokio::test]
    async fn deposit_sends_token_and_payload() {
        let (base, seen) = stub(vec![(201, r#"{"msg_id":"01JXAMPE00000000000000000A"}"#)]);
        let token = Token::from_received("v4.public.test".into());
        let id = client(&base).deposit("gr2q7gf5lh6pzfdnurnkvputhp", &token, b"ciphertext").await.unwrap();
        assert_eq!(id, MSG_ID);
        let s = seen.lock().unwrap()[0].clone();
        assert_eq!(s.target, "/v1/mailbox/gr2q7gf5lh6pzfdnurnkvputhp");
        assert_eq!(s.header("authorization"), Some("VettID-Deposit v4.public.test"));
        assert_eq!(s.header("content-type"), Some("application/json"));
        assert_eq!(String::from_utf8(s.body).unwrap(), format!(r#"{{"payload":"{}"}}"#, STANDARD.encode(b"ciphertext")));
    }

    /// Collect sends wait and max (capped), signs only the path, and decodes
    /// messages; Debug shows no payload.
    #[tokio::test]
    async fn collect_long_polls_and_decodes() {
        let key = auth::encode_key(&sender().verifying_key());
        let body: &'static str = Box::leak(
            format!(r#"{{"messages":[{{"msg_id":"{MSG_ID}","deposited_at":"2026-06-10T12:00:00Z","sender":"{key}","jti":"j1","payload":"{}"}}]}}"#, STANDARD.encode(b"hello"))
                .into_boxed_str(),
        );
        let (base, seen) = stub(vec![(200, body)]);
        let msgs = client(&base).collect(99, 500).await.unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].payload, b"hello");
        assert_eq!(msgs[0].jti.as_deref(), Some("j1"));
        assert!(!format!("{:?}", msgs[0]).contains("hello"));
        let s = seen.lock().unwrap()[0].clone();
        assert_eq!(s.target, "/v1/mailbox?wait=25&max=100");
        let ts = s.header("x-vettid-timestamp").unwrap();
        let want = auth::sign_request(&sender(), "GET", "/v1/mailbox", ts, &auth::body_hash(b""));
        assert_eq!(s.header("x-vettid-sig"), Some(STANDARD.encode(want).as_str()), "the query isn't signed");
    }

    /// 5xx and 429 rate_limited are retried, each attempt signed (the
    /// signatures differ anyway, as the timestamps move on: fresh signing
    /// holds by construction in `once`).
    #[tokio::test]
    async fn retryable_failures_are_retried_and_resigned() {
        let (base, seen) = stub(vec![
            (503, r#"{"code":"internal","message":"x"}"#),
            (429, r#"{"code":"rate_limited","message":"x","retry_after":0}"#),
            (204, ""),
        ]);
        client(&base).ack(MSG_ID).await.unwrap();
        let s = seen.lock().unwrap();
        assert_eq!(s.len(), 3);
        let sigs: Vec<_> = s.iter().map(|x| x.header("x-vettid-sig").unwrap().to_string()).collect();
        assert!(sigs[0] != sigs[1] && sigs[1] != sigs[2], "each attempt signed afresh");
    }

    /// quota_exceeded and other 4xx are never retried; the code and quota
    /// come back.
    #[tokio::test]
    async fn quota_and_other_4xx_are_not_retried() {
        let (base, seen) = stub(vec![(429, r#"{"code":"quota_exceeded","message":"x","quota":"token"}"#)]);
        let token = Token::from_received("v4.public.t".into());
        let err = client(&base).deposit("gr2q7gf5lh6pzfdnurnkvputhp", &token, b"x").await.unwrap_err();
        assert_eq!(err.error, RelayError::Relay { status: 429, code: "quota_exceeded".into(), retry_after: None, quota: Some("token".into()) });
        assert!(!err.error.retryable() && !err.possibly_delivered);
        assert_eq!(seen.lock().unwrap().len(), 1);

        // A wrongly typed retry_after doesn't hide the code.
        let (base, seen) = stub(vec![(429, r#"{"code":"quota_exceeded","retry_after":1.5,"quota":7}"#)]);
        let err = client(&base).collect(0, 1).await.unwrap_err();
        assert_eq!(err, RelayError::Relay { status: 429, code: "quota_exceeded".into(), retry_after: Some(2), quota: None });
        assert_eq!(seen.lock().unwrap().len(), 1);

        // A 429 without a readable code, or a code that isn't [a-z_], is
        // not retried and not passed on.
        let (base, seen) = stub(vec![(429, "busy")]);
        assert_eq!(client(&base).collect(0, 1).await.unwrap_err().code(), Some("http_429"));
        assert_eq!(seen.lock().unwrap().len(), 1);
        let (base, _) = stub(vec![(403, "{\"code\":\"x\\n[fake log line]\"}")]);
        assert_eq!(client(&base).collect(0, 1).await.unwrap_err().code(), Some("http_403"));

        let (base, seen) = stub(vec![(404, r#"{"code":"mailbox_unknown","message":"x"}"#)]);
        let err = client(&base).collect(0, 1).await.unwrap_err();
        assert_eq!(err.code(), Some("mailbox_unknown"));
        assert_eq!(seen.lock().unwrap().len(), 1);

        let (base, _) = stub(vec![(400, "not json")]);
        assert_eq!(client(&base).collect(0, 1).await.unwrap_err().code(), Some("http_400"));
    }

    /// A claim GET is unsigned and never retried, even on 5xx.
    #[tokio::test]
    async fn claim_get_is_unsigned_and_not_retried() {
        let (base, seen) = stub(vec![(503, r#"{"code":"internal"}"#), (200, "bundle")]);
        let err = client(&base).get_claim("gr2q7gf5lh6pzfdnurnkvputhp").await.unwrap_err();
        assert_eq!(err.code(), Some("internal"));
        let s = seen.lock().unwrap();
        assert_eq!(s.len(), 1, "not retried");
        assert_eq!(s[0].header("x-vettid-sig"), None, "unsigned");
        assert_eq!(s[0].header("user-agent"), Some(USER_AGENT));
    }

    /// The salt list: unsigned, read and decoded; a bad nonce or shape is
    /// `Malformed`; an error is not retried.
    #[tokio::test]
    async fn pair_code_salts_are_read() {
        let (base, seen) = stub(vec![(
            200,
            r#"{"salts":[{"salt_id":"a12213d1","epoch":493044,"nonce":"oKCgoKCgoKCgoKCgoKCgoA==","future":1}]}"#,
        )]);
        let got = client(&base).pair_code_salts().await.unwrap();
        assert_eq!(got, vec![PairCodeSalt { salt_id: "a12213d1".into(), epoch: 493044, nonce: vec![0xa0; 16] }]);
        {
            let s = seen.lock().unwrap();
            assert_eq!((s[0].method.as_str(), s[0].target.as_str()), ("GET", "/v1/pair-code/salts"));
            assert_eq!(s[0].header("x-vettid-sig"), None, "unsigned");
        }
        let (base, _) = stub(vec![(200, r#"{"salts":[{"salt_id":"a12213d1","epoch":1,"nonce":"!"}]}"#)]);
        assert_eq!(client(&base).pair_code_salts().await.unwrap_err(), RelayError::Malformed);
        let (base, _) = stub(vec![(200, r#"{"list":[]}"#)]);
        assert_eq!(client(&base).pair_code_salts().await.unwrap_err(), RelayError::Malformed);
        let (base, seen) = stub(vec![(503, r#"{"code":"internal"}"#), (200, "{}")]);
        assert_eq!(client(&base).pair_code_salts().await.unwrap_err().code(), Some("internal"));
        assert_eq!(seen.lock().unwrap().len(), 1, "not retried");
    }

    fn tags1() -> Vec<(String, zeroize::Zeroizing<[u8; 32]>)> {
        vec![("a12213d1".into(), zeroize::Zeroizing::new([7; 32]))]
    }

    /// A redeem is one unsigned POST with the tags, never retried, even
    /// on a 5xx; its answer is decoded; bad tags are refused unsent.
    #[tokio::test]
    async fn pair_code_redeem_is_sent_once() {
        let (base, seen) = stub(vec![(
            200,
            r#"{"claim_id":"q4f7m2xk5n3p6r7t2v4w6y7z3a","salt":"oaGhoaGhoaGhoaGhoaGhoQ==","blob":"AAEC","expires_at":"2026-03-31T12:27:00Z"}"#,
        )]);
        let got = client(&base).pair_code_redeem(&tags1()).await.unwrap();
        assert_eq!(got.claim_id, "q4f7m2xk5n3p6r7t2v4w6y7z3a");
        assert_eq!((got.salt, got.blob, got.expires_at.as_str()), (vec![0xa1; 16], vec![0, 1, 2], "2026-03-31T12:27:00Z"));
        {
            let s = seen.lock().unwrap();
            assert_eq!((s[0].method.as_str(), s[0].target.as_str()), ("POST", "/v1/pair-code/redeem"));
            assert_eq!(s[0].header("x-vettid-sig"), None, "unsigned");
            let body: serde_json::Value = serde_json::from_slice(&s[0].body).unwrap();
            assert_eq!(body, serde_json::json!({"tags": [{"salt_id": "a12213d1", "tag": STANDARD.encode([7u8; 32])}]}));
        }
        for (status, body) in [(503, r#"{"code":"internal"}"#), (429, r#"{"code":"rate_limited","retry_after":1}"#)] {
            let (base, seen) = stub(vec![(status, body), (200, "{}")]);
            assert!(client(&base).pair_code_redeem(&tags1()).await.is_err());
            assert_eq!(seen.lock().unwrap().len(), 1, "{status}: not retried");
        }
        let (base, _) = stub(vec![(404, r#"{"code":"code_unknown"}"#)]);
        assert_eq!(client(&base).pair_code_redeem(&tags1()).await.unwrap_err().code(), Some("code_unknown"));
        let c = client("http://127.0.0.1:1");
        assert_eq!(c.pair_code_redeem(&[]).await.unwrap_err(), RelayError::Invalid);
        assert_eq!(c.pair_code_redeem(&[("A12213D1".into(), zeroize::Zeroizing::new([0; 32]))]).await.unwrap_err(), RelayError::Invalid);
        let three: Vec<(String, zeroize::Zeroizing<[u8; 32]>)> = (0..3).map(|_| ("a12213d1".to_string(), zeroize::Zeroizing::new([0; 32]))).collect();
        assert_eq!(c.pair_code_redeem(&three).await.unwrap_err(), RelayError::Invalid);
        assert_eq!(format!("{got:?}", got = RedeemedClaim { claim_id: "c".into(), salt: vec![1], blob: vec![2, 3], expires_at: "t".into() }),
            r#"RedeemedClaim { claim_id: "c", blob_len: 2, .. }"#);
    }

    /// Ids are checked before they go into a path; a non-https base is
    /// refused outside tests and the dev stack.
    #[tokio::test]
    async fn ids_and_base_urls_are_checked() {
        let c = client("http://127.0.0.1:1");
        let token = Token::from_received("v4.public.t".into());
        for bad in ["../register", "GR2Q7GF5LH6PZFDNURNKVPUTHP", "gr2q7gf5lh6pzfdnurnkvputhp/x"] {
            assert_eq!(c.deposit(bad, &token, b"x").await.unwrap_err().error, RelayError::Invalid, "{bad}");
            assert_eq!(c.get_claim(bad).await.unwrap_err(), RelayError::Invalid, "{bad}");
        }
        assert_eq!(c.ack("01jxample0000000000000000a").await.unwrap_err(), RelayError::Invalid);
        assert_eq!(c.ack("01JXAMPLE000000000000000IL").await.unwrap_err(), RelayError::Invalid);
        assert_eq!(c.ack("81JXAMPE00000000000000000A").await.unwrap_err(), RelayError::Invalid, "over 128 bits");
        assert!(!c.deposit("../x", &token, b"x").await.unwrap_err().possibly_delivered);
        assert!(RelayClient::new("ftp://relay.example", sender()).is_err());
        assert!(RelayClient::new("https://relay.example/", sender()).is_ok());
    }

    /// The base URL rule as a release build applies it: https only, an
    /// origin and nothing more.
    #[test]
    fn base_urls_are_origins() {
        assert_eq!(check_base_url("https://relay.example/", false).unwrap(), "https://relay.example");
        assert_eq!(check_base_url("HTTPS://Relay.Example:8443", false).unwrap(), "https://relay.example:8443");
        for bad in [
            "http://relay.example",
            "https://user:pw@relay.example",
            "https://user@relay.example",
            "https://relay.example/prefix",
            "https://relay.example/?q",
            "https://relay.example/#f",
            "relay.example",
            "",
        ] {
            assert_eq!(check_base_url(bad, false), Err(RelayError::Invalid), "{bad}");
        }
        assert_eq!(check_base_url("http://127.0.0.1:8080", true).unwrap(), "http://127.0.0.1:8080");
        assert!(!format!("{:?}", RelayClient::new("https://relay.example", sender()).unwrap()).contains("pw"));
    }

    /// Only the protocol's success status is a success: a 3xx (redirects
    /// are off) or a 200 where 201 or 204 is due is Malformed; for a
    /// deposit that is unconfirmed.
    #[tokio::test]
    async fn unexpected_success_statuses_are_refused() {
        let (base, _) = stub(vec![(302, "")]);
        assert_eq!(client(&base).ack(MSG_ID).await.unwrap_err(), RelayError::Malformed);
        let (base, _) = stub(vec![(301, "moved")]);
        assert_eq!(client(&base).get_claim("gr2q7gf5lh6pzfdnurnkvputhp").await.unwrap_err(), RelayError::Malformed);
        let (base, _) = stub(vec![(200, r#"{"msg_id":"01JXAMPE00000000000000000A"}"#)]);
        let token = Token::from_received("v4.public.t".into());
        let err = client(&base).deposit("gr2q7gf5lh6pzfdnurnkvputhp", &token, b"x").await.unwrap_err();
        assert_eq!(err, DepositError { error: RelayError::Malformed, possibly_delivered: true });
    }

    /// A retry_after over 60 s ends the attempts at once instead of
    /// sleeping.
    #[tokio::test]
    async fn a_long_retry_after_is_not_waited_out() {
        let (base, seen) = stub(vec![(429, r#"{"code":"rate_limited","retry_after":1000000000000000}"#), (204, "")]);
        let c = client(&base);
        let err = tokio::time::timeout(Duration::from_secs(5), c.ack(MSG_ID)).await.expect("no long sleep").unwrap_err();
        assert_eq!(err.code(), Some("rate_limited"));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    /// An earlier attempt that may have been stored makes a deposit
    /// unconfirmed whatever the last attempt says.
    #[tokio::test]
    async fn retry_history_decides_possibly_delivered() {
        let (base, seen) = stub(vec![
            (503, r#"{"code":"internal","message":"x"}"#),
            (429, r#"{"code":"quota_exceeded","message":"x","quota":"token"}"#),
        ]);
        let token = Token::from_received("v4.public.t".into());
        let err = client(&base).deposit("gr2q7gf5lh6pzfdnurnkvputhp", &token, b"x").await.unwrap_err();
        assert_eq!(err.error.code(), Some("quota_exceeded"));
        assert!(err.possibly_delivered, "the 503 may have come after storing");
        assert_eq!(seen.lock().unwrap().len(), 2);
        assert!(err.to_string().contains("may have been delivered"));
    }

    /// A malformed answer is Malformed, not a crash: a bad msg_id, sender
    /// or payload.
    #[tokio::test]
    async fn malformed_answers_are_refused() {
        for body in [
            r#"{"messages":[{"msg_id":"x","deposited_at":"t","sender":"gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q=","payload":""}]}"#,
            r#"{"messages":[{"msg_id":"01JXAMPE00000000000000000A","deposited_at":"t","sender":"nope","payload":""}]}"#,
            r#"{"messages":[{"msg_id":"01JXAMPE00000000000000000A","deposited_at":"t","sender":"gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q=","payload":"%%"}]}"#,
            r#"{"nope":1}"#,
        ] {
            let (base, _) = stub(vec![(200, body)]);
            assert_eq!(client(&base).collect(0, 1).await.unwrap_err(), RelayError::Malformed, "{body}");
        }
    }

    /// A one-shot token's retry that finds it spent is unconfirmed, not a
    /// failure: the first attempt may have landed.
    #[tokio::test]
    async fn a_spent_open_token_is_possibly_delivered() {
        let (base, seen) = stub(vec![
            (503, r#"{"code":"internal","message":"x"}"#),
            (409, r#"{"code":"token_used","message":"x"}"#),
        ]);
        let token = Token::from_received("v4.public.open".into());
        let err = client(&base).deposit("gr2q7gf5lh6pzfdnurnkvputhp", &token, b"x").await.unwrap_err();
        assert_eq!(err.error.code(), Some("token_used"));
        assert!(err.possibly_delivered && !err.error.retryable());
        assert_eq!(seen.lock().unwrap().len(), 2);

        // token_used alone (a first attempt) is unconfirmed too; a plain
        // refusal is a failure.
        let (base, _) = stub(vec![(409, r#"{"code":"token_used"}"#)]);
        assert!(client(&base).deposit("gr2q7gf5lh6pzfdnurnkvputhp", &token, b"x").await.unwrap_err().possibly_delivered);
        let (base, _) = stub(vec![(401, r#"{"code":"token_invalid"}"#)]);
        assert!(!client(&base).deposit("gr2q7gf5lh6pzfdnurnkvputhp", &token, b"x").await.unwrap_err().possibly_delivered);
    }

    /// Bodies over their cap are refused, not buffered: a claim over 1 MiB,
    /// a collect over what `max` messages can need, an error over 4 KiB.
    #[tokio::test]
    async fn oversized_answers_are_refused() {
        let big = "a".repeat(MAX_CLAIM_BODY + 1);
        let (base, _) = stub(vec![(200, big.as_str())]);
        assert_eq!(client(&base).get_claim("gr2q7gf5lh6pzfdnurnkvputhp").await.unwrap_err(), RelayError::TooLarge);

        // The same with no Content-Length (chunked): the cap holds while
        // reading.
        let chunk = "b".repeat(0x10000);
        let mut raw = String::from("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
        for _ in 0..17 {
            raw.push_str(&format!("10000\r\n{chunk}\r\n"));
        }
        raw.push_str("0\r\n\r\n");
        let (base, _) = stub(vec![(0, raw.as_str())]);
        assert_eq!(client(&base).get_claim("gr2q7gf5lh6pzfdnurnkvputhp").await.unwrap_err(), RelayError::TooLarge);

        let body = format!(r#"{{"messages":[],"pad":"{}"}}"#, "x".repeat(collect_limit(1, 0)));
        let (base, _) = stub(vec![(200, body.as_str())]);
        assert_eq!(client(&base).collect(0, 1).await.unwrap_err(), RelayError::TooLarge);

        let long_err = format!(r#"{{"code":"bad_request","message":"{}"}}"#, "m".repeat(MAX_ERROR_BODY));
        let (base, _) = stub(vec![(400, long_err.as_str())]);
        assert_eq!(client(&base).collect(0, 1).await.unwrap_err().code(), Some("http_400"));
    }

    /// A full collect of the largest messages fits its cap, and no cap
    /// passes 64 MiB: a relay advertising big payloads gets a smaller max.
    #[test]
    fn collect_limit_fits_a_full_answer() {
        let b64 = DEFAULT_MAX_PAYLOAD.div_ceil(3) * 4;
        assert_eq!(collect_max(100, DEFAULT_MAX_PAYLOAD), 100);
        assert!(collect_limit(100, DEFAULT_MAX_PAYLOAD) >= 100 * (b64 + 300));
        assert!(collect_limit(100, DEFAULT_MAX_PAYLOAD) <= MAX_COLLECT_BODY);
        for payload in [DEFAULT_MAX_PAYLOAD, 1 << 20, MAX_PAYLOAD_CEILING, usize::MAX] {
            let m = collect_max(100, payload);
            assert!(m >= 1 && collect_limit(m, payload) <= MAX_COLLECT_BODY, "{payload}: {m}");
        }
        assert_eq!(collect_max(100, MAX_PAYLOAD_CEILING), 5);
        assert_eq!(collect_max(0, DEFAULT_MAX_PAYLOAD), 1);
        // A missing (0) or small limit sizes for the default, so a normal
        // message never wedges collect.
        assert_eq!(collect_limit(1, 0), collect_limit(1, DEFAULT_MAX_PAYLOAD));
        assert_eq!(collect_limit(1, 30), collect_limit(1, DEFAULT_MAX_PAYLOAD));
    }

    /// A registration whose limits leave members out (or leave limits out)
    /// still parses; missing members are 0.
    #[tokio::test]
    async fn partial_limits_parse() {
        let mailbox = auth::mailbox_id(&sender().verifying_key());
        for limits in [r#","limits":{"max_payload_bytes":1000}"#, ""] {
            let body = format!(r#"{{"mailbox_id":"{mailbox}"{limits}}}"#);
            let (base, _) = stub(vec![(200, body.as_str())]);
            let reg = client(&base).register().await.unwrap();
            assert!(!reg.created);
            assert_eq!(reg.limits.message_ttl_seconds, 0);
        }
    }

    /// A connection that never opens sent nothing: retryable, not
    /// possibly delivered. A request that can't be built is Invalid.
    #[tokio::test]
    async fn unreachable_and_unbuildable_requests_are_not_unconfirmed() {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut c = client(&format!("http://127.0.0.1:{port}"));
        c.max_attempts = 1;
        let token = Token::from_received("v4.public.t".into());
        let err = c.deposit("gr2q7gf5lh6pzfdnurnkvputhp", &token, b"x").await.unwrap_err();
        assert_eq!(err.error, RelayError::Connect);
        assert!(err.error.retryable() && !err.possibly_delivered);

        let (base, seen) = stub(vec![(201, "{}")]);
        let bad = Token::from_received("v4.public.a\nb".into());
        let err = client(&base).deposit("gr2q7gf5lh6pzfdnurnkvputhp", &bad, b"x").await.unwrap_err();
        assert_eq!(err, DepositError { error: RelayError::Invalid, possibly_delivered: false });
        assert!(seen.lock().unwrap().is_empty());
    }

    /// A 201 whose body breaks off is the relay's answer: not retried, and
    /// the deposit is unconfirmed.
    #[tokio::test]
    async fn a_broken_success_body_is_not_retried() {
        let raw = "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{\"msg";
        let (base, seen) = stub(vec![(0, raw), (201, r#"{"msg_id":"01JXAMPE00000000000000000A"}"#)]);
        let token = Token::from_received("v4.public.t".into());
        let err = client(&base).deposit("gr2q7gf5lh6pzfdnurnkvputhp", &token, b"x").await.unwrap_err();
        assert_eq!(err, DepositError { error: RelayError::Malformed, possibly_delivered: true });
        assert_eq!(seen.lock().unwrap().len(), 1, "not retried");
    }

    /// A retry that wouldn't fit the call's 30 s isn't started.
    #[tokio::test]
    async fn retries_stay_within_the_deadline() {
        let (base, seen) = stub(vec![(429, r#"{"code":"rate_limited","retry_after":45}"#), (204, "")]);
        let c = client(&base);
        let started = std::time::Instant::now();
        let err = tokio::time::timeout(Duration::from_secs(5), c.ack(MSG_ID)).await.expect("no wait past the deadline").unwrap_err();
        assert_eq!(err.code(), Some("rate_limited"));
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// More messages than asked for is Malformed.
    #[tokio::test]
    async fn too_many_messages_are_refused() {
        let key = auth::encode_key(&sender().verifying_key());
        let one = format!(r#"{{"msg_id":"{MSG_ID}","deposited_at":"t","sender":"{key}","payload":""}}"#);
        let body = format!(r#"{{"messages":[{one},{one}]}}"#);
        let (base, _) = stub(vec![(200, body.as_str())]);
        assert_eq!(client(&base).collect(0, 1).await.unwrap_err(), RelayError::Malformed);
    }

    /// The retry delay: full jitter within 0.25 s × 2ⁿ, capped at 30 s; or
    /// retry_after.
    #[test]
    fn retry_delays_follow_section_8_6() {
        for attempt in 1..12 {
            let d = retry_delay(attempt, &RelayError::Transport);
            assert!(d <= Duration::from_millis((250u64 << (attempt - 1).min(7)).min(30_000)), "{attempt}: {d:?}");
        }
        assert!((0..50).all(|_| retry_delay(1, &RelayError::Transport) <= Duration::from_millis(250)), "starts at 0.25 s");
        let after = RelayError::Relay { status: 429, code: "rate_limited".into(), retry_after: Some(3), quota: None };
        let d = retry_delay(1, &after);
        assert!(d >= Duration::from_secs(3) && d < Duration::from_millis(3250));
    }
    // ---- kept connections and the second attempt ----

    /// What a keep-alive stub does with a request.
    #[derive(Clone)]
    enum Act {
        /// Answer at once, keeping the connection.
        Answer(u16, &'static str),
        /// Answer after a pause.
        Late(Duration, u16, &'static str),
        /// The status line and headers at once, the body after a pause.
        SlowBody(Duration, u16, &'static str),
        /// Never answer, and read nothing more (a connection gone dead).
        Freeze,
    }

    fn read_request(reader: &mut BufReader<std::net::TcpStream>) -> Option<Seen> {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let mut parts = line.split_whitespace();
        let (method, target) = (parts.next()?.to_string(), parts.next()?.to_string());
        let mut headers = Vec::new();
        let mut len = 0usize;
        loop {
            let mut h = String::new();
            reader.read_line(&mut h).ok()?;
            let h = h.trim_end();
            if h.is_empty() {
                break;
            }
            let (n, v) = h.split_once(':')?;
            if n.eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().ok()?;
            }
            headers.push((n.to_string(), v.trim().to_string()));
        }
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).ok()?;
        Some(Seen { method, target, headers, body })
    }

    /// A keep-alive HTTP/1.1 stub: each connection on its own thread,
    /// request `i` (counted across connections) handled by `acts[i]` (the
    /// last one after the end). Records each request with its connection's
    /// number.
    type Log = Arc<Mutex<Vec<(usize, Seen)>>>;

    fn keep_alive_stub(acts: Vec<Act>) -> (String, Log) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for (conn, stream) in listener.incoming().enumerate() {
                let Ok(mut stream) = stream else { return };
                let (log, acts) = (log.clone(), acts.clone());
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    while let Some(req) = read_request(&mut reader) {
                        let i = {
                            let mut l = log.lock().unwrap();
                            l.push((conn, req));
                            l.len() - 1
                        };
                        let act = acts.get(i).or(acts.last()).cloned().unwrap();
                        let head = |status: u16, body: &str| format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len());
                        match act {
                            Act::Answer(st, b) => stream.write_all(format!("{}{b}", head(st, b)).as_bytes()).unwrap(),
                            Act::Late(d, st, b) => {
                                std::thread::sleep(d);
                                let _ = stream.write_all(format!("{}{b}", head(st, b)).as_bytes());
                            }
                            Act::SlowBody(d, st, b) => {
                                stream.write_all(head(st, b).as_bytes()).unwrap();
                                stream.flush().unwrap();
                                std::thread::sleep(d);
                                let _ = stream.write_all(b.as_bytes());
                            }
                            Act::Freeze => {
                                std::thread::sleep(Duration::from_secs(120));
                                return;
                            }
                        }
                    }
                });
            }
        });
        (format!("http://{addr}"), seen)
    }

    const DEPOSITED: &str = r#"{"msg_id":"01JXAMPE00000000000000000A"}"#;
    const MAILBOX: &str = "gr2q7gf5lh6pzfdnurnkvputhp";

    /// A short call on a kept connection gone dead goes again, after 2 s,
    /// on a new connection, signed afresh with the same body; the answered
    /// attempt's signing time is returned.
    #[tokio::test]
    async fn a_short_call_on_a_dead_kept_connection_goes_again_on_a_new_one() {
        let (base, seen) = keep_alive_stub(vec![Act::Answer(201, DEPOSITED), Act::Freeze, Act::Answer(201, DEPOSITED)]);
        let c = client(&base);
        let token = Token::from_received("v4.public.test".into());
        c.deposit(MAILBOX, &token, b"one").await.unwrap();
        let t0 = tokio::time::Instant::now();
        let before = chrono::Utc::now();
        let (id, signed) = c.deposit_signed(MAILBOX, &token, b"two").await.unwrap();
        let took = t0.elapsed();
        assert_eq!(id, MSG_ID);
        assert!(took >= SECOND_ATTEMPT_AFTER && took < SECOND_ATTEMPT_AFTER + Duration::from_secs(1), "{took:?}");
        assert!(signed.wall - before >= chrono::TimeDelta::from_std(SECOND_ATTEMPT_AFTER).unwrap(), "the second attempt's time");
        assert_eq!(c.renewals(), 1);
        let s = seen.lock().unwrap().clone();
        assert_eq!(s.len(), 3);
        assert_eq!((s[0].0, s[1].0), (0, 0), "the second deposit went out on the kept connection");
        assert_ne!(s[2].0, 0, "and again on a new one");
        assert_eq!(s[1].1.body, s[2].1.body, "the same body");
        assert_ne!(s[1].1.header("x-vettid-sig"), s[2].1.header("x-vettid-sig"), "signed afresh");
    }

    /// A call that can't have gone out on a kept connection (none
    /// finished yet) gets no second attempt: a slow answer is waited for.
    #[tokio::test]
    async fn a_slow_answer_on_a_new_connection_is_waited_for() {
        let (base, seen) = keep_alive_stub(vec![Act::Late(Duration::from_secs(3), 204, "")]);
        let c = client(&base);
        c.ack(MSG_ID).await.unwrap();
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert_eq!(c.renewals(), 0);
    }

    /// Nor after an answer: a status line in time with a slow body.
    #[tokio::test]
    async fn no_second_attempt_after_an_answer() {
        let (base, seen) = keep_alive_stub(vec![Act::Answer(204, ""), Act::SlowBody(Duration::from_secs(3), 201, DEPOSITED)]);
        let c = client(&base);
        c.ack(MSG_ID).await.unwrap();
        let token = Token::from_received("v4.public.test".into());
        c.deposit(MAILBOX, &token, b"x").await.unwrap();
        assert_eq!(seen.lock().unwrap().len(), 2);
        assert_eq!(c.renewals(), 0);
    }

    /// A long-poll is never sent twice: its wait is its own.
    #[tokio::test]
    async fn a_long_poll_gets_no_second_attempt() {
        let (base, seen) = keep_alive_stub(vec![Act::Answer(204, ""), Act::Late(Duration::from_secs(3), 200, r#"{"messages":[]}"#)]);
        let c = client(&base);
        c.ack(MSG_ID).await.unwrap();
        assert!(c.collect(5, 10).await.unwrap().is_empty());
        assert_eq!(seen.lock().unwrap().len(), 2);
        assert_eq!(c.renewals(), 0);
    }

    /// A deposit whose second attempt is refused may still have been
    /// stored by the first.
    #[tokio::test]
    async fn a_refused_second_attempt_leaves_the_deposit_possibly_delivered() {
        let (base, _) = keep_alive_stub(vec![Act::Answer(204, ""), Act::Freeze, Act::Answer(400, r#"{"code":"bad_request","message":"x"}"#)]);
        let c = client(&base);
        c.ack(MSG_ID).await.unwrap();
        let token = Token::from_received("v4.public.test".into());
        let e = c.deposit(MAILBOX, &token, b"x").await.unwrap_err();
        assert!(e.possibly_delivered);
        assert!(matches!(e.error, RelayError::Relay { status: 400, .. }));
    }

    /// At most one second attempt per call, also across its retries:
    /// the second attempt answers 503 and the retry, on that new
    /// connection now kept, gets none. The call ends at its deadline,
    /// possibly delivered (30 s).
    #[tokio::test]
    async fn one_second_attempt_per_call() {
        let busy = r#"{"code":"internal","message":"x"}"#;
        let (base, seen) = keep_alive_stub(vec![Act::Answer(204, ""), Act::Freeze, Act::Answer(503, busy), Act::Freeze, Act::Answer(201, DEPOSITED)]);
        let c = client(&base);
        c.ack(MSG_ID).await.unwrap();
        let token = Token::from_received("v4.public.test".into());
        let e = c.deposit(MAILBOX, &token, b"x").await.unwrap_err();
        assert!(e.possibly_delivered);
        assert_eq!(seen.lock().unwrap().len(), 4);
        assert_eq!(c.renewals(), 1);
    }

    /// No second attempt without a second to spare after it: a retry
    /// left with 2.5 to 3 s (after two `retry_after`s, 13 s and 14 s, each
    /// under the pool's idle time, so the connection is kept) waits out
    /// its time on the kept connection (30 s).
    #[tokio::test]
    async fn no_second_attempt_without_a_second_to_spare() {
        let r13 = r#"{"code":"rate_limited","message":"x","retry_after":13}"#;
        let r14 = r#"{"code":"rate_limited","message":"x","retry_after":14}"#;
        let (base, seen) = keep_alive_stub(vec![Act::Answer(204, ""), Act::Answer(429, r13), Act::Answer(429, r14), Act::Freeze, Act::Answer(201, DEPOSITED)]);
        let c = client(&base);
        c.ack(MSG_ID).await.unwrap();
        let token = Token::from_received("v4.public.test".into());
        assert!(c.deposit(MAILBOX, &token, b"x").await.is_err());
        let s = seen.lock().unwrap().clone();
        assert_eq!(s.len(), 4);
        assert!(s.iter().all(|(conn, _)| *conn == 0), "all on the kept connection");
        assert_eq!(c.renewals(), 0);
    }
}

#[cfg(all(test, feature = "dev-relay"))]
mod dev_tests {
    use super::*;
    use crate::dev::DevRelay;

    /// A dev client takes the dev relay's origin and nothing else.
    #[test]
    fn new_dev_takes_only_the_dev_relay() {
        let dev = DevRelay::fixture("127.0.0.1:18443".parse().unwrap()).unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        for ok in ["https://relay.vettid.test", "https://relay.vettid.test/", "https://relay.vettid.test:443/"] {
            assert!(RelayClient::new_dev(ok, key.clone(), &dev).is_ok(), "{ok}");
        }
        for bad in [
            "https://relay.example",
            "https://relay.vettid.org",
            "https://relay.vettid.test.",
            "https://relay.vettid.test:8443",
            "http://relay.vettid.test",
            "https://x.relay.vettid.test",
        ] {
            assert_eq!(RelayClient::new_dev(bad, key.clone(), &dev).unwrap_err(), RelayError::Invalid, "{bad}");
        }
    }

    /// Nothing listens at the front: a connect error, nothing sent.
    #[tokio::test]
    async fn a_dev_client_goes_only_to_the_front() {
        let dev = DevRelay::fixture("127.0.0.1:1".parse().unwrap()).unwrap();
        let mut c = RelayClient::new_dev("https://relay.vettid.test", SigningKey::from_bytes(&[7; 32]), &dev).unwrap();
        c.max_attempts = 1;
        assert_eq!(c.register().await.unwrap_err(), RelayError::Connect);
    }
}
