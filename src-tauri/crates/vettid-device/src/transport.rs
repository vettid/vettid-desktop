//! The relay operations pairing needs, as a trait so the engine can be
//! tested against an in-memory relay. [`Http`] is the real one: PR D's
//! `RelayClient`, one per relay base URL, signing as this device's relay
//! key.

use std::future::Future;

/// The device's relay key, as a transport is made from it.
pub use ed25519_dalek::SigningKey;
use vettid_relay::client::{DepositError, Message, PairCodeSalt, RedeemedClaim, Registration, RelayClient, RelayError, Signed};
use vettid_relay::token::Token;
use zeroize::Zeroizing;

/// What the engine asks of the relay. Every call signs as this device's
/// relay key; `base` is the relay base URL it goes to.
pub trait Transport {
    /// `POST /v1/register` for this device's mailbox at `base`.
    fn register(&self, base: &str) -> impl Future<Output = Result<Registration, RelayError>> + Send;
    /// Deposit into `mailbox` at `base` with `token`.
    fn deposit(&self, base: &str, mailbox: &str, token: &Token, payload: &[u8]) -> impl Future<Output = Result<String, DepositError>> + Send;
    /// Long-poll this device's mailbox at `base`.
    fn collect(&self, base: &str, wait_secs: u64, max: u32) -> impl Future<Output = Result<Vec<Message>, RelayError>> + Send;
    /// [`Transport::collect`], with the [`crate::order`] number taken when
    /// the relay collect behind the answer started: the evidence
    /// [`crate::session::Session`] uses that what came before it (a
    /// deposit, a failure, a refused clock) was followed by a collect that
    /// got through (`Session::last_request_reached`). `None`: no collect is
    /// known to have got through since the last failure or wake. A
    /// transport that collects at the call itself numbers the call's start
    /// ([`collect_at_call`]); one that answers from collects made earlier
    /// ([`crate::pump::Pumped`]) gives the number of the newest one that
    /// succeeded, which can be before the call.
    fn collect_since(&self, base: &str, wait_secs: u64, max: u32) -> impl Future<Output = Result<(Vec<Message>, Option<crate::order::Stamp>), RelayError>> + Send;
    /// For a transport that answers from collects made earlier: whether
    /// the newest one that got through (the one
    /// [`Transport::collect_since`] names) came back full, so the relay may
    /// hold more than was handed out. `false` for one that collects at the
    /// call: its batch says it.
    fn newest_full(&self) -> bool {
        false
    }
    /// For a transport that collects on its own: when its last collect
    /// attempt that failed or went unanswered ended (monotonic), as
    /// RELAY-PROTOCOL §6.3 "A short batch" counts from it. `None` for one
    /// that collects only at the call: the caller sees those.
    fn failed_at(&self) -> Option<tokio::time::Instant> {
        None
    }
    /// Ack a message of this device's mailbox at `base`.
    fn ack(&self, base: &str, msg_id: &str) -> impl Future<Output = Result<(), RelayError>> + Send;
    /// Fetch (and so spend) a claim at `base`.
    fn get_claim(&self, base: &str, claim_id: &str) -> impl Future<Output = Result<Vec<u8>, RelayError>> + Send;
    /// The short pairing code's hourly salts at `base` (§6.9.1).
    fn pair_code_salts(&self, base: &str) -> impl Future<Output = Result<Vec<PairCodeSalt>, RelayError>> + Send;
    /// Redeem a short code at `base` with its tags, once (§6.9.1).
    fn pair_code_redeem(&self, base: &str, tags: &[(String, Zeroizing<[u8; 32]>)]) -> impl Future<Output = Result<RedeemedClaim, RelayError>> + Send;
    /// Forget the connections kept for later calls (after a wake from
    /// sleep or a failure: they may be gone), so the next call opens a
    /// new one. Calls in flight finish on theirs. Nothing to do for a
    /// transport that keeps none.
    fn drop_connections(&self) {}
    /// [`Transport::deposit`], and when the attempt the relay took was
    /// signed (a retry signs again); `None` when the transport doesn't
    /// say.
    fn deposit_signed(&self, base: &str, mailbox: &str, token: &Token, payload: &[u8]) -> impl Future<Output = Result<(String, Option<Signed>), DepositError>> + Send {
        let f = self.deposit(base, mailbox, token, payload);
        async move { f.await.map(|id| (id, None)) }
    }
}

/// [`Transport::collect_since`] for a transport that collects at the call:
/// the call's start, stamped with the system clock (an error gives none).
pub async fn collect_at_call(collect: impl Future<Output = Result<Vec<Message>, RelayError>>) -> Result<(Vec<Message>, Option<crate::order::Stamp>), RelayError> {
    let at = crate::order::Stamp::at(chrono::Utc::now());
    collect.await.map(|m| (m, Some(at)))
}

/// The real relay, over HTTPS.
pub struct Http {
    key: SigningKey,
    /// The client for the last relay used, kept with its connections
    /// (one relay at a time: the paired one). See [`Http::client`].
    kept: std::sync::Mutex<Option<(String, std::sync::Arc<RelayClient>)>>,
    /// The dev stack's relay instead (development builds only).
    #[cfg(feature = "dev-relay")]
    dev: Option<vettid_relay::dev::DevRelay>,
}

impl std::fmt::Debug for Http {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Http(..)")
    }
}

impl Http {
    /// A transport signing as `key`, this device's relay key.
    pub fn new(key: SigningKey) -> Self {
        Http {
            key,
            kept: std::sync::Mutex::new(None),
            #[cfg(feature = "dev-relay")]
            dev: None,
        }
    }

    /// **DEVELOPMENT ONLY** (`dev-relay`): a transport that reaches only
    /// the dev stack's relay (`https://relay.vettid.test`, see
    /// `vettid_relay::dev`); any other base URL is refused.
    #[cfg(feature = "dev-relay")]
    pub fn dev(key: SigningKey, dev: vettid_relay::dev::DevRelay) -> Self {
        Http { key, kept: std::sync::Mutex::new(None), dev: Some(dev) }
    }

    /// The client for `base`, kept between calls so its connections are
    /// reused (HTTP/1.1 keep-alive: a long-poll re-issued, an ack, a
    /// deposit don't each pay a TCP and TLS handshake). A reused
    /// connection was verified like a new one, at its handshake, with the
    /// same TLS configuration: the same roots, and nothing else changes.
    /// A certificate the relay changes meanwhile is checked on the next
    /// new connection. The kept client is forgotten by
    /// [`Transport::drop_connections`] (a wake, a failure) and when the
    /// relay changes (compared by origin, not by the text of the URL).
    /// Calls that are used once (a claim, the code's salts, a redeem) go
    /// out on a client of their own, never on a kept connection.
    fn client(&self, base: &str) -> Result<std::sync::Arc<RelayClient>, RelayError> {
        let origin = vettid_relay::client::origin(base).ok_or(RelayError::Invalid)?;
        let mut kept = self.kept.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((o, c)) = kept.as_ref() {
            if *o == origin {
                return Ok(c.clone());
            }
        }
        let c = std::sync::Arc::new(self.new_client(base)?);
        *kept = Some((origin, c.clone()));
        Ok(c)
    }

    fn new_client(&self, base: &str) -> Result<RelayClient, RelayError> {
        #[cfg(feature = "dev-relay")]
        if let Some(d) = &self.dev {
            return RelayClient::new_dev(base, self.key.clone(), d);
        }
        RelayClient::new(base, self.key.clone())
    }
}

impl Transport for Http {
    async fn register(&self, base: &str) -> Result<Registration, RelayError> {
        self.client(base)?.register().await
    }
    async fn deposit(&self, base: &str, mailbox: &str, token: &Token, payload: &[u8]) -> Result<String, DepositError> {
        let c = self.client(base).map_err(|error| DepositError { error, possibly_delivered: false })?;
        c.deposit(mailbox, token, payload).await
    }
    async fn collect(&self, base: &str, wait_secs: u64, max: u32) -> Result<Vec<Message>, RelayError> {
        self.client(base)?.collect(wait_secs, max).await
    }
    async fn collect_since(&self, base: &str, wait_secs: u64, max: u32) -> Result<(Vec<Message>, Option<crate::order::Stamp>), RelayError> {
        collect_at_call(self.collect(base, wait_secs, max)).await
    }
    async fn ack(&self, base: &str, msg_id: &str) -> Result<(), RelayError> {
        self.client(base)?.ack(msg_id).await
    }
    async fn get_claim(&self, base: &str, claim_id: &str) -> Result<Vec<u8>, RelayError> {
        self.new_client(base)?.get_claim(claim_id).await
    }
    async fn pair_code_salts(&self, base: &str) -> Result<Vec<PairCodeSalt>, RelayError> {
        self.new_client(base)?.pair_code_salts().await
    }
    async fn pair_code_redeem(&self, base: &str, tags: &[(String, Zeroizing<[u8; 32]>)]) -> Result<RedeemedClaim, RelayError> {
        self.new_client(base)?.pair_code_redeem(tags).await
    }
    fn drop_connections(&self) {
        *self.kept.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
    async fn deposit_signed(&self, base: &str, mailbox: &str, token: &Token, payload: &[u8]) -> Result<(String, Option<Signed>), DepositError> {
        let c = self.client(base).map_err(|error| DepositError { error, possibly_delivered: false })?;
        c.deposit_signed(mailbox, token, payload).await.map(|(id, s)| (id, Some(s)))
    }
}

#[cfg(test)]
mod kept_tests {
    use super::*;

    const A: &str = "https://relay.vettid.org";
    const B: &str = "https://relay2.vettid.org";

    #[test]
    fn one_client_is_kept_per_relay_until_dropped() {
        let h = Http::new(SigningKey::from_bytes(&[7; 32]));
        let a1 = h.client(A).unwrap();
        assert!(std::sync::Arc::ptr_eq(&a1, &h.client(A).unwrap()), "reused");
        h.drop_connections();
        let a2 = h.client(A).unwrap();
        assert!(!std::sync::Arc::ptr_eq(&a1, &a2), "a new one after a drop");
        let b = h.client(B).unwrap();
        assert!(!std::sync::Arc::ptr_eq(&a2, &b), "another relay, another client");
        assert!(!std::sync::Arc::ptr_eq(&a2, &h.client(A).unwrap()), "one kept at a time");
    }

    /// A claim, the code's salts and a redeem go out on a client of their
    /// own: nothing is kept for them, and a kept client stays as it was.
    /// (Nothing listens at the port: each fails to connect.)
    #[tokio::test]
    async fn single_use_calls_keep_no_client() {
        const NONE: &str = "https://127.0.0.1:1";
        let kept = |h: &Http| h.kept.lock().unwrap().as_ref().map(|(_, c)| c.clone());
        let h = Http::new(SigningKey::from_bytes(&[7; 32]));
        let tag = [("t".to_string(), Zeroizing::new([0u8; 32]))];
        assert!(h.get_claim(NONE, "c").await.is_err());
        assert!(h.pair_code_salts(NONE).await.is_err());
        assert!(h.pair_code_redeem(NONE, &tag).await.is_err());
        assert!(kept(&h).is_none(), "nothing kept");
        let a = h.client(NONE).unwrap();
        assert!(h.get_claim(NONE, "c").await.is_err());
        assert!(h.pair_code_salts(NONE).await.is_err());
        assert!(h.pair_code_redeem(NONE, &tag).await.is_err());
        assert!(std::sync::Arc::ptr_eq(&a, &kept(&h).unwrap()), "the kept one stays");
    }

    /// One relay by its origin, whatever the URL's text: a trailing `/`,
    /// the scheme's own port, the host's case.
    #[test]
    fn one_relay_is_one_client_whatever_its_urls_text() {
        let h = Http::new(SigningKey::from_bytes(&[7; 32]));
        let a = h.client(A).unwrap();
        for same in ["https://relay.vettid.org/", "https://relay.vettid.org:443", "https://RELAY.vettid.org"] {
            assert!(std::sync::Arc::ptr_eq(&a, &h.client(same).unwrap()), "{same}");
        }
        assert!(!std::sync::Arc::ptr_eq(&a, &h.client("https://relay.vettid.org:8443").unwrap()), "another port");
    }
}
