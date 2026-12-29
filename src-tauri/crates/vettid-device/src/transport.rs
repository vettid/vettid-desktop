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
    /// signed (a retry, or a second attempt on a new connection, signs
    /// again); `None` when the transport doesn't say.
    fn deposit_signed(&self, base: &str, mailbox: &str, token: &Token, payload: &[u8]) -> impl Future<Output = Result<(String, Option<Signed>), DepositError>> + Send {
        let f = self.deposit(base, mailbox, token, payload);
        async move { f.await.map(|id| (id, None)) }
    }
    /// A number that grows whenever the connections kept for later calls
    /// are replaced: dropped, or a second attempt opened new ones (a kept
    /// connection looked dead). A call started under an older number may
    /// hang on a dead one. Always 0 for a transport that keeps none.
    fn connections_epoch(&self) -> u64 {
        0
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
    /// The connections epochs of the clients dropped so far (see
    /// [`Transport::connections_epoch`]).
    dropped: std::sync::atomic::AtomicU64,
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
            dropped: Default::default(),
            #[cfg(feature = "dev-relay")]
            dev: None,
        }
    }

    /// **DEVELOPMENT ONLY** (`dev-relay`): a transport that reaches only
    /// the dev stack's relay (`https://relay.vettid.test`, see
    /// `vettid_relay::dev`); any other base URL is refused.
    #[cfg(feature = "dev-relay")]
    pub fn dev(key: SigningKey, dev: vettid_relay::dev::DevRelay) -> Self {
        Http { key, kept: std::sync::Mutex::new(None), dropped: Default::default(), dev: Some(dev) }
    }

    /// The client for `base`, kept between calls so its connections are
    /// reused (HTTP/1.1 keep-alive: a long-poll re-issued, an ack, a
    /// deposit don't each pay a TCP and TLS handshake). A reused
    /// connection was verified like a new one, at its handshake, with the
    /// same TLS configuration: the same roots, and nothing else changes.
    /// A certificate the relay changes meanwhile is checked on the next
    /// new connection. The kept client is forgotten by
    /// [`Transport::drop_connections`] (a wake, a failure) and when the
    /// relay changes.
    fn client(&self, base: &str) -> Result<std::sync::Arc<RelayClient>, RelayError> {
        let mut kept = self.kept.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((b, c)) = kept.as_ref() {
            if b == base {
                return Ok(c.clone());
            }
        }
        let c = std::sync::Arc::new(self.new_client(base)?);
        if let Some(old) = kept.replace((base.to_string(), c.clone())) {
            self.forget(old);
        }
        Ok(c)
    }

    /// A kept client goes: its epochs count on.
    fn forget(&self, (_, c): (String, std::sync::Arc<RelayClient>)) {
        self.dropped.fetch_add(c.renewals() + 1, std::sync::atomic::Ordering::Relaxed);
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
        self.client(base)?.get_claim(claim_id).await
    }
    async fn pair_code_salts(&self, base: &str) -> Result<Vec<PairCodeSalt>, RelayError> {
        self.client(base)?.pair_code_salts().await
    }
    async fn pair_code_redeem(&self, base: &str, tags: &[(String, Zeroizing<[u8; 32]>)]) -> Result<RedeemedClaim, RelayError> {
        self.client(base)?.pair_code_redeem(tags).await
    }
    fn drop_connections(&self) {
        let mut kept = self.kept.lock().unwrap_or_else(|p| p.into_inner());
        match kept.take() {
            Some(old) => self.forget(old),
            None => {
                self.dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
    async fn deposit_signed(&self, base: &str, mailbox: &str, token: &Token, payload: &[u8]) -> Result<(String, Option<Signed>), DepositError> {
        let c = self.client(base).map_err(|error| DepositError { error, possibly_delivered: false })?;
        c.deposit_signed(mailbox, token, payload).await.map(|(id, s)| (id, Some(s)))
    }
    fn connections_epoch(&self) -> u64 {
        // Under the lock: a client that is being replaced counts once.
        let kept = self.kept.lock().unwrap_or_else(|p| p.into_inner());
        self.dropped.load(std::sync::atomic::Ordering::Relaxed) + kept.as_ref().map_or(0, |(_, c)| c.renewals())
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

    /// The connections epoch only grows: at a drop, kept or not, and when
    /// the kept client is replaced for another relay.
    #[test]
    fn the_connections_epoch_grows_when_the_kept_client_goes() {
        let h = Http::new(SigningKey::from_bytes(&[7; 32]));
        let e0 = h.connections_epoch();
        h.client(A).unwrap();
        assert_eq!(h.connections_epoch(), e0, "a first client changes nothing");
        h.drop_connections();
        let e1 = h.connections_epoch();
        assert!(e1 > e0);
        h.client(A).unwrap();
        h.client(B).unwrap();
        let e2 = h.connections_epoch();
        assert!(e2 > e1, "another relay");
        h.drop_connections();
        h.drop_connections();
        assert!(h.connections_epoch() > e2 + 1, "each drop");
    }
}
