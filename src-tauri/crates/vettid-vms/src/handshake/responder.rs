//! The responder side of a **rekey** (§6.2, §6.3, §6.5), as the vault's
//! `vms/handshake` builds it (`AcceptRekey`, `Respond`, `HandleFin`): the
//! vault starts a rekey on every unlock and every 7 days, and the desktop
//! answers it.
//!
//! - `hs.init` travels in session mode under the **current** epoch; the
//!   caller opens it (through its [`Keyring`](super::Keyring)) and hands
//!   over the inner plaintext. Its `ctx` must be that epoch's id, and `K_s`
//!   is that epoch's `rk`.
//! - The collect `sender` must be the initiator's `from.relay.pk` and the
//!   relay key on record; `from.ik` must be the identity on record (§6.3).
//! - `hs.resp` is sealed to the initiator's ephemeral key, with `sig_R`
//!   over `th`. One `hs.resp` per `hs.init`: a retransmitted `hs.init` is
//!   for the caller's inner-id dedupe, and the caller resends the same
//!   bytes.
//! - The epoch is established only once `sig_I` verifies (§6.3). An
//!   `hs.fin` that doesn't decrypt, is malformed, is stale or whose `sig_I`
//!   doesn't verify leaves the handshake pending, so a forged message
//!   can't cancel a genuine rekey. A message that decrypts under the new
//!   epoch's keys but **isn't** `hs.fin` gives [`HandshakeError::Type`]:
//!   the initiator's first message of the new epoch, arrived before its
//!   `hs.fin`. The caller must leave it **unacked**, without processing,
//!   dropping or auditing it (§6.3, 0.23.0), so the relay delivers it again
//!   once the epoch is established.
//!
//! Rekeys carry no SAS and no attestation; their `rotations` (S8) are
//! resolved by the caller ([`answer_rekey_following`]). Other purposes
//! (reconnects, pairings answered by this side) aren't here: the stored
//! form assumes a rekey.
//!
//! **What the caller must do** (the session engine), as the vault's
//! device client does:
//! - Open messages through its keyring, and pass `answer_rekey` an
//!   `hs.init` only from the vault's relay key; route a message to
//!   [`Responder::handle_fin`] only when its collect sender is the vault.
//! - Deposit `hs.resp` through its stored outbox, so a retry resends the
//!   same bytes (§6.3: one `hs.resp` per `hs.init`); `ResponderState`
//!   doesn't keep them. Record the `hs.init`'s inner id only once
//!   `hs.resp` is deposited or queued.
//! - Store the waiting responders, and abort one once
//!   [`Responder::expired`].
//! - After [`Keyring::activate`](super::Keyring::activate), store the
//!   keyring: an older stored form still holds the old send key and `rk`.

use chrono::{DateTime, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use super::epoch::{Epoch, EpochState, Policy, Role};
use super::initiator::{Os, Randomness};
use super::messages::{Fin, Init, Resp};
use super::schedule::{sign_resp, th, th1, verify_fin, Schedule};
use super::{check_chosen, validate_offer, HandshakeError, Purpose, TYPE_FIN, TYPE_INIT, TYPE_RESP};
use crate::rotation::Rotation;
use crate::suite::kem::PublicKey;
use crate::envelope::{new_ulid, Envelope, EnvelopeError, Inner, Mode, MAX_CLOCK_SKEW_FUTURE, MAX_DURABLE_AGE};
use crate::suite::kid::{Kid, ANONYMOUS};
use crate::suite::{check_suite, KEY_SIZE, LABEL_HS_KE};

/// The `ctx` of a rekey `hs.init`: the standard base64 of the current
/// epoch's id (§6.2).
pub fn epoch_ctx(id: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(id)
}

/// What answering a rekey needs.
pub struct RekeyConfig {
    /// `ik_R`: this side's identity key.
    pub identity: SigningKey,
    /// The initiator's identity on record: `from.ik` must equal it.
    pub peer_ik: VerifyingKey,
    /// The initiator's relay key on record (§6.3).
    pub peer_relay_key: VerifyingKey,
    /// The relay `sender` of the `hs.init` deposit.
    pub collect_sender: VerifyingKey,
    /// The suite on record (0: none).
    pub pinned_suite: u8,
    /// The new epoch's bound (§6.5).
    pub policy: Policy,
    /// The `hs.resp` inner id; `None` generates one.
    pub id: Option<String>,
    /// (§10.8) The `hs.resp` inner `features`: this side's capability
    /// names, or `None` for none.
    pub features: Option<Vec<String>>,
    pub now: DateTime<Utc>,
}

impl std::fmt::Debug for RekeyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RekeyConfig").field("pinned_suite", &self.pinned_suite).finish_non_exhaustive()
    }
}

/// The responder after `hs.resp`, awaiting `hs.fin`. Its keys wipe
/// themselves; `Debug` prints nothing secret.
pub struct Responder {
    /// The new epoch, not yet established: inactive, this side's role.
    pending: Option<Epoch>,
    /// The transcript hash, kept wiped (#100).
    th: Zeroizing<[u8; 32]>,
    /// `sig_I` must verify under this (`from.ik`).
    verify_ik: VerifyingKey,
    /// `hs.fin`'s collect `sender` must be this (`from.relay.pk`).
    sender: VerifyingKey,
    /// When `hs.resp` was built.
    since: DateTime<Utc>,
}

impl std::fmt::Debug for Responder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Responder").field("done", &self.pending.is_none()).finish_non_exhaustive()
    }
}

/// A waiting [`Responder`], to store and restore (secret: its keys wipe
/// themselves, and `Debug` prints nothing).
#[derive(Clone)]
pub struct ResponderState {
    /// The pending epoch (inactive, role responder).
    pub pending: EpochState,
    /// The transcript hash, kept wiped (#100).
    pub th: Zeroizing<[u8; 32]>,
    pub verify_ik: VerifyingKey,
    pub sender: VerifyingKey,
    pub since: DateTime<Utc>,
}

impl std::fmt::Debug for ResponderState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ResponderState(..)")
    }
}

/// An established rekey.
pub struct Established {
    /// The new epoch, **active** at once (§6.3: rekeys don't wait for an
    /// approval). Hand it to [`Keyring::activate`](super::Keyring::activate).
    pub epoch: Epoch,
    /// The `hs.fin` inner plaintext.
    pub inner: Inner,
}

impl std::fmt::Debug for Established {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Established").field("epoch", &self.epoch).finish_non_exhaustive()
    }
}

/// The responder's choice (§4.1): the highest offered suite that is
/// supported and not below the pin.
fn negotiate(offered: &[u64], pinned: u8) -> Result<u8, HandshakeError> {
    validate_offer(offered)?;
    let mut last = Err(HandshakeError::Suite(crate::suite::SuiteError::UnsupportedSuite));
    for s in offered.iter().rev() {
        last = check_chosen(*s, offered, pinned).map(|()| *s as u8);
        if last.is_ok() {
            break;
        }
    }
    last
}

/// Answer a rekey `hs.init` that opened under `current`, which **must** be
/// the session's current epoch (a rekey is accepted only there, §6.2), and
/// active: a pending epoch (a pairing the owner hasn't approved) is never
/// rekeyed (§6.5).
///
/// `inner` **must** be what [`Keyring::open`](super::Keyring::open) gave
/// for exactly `raw`, with `true` (current): `th1` and `th` are taken over
/// `raw`, and only `inner` is checked. (`raw` must name `current`'s receive
/// kid, which is checked; that `inner` came from it can't be, short of
/// decrypting again.) Returns the responder awaiting `hs.fin`, and
/// `hs.resp` to deposit.
pub fn answer_rekey(raw: &[u8], inner: &Inner, current: &Epoch, cfg: &RekeyConfig) -> Result<(Responder, Vec<u8>), HandshakeError> {
    answer_rekey_with(raw, inner, current, cfg, &mut Os)
}

/// As [`answer_rekey`], for an `hs.init` that may carry `rotations` (S8).
/// `resolve` gets them (empty when absent), and the `hs.init`'s `from.ik`,
/// once every check that doesn't depend on them has passed (§3.4.1 rule C,
/// 0.87.0). It gives the initiator's identity they lead to (`cfg.peer_ik`
/// when there are none) and, when the links name one, the KEM key of the
/// last link; or it refuses. `from.ik` must then equal that identity, and
/// `from.kem` that KEM key ([`HandshakeError::Identity`] otherwise).
/// `rotations` that can't be read give [`HandshakeError::Rotations`]. It is not called for an
/// `hs.init` refused before, so the caller records nothing for one. It
/// stores nothing itself: the caller keeps what it resolved only if this
/// returns `Ok`.
pub fn answer_rekey_following(
    raw: &[u8],
    inner: &Inner,
    current: &Epoch,
    cfg: &RekeyConfig,
    resolve: impl FnOnce(&[Rotation], &VerifyingKey) -> Result<(VerifyingKey, Option<PublicKey>), HandshakeError>,
) -> Result<(Responder, Vec<u8>), HandshakeError> {
    answer_rekey_resolving(raw, inner, current, cfg, resolve, &mut Os)
}

pub(super) fn answer_rekey_with(
    raw: &[u8],
    inner: &Inner,
    current: &Epoch,
    cfg: &RekeyConfig,
    rng: &mut impl Randomness,
) -> Result<(Responder, Vec<u8>), HandshakeError> {
    // With no following, links are refused: the identity on record only.
    let on_record = |links: &[Rotation], _: &VerifyingKey| if links.is_empty() { Ok((cfg.peer_ik, None)) } else { Err(HandshakeError::Identity) };
    answer_rekey_resolving(raw, inner, current, cfg, on_record, rng)
}

fn answer_rekey_resolving(
    raw: &[u8],
    inner: &Inner,
    current: &Epoch,
    cfg: &RekeyConfig,
    resolve: impl FnOnce(&[Rotation], &VerifyingKey) -> Result<(VerifyingKey, Option<PublicKey>), HandshakeError>,
    rng: &mut impl Randomness,
) -> Result<(Responder, Vec<u8>), HandshakeError> {
    if cfg.policy.max_age <= chrono::TimeDelta::zero() && cfg.policy.max_messages == 0 {
        return Err(HandshakeError::Config);
    }
    if !current.is_active() {
        return Err(HandshakeError::Inactive);
    }
    let env = Envelope::parse(raw)?;
    if env.mode() != Mode::Session || !env.recipient_kid().ct_eq(&current.recv_kid()) {
        return Err(EnvelopeError::Kid.into());
    }
    if inner.kind != TYPE_INIT {
        return Err(HandshakeError::Type);
    }
    inner.check_time(cfg.now, true)?;
    let body = Init::parse(&inner.body)?;
    if body.purpose != Purpose::Rekey {
        return Err(HandshakeError::Purpose);
    }
    if body.ctx != epoch_ctx(&current.id()) {
        return Err(HandshakeError::Ctx);
    }
    // §6.3: the collect sender is from.relay.pk, and (for a rekey) the
    // relay key on record; from.ik is the identity on record.
    if cfg.collect_sender.as_bytes() != body.from.relay.pk.as_bytes() || cfg.collect_sender.as_bytes() != cfg.peer_relay_key.as_bytes() {
        return Err(HandshakeError::Sender);
    }
    let chosen = negotiate(&body.suites, cfg.pinned_suite)?;
    // Last, the identity: from.ik is the one on record, or the one the
    // rotations lead to from it.
    let (ik, kem) = resolve(&body.rotations, &body.from.ik)?;
    if body.from.ik.as_bytes() != ik.as_bytes() || kem.is_some_and(|k| k.as_bytes() != body.from.kem.as_bytes()) {
        return Err(HandshakeError::Identity);
    }
    let ks = current.rk()?;
    let id = match &cfg.id {
        Some(id) => id.clone(),
        None => new_ulid(cfg.now)?,
    };
    let mut sealer = rng.sealer(&body.eph, ANONYMOUS)?;
    let mut ke = Zeroizing::new([0u8; KEY_SIZE]);
    sealer.export(LABEL_HS_KE.as_bytes(), &mut ke[..])?;
    let t = th(raw, sealer.header());
    let sched = Schedule::derive(ks, &ke, th1(raw), t);
    let resp = Resp { token: None, reconnect_token: None, suite: u64::from(chosen), sas_nonce: None, sig: sign_resp(&cfg.identity, &t) };
    let resp_inner = Inner {
        id,
        kind: TYPE_RESP.into(),
        ts: cfg.now,
        seq: None,
        response: None,
        exp: None,
        features: cfg.features.clone(),
        body: Zeroizing::new(resp.marshal(Purpose::Rekey)?),
    };
    let padded = Zeroizing::new(resp_inner.encode(Mode::Sealed)?);
    let out = sealer.seal(&padded)?;
    let pending = Epoch::new(&sched, Role::Responder, chosen, cfg.policy, cfg.now);
    Ok((Responder { pending: Some(pending), th: Zeroizing::new(t), verify_ik: body.from.ik, sender: body.from.relay.pk, since: cfg.now }, out))
}

impl Responder {
    /// The `(recipient_kid, sender_kid)` that `hs.fin` and every message
    /// of the new epoch to this side carry, so the caller can route one
    /// to this responder. `None` once done.
    pub fn kids(&self) -> Option<(Kid, Kid)> {
        self.pending.as_ref().map(Epoch::recv_kids)
    }

    /// Whether `env` is addressed to the new epoch (by its kids, in
    /// constant time).
    pub fn addressed(&self, env: &Envelope) -> bool {
        self.kids().is_some_and(|(r, s)| env.recipient_kid().ct_eq(&r) & env.sender_kid().ct_eq(&s))
    }

    /// The identity `hs.fin` must be signed by: the `hs.init`'s `from.ik`.
    pub fn verify_ik(&self) -> &VerifyingKey {
        &self.verify_ik
    }

    /// When `hs.resp` was built.
    pub fn since(&self) -> DateTime<Utc> {
        self.since
    }

    /// Whether `hs.fin` can no longer come: past the durable lifetime it
    /// would fail the time check (§8.4), and the new epoch's messages must
    /// not stay unacked for it (§6.5). The caller then aborts it.
    pub fn expired(&self, now: DateTime<Utc>) -> bool {
        now - self.since > MAX_DURABLE_AGE
    }

    /// Whether the handshake has ended (established or aborted).
    pub fn is_done(&self) -> bool {
        self.pending.is_none()
    }

    /// Destroy the pending state; any later `handle_fin` fails.
    pub fn abort(&mut self) {
        self.pending = None;
    }

    /// The stored form, while waiting.
    pub fn snapshot(&self) -> Result<ResponderState, HandshakeError> {
        let pending = self.pending.as_ref().ok_or(HandshakeError::Done)?.snapshot();
        Ok(ResponderState { pending, th: self.th.clone(), verify_ik: self.verify_ik, sender: self.sender, since: self.since })
    }

    /// A waiting responder from its stored form, at `now`. Refused unless
    /// the pending epoch is inactive, this side's, with both keys and
    /// `rk`, mirrored kids, a supported suite and a bound, and was made no
    /// later than the clock skew allows (so [`Responder::expired`] isn't
    /// put off).
    pub fn restore(s: ResponderState, now: DateTime<Utc>) -> Result<Self, HandshakeError> {
        let p = &s.pending;
        let mirrored = p.send.as_ref().is_some_and(|(_, r, snd)| r.ct_eq(&p.recv.2) && snd.ct_eq(&p.recv.1));
        if p.role != Role::Responder
            || p.active
            || !mirrored
            || p.rk.is_none()
            || check_suite(p.suite).is_err()
            || (p.policy.max_age <= chrono::TimeDelta::zero() && p.policy.max_messages == 0)
            || s.since - now > MAX_CLOCK_SKEW_FUTURE
        {
            return Err(HandshakeError::Config);
        }
        let pending = Epoch::restore(s.pending);
        Ok(Responder { pending: Some(pending), th: s.th, verify_ik: s.verify_ik, sender: s.sender, since: s.since })
    }

    /// Process a message collected with relay `sender` `collect_sender`
    /// that may be `hs.fin`.
    ///
    /// - `Ok`: `sig_I` verified; the new epoch is established and active,
    ///   and the handshake is done.
    /// - [`HandshakeError::Type`]: it decrypted under the new epoch but is
    ///   another message: leave it **unacked** (see the module doc). The
    ///   handshake stays pending.
    /// - Any other error: the message isn't a valid `hs.fin` for this
    ///   handshake (another key, junk, stale, a bad `sig_I`), and the
    ///   handshake stays pending.
    pub fn handle_fin(&mut self, raw: &[u8], collect_sender: &VerifyingKey, now: DateTime<Utc>) -> Result<Established, HandshakeError> {
        let pending = self.pending.as_ref().ok_or(HandshakeError::Done)?;
        if collect_sender.as_bytes() != self.sender.as_bytes() {
            return Err(HandshakeError::Sender);
        }
        let env = Envelope::parse(raw)?;
        if env.mode() != Mode::Session {
            return Err(EnvelopeError::WrongMode.into());
        }
        // A copy, used to decrypt and check: the pending state is kept as
        // it is until hs.fin verifies. Activated before it opens hs.fin, so
        // that hs.fin counts as received (as in the vault's).
        let mut epoch = pending.duplicate();
        epoch.activate(now);
        let inner = epoch.open(&env)?;
        if inner.kind != TYPE_FIN {
            return Err(HandshakeError::Type);
        }
        inner.check_time(now, true)?;
        let fin = Fin::parse(&inner.body, Purpose::Rekey)?;
        verify_fin(&self.verify_ik, &self.th, &fin.sig)?;
        self.pending = None;
        Ok(Established { epoch, inner })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::{EpochState, Keyring, KeyringState, Under, CONFIRMED_KEEP, POLICY_VAULT_TO_DEVICE, RECEIVE_KEY_RETENTION};
    use crate::suite::hpke::tests::{setup_sender_with, FixedRng};
    use crate::suite::kem::{PrivateKey, PublicKey};
    use crate::suite::sign::identity_from_seed;
    use crate::suite::{vectors, INFO_SEALED};
    use crate::envelope::Sealer;
    use chrono::TimeDelta;

    /// The vector's `hs.resp` randomness; nothing else is asked for.
    struct Fixed(Vec<u8>);

    impl Randomness for Fixed {
        fn ephemeral(&mut self) -> Result<PrivateKey, HandshakeError> {
            unreachable!("a responder makes no ephemeral KEM key")
        }
        fn sas_nonce(&mut self) -> Result<[u8; 32], HandshakeError> {
            unreachable!("a rekey has no SAS")
        }
        fn sealer(&mut self, recipient: &PublicKey, sender_kid: Kid) -> Result<Sealer, HandshakeError> {
            let mut rng = FixedRng(self.0.clone(), 0);
            let (enc, ctx) = setup_sender_with(recipient, INFO_SEALED.as_bytes(), &mut rng);
            Ok(Sealer::from_parts(recipient, sender_kid, &enc, ctx))
        }
        fn session_nonce(&mut self) -> Result<[u8; 24], HandshakeError> {
            unreachable!("a responder seals no session message here")
        }
    }

    fn arr<const N: usize>(v: &serde_json::Value) -> [u8; N] {
        vectors::hex(v).try_into().unwrap()
    }

    fn vk(v: &serde_json::Value) -> VerifyingKey {
        VerifyingKey::from_bytes(&vectors::b64(v).try_into().unwrap()).unwrap()
    }

    fn kid(v: &serde_json::Value) -> Kid {
        Kid(arr(v))
    }

    /// An epoch from the vector's values, for `role`.
    fn epoch(e: &serde_json::Value, role: Role, rk: bool, now: DateTime<Utc>) -> Epoch {
        let i2r = (Zeroizing::new(arr(&e["k_i2r_hex"])), kid(&e["kid_i2r_hex"]), kid(&e["kid_r2i_hex"]));
        let r2i = (Zeroizing::new(arr(&e["k_r2i_hex"])), kid(&e["kid_r2i_hex"]), kid(&e["kid_i2r_hex"]));
        let (send, recv) = match role {
            Role::Initiator => (i2r, r2i),
            Role::Responder => (r2i, i2r),
        };
        Epoch::restore(EpochState {
            id: arr(&e["epoch_id_hex"]),
            role,
            suite: 2,
            policy: POLICY_VAULT_TO_DEVICE,
            created: now,
            active: true,
            send: Some(send),
            recv,
            rk: rk.then(|| Zeroizing::new(arr(&e["rk_hex"]))),
            last_seq: 1,
            sent: 1,
            received: 0,
        })
    }

    struct Setup {
        v: serde_json::Value,
        now: DateTime<Utc>,
        /// The desktop's (keys.json initiator's) epoch before the rekey.
        old: Epoch,
        cfg: RekeyConfig,
        /// The vault's relay key.
        vault_relay: VerifyingKey,
        rng: Fixed,
    }

    fn setup() -> Setup {
        let v = vectors::load("rekey");
        let keys = vectors::load("keys");
        let (ini, vault) = (&keys["initiator"], &keys["vault"]);
        let inputs = &v["inputs"];
        let now = crate::envelope::parse_ts(inputs["ts"].as_str().unwrap()).unwrap();
        let old = epoch(&v["old_epoch"], Role::Initiator, true, now - TimeDelta::days(1));
        let vault_relay = vk(&vault["relay_pk_b64"]);
        let cfg = RekeyConfig {
            identity: identity_from_seed(&vectors::seed(&ini["ik_seed_hex"])),
            peer_ik: vk(&vault["ik_pk_b64"]),
            peer_relay_key: vault_relay,
            collect_sender: vault_relay,
            pinned_suite: 2,
            policy: POLICY_VAULT_TO_DEVICE,
            id: Some(inputs["resp_id"].as_str().unwrap().into()),
            features: None,
            now,
        };
        let rng = Fixed(vectors::hex(&inputs["resp_encapsulation_randomness_hex"]));
        Setup { v, now, old, cfg, vault_relay, rng }
    }

    fn open_init(s: &mut Setup) -> (Vec<u8>, Inner) {
        let raw = vectors::b64(&s.v["hs_init_envelope_b64"]);
        let inner = s.old.open(&Envelope::parse(&raw).unwrap()).unwrap();
        (raw, inner)
    }

    /// The `hs.fin` and first-message envelopes of the vector.
    fn env(s: &Setup, name: &str) -> Vec<u8> {
        match name {
            "fin" => vectors::b64(&s.v["hs_fin_envelope_b64"]),
            m => vectors::b64(&s.v[m]["envelope_b64"]),
        }
    }

    /// rekey.json from the responder's side, byte for byte: the hs.init
    /// opens under the old epoch, hs.resp is the vector's, the new epoch's
    /// first message before hs.fin is left for redelivery, hs.fin
    /// establishes the epoch, and both directions of the new epoch match.
    #[test]
    fn rekey_vector() {
        let mut s = setup();
        let (raw, inner) = open_init(&mut s);
        assert_eq!(inner.marshal(Mode::Session).unwrap(), s.v["hs_init_inner"].as_str().unwrap());
        let (mut r, resp) = answer_rekey_with(&raw, &inner, &s.old, &s.cfg, &mut s.rng).unwrap();
        assert_eq!(resp, vectors::b64(&s.v["hs_resp_envelope_b64"]));
        assert_eq!(r.th.to_vec(), vectors::hex(&s.v["th_hex"]));
        assert_eq!(r.kids(), Some((kid(&s.v["new_epoch"]["kid_i2r_hex"]), kid(&s.v["new_epoch"]["kid_r2i_hex"]))));

        // The vault's first message of the new epoch, before hs.fin.
        let early = env(&s, "message_i2r");
        assert!(r.addressed(&Envelope::parse(&early).unwrap()));
        assert_eq!(r.handle_fin(&early, &s.vault_relay, s.now).unwrap_err(), HandshakeError::Type);
        assert!(!r.is_done(), "still waiting for hs.fin");

        let done = r.handle_fin(&env(&s, "fin"), &s.vault_relay, s.now).unwrap();
        assert!(r.is_done());
        let mut e = done.epoch;
        assert_eq!((done.inner.kind.as_str(), done.inner.seq), (TYPE_FIN, Some(1)));
        assert_eq!(e.id().to_vec(), vectors::hex(&s.v["new_epoch"]["epoch_id_hex"]));
        assert!(e.is_active() && e.role() == Role::Responder);
        assert_eq!(e.counts(), (0, 1), "hs.fin counts as received, as in the vault's");
        assert_eq!(e.rk().unwrap().to_vec(), vectors::hex(&s.v["new_epoch"]["rk_hex"]));

        // Redelivered, the early message now opens, with seq 2.
        let m = e.open(&Envelope::parse(&early).unwrap()).unwrap();
        assert_eq!(m.marshal(Mode::Session).unwrap(), s.v["message_i2r"]["inner"].as_str().unwrap());
        // The other direction, with the vector's nonce, is its message.
        let mut back = Inner::parse(s.v["message_r2i"]["inner"].as_str().unwrap().as_bytes(), Mode::Session).unwrap();
        back.seq = None;
        let out = e.seal_with(&mut back, &arr(&s.v["inputs"]["msg_r2i_nonce_hex"])).unwrap();
        assert_eq!(out, env(&s, "message_r2i"));

        // One hs.fin per handshake.
        assert_eq!(r.handle_fin(&env(&s, "fin"), &s.vault_relay, s.now).unwrap_err(), HandshakeError::Done);
    }

    /// The keyring (§6.5, §6.3.1): activating the new epoch deletes the
    /// old one's send key; the old one was confirmed, so it stays the
    /// confirmed epoch, with its rk and receive key, until a message other
    /// than hs.fin opens under the new one; then it is retired: its rk
    /// goes, its receive key 16 days later. Messages route by kid.
    #[test]
    fn keyring_after_the_rekey() {
        let mut s = setup();
        let (raw, _) = open_init(&mut s);
        let mut ring = Keyring::new(epoch(&s.v["old_epoch"], Role::Initiator, true, s.now - TimeDelta::days(1)));
        assert!(ring.current_confirmed(), "a pairing's epoch is confirmed");
        let (inner, under) = ring.open(&Envelope::parse(&raw).unwrap(), s.now).unwrap();
        assert_eq!(under, Under::Current, "the hs.init opened under the current epoch");
        let (mut r, _) = answer_rekey_with(&raw, &inner, ring.rekey_base(under).unwrap(), &s.cfg, &mut s.rng).unwrap();
        // Before hs.fin, the early message has no epoch in the ring.
        let early = Envelope::parse(&env(&s, "message_i2r")).unwrap();
        assert_eq!(ring.open(&early, s.now).unwrap_err(), HandshakeError::Envelope(EnvelopeError::Kid));
        let done = r.handle_fin(&env(&s, "fin"), &s.vault_relay, s.now).unwrap();
        ring.activate(done.epoch, s.now).unwrap();
        assert_eq!(ring.current().id().to_vec(), vectors::hex(&s.v["new_epoch"]["epoch_id_hex"]));
        assert!(!ring.current_confirmed());
        // The old epoch is the confirmed one: no send key, its rk kept, a
        // late message of it opens, and a rekey under it has a base.
        let snap = ring.snapshot();
        let (old, since) = snap.confirmed.as_ref().unwrap();
        assert!(old.send.is_none() && old.rk.is_some() && *since == s.now && snap.retired.is_empty());
        assert_eq!(ring.open(&Envelope::parse(&raw).unwrap(), s.now).unwrap().1, Under::Confirmed);
        assert_eq!(ring.rekey_base(Under::Confirmed).unwrap().id().to_vec(), vectors::hex(&s.v["old_epoch"]["epoch_id_hex"]));
        assert!(ring.rekey_base(Under::Retired).is_none());
        // The vault's message under the new epoch confirms it.
        assert_eq!(ring.open(&early, s.now).unwrap().1, Under::Current);
        assert!(ring.confirm(s.now));
        assert!(!ring.confirm(s.now), "once");
        // Now the old epoch is retired: it can't send or start a rekey.
        assert_eq!(ring.open(&Envelope::parse(&raw).unwrap(), s.now).unwrap().1, Under::Retired);
        let snap = ring.snapshot();
        assert!(snap.current_confirmed && snap.confirmed.is_none());
        assert_eq!(snap.retired.len(), 1);
        assert!(snap.retired[0].0.send.is_none() && snap.retired[0].0.rk.is_none());
        // The receive key goes after 16 days.
        let later = s.now + TimeDelta::days(16) + TimeDelta::seconds(1);
        let mut ring = Keyring::restore(snap, s.now).unwrap();
        assert!(ring.open(&Envelope::parse(&raw).unwrap(), s.now + TimeDelta::days(16)).is_ok());
        assert_eq!(ring.open(&Envelope::parse(&raw).unwrap(), later).unwrap_err(), HandshakeError::Envelope(EnvelopeError::Kid));
        assert!(ring.snapshot().retired.is_empty(), "open prunes");
    }

    /// §6.3.1: while the current epoch is unconfirmed, the confirmed one
    /// stays through further rekeys (the unconfirmed one they replace is
    /// retired), a rekey under it is answered, and it never moves back: a
    /// message under a retired or the confirmed epoch confirms nothing.
    /// Its keys go 48 days after it was first superseded.
    #[test]
    fn keyring_confirmed_epoch() {
        let mut s = setup();
        let (raw, _) = open_init(&mut s);
        let e0 = vectors::hex(&s.v["old_epoch"]["epoch_id_hex"]);
        let e1 = || epoch(&s.v["new_epoch"], Role::Responder, true, s.now);
        let mut ring = Keyring::new(epoch(&s.v["old_epoch"], Role::Initiator, true, s.now));
        ring.activate(e1(), s.now).unwrap();
        // E1 is never confirmed; the vault rekeys from E0 and establishes
        // E2 (here a copy of E1's keys, enough for the ring).
        let (inner, under) = ring.open(&Envelope::parse(&raw).unwrap(), s.now).unwrap();
        assert_eq!(under, Under::Confirmed);
        assert!(answer_rekey_with(&raw, &inner, ring.rekey_base(under).unwrap(), &s.cfg, &mut s.rng).is_ok(), "answered from the confirmed epoch");
        let later = s.now + TimeDelta::days(30);
        ring.activate(e1(), later).unwrap();
        let snap = ring.snapshot();
        assert_eq!(snap.confirmed.as_ref().map(|(e, since)| (e.id.to_vec(), *since)), Some((e0.clone(), s.now)), "E0 stays, first superseded at s.now");
        assert_eq!(snap.retired.len(), 1, "E1 retired");
        assert!(snap.retired[0].0.rk.is_none());
        assert!(!snap.current_confirmed);
        // A message under the confirmed epoch confirms nothing.
        assert_eq!(ring.open(&Envelope::parse(&raw).unwrap(), later).unwrap().1, Under::Confirmed);
        assert!(!ring.current_confirmed());
        // 48 days after it was first superseded, its keys are gone.
        assert!(ring.open(&Envelope::parse(&raw).unwrap(), s.now + CONFIRMED_KEEP).is_ok());
        assert_eq!(ring.open(&Envelope::parse(&raw).unwrap(), s.now + CONFIRMED_KEEP + TimeDelta::seconds(1)).unwrap_err(), HandshakeError::Envelope(EnvelopeError::Kid));
        assert!(ring.confirmed().is_none() && !ring.current_confirmed());
        // Its id stays the confirmed one (§6.3.1), stored so, until the
        // current epoch is confirmed.
        assert_eq!(ring.confirmed_id().map(|i| i.to_vec()), Some(e0.clone()));
        assert_eq!(ring.snapshot().confirmed_gone.map(|i| i.to_vec()), Some(e0.clone()));
        assert!(ring.rekey_base(Under::Confirmed).is_none(), "nothing is answered from it");
        assert!(ring.confirm(later + CONFIRMED_KEEP));
        assert!(ring.confirmed_id().is_none() && ring.snapshot().confirmed_gone.is_none());
        // A confirmed current epoch that is replaced becomes the confirmed
        // one, and the older confirmed one is retired.
        let mut ring = Keyring::new(epoch(&s.v["old_epoch"], Role::Initiator, true, s.now));
        ring.activate(e1(), s.now).unwrap();
        assert!(ring.confirm(s.now));
        let next = s.now + TimeDelta::days(1);
        ring.activate(e1(), next).unwrap();
        let snap = ring.snapshot();
        assert_eq!(snap.confirmed.as_ref().map(|(e, since)| (e.id.to_vec(), *since)), Some((e1().id().to_vec(), next)));
        assert_eq!(snap.retired.len(), 1);
        assert_eq!(snap.retired[0].0.id.to_vec(), e0);
    }

    /// Only an active epoch is installed; the retired list is capped, and
    /// a stored one past the cap is refused.
    #[test]
    fn keyring_activation_rules() {
        use crate::handshake::MAX_RETIRED;
        let s = setup();
        let mut ring = Keyring::new(epoch(&s.v["old_epoch"], Role::Initiator, true, s.now));
        let mut pending = epoch(&s.v["new_epoch"], Role::Responder, true, s.now).snapshot();
        pending.active = false;
        assert_eq!(ring.activate(Epoch::restore(pending), s.now).unwrap_err(), HandshakeError::Inactive);
        assert_eq!(ring.current().id().to_vec(), vectors::hex(&s.v["old_epoch"]["epoch_id_hex"]), "nothing changed");
        assert!(ring.snapshot().retired.is_empty());
        // Unconfirmed, each activation retires the one it replaces (the
        // first goes to the confirmed slot).
        for _ in 0..MAX_RETIRED + 3 {
            ring.activate(epoch(&s.v["new_epoch"], Role::Responder, true, s.now), s.now).unwrap();
        }
        let mut snap = ring.snapshot();
        assert_eq!(snap.retired.len(), MAX_RETIRED, "the oldest went");
        assert!(Keyring::restore(snap.clone(), s.now).is_ok());
        let extra = snap.retired[0].clone();
        snap.retired.push(extra);
        assert_eq!(Keyring::restore(snap.clone(), s.now).unwrap_err(), HandshakeError::Config);
        // Restore deletes what has expired first: then it fits.
        snap.retired[0].1 = s.now - TimeDelta::seconds(1);
        assert_eq!(Keyring::restore(snap, s.now).unwrap().snapshot().retired.len(), MAX_RETIRED);
    }

    /// A forged envelope that names the current epoch fails without
    /// touching its counts.
    #[test]
    fn keyring_forgery_changes_nothing() {
        let mut s = setup();
        let (raw, _) = open_init(&mut s);
        let mut ring = Keyring::new(epoch(&s.v["old_epoch"], Role::Initiator, true, s.now));
        let before = ring.current().counts();
        let mut forged = raw.clone();
        let n = forged.len();
        forged[n - 1] ^= 1;
        assert_eq!(ring.open(&Envelope::parse(&forged).unwrap(), s.now).unwrap_err(), HandshakeError::Envelope(EnvelopeError::Decrypt));
        assert_eq!(ring.current().counts(), before);
    }

    /// A stored keyring whose retired epoch still holds a send key or rk,
    /// or whose retention runs further than 16 days, is refused.
    #[test]
    fn keyring_restore_checks() {
        let s = setup();
        let current = epoch(&s.v["new_epoch"], Role::Responder, true, s.now).snapshot();
        let old = |rk: bool| epoch(&s.v["old_epoch"], Role::Initiator, rk, s.now).snapshot();
        let mut no_send = old(false);
        no_send.send = None;
        let ok = KeyringState { current: current.clone(), current_confirmed: true, confirmed: None, confirmed_gone: None, retired: vec![(no_send.clone(), s.now + RECEIVE_KEY_RETENTION)] };
        assert!(Keyring::restore(ok.clone(), s.now).is_ok());
        // A current epoch without its send key can't be.
        let mut no_current_send = ok;
        no_current_send.current.send = None;
        assert_eq!(Keyring::restore(no_current_send, s.now).unwrap_err(), HandshakeError::Config, "current without send key");
        for (why, retired) in [
            ("send key", (old(false), s.now + TimeDelta::days(1))),
            ("rk", ({ let mut e = old(true); e.send = None; e }, s.now + TimeDelta::days(1))),
            ("too long", (no_send.clone(), s.now + RECEIVE_KEY_RETENTION + TimeDelta::minutes(6))),
        ] {
            let st = KeyringState { current: current.clone(), current_confirmed: true, confirmed: None, confirmed_gone: None, retired: vec![retired] };
            assert_eq!(Keyring::restore(st, s.now).unwrap_err(), HandshakeError::Config, "{why}");
        }
        // The confirmed epoch: only beside an unconfirmed current one, with
        // its rk and without its send key, never the current one itself;
        // superseded ahead of now is taken as it is (the clock was set back
        // since).
        let with_rk = || {
            let mut e = old(true);
            e.send = None;
            e
        };
        let ring = |current_confirmed: bool, confirmed: EpochState, since: DateTime<Utc>| KeyringState { current: current.clone(), current_confirmed, confirmed: Some((confirmed, since)), confirmed_gone: None, retired: vec![] };
        let ahead = Keyring::restore(ring(false, with_rk(), s.now + TimeDelta::days(10)), s.now).unwrap();
        assert!(ahead.confirmed().is_some(), "ahead: kept, its time as stored");
        assert_eq!(ahead.snapshot().confirmed.map(|(_, since)| since), Some(s.now + TimeDelta::days(10)));
        let current_itself = {
            let mut e = current.clone();
            e.send = None;
            e
        };
        for (why, st) in [
            ("beside a confirmed current", ring(true, with_rk(), s.now)),
            ("send key", ring(false, old(true), s.now)),
            ("no rk", ring(false, no_send.clone(), s.now)),
            ("the current one", ring(false, current_itself, s.now)),
        ] {
            assert_eq!(Keyring::restore(st, s.now).unwrap_err(), HandshakeError::Config, "{why}");
        }
        // A kept confirmed id (its keys deleted): only beside an
        // unconfirmed current epoch and no confirmed one.
        let gone = |current_confirmed: bool, confirmed: Option<(EpochState, DateTime<Utc>)>| KeyringState { current: current.clone(), current_confirmed, confirmed, confirmed_gone: Some([7; crate::handshake::EPOCH_ID_SIZE]), retired: vec![] };
        let ring = Keyring::restore(gone(false, None), s.now).unwrap();
        assert_eq!(ring.confirmed_id(), Some([7; crate::handshake::EPOCH_ID_SIZE]));
        assert!(ring.confirmed().is_none());
        let mut names_current = gone(false, None);
        names_current.confirmed_gone = Some(current.id);
        for (why, st) in [("beside a confirmed current", gone(true, None)), ("beside a confirmed epoch", gone(false, Some((with_rk(), s.now)))), ("the current one", names_current)] {
            assert_eq!(Keyring::restore(st, s.now).unwrap_err(), HandshakeError::Config, "{why}");
        }
    }

    #[test]
    fn negotiation() {
        assert_eq!(negotiate(&[2], 0), Ok(2));
        assert_eq!(negotiate(&[2], 2), Ok(2));
        assert_eq!(negotiate(&[2, 3], 0), Ok(2), "3 isn't supported");
        assert!(negotiate(&[3], 0).is_err());
        assert!(negotiate(&[2], 3).is_err(), "below the pin");
        assert_eq!(negotiate(&[1, 2], 0), Err(HandshakeError::Suite(crate::suite::SuiteError::Suite1)));
        assert_eq!(negotiate(&[], 0), Err(HandshakeError::Body));
    }

    /// `rotations` are given to the resolver only once the checks that
    /// don't depend on them pass, with `from.ik`; `from.ik` must be the key
    /// it gives, and `from.kem` the KEM key, when it gives one.
    #[test]
    fn rotations_are_resolved_last() {
        use crate::rotation::tests::link;
        let with_links = |inner: &mut Inner| {
            let mut body: serde_json::Value = serde_json::from_str(&inner.body).unwrap();
            let links: Vec<serde_json::Value> = [link(1, 2), link(2, 3)].iter().map(|l| serde_json::from_str(&l.marshal()).unwrap()).collect();
            body["rotations"] = serde_json::json!(links);
            inner.body = Zeroizing::new(serde_json::to_string(&body).unwrap());
        };
        // Given the links; its key is the one from.ik must equal.
        let mut s = setup();
        let (raw, mut inner) = open_init(&mut s);
        with_links(&mut inner);
        let mut got = (0, None);
        let vault = s.cfg.peer_ik;
        let from = Init::parse(&inner.body).unwrap().from;
        let r = answer_rekey_resolving(&raw, &inner, &s.old, &s.cfg, |l, f| { got = (l.len(), Some(*f)); Ok((vault, None)) }, &mut s.rng);
        assert!(r.is_ok());
        assert_eq!(got, (2, Some(from.ik)));
        let stranger = SigningKey::from_bytes(&[9; 32]).verifying_key();
        let mut s = setup();
        let (raw, mut inner) = open_init(&mut s);
        with_links(&mut inner);
        assert_eq!(answer_rekey_resolving(&raw, &inner, &s.old, &s.cfg, |_, _| Ok((stranger, None)), &mut s.rng).unwrap_err(), HandshakeError::Identity);
        // The KEM key of the last link: from.kem must be it.
        let mut s = setup();
        let (raw, mut inner) = open_init(&mut s);
        with_links(&mut inner);
        let kem = from.kem.clone();
        assert!(answer_rekey_resolving(&raw, &inner, &s.old, &s.cfg, |_, _| Ok((vault, Some(kem))), &mut s.rng).is_ok());
        let mut s = setup();
        let (raw, mut inner) = open_init(&mut s);
        with_links(&mut inner);
        let other = link(1, 2).new_kem().clone();
        assert_ne!(other.as_bytes(), from.kem.as_bytes());
        assert_eq!(answer_rekey_resolving(&raw, &inner, &s.old, &s.cfg, |_, _| Ok((vault, Some(other))), &mut s.rng).unwrap_err(), HandshakeError::Identity);
        // Its refusal is the rekey's.
        let mut s = setup();
        let (raw, inner) = open_init(&mut s);
        assert_eq!(answer_rekey_resolving(&raw, &inner, &s.old, &s.cfg, |_, _| Err(HandshakeError::Body), &mut s.rng).unwrap_err(), HandshakeError::Body);
        // Rotations that can't be read: their own error, not asked.
        for bad in [serde_json::json!([{"v": 1}]), serde_json::json!("x")] {
            let mut s = setup();
            let (raw, mut inner) = open_init(&mut s);
            let mut body: serde_json::Value = serde_json::from_str(&inner.body).unwrap();
            body["rotations"] = bad;
            inner.body = Zeroizing::new(serde_json::to_string(&body).unwrap());
            let r = answer_rekey_resolving(&raw, &inner, &s.old, &s.cfg, |_, _| panic!("asked for unreadable rotations"), &mut s.rng);
            assert_eq!(r.unwrap_err(), HandshakeError::Rotations);
        }
        // Not asked when an earlier check refuses: sender, ctx, suite.
        for why in ["sender", "ctx", "suite"] {
            let mut s = setup();
            let (raw, mut inner) = open_init(&mut s);
            with_links(&mut inner);
            match why {
                "sender" => s.cfg.collect_sender = stranger,
                "ctx" => {
                    let ctx = epoch_ctx(&vectors::hex(&s.v["old_epoch"]["epoch_id_hex"]));
                    inner.body = Zeroizing::new(inner.body.replace(&ctx, &epoch_ctx(&[0; 16])));
                }
                _ => s.cfg.pinned_suite = 3,
            }
            let r = answer_rekey_resolving(&raw, &inner, &s.old, &s.cfg, |_, _| panic!("asked after a refusal: {why}"), &mut s.rng);
            assert!(r.is_err(), "{why}");
        }
        // Without following (answer_rekey), links are refused.
        let mut s = setup();
        let (raw, mut inner) = open_init(&mut s);
        with_links(&mut inner);
        assert_eq!(answer_rekey_with(&raw, &inner, &s.old, &s.cfg, &mut s.rng).unwrap_err(), HandshakeError::Identity);
    }

    /// A rekey is accepted only from the vault on record, for the current
    /// epoch, with purpose rekey.
    #[test]
    fn refused_inits() {
        let stranger = SigningKey::from_bytes(&[9; 32]).verifying_key();
        for (why, want) in [
            ("collect sender", HandshakeError::Sender),
            ("relay key on record", HandshakeError::Sender),
            ("identity on record", HandshakeError::Identity),
            ("another ctx", HandshakeError::Ctx),
            ("inactive epoch", HandshakeError::Inactive),
            ("raw of another epoch", HandshakeError::Envelope(EnvelopeError::Kid)),
            ("retired epoch", HandshakeError::EpochRetired),
            ("stale", HandshakeError::Envelope(EnvelopeError::ClockPast)),
            ("not hs.init", HandshakeError::Type),
            ("pinned above", HandshakeError::Suite(crate::suite::SuiteError::UnsupportedSuite)),
        ] {
            let mut s = setup();
            let (mut raw, mut inner) = open_init(&mut s);
            let mut current = epoch(&s.v["old_epoch"], Role::Initiator, true, s.now);
            match why {
                "inactive epoch" => {
                    let mut st = current.snapshot();
                    st.active = false;
                    current = Epoch::restore(st);
                }
                "raw of another epoch" => raw = env(&s, "message_i2r"),
                "collect sender" => s.cfg.collect_sender = stranger,
                "relay key on record" => s.cfg.peer_relay_key = stranger,
                "identity on record" => s.cfg.peer_ik = stranger,
                "another ctx" => {
                    let ctx = epoch_ctx(&vectors::hex(&s.v["old_epoch"]["epoch_id_hex"]));
                    inner.body = Zeroizing::new(inner.body.replace(&ctx, &epoch_ctx(&[0; 16])));
                }
                "retired epoch" => current = epoch(&s.v["old_epoch"], Role::Initiator, false, s.now),
                "stale" => s.cfg.now = s.now + TimeDelta::days(17),
                "not hs.init" => inner.kind = "hs.fin".into(),
                _ => s.cfg.pinned_suite = 3,
            }
            assert_eq!(answer_rekey_with(&raw, &inner, &current, &s.cfg, &mut s.rng).unwrap_err(), want, "{why}");
        }
        // Another (well-formed) purpose under the session: refused.
        let mut s = setup();
        let (raw, mut inner) = open_init(&mut s);
        let mut body: serde_json::Value = serde_json::from_str(&inner.body).unwrap();
        body["purpose"] = serde_json::json!("agent");
        body["token"] = serde_json::json!("v4.public.eA");
        body["sas_commit"] = serde_json::json!(epoch_ctx(&[0; 32]));
        inner.body = Zeroizing::new(serde_json::to_string(&body).unwrap());
        assert_eq!(answer_rekey_with(&raw, &inner, &s.old, &s.cfg, &mut s.rng).unwrap_err(), HandshakeError::Purpose);
    }

    /// Nothing but a verifying hs.fin from the vault's relay key ends the
    /// wait; a forged or stale one leaves it pending.
    #[test]
    fn bad_fins_keep_it_pending() {
        let mut s = setup();
        let (raw, inner) = open_init(&mut s);
        let (mut r, _) = answer_rekey_with(&raw, &inner, &s.old, &s.cfg, &mut s.rng).unwrap();
        let fin = env(&s, "fin");
        let stranger = SigningKey::from_bytes(&[9; 32]).verifying_key();
        assert_eq!(r.handle_fin(&fin, &stranger, s.now).unwrap_err(), HandshakeError::Sender);
        assert!(r.handle_fin(b"junk", &s.vault_relay, s.now).is_err());
        let mut tampered = fin.clone();
        let n = tampered.len();
        tampered[n - 1] ^= 1;
        assert!(r.handle_fin(&tampered, &s.vault_relay, s.now).is_err());
        // Old-epoch and other-direction messages aren't the new epoch's:
        // they say Kid, never Type (which would leave them unacked).
        assert_eq!(r.handle_fin(&raw, &s.vault_relay, s.now).unwrap_err(), HandshakeError::Envelope(EnvelopeError::Kid));
        assert_eq!(r.handle_fin(&env(&s, "message_r2i"), &s.vault_relay, s.now).unwrap_err(), HandshakeError::Envelope(EnvelopeError::Kid));
        // An early new-epoch message from another relay key: Sender.
        assert_eq!(r.handle_fin(&env(&s, "message_i2r"), &stranger, s.now).unwrap_err(), HandshakeError::Sender);
        // An hs.fin of the new epoch whose sig_I doesn't verify.
        let mut vault_side = epoch(&s.v["new_epoch"], Role::Initiator, true, s.now);
        let forged_body = Fin { sig: [1; 64], sas_nonce: None }.marshal(Purpose::Rekey).unwrap();
        let mut forged = Inner { id: new_ulid(s.now).unwrap(), kind: TYPE_FIN.into(), ts: s.now, seq: None, response: None, exp: None, features: None, body: Zeroizing::new(forged_body) };
        let forged = vault_side.seal(&mut forged).unwrap();
        assert_eq!(r.handle_fin(&forged, &s.vault_relay, s.now).unwrap_err(), HandshakeError::SigFin);
        // The vector's hs.fin, too late.
        assert_eq!(r.handle_fin(&fin, &s.vault_relay, s.now + TimeDelta::days(17)).unwrap_err(), HandshakeError::Envelope(EnvelopeError::ClockPast));
        assert!(!r.is_done());
        assert!(!r.expired(s.now + TimeDelta::days(16)) && r.expired(s.now + TimeDelta::days(16) + TimeDelta::seconds(1)));
        // A stored and restored responder still takes the real one.
        let mut r = Responder::restore(r.snapshot().unwrap(), s.now).unwrap();
        assert!(r.handle_fin(&fin, &s.vault_relay, s.now).is_ok());
        assert_eq!(r.snapshot().unwrap_err(), HandshakeError::Done);
        assert_eq!(format!("{r:?}"), "Responder { done: true, .. }");
    }

    #[test]
    fn aborted_and_restored_states() {
        let mut s = setup();
        let (raw, inner) = open_init(&mut s);
        let (mut r, _) = answer_rekey_with(&raw, &inner, &s.old, &s.cfg, &mut s.rng).unwrap();
        let good = r.snapshot().unwrap();
        assert_eq!(format!("{good:?}"), "ResponderState(..)");
        assert!(Responder::restore(good.clone(), s.now).is_ok());
        assert!(Responder::restore(good.clone(), s.now - TimeDelta::minutes(5)).is_ok(), "within the skew");
        for why in ["active", "no send key", "no rk", "initiator", "unmirrored", "suite", "unbounded", "future"] {
            let mut bad = good.clone();
            let mut now = s.now;
            match why {
                "active" => bad.pending.active = true,
                "no send key" => bad.pending.send = None,
                "no rk" => bad.pending.rk = None,
                "initiator" => bad.pending.role = Role::Initiator,
                "unmirrored" => bad.pending.recv.1 = Kid([0; 8]),
                "suite" => bad.pending.suite = 3,
                "unbounded" => bad.pending.policy = Policy { max_age: TimeDelta::zero(), max_messages: 0 },
                _ => now = s.now - TimeDelta::minutes(6),
            }
            assert_eq!(Responder::restore(bad, now).unwrap_err(), HandshakeError::Config, "{why}");
        }
        r.abort();
        assert!(r.is_done() && r.kids().is_none());
        assert_eq!(r.handle_fin(&env(&s, "fin"), &s.vault_relay, s.now).unwrap_err(), HandshakeError::Done);
        // The release path draws fresh randomness: another hs.resp.
        let s = setup();
        let mut s2 = setup();
        let (raw, inner) = open_init(&mut s2);
        let (_, a) = answer_rekey(&raw, &inner, &s.old, &s.cfg).unwrap();
        let (_, b) = answer_rekey(&raw, &inner, &s.old, &s.cfg).unwrap();
        assert_ne!(a, b);
    }
}
