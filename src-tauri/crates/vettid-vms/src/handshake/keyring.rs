//! A session's epochs (§6.5), as the vault's `Keyring`: the current epoch,
//! and the receive keys of previous ones, kept 16 days (the relay TTL
//! plus a margin) so a late message of an old epoch still opens. When a
//! new epoch activates, the previous one's send key is deleted at once.
//!
//! (§6.3.1, responder half) A responder activates at `hs.fin`, before the
//! other side has used the new epoch. Until a message other than `hs.fin`
//! arrives under it, the current epoch is unconfirmed, and the newest
//! confirmed one keeps its receive key and `rk` (not its send key), so the
//! other side may still send under it and rekey from it. It never moves
//! back: only a message under the current epoch confirms anything.

use chrono::{DateTime, TimeDelta, Utc};

use super::epoch::{Epoch, EpochState};
use super::{HandshakeError, EPOCH_ID_SIZE};
use crate::envelope::{Envelope, EnvelopeError, Inner, MAX_CLOCK_SKEW_FUTURE};

/// How long a previous epoch's receive key is kept (§6.5).
pub const RECEIVE_KEY_RETENTION: TimeDelta = TimeDelta::days(16);

/// The most retired epochs kept. The vault rekeys on every unlock and
/// every 7 days (§6.5), so this allows 16 rekeys a day for the whole
/// retention; past it, the oldest receive key goes early, and a stored
/// keyring with more is refused.
pub const MAX_RETIRED: usize = 256;

/// How long a confirmed epoch that is no longer current keeps its keys,
/// from the first activation that superseded it (§6.3.1 Lifetimes: the
/// 30-day life of a standing token, the 16 days of §6.5 and 2 days of
/// clock skew).
pub const CONFIRMED_KEEP: TimeDelta = TimeDelta::days(48);

/// The epoch a message opened under ([`Keyring::open`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Under {
    /// The current epoch.
    Current,
    /// The confirmed epoch while it is not current (§6.3.1).
    Confirmed,
    /// A retired epoch: receive key only.
    Retired,
}

/// The current epoch, the confirmed one while it is not current, and the
/// retired ones. `Debug` prints no key.
pub struct Keyring {
    current: Epoch,
    /// Whether a message other than `hs.fin` came under `current`, or it
    /// was activated at confirmation (a pairing's first epoch).
    current_confirmed: bool,
    /// The confirmed epoch while `current` is not (receive key and `rk`,
    /// no send key), and when it was first superseded. `None` once
    /// `current` is confirmed, or after [`CONFIRMED_KEEP`].
    confirmed: Option<(Epoch, DateTime<Utc>)>,
    /// The confirmed epoch's id once its keys are deleted
    /// ([`CONFIRMED_KEEP`]): §6.3.1 keeps the id until it stops being the
    /// confirmed epoch. Never beside `confirmed`.
    confirmed_gone: Option<[u8; EPOCH_ID_SIZE]>,
    /// Each retired epoch (receive key only) and when it is deleted.
    retired: Vec<(Epoch, DateTime<Utc>)>,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyring")
            .field("current", &self.current)
            .field("current_confirmed", &self.current_confirmed)
            .field("confirmed", &self.confirmed.is_some())
            .field("confirmed_gone", &self.confirmed_gone.is_some())
            .field("retired", &self.retired.len())
            .finish()
    }
}

/// A keyring's stored form (secret: its keys wipe themselves, and `Debug`
/// prints nothing).
#[derive(Clone)]
pub struct KeyringState {
    pub current: EpochState,
    /// See [`Keyring`]'s field of the same name.
    pub current_confirmed: bool,
    /// The confirmed epoch while `current` is not (without its send key),
    /// and when it was first superseded.
    pub confirmed: Option<(EpochState, DateTime<Utc>)>,
    /// See [`Keyring`]'s field of the same name.
    pub confirmed_gone: Option<[u8; EPOCH_ID_SIZE]>,
    /// Each retired epoch, without its send key and `rk`, and when it is
    /// deleted.
    pub retired: Vec<(EpochState, DateTime<Utc>)>,
}

impl std::fmt::Debug for KeyringState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyringState(..)")
    }
}

impl Keyring {
    /// A keyring holding only `current`, confirmed: a pairing's first
    /// epoch, activated at the owner's approval (§6.3.1: a pairing
    /// activates as before).
    pub fn new(current: Epoch) -> Self {
        Keyring { current, current_confirmed: true, confirmed: None, confirmed_gone: None, retired: Vec::new() }
    }

    /// The current epoch.
    pub fn current(&self) -> &Epoch {
        &self.current
    }

    /// The current epoch, to seal in.
    pub fn current_mut(&mut self) -> &mut Epoch {
        &mut self.current
    }

    /// Whether the current epoch is confirmed (§6.3.1).
    pub fn current_confirmed(&self) -> bool {
        self.current_confirmed
    }

    /// The confirmed epoch while the current one is not, if its keys are
    /// still kept.
    pub fn confirmed(&self) -> Option<&Epoch> {
        self.confirmed.as_ref().map(|(e, _)| e)
    }

    /// The confirmed epoch's id while the current one is not confirmed,
    /// also after its keys are deleted (§6.3.1: the id is kept until it
    /// stops being the confirmed epoch).
    pub fn confirmed_id(&self) -> Option<[u8; EPOCH_ID_SIZE]> {
        self.confirmed.as_ref().map(|(e, _)| e.id()).or(self.confirmed_gone)
    }

    /// The epoch a rekey `hs.init` that opened under `under` is answered
    /// from: the current epoch, or the confirmed one while it is not
    /// current (§6.3.1, "accepted as if it were current"); never a retired
    /// one.
    pub fn rekey_base(&self, under: Under) -> Option<&Epoch> {
        match under {
            Under::Current => Some(&self.current),
            Under::Confirmed => self.confirmed(),
            Under::Retired => None,
        }
    }

    /// Make `e`, which must be active (an established rekey), the current
    /// epoch, unconfirmed: an inactive one (a pairing the owner hasn't
    /// approved) is refused, and nothing changes. The previous one's send
    /// key is deleted now. If it was confirmed, it becomes the confirmed
    /// epoch and keeps its `rk` and receive key (for [`CONFIRMED_KEEP`]);
    /// any older confirmed epoch is retired. If it was not, it is retired,
    /// and the confirmed epoch stays. A retired epoch keeps its receive key
    /// for [`RECEIVE_KEY_RETENTION`] (at most [`MAX_RETIRED`] of them).
    pub fn activate(&mut self, e: Epoch, now: DateTime<Utc>) -> Result<(), HandshakeError> {
        if !e.is_active() {
            return Err(HandshakeError::Inactive);
        }
        let mut old = std::mem::replace(&mut self.current, e);
        if self.current_confirmed {
            old.drop_send();
            if let Some((c, _)) = self.confirmed.replace((old, now)) {
                self.retire(c, now);
            }
            self.confirmed_gone = None;
        } else {
            self.retire(old, now);
        }
        self.current_confirmed = false;
        self.prune(now);
        Ok(())
    }

    /// A message other than `hs.fin` opened under the current epoch
    /// (§6.3.1): it is confirmed, and the confirmed epoch before it is
    /// retired (its `rk` deleted, its receive key kept for
    /// [`RECEIVE_KEY_RETENTION`]). Returns whether anything changed.
    pub fn confirm(&mut self, now: DateTime<Utc>) -> bool {
        if self.current_confirmed {
            return false;
        }
        self.current_confirmed = true;
        if let Some((c, _)) = self.confirmed.take() {
            self.retire(c, now);
        }
        self.confirmed_gone = None;
        true
    }

    fn retire(&mut self, mut e: Epoch, now: DateTime<Utc>) {
        e.retire_send();
        self.retired.push((e, now + RECEIVE_KEY_RETENTION));
        if self.retired.len() > MAX_RETIRED {
            let excess = self.retired.len() - MAX_RETIRED;
            self.retired.drain(..excess);
        }
    }

    /// Delete the retired receive keys past their retention, and the
    /// confirmed epoch's keys past [`CONFIRMED_KEEP`] (its id is kept).
    /// Returns whether anything went (the caller stores it, so the keys
    /// leave the disk too).
    pub fn prune(&mut self, now: DateTime<Utc>) -> bool {
        let before = self.retired.len();
        self.retired.retain(|(_, until)| now <= *until);
        let mut gone = self.retired.len() != before;
        if self.confirmed.as_ref().is_some_and(|(_, since)| now > *since + CONFIRMED_KEEP) {
            self.confirmed_gone = self.confirmed.take().map(|(e, _)| e.id());
            gone = true;
        }
        gone
    }

    /// Open a session-mode envelope in the one epoch whose receive kid it
    /// names (§4.4: no other epoch is tried), and say which epoch that is.
    /// Every candidate is compared in constant time. Keys past their keep
    /// are deleted first. Opening changes no confirmation: the caller
    /// confirms ([`Keyring::confirm`]) once it knows the message isn't
    /// `hs.fin`.
    pub fn open(&mut self, env: &Envelope, now: DateTime<Utc>) -> Result<(Inner, Under), HandshakeError> {
        self.prune(now);
        let kid = env.recipient_kid();
        let current = kid.ct_eq(&self.current.recv_kid());
        let confirmed = self.confirmed.as_ref().is_some_and(|(e, _)| kid.ct_eq(&e.recv_kid()));
        let mut found: Option<usize> = None;
        for (i, (e, until)) in self.retired.iter().enumerate() {
            if kid.ct_eq(&e.recv_kid()) & (now <= *until) && found.is_none() {
                found = Some(i);
            }
        }
        if current {
            return Ok((self.current.open(env)?, Under::Current));
        }
        if confirmed {
            let (e, _) = self.confirmed.as_mut().expect("checked above");
            return Ok((e.open(env)?, Under::Confirmed));
        }
        match found {
            Some(i) => Ok((self.retired[i].0.open(env)?, Under::Retired)),
            None => Err(EnvelopeError::Kid.into()),
        }
    }

    /// The stored form.
    pub fn snapshot(&self) -> KeyringState {
        KeyringState {
            current: self.current.snapshot(),
            current_confirmed: self.current_confirmed,
            confirmed: self.confirmed.as_ref().map(|(e, since)| (e.snapshot(), *since)),
            confirmed_gone: self.confirmed_gone,
            retired: self.retired.iter().map(|(e, until)| (e.snapshot(), *until)).collect(),
        }
    }

    /// A keyring from its stored form, at `now`; keys past their keep are
    /// deleted. Refused: a current epoch without its send key; a retired
    /// epoch that still holds a send key or `rk`, or whose deletion is
    /// further ahead than the retention (plus the clock skew), or more than
    /// [`MAX_RETIRED`] of them; a confirmed epoch beside a confirmed current
    /// one, or one with a send key, or without `rk`, or the current one
    /// itself; a kept confirmed id beside a confirmed current one or a
    /// confirmed epoch, or naming the current one. A confirmed epoch first
    /// superseded ahead of `now` is taken as it is: the clock was set back
    /// since, and moving the time back would delete its keys early once
    /// the clock is right again.
    pub fn restore(s: KeyringState, now: DateTime<Utc>) -> Result<Self, HandshakeError> {
        let latest = now + RECEIVE_KEY_RETENTION + MAX_CLOCK_SKEW_FUTURE;
        if s.current.send.is_none() {
            return Err(HandshakeError::Config);
        }
        if s.retired.iter().any(|(e, until)| e.send.is_some() || e.rk.is_some() || *until > latest) {
            return Err(HandshakeError::Config);
        }
        if let Some((e, _)) = &s.confirmed {
            if s.current_confirmed || e.send.is_some() || e.rk.is_none() || e.id == s.current.id {
                return Err(HandshakeError::Config);
            }
        }
        if s.confirmed_gone.is_some_and(|id| s.current_confirmed || s.confirmed.is_some() || id == s.current.id) {
            return Err(HandshakeError::Config);
        }
        let mut ring = Keyring {
            current: Epoch::restore(s.current),
            current_confirmed: s.current_confirmed,
            confirmed: s.confirmed.map(|(e, since)| (Epoch::restore(e), since)),
            confirmed_gone: s.confirmed_gone,
            retired: s.retired.into_iter().map(|(e, until)| (Epoch::restore(e), until)).collect(),
        };
        ring.prune(now);
        if ring.retired.len() > MAX_RETIRED {
            return Err(HandshakeError::Config);
        }
        Ok(ring)
    }
}
