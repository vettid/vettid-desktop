//! The call driver (CALLS-PLAN §14.4 DC1, part 3c): the [`CallEngine`]
//! run against this device's [`Session`], as the engine's "driver's
//! contract" says, with the reads of [`CallLevels`], [`Outgoing`] and
//! [`Incoming`], and a queue of [`CallEvent`]s for the screen and the media
//! (DC3).
//!
//! Its methods take the link's [`Access`], [`Session`] and store, as
//! `call.rs` does; the link holds its lock for each call.
//!
//! - **Feeding it.** Every message a collect or a tend returns goes to
//!   [`CallDriver::on_message`] after [`Access::observe`] and before the
//!   views; it takes every `call.*` type and every answer to its own
//!   reads, and those never reach the views. An offer is checked before
//!   it rings ([`CallEngine::could_ring`], then a read whose answer
//!   [`Incoming::checked`] checks, then [`CallEngine::on_offer`]); an
//!   answer is confirmed ([`CallEngine::take_ringing`], then a read whose
//!   answer [`Incoming::confirmed`] checks) before [`CallEngine::answer`],
//!   or goes to [`CallEngine::not_confirmed`].
//! - **The actions**, one at a time, in order, as the engine's contract
//!   says: `call.start` and `call.update` as requests from memory only,
//!   with an envelope `exp` (a retransmission under the same id keeps the
//!   first one's), reported with [`CallEngine::started`] or
//!   [`CallEngine::start_failed`], [`CallEngine::update_sent`] or
//!   [`CallEngine::update_failed`] (with its `seq` and role); `call.answer`
//!   once from memory (`MaybeSent` counts as sent; one that surely never
//!   went ends the call with [`CallEngine::answer_failed`], and nothing
//!   later in its list of actions is carried out); `call.end` durable (the
//!   stored outbox; one that can't be stored is tried again at each tick);
//!   `call.keepalive` once, with its `exp`, a failure not retried and not
//!   reported. A refused `call.start` that is held is learned by [`Access`]
//!   from the same answer; one refused `bad_request` is placed once more
//!   per call ([`Outgoing::after_refusal`]), only while the member still
//!   wants it ([`CallWish`]). The rest are [`CallEvent`]s.
//! - **Time.** [`CallDriver::tick`] every round; the link caps its wait at
//!   [`TICK_EVERY`] while [`CallDriver::needs_tick`].
//! - **Sessions.** [`CallDriver::set_session`] follows the link's;
//!   [`CallDriver::end_access`] hangs up first, storing the call's end
//!   without waiting on the network; [`CallDriver::sweep`] asks after a
//!   collect that got through, with a live session, and again, with a
//!   fresh `call.list`, if it was skipped for a call here.
//!
//! # Reads: sent, never waited for
//!
//! The level (`call.list`, under each unlock, when a call first needs
//! it), an offer's check and an answer's confirmation (`connection.get`),
//! a call placed (`connection.get`, and once more after `bad_request`)
//! and the sweep's `call.list` are each sent once, from memory
//! ([`Session::send_call_request`]: never through the stored outbox), and
//! the driver goes on. **No call of the driver waits for an answer.**
//! What holds the link's lock is the request's deposit (the relay client
//! gives it at most 30 s), as for every request of the link.
//!
//! Each read sent is kept with what its answer is for, fixed when it went:
//! the call, and the exact offer, answer or call it checks (the offer as
//! it came; the offer taken from its ring with this device's key and SDP;
//! the parties placed). The answer comes with a later collect, is matched
//! by its id ([`CallDriver::on_message`]), and is acted on only if that
//! still stands: the access session is looked at again first, the engine
//! checks the call, the session and its time ([`CallEngine::on_offer`],
//! [`CallEngine::answer`]), and a call is placed, or placed again, only
//! while the member's [`CallWish`] stands. An answer to a read given up
//! is taken and dropped (the last [`MAX_READS`] times four ids are kept
//! for that); the link drops any other response.
//! - At most [`MAX_READS`] reads wait, and one for each call and purpose:
//!   past that a read is refused, and nothing waiting is pushed out.
//! - A read whose request surely never went is given up at once; one with
//!   no answer by [`REQUEST_TIMEOUT`] at the tick after; an offer's check
//!   also once the offer's ring time is over, or a `call.end` for it
//!   comes. An offer whose check is under way counts among the calls that
//!   ring ([`MAX_RINGING`]).
//! - When the session ends, every read is given up (they all need one);
//!   what a running call needs (its keep-alives, updates and end) goes on.
//! - Given up: an offer doesn't ring; an answer not confirmed rings again
//!   if the reading may pass, or ends ([`CallEngine::not_confirmed`]); a
//!   call not placed is [`CallEvent::NotPlaced`]; a call not placed again
//!   ends `bad_request`; the sweep is tried again after [`SWEEP_RETRY`].
//!
//! Nothing here logs. Keys, SDPs, candidates and bodies print nothing in
//! `Debug`.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use chrono::{DateTime, TimeDelta, Utc};
use ed25519_dalek::SigningKey;
use vettid_vms::call::{IceConfig, Media, UpdateRole};
use vettid_vms::envelope::{new_ulid, Inner, Status};
use vettid_vms::strict_json;
use zeroize::Zeroizing;

use super::engine::{
    self, Action, CallEngine, Cause, Established, NotAnswered, Now, Reason, SdpCheck, UpdateEvent, MAX_RINGING, START_GIVE_UP, TYPE_ANSWER, TYPE_END, TYPE_KEEPALIVE, TYPE_OFFER, UPDATE_GRACE,
};
use super::{valid_connection_id, CallError, CallLevel, CallLevels, Incoming, LevelAsk, NotConfirmed, Outgoing, PeerAsk, LEVEL_LIST};
use crate::access::{Access, VaultState, STATUS_EXP_MARGIN};
use crate::pairing::Clock;
use crate::session::{CallRequest, CallSend, Session, SessionError, REQUEST_TIMEOUT};
use crate::store::Persist;
use crate::transport::Transport;

/// While a call is placed, rings or is active here, or a read for one
/// waits, the link's loop runs at least this often, for the timers.
pub const TICK_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// The sweep's `call.list`: the most calls a vault lists (1–200), newest
/// first, where a live one is.
pub const SWEEP_LIST: &str = r#"{"limit":200}"#;

/// A sweep whose `call.list` went unanswered, or was refused for now, is
/// tried again no sooner than this.
pub const SWEEP_RETRY: TimeDelta = TimeDelta::seconds(60);

/// At most this many events wait for the screen; past it the oldest go.
pub const EVENTS_KEEP: usize = 256;

/// At most this many reads wait for their answers: an offer's check for
/// each call that may ring, an answer's confirmation, a call placed (or
/// placed again) and the sweep.
pub const MAX_READS: usize = MAX_RINGING + 4;

/// At most this many `call.end`s that couldn't be stored wait to be tried
/// again; past it a new one isn't kept.
pub const ENDS_KEEP: usize = 16;

/// At most this many ids of reads given up are kept, to drop their late
/// answers.
const GONE_KEEP: usize = 4 * MAX_READS;

/// At most this many own requests' `exp`s are kept for their
/// retransmissions (the newest). A retransmission whose `exp` is no longer
/// kept isn't sent: an `exp` is never made anew.
const EXPS_KEEP: usize = 16;

/// The engine's own times for a `call.update` (`engine/update.rs`, not
/// exported): an own offer is given up with no response this long after
/// it was sent, and a peer offer's window is at most this long.
const UPDATE_NO_RESPONSE: TimeDelta = TimeDelta::seconds(30);
const MAX_UPDATE_EXP: TimeDelta = TimeDelta::seconds(90);

/// The member still wants a call placed: shared with the screen, which
/// can withdraw it without the link's lock (a hang-up while a read waits).
/// The driver places a call, or places it again, only while it stands.
#[derive(Clone, Debug, Default)]
pub struct CallWish(Arc<AtomicBool>);

impl CallWish {
    pub fn new() -> Self {
        Self::default()
    }

    /// The member no longer wants the call.
    pub fn withdraw(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn stands(&self) -> bool {
        !self.0.load(Ordering::SeqCst)
    }
}

/// What the screen and the media (DC3) learn of the calls. Keys, SDPs,
/// candidates and ICE configurations stay inside; `Debug` prints none of
/// them.
pub enum CallEvent {
    /// An incoming call rings until `until` (this device's wall clock).
    Ring { call_id: String, media: Media, until: DateTime<Utc> },
    StopRinging { call_id: String },
    /// The call the member placed ([`CallDriver::place`]) has its id, and
    /// its `call.start` goes.
    Placing { call_id: String },
    /// The call the member placed wasn't placed: the reads refused it, or
    /// none came in time. (A call withdrawn meanwhile is placed silently
    /// not at all.)
    NotPlaced { why: CallError },
    /// The vault placed the call: it rings at the peer.
    Placed { call_id: String, ice: IceConfig, withheld: bool },
    /// The vault refused the call (`bad_request`) after a key changed: it
    /// was placed once more, as `new_call_id` (§10.10).
    PlacedAgain { call_id: String, new_call_id: String },
    PeerRinging { call_id: String },
    /// The answer, confirmed, wasn't made ([`CallEngine::answer`]); unless
    /// [`NotAnswered::NotWaiting`], the call rings on.
    NotAnswered { call_id: String, why: NotAnswered },
    /// The read before answering didn't come through (it never went, had
    /// no answer in time, or the reading may pass later): nothing was
    /// answered, and the call rings on, to be answered again.
    NotConfirmed { call_id: String, why: CallError },
    /// The call is set up: its key and the peer's SDP.
    Connected { call_id: String, established: Established },
    /// The peer's candidates (a `call.ice` body).
    Candidates { call_id: String, body: Zeroizing<String> },
    /// What the media does about an update.
    UpdateEvent { call_id: String, event: UpdateEvent },
    Ended { call_id: String, cause: Cause },
}

impl std::fmt::Debug for CallEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Keys, SDPs, bodies and configurations print nothing.
        match self {
            Self::Ring { call_id, media, until } => write!(f, "Ring({call_id}, {media:?}, {until})"),
            Self::StopRinging { call_id } => write!(f, "StopRinging({call_id})"),
            Self::Placing { call_id } => write!(f, "Placing({call_id})"),
            Self::NotPlaced { why } => write!(f, "NotPlaced({why:?})"),
            Self::Placed { call_id, withheld, .. } => write!(f, "Placed({call_id}, withheld: {withheld})"),
            Self::PlacedAgain { call_id, new_call_id } => write!(f, "PlacedAgain({call_id} -> {new_call_id})"),
            Self::PeerRinging { call_id } => write!(f, "PeerRinging({call_id})"),
            Self::NotAnswered { call_id, why } => write!(f, "NotAnswered({call_id}, {why:?})"),
            Self::NotConfirmed { call_id, why } => write!(f, "NotConfirmed({call_id}, {why:?})"),
            Self::Connected { call_id, .. } => write!(f, "Connected({call_id})"),
            Self::Candidates { call_id, .. } => write!(f, "Candidates({call_id})"),
            Self::UpdateEvent { call_id, event } => write!(f, "UpdateEvent({call_id}, {event:?})"),
            Self::Ended { call_id, cause } => write!(f, "Ended({call_id}, {cause:?})"),
        }
    }
}

/// A call the member wants placed, until it has its id: what the reads
/// need to place it.
struct Wanted {
    connection_id: String,
    device: SigningKey,
    media: Media,
    sdp: Zeroizing<String>,
    wish: CallWish,
}

/// The call this device placed, until its `call.start` answer: what it
/// needs to place it again after `bad_request` (§10.10).
struct Placing {
    call_id: String,
    /// The parties it was placed with; taken for the place again.
    outgoing: Option<Outgoing>,
    device: SigningKey,
    media: Media,
    sdp: Zeroizing<String>,
    wish: CallWish,
    /// Placed again already: never a third time, whatever is refused
    /// ([`Outgoing::ask_again`] holds this too, for the call placed
    /// again).
    again: bool,
}

/// What needs the vault's level, once it is read.
enum Then {
    /// An offer's check: the offer as it came, and when.
    Check { offer: Inner, received: Now },
    /// A call the member places.
    Place(Wanted),
}

/// What a read's answer is for, fixed when it was sent.
enum For {
    /// The vault's level, then what needs it.
    Level { ask: LevelAsk, then: Then },
    /// An offer's check (rule 6): the offer as it came, and when.
    Check { offer: Inner, received: Now, ask: PeerAsk },
    /// The read before answering: the offer taken from its ring, with this
    /// device's key and SDP for the answer.
    Confirm { incoming: Box<Incoming>, device: SigningKey, sdp: Zeroizing<String> },
    /// The connection of a call the member places.
    Place { ask: PeerAsk, wanted: Wanted },
    /// The connection once more after `bad_request`: the call refused, and
    /// the parties it was placed with.
    PlaceAgain { call_id: String, to: Outgoing },
    /// The sweep's `call.list`, for this device's id.
    Sweep { own: String },
}

/// The purpose of a read: one at a time for each call and purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    /// An offer's level and check.
    Offer,
    Confirm,
    /// A call placed: its level and connection.
    Place,
    PlaceAgain,
    Sweep,
}

/// A read sent, waiting for its answer.
struct Read {
    /// Its request's inner id.
    id: String,
    /// Given up at the tick after this.
    until: Now,
    slot: Slot,
    /// The call it is for, if it has an id yet.
    call: Option<String>,
    what: For,
}

/// The sweep of stale calls (§10.10 "Liveness").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sweep {
    /// Still to ask, not before `not_before` if a try failed.
    Due { not_before: Option<Now> },
    /// Its `call.list` waits for the answer.
    Asked,
    /// Its `call.end`s wait to be stored.
    Ending,
    Done,
}

/// The calls of this device, run against its session.
pub struct CallDriver {
    engine: CallEngine,
    /// The engine's SDP check, also run before an offer's reads.
    sdp_ok: SdpCheck,
    levels: CallLevels,
    clock: Box<dyn Fn() -> Now + Send + Sync>,
    /// The link's session is live (as last told, and as the access session
    /// still says at each answer and tick).
    session: bool,
    placing: Option<Placing>,
    /// Each own request's inner id, its call and its envelope `exp`, newest
    /// last.
    exps: VecDeque<(String, String, DateTime<Utc>)>,
    /// Resends of an update that couldn't go out, with their call and
    /// first `exp`: sent again at each tick while that runs (§10.10 has
    /// the answer sent once more), dropped when the call ends.
    resends: Vec<(String, String, Zeroizing<String>, DateTime<Utc>)>,
    /// `call.end` bodies that couldn't be stored: tried again at each tick.
    ends: VecDeque<Zeroizing<String>>,
    reads: Vec<Read>,
    /// The ids of reads given up, newest last: a late answer to one is
    /// the calls', and dropped.
    gone: VecDeque<String>,
    events: VecDeque<CallEvent>,
    sweep: Sweep,
    /// How long a read waits for its answer.
    read_wait: TimeDelta,
}

impl std::fmt::Debug for CallDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallDriver")
            .field("engine", &self.engine)
            .field("levels", &self.levels)
            .field("session", &self.session)
            .field("placing", &self.placing.is_some())
            .field("reads", &self.reads.len())
            .field("events", &self.events.len())
            .field("sweep", &self.sweep)
            .finish_non_exhaustive()
    }
}

fn body_call_id(body: &str) -> Option<String> {
    strict_json::parse_object(body.as_bytes()).ok()?.string("call_id").ok()
}

/// A `call.update` body's `seq` and role, as the engine wrote them.
fn update_seq_role(body: &str) -> Option<(u64, UpdateRole)> {
    let o = strict_json::parse_object(body.as_bytes()).ok()?;
    let seq = o.uint("seq", 1, vettid_vms::call::MAX_UPDATE_SEQ).ok()?;
    let role = match o.string("role").ok()?.as_str() {
        "offer" => UpdateRole::Offer,
        "answer" => UpdateRole::Answer,
        _ => return None,
    };
    Some((seq, role))
}

fn is_offer(m: &Inner) -> bool {
    m.kind == TYPE_OFFER && m.response.is_none()
}

/// How long a `call.update` may wait to be sent or answered (its `exp`):
/// an offer, the engine's 30 s for the vault's response; an answer, the
/// longest peer offer window and its grace, so that its one
/// retransmission at the window's end is still within it. Both with the
/// clock margin other requests have.
fn update_ttl(role: UpdateRole) -> TimeDelta {
    (match role {
        UpdateRole::Offer => UPDATE_NO_RESPONSE,
        UpdateRole::Answer => MAX_UPDATE_EXP + UPDATE_GRACE,
    }) + STATUS_EXP_MARGIN
}

/// `d` after `now`, on both clocks.
fn later(now: Now, d: TimeDelta) -> Now {
    Now { wall: now.wall + d, mono: now.mono + d.to_std().unwrap_or_default() }
}

/// Whether `t` has come by `now`, on either clock (the earlier wins).
fn passed(t: Now, now: Now) -> bool {
    now.mono >= t.mono || now.wall >= t.wall
}

/// Actions to carry out, each tagged with the list it came in.
type Queue = VecDeque<(u64, Action)>;

fn enqueue(queue: &mut Queue, next_list: &mut u64, actions: Vec<Action>) {
    let list = *next_list;
    *next_list += 1;
    queue.extend(actions.into_iter().map(|a| (list, a)));
}

impl CallDriver {
    /// `sdp_ok`: the SDP check ([`engine::no_sdp_yet`] until DC3).
    pub fn new(sdp_ok: SdpCheck) -> Self {
        Self::with_clock(sdp_ok, Box::new(|| Now::read(Utc::now())))
    }

    /// With this device's two clocks read by `clock` (tests).
    pub fn with_clock(sdp_ok: SdpCheck, clock: Box<dyn Fn() -> Now + Send + Sync>) -> Self {
        CallDriver {
            engine: CallEngine::new(sdp_ok),
            sdp_ok,
            levels: CallLevels::new(),
            clock,
            session: false,
            placing: None,
            exps: VecDeque::new(),
            resends: Vec::new(),
            ends: VecDeque::new(),
            reads: Vec::new(),
            gone: VecDeque::new(),
            events: VecDeque::new(),
            sweep: Sweep::Due { not_before: None },
            read_wait: REQUEST_TIMEOUT,
        }
    }

    /// A read waits `wait` for its answer ([`REQUEST_TIMEOUT`] otherwise).
    pub fn set_read_wait(&mut self, wait: TimeDelta) {
        self.read_wait = wait;
    }

    /// Never sweep: for a caller that tests something else, whose vault
    /// answers no `call.list`.
    pub fn skip_sweep(&mut self) {
        self.sweep = Sweep::Done;
    }

    fn now(&self) -> Now {
        (self.clock)()
    }

    pub fn engine(&self) -> &CallEngine {
        &self.engine
    }

    /// Keep collecting whatever the session: a call is placed or active
    /// here ([`CallEngine::needs_collect`]).
    pub fn needs_collect(&self) -> bool {
        self.engine.needs_collect()
    }

    /// A call is placed, rings or is active here.
    pub fn holds_call(&self) -> bool {
        self.engine.outgoing().is_some() || self.engine.active().is_some() || self.engine.ringing().next().is_some()
    }

    /// A call is held here, or a read for one waits: the timers need a
    /// tick at least every [`TICK_EVERY`]. (The sweep's read alone needs
    /// none.)
    pub fn needs_tick(&self) -> bool {
        self.holds_call() || self.reads.iter().any(|r| r.slot != Slot::Sweep)
    }

    /// Whether the sweep has run (or is skipped for good).
    pub fn swept(&self) -> bool {
        self.sweep == Sweep::Done
    }

    /// The events for the screen and the media since the last call.
    pub fn take_events(&mut self) -> Vec<CallEvent> {
        self.events.drain(..).collect()
    }

    fn event(&mut self, e: CallEvent) {
        self.events.push_back(e);
        while self.events.len() > EVENTS_KEEP {
            self.events.pop_front();
        }
    }

    /// Take out the reads `which` picks; their ids are remembered as given
    /// up.
    fn take_reads(&mut self, which: impl Fn(&Read) -> bool) -> Vec<Read> {
        let (out, keep): (Vec<Read>, Vec<Read>) = std::mem::take(&mut self.reads).into_iter().partition(which);
        self.reads = keep;
        for r in &out {
            self.gone.push_back(r.id.clone());
            while self.gone.len() > GONE_KEEP {
                self.gone.pop_front();
            }
        }
        out
    }

    fn remember_exp(&mut self, id: &str, call_id: &str, exp: DateTime<Utc>) {
        self.exps.retain(|(i, _, _)| i != id);
        self.exps.push_back((id.to_owned(), call_id.to_owned(), exp));
        while self.exps.len() > EXPS_KEEP {
            self.exps.pop_front();
        }
    }

    fn exp_of(&self, id: &str) -> Option<DateTime<Utc>> {
        self.exps.iter().find(|(i, _, _)| i == id).map(|(_, _, e)| *e)
    }

    // -----------------------------------------------------------------------
    // Feeding it.

    /// The link's session is live or not (§6.8): nothing rings without
    /// one, and a call that rings stops, with nothing sent; every read
    /// waiting is given up.
    pub async fn set_session<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, live: bool) {
        self.session = live;
        let mut out = self.engine.set_session(live);
        if !live {
            out.extend(self.give_up_all(access, CallError::NoSession));
        }
        self.run(access, s, store, out).await;
    }

    /// The access session may have ended since the link said it was live:
    /// then as [`CallDriver::set_session`] with `false`.
    fn recheck_session(&mut self, access: &mut Access) -> Vec<Action> {
        if !self.session || access.active_at(self.now().wall) {
            return Vec::new();
        }
        self.session = false;
        let mut out = self.engine.set_session(false);
        let why = if matches!(access.vault(), VaultState::Held { .. }) { CallError::Held } else { CallError::NoSession };
        out.extend(self.give_up_all(access, why));
        out
    }

    /// The time passed: the deadlines due at `now`, the reads given up
    /// whose time is over, and what couldn't go out tried again.
    pub async fn tick<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, now: Now) {
        let mut out = self.recheck_session(access);
        self.store_ends(s, store).await;
        if self.sweep == Sweep::Ending && self.ends.is_empty() {
            self.sweep = Sweep::Done;
        }
        // A resend that couldn't go out goes again while its `exp` runs.
        let again: Vec<Action> = std::mem::take(&mut self.resends)
            .into_iter()
            .filter(|(_, _, _, exp)| now.wall < *exp)
            .map(|(id, _, body, _)| Action::RetransmitUpdate { id, body })
            .collect();
        out.extend(again);
        self.drop_withdrawn();
        // Reads with no answer in time, and offers whose ring is over.
        let over = self.take_reads(|r| {
            passed(r.until, now)
                || match &r.what {
                    For::Check { offer, received, .. } | For::Level { then: Then::Check { offer, received }, .. } => !engine::offer_in_time(offer, *received, now),
                    _ => false,
                }
        });
        for r in over {
            out.extend(self.give_up(access, r.what, CallError::Session(SessionError::TimedOut)));
        }
        out.extend(self.engine.tick(now));
        self.run(access, s, store, out).await;
    }

    /// Whether `m` is the calls' ([`CallDriver::on_message`] would take
    /// it): an answer to a read waiting or given up, or a `call.*` type.
    pub fn claims(&self, m: &Inner) -> bool {
        m.kind.starts_with("call.") || m.response.as_ref().is_some_and(|r| self.reads.iter().any(|x| x.id == r.re) || self.gone.contains(&r.re))
    }

    /// A message a collect or a tend returned, after [`Access::observe`].
    /// `true` if it is the calls': an answer to one of the driver's reads
    /// (acted on if what it was for still stands), or a `call.*` type (an
    /// offer once checked, the rest to the engine). The views get none of
    /// those; any other is left alone.
    pub async fn on_message<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, m: &Inner) -> bool {
        let now = self.now();
        self.on_message_at(access, s, store, m, now).await
    }

    /// [`CallDriver::on_message`] for a message that came in at
    /// `received` (one kept for later: an offer rings no longer than it
    /// would have from its arrival).
    pub async fn on_message_at<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, m: &Inner, received: Now) -> bool {
        if let Some(r) = &m.response {
            if let Some(i) = self.reads.iter().position(|x| x.id == r.re) {
                let read = self.reads.remove(i);
                let out = self.answered(access, s, store, read, m).await;
                self.run(access, s, store, out).await;
                return true;
            }
            // An answer to a read given up: dropped.
            if self.gone.contains(&r.re) {
                return true;
            }
        }
        if !m.kind.starts_with("call.") {
            return false;
        }
        if is_offer(m) {
            let out = self.check(access, s, store, m.clone(), received, None).await;
            self.run(access, s, store, out).await;
            return true;
        }
        // A `call.end` for an offer whose check is under way ends it: it
        // won't ring.
        if m.kind == TYPE_END && m.response.is_none() {
            if let Some(id) = body_call_id(&m.body) {
                self.take_reads(|r| r.slot == Slot::Offer && r.call.as_deref() == Some(id.as_str()));
            }
        }
        // An `owner_check_required` answer was learned by observe.
        let out = self.engine.on_message(m, &s.vault_ik(), self.now());
        self.run(access, s, store, out).await;
        true
    }

    /// An offer, received at `received`: checked before anything is read
    /// for it, then its level (unless `level` or [`CallLevels::known`]
    /// has it) and its connection read.
    async fn check<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, offer: Inner, received: Now, level: Option<CallLevel>) -> Vec<Action> {
        // No ring without a session (§6.8), nor for an offer whose SDP the
        // check refuses: it can't ring, whatever the reads say (the engine
        // checks it again). Until DC3 the check refuses every SDP, so a
        // member's build reads nothing for an offer.
        if !self.session || !self.sdp_could_ring(&offer) {
            return Vec::new();
        }
        let (Some(f), Some(call_id)) = (engine::offer_fields(&offer), body_call_id(&offer.body)) else { return Vec::new() };
        let connection_id = f.connection_id().to_owned();
        // Its time, a call already here or ended, and room among the
        // calls that ring, the offers being checked counted. (One whose
        // check is under way already is refused by `read`.)
        let waiting = self.reads.iter().filter(|r| r.slot == Slot::Offer).count();
        if !self.engine.could_ring(&offer, waiting, received, self.now()) {
            return Vec::new();
        }
        match level.or_else(|| self.levels.known(access)) {
            Some(level) => match Incoming::ask(level, &connection_id) {
                Ok(ask) => {
                    let body = ask.body();
                    self.read(access, s, store, CallRequest::Connection, &body, Slot::Offer, Some(call_id), For::Check { offer, received, ask }).await
                }
                Err(_) => Vec::new(),
            },
            None => {
                let ask = self.levels.ask(access);
                self.read(access, s, store, CallRequest::List, LEVEL_LIST, Slot::Offer, Some(call_id), For::Level { ask, then: Then::Check { offer, received } }).await
            }
        }
    }

    /// Whether the offer's SDP passes the SDP check (the media as named;
    /// the engine checks it again with the offer's own reading).
    fn sdp_could_ring(&self, m: &Inner) -> bool {
        let Ok(b) = strict_json::parse_object(m.body.as_bytes()) else { return false };
        let (Ok(media), Ok(sdp)) = (b.string("media"), b.string("sdp")) else { return false };
        let sdp = Zeroizing::new(sdp);
        Media::parse(&media).is_some_and(|media| (self.sdp_ok)(media, &sdp))
    }

    // -----------------------------------------------------------------------
    // The reads.

    /// Send a read of `kind` for `what` and go on. Refused (and given up)
    /// past [`MAX_READS`] or while one for the same call and purpose
    /// waits; given up at once if its request surely never went.
    #[allow(clippy::too_many_arguments)]
    async fn read<T: Transport, C: Clock>(
        &mut self,
        access: &mut Access,
        s: &mut Session<T, C>,
        store: &mut impl Persist,
        kind: CallRequest,
        body: &str,
        slot: Slot,
        call: Option<String>,
        what: For,
    ) -> Vec<Action> {
        if self.reads.len() >= MAX_READS || self.reads.iter().any(|r| r.slot == slot && r.call == call) {
            return self.give_up(access, what, CallError::Busy);
        }
        let now = self.now();
        let sent = s.send_call_request(store, kind, None, body, now.wall + self.read_wait + STATUS_EXP_MARGIN).await;
        match s.last_request_id().map(str::to_owned) {
            Some(id) => {
                self.reads.push(Read { id, until: later(now, self.read_wait), slot, call, what });
                Vec::new()
            }
            None => {
                let why = sent.err().unwrap_or(SessionError::TimedOut);
                self.give_up(access, what, CallError::Session(why))
            }
        }
    }

    /// Give up every read (the session ended).
    fn give_up_all(&mut self, access: &mut Access, why: CallError) -> Vec<Action> {
        let mut out = Vec::new();
        for r in self.take_reads(|_| true) {
            out.extend(self.give_up(access, r.what, why.clone()));
        }
        out
    }

    /// A read with no answer to act on, for `why`.
    fn give_up(&mut self, access: &mut Access, what: For, why: CallError) -> Vec<Action> {
        match what {
            For::Level { then: Then::Check { .. }, .. } | For::Check { .. } => Vec::new(),
            For::Level { then: Then::Place(_), .. } | For::Place { .. } => {
                self.event(CallEvent::NotPlaced { why });
                Vec::new()
            }
            For::Confirm { incoming, .. } => {
                let call_id = incoming.call_id().to_owned();
                match (*incoming).confirmed(access, Err(why)) {
                    Err(not) => self.not_confirmed(call_id, not),
                    Ok(_) => Vec::new(),
                }
            }
            For::PlaceAgain { call_id, .. } => self.refused_for_good(call_id),
            For::Sweep { .. } => {
                self.sweep = self.sweep_retry();
                Vec::new()
            }
        }
    }

    /// The read before answering `call_id` didn't confirm its caller
    /// ([`CallEngine::not_confirmed`]): if it rings on, the screen is told.
    fn not_confirmed(&mut self, call_id: String, not: NotConfirmed) -> Vec<Action> {
        let why = not.error.clone();
        let rings_on = not.again.is_some() && self.engine.ringing().any(|c| c == call_id);
        let out = self.engine.not_confirmed(&call_id, not);
        if rings_on {
            self.event(CallEvent::NotConfirmed { call_id, why });
        }
        out
    }

    /// Give up the reads of a call the member placed and no longer wants:
    /// placed silently not at all.
    fn drop_withdrawn(&mut self) {
        self.take_reads(|r| match &r.what {
            For::Place { wanted, .. } | For::Level { then: Then::Place(wanted), .. } => !wanted.wish.stands(),
            _ => false,
        });
    }

    /// The answer `m` to `read`: acted on if what it is for still stands.
    async fn answered<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, read: Read, m: &Inner) -> Vec<Action> {
        // The session first: without one, every read is given up.
        let mut out = self.recheck_session(access);
        if !self.session {
            let why = if matches!(access.vault(), VaultState::Held { .. }) { CallError::Held } else { CallError::NoSession };
            out.extend(self.give_up(access, read.what, why));
            return out;
        }
        let now = self.now();
        match read.what {
            For::Level { ask, then } => {
                let level = self.levels.answered(ask, access, m);
                match then {
                    Then::Check { offer, received } => {
                        if let Ok(level) = level {
                            out.extend(self.check(access, s, store, offer, received, Some(level)).await);
                        }
                    }
                    Then::Place(wanted) => match level {
                        Ok(level) => out.extend(self.ask_place(access, s, store, level, wanted).await),
                        Err(why) => self.event(CallEvent::NotPlaced { why }),
                    },
                }
            }
            For::Check { offer, received, ask } => {
                let Some(f) = engine::offer_fields(&offer) else { return out };
                if let Ok(checked) = Incoming::checked(&ask, access, s, &f.share(), m) {
                    // The engine checks again that the offer stands: the
                    // session, a call.end taken meanwhile, its ring time.
                    out.extend(self.engine.on_offer(&offer, checked, &s.vault_ik(), received, now));
                }
            }
            For::Confirm { incoming, device, sdp } => {
                let call_id = incoming.call_id().to_owned();
                match (*incoming).confirmed(access, Ok(m)) {
                    // The engine checks again that the call still waits
                    // for its answer: its ring, the session, no other call.
                    Ok(offer) => match self.engine.answer(&device, offer, &sdp, now) {
                        Ok(actions) => out.extend(actions),
                        Err(why) => self.event(CallEvent::NotAnswered { call_id, why }),
                    },
                    Err(not) => out.extend(self.not_confirmed(call_id, not)),
                }
            }
            For::Place { ask, wanted } => out.extend(self.placed(access, s, &ask, wanted, m)),
            For::PlaceAgain { call_id, to } => out.extend(self.placed_again(access, s, call_id, to, m)),
            For::Sweep { own } => {
                self.run(access, s, store, std::mem::take(&mut out)).await;
                self.swept_list(access, s, store, &own, m).await;
            }
        }
        out
    }

    // -----------------------------------------------------------------------
    // The member's choices (DC3 calls them; no command does yet).

    /// Place a call to `connection_id`: the level (unless known) and the
    /// connection read (§10.10), then `call.start`. `Err` for what is
    /// refused at once, with nothing sent; otherwise the outcome comes as
    /// [`CallEvent::Placing`] (with the call's id) or
    /// [`CallEvent::NotPlaced`]. Nothing is placed once the member
    /// withdrew `wish`.
    #[allow(clippy::too_many_arguments)]
    pub async fn place<T: Transport, C: Clock>(
        &mut self,
        access: &mut Access,
        s: &mut Session<T, C>,
        store: &mut impl Persist,
        device: &SigningKey,
        connection_id: &str,
        media: Media,
        sdp: &str,
        wish: &CallWish,
    ) -> Result<(), CallError> {
        if !self.session {
            return Err(CallError::NoSession);
        }
        self.drop_withdrawn();
        if self.engine.outgoing().is_some() || self.engine.active().is_some() || self.placing.is_some() || self.reads.iter().any(|r| r.slot == Slot::Place) {
            return Err(CallError::Busy);
        }
        if !valid_connection_id(connection_id) {
            return Err(CallError::BadConnectionId);
        }
        let wanted = Wanted { connection_id: connection_id.to_owned(), device: device.clone(), media, sdp: Zeroizing::new(sdp.to_owned()), wish: wish.clone() };
        let out = match self.levels.known(access) {
            Some(level) => self.ask_place(access, s, store, level, wanted).await,
            None => {
                let ask = self.levels.ask(access);
                self.read(access, s, store, CallRequest::List, LEVEL_LIST, Slot::Place, None, For::Level { ask, then: Then::Place(wanted) }).await
            }
        };
        self.run(access, s, store, out).await;
        Ok(())
    }

    /// The read of the connection of a call the member places, at `level`.
    async fn ask_place<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, level: CallLevel, wanted: Wanted) -> Vec<Action> {
        if !wanted.wish.stands() {
            return Vec::new();
        }
        match Outgoing::ask(level, &wanted.connection_id) {
            Ok(ask) => {
                let body = ask.body();
                self.read(access, s, store, CallRequest::Connection, &body, Slot::Place, None, For::Place { ask, wanted }).await
            }
            Err(why) => {
                self.event(CallEvent::NotPlaced { why });
                Vec::new()
            }
        }
    }

    /// The connection's answer for a call the member places: placed, with
    /// a fresh id, if the member still wants it and no other call came up.
    fn placed<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &Session<T, C>, ask: &PeerAsk, wanted: Wanted, m: &Inner) -> Vec<Action> {
        if !wanted.wish.stands() {
            return Vec::new();
        }
        let to = match Outgoing::placed(ask, access, s, m) {
            Ok(to) => to,
            Err(why) => {
                self.event(CallEvent::NotPlaced { why });
                return Vec::new();
            }
        };
        let now = self.now();
        let Ok(call_id) = new_ulid(now.wall) else {
            self.event(CallEvent::NotPlaced { why: CallError::Invalid });
            return Vec::new();
        };
        // The engine checks the session, the SDP, and that no other call
        // is placed or set up here (`Busy`). (`placing` is set only here,
        // and `place` refuses while it is.)
        match self.engine.place(&wanted.device, &to, &call_id, wanted.media, &wanted.sdp, now) {
            Ok(out) => {
                let Wanted { device, media, sdp, wish, .. } = wanted;
                self.placing = Some(Placing { call_id: call_id.clone(), outgoing: Some(to), device, media, sdp, wish, again: false });
                self.event(CallEvent::Placing { call_id });
                out
            }
            Err(why) => {
                self.event(CallEvent::NotPlaced { why });
                Vec::new()
            }
        }
    }

    /// Whether the call placed as `call_id` may be placed again: still
    /// wanted, with a live session and no other call here.
    fn place_wanted(&self, call_id: &str) -> bool {
        self.session && self.engine.outgoing().is_none() && self.engine.active().is_none() && self.placing.as_ref().is_some_and(|p| p.call_id == call_id && p.wish.stands())
    }

    /// The vault refused the call placed as `call_id` with `bad_request`:
    /// after a rotation of either vault's key, the connection is read once
    /// more ([`Outgoing::ask_again`]) and the call placed once more
    /// (§10.10), once per call (a refusal of a retransmission, or of the
    /// call placed again, places nothing more), only while
    /// [`CallDriver::place_wanted`], before the read and at its answer.
    async fn refused<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, call_id: String) -> Vec<Action> {
        let to = match self.placing.as_mut().filter(|p| p.call_id == call_id && !p.again) {
            Some(p) => {
                p.again = true;
                p.outgoing.take()
            }
            None => None,
        };
        let Some((to, ask)) = to.filter(|_| self.place_wanted(&call_id)).and_then(|to| to.ask_again().map(|ask| (to, ask))) else {
            return self.refused_for_good(call_id);
        };
        let body = ask.body();
        self.read(access, s, store, CallRequest::Connection, &body, Slot::PlaceAgain, Some(call_id.clone()), For::PlaceAgain { call_id, to }).await
    }

    /// The connection's answer after `bad_request`: the call placed again
    /// as a new call if the parties changed and it is still wanted.
    fn placed_again<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &Session<T, C>, call_id: String, to: Outgoing, m: &Inner) -> Vec<Action> {
        if !self.place_wanted(&call_id) {
            return self.refused_for_good(call_id);
        }
        let Ok(Some(to)) = to.after_refusal(access, s, m) else { return self.refused_for_good(call_id) };
        let now = self.now();
        let Ok(new_call_id) = new_ulid(now.wall) else { return self.refused_for_good(call_id) };
        let p = self.placing.as_mut().expect("place_wanted");
        match self.engine.place(&p.device, &to, &new_call_id, p.media, &p.sdp, now) {
            Ok(start) => {
                p.call_id = new_call_id.clone();
                p.outgoing = Some(to);
                self.event(CallEvent::PlacedAgain { call_id, new_call_id });
                start
            }
            Err(_) => self.refused_for_good(call_id),
        }
    }

    /// The call placed as `call_id` ends as the vault refused it.
    fn refused_for_good(&mut self, call_id: String) -> Vec<Action> {
        if self.placing.as_ref().is_some_and(|p| p.call_id == call_id) {
            self.placing = None;
        }
        self.event(CallEvent::Ended { call_id, cause: Cause::Refused("bad_request") });
        Vec::new()
    }

    /// Answer `call_id`, which rings here, with this device's `sdp`: the
    /// connection read again ([`Incoming::confirm_ask`]), then, at its
    /// answer, `call.answer`. `Err` if the call can't be answered now
    /// (nothing is read); otherwise the outcome comes as events
    /// ([`CallEvent::Connected`], [`CallEvent::Ended`],
    /// [`CallEvent::NotAnswered`]). Until the read's answer has checked
    /// out, no key is made, nothing is connected, and a second answer of
    /// the same call is refused (its offer is taken). A read that doesn't
    /// come through leaves it ringing, with [`CallEvent::NotConfirmed`].
    #[allow(clippy::too_many_arguments)]
    pub async fn answer<T: Transport, C: Clock>(
        &mut self,
        access: &mut Access,
        s: &mut Session<T, C>,
        store: &mut impl Persist,
        device: &SigningKey,
        call_id: &str,
        sdp: &str,
    ) -> Result<(), NotAnswered> {
        let Some(incoming) = self.engine.take_ringing(call_id, self.now()) else {
            return Err(if !self.session {
                NotAnswered::NoSession
            } else if self.engine.outgoing().is_some() || self.engine.active().is_some() {
                NotAnswered::Busy
            } else {
                NotAnswered::NotWaiting
            });
        };
        let body = incoming.confirm_ask().body();
        let what = For::Confirm { incoming: Box::new(incoming), device: device.clone(), sdp: Zeroizing::new(sdp.to_owned()) };
        let out = self.read(access, s, store, CallRequest::Connection, &body, Slot::Confirm, Some(call_id.to_owned()), what).await;
        self.run(access, s, store, out).await;
        Ok(())
    }

    pub async fn decline<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, call_id: &str) {
        let out = self.engine.decline(call_id);
        self.run(access, s, store, out).await;
    }

    /// The member hangs up `call_id` (placed here, or set up here).
    pub async fn hang_up<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, call_id: &str) {
        if let Some(p) = self.placing.take_if(|p| p.call_id == call_id) {
            p.wish.withdraw();
        }
        let out = self.engine.hang_up(call_id);
        // Refused and being placed again: it ends now, as hung up.
        if !self.take_reads(|r| r.slot == Slot::PlaceAgain && r.call.as_deref() == Some(call_id)).is_empty() {
            self.event(CallEvent::Ended { call_id: call_id.to_owned(), cause: Cause::Local(Reason::Hangup) });
        }
        self.drop_withdrawn();
        self.run(access, s, store, out).await;
    }

    /// Offer an update of the active call ([`CallEngine::update`]).
    #[allow(clippy::too_many_arguments)]
    pub async fn update<T: Transport, C: Clock>(
        &mut self,
        access: &mut Access,
        s: &mut Session<T, C>,
        store: &mut impl Persist,
        device: &SigningKey,
        call_id: &str,
        media: Media,
        sdp: &str,
    ) -> Result<(), CallError> {
        let out = self.engine.update(device, call_id, media, sdp, self.now())?;
        self.run(access, s, store, out).await;
        Ok(())
    }

    /// The media couldn't make the restoring offer asked for
    /// ([`CallEngine::restore_not_made`]): asked for again 30 s later.
    pub fn restore_not_made(&mut self, call_id: &str) {
        let now = self.now();
        self.engine.restore_not_made(call_id, now);
    }

    /// Answer the peer's update offer `seq` ([`CallEngine::update_answer`]).
    #[allow(clippy::too_many_arguments)]
    pub async fn update_answer<T: Transport, C: Clock>(
        &mut self,
        access: &mut Access,
        s: &mut Session<T, C>,
        store: &mut impl Persist,
        device: &SigningKey,
        call_id: &str,
        seq: u64,
        media: Media,
        sdp: &str,
    ) -> Result<(), CallError> {
        let out = self.engine.update_answer(device, call_id, seq, media, sdp, self.now())?;
        self.run(access, s, store, out).await;
        Ok(())
    }

    /// The media could not apply the exchange `seq`
    /// ([`CallEngine::update_not_applied`]).
    pub async fn update_not_applied<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, call_id: &str, seq: u64) {
        let out = self.engine.update_not_applied(call_id, seq, self.now());
        self.run(access, s, store, out).await;
    }

    // -----------------------------------------------------------------------
    // Sessions and the sweep.

    /// Access is ended on purpose (CALLS-PLAN §14.2 "Sessions"): the call
    /// placed or in progress here is ended first, its
    /// `call.end{unavailable}` stored in the outbox and not deposited (the
    /// caller's end of access, stored after it, deposits both in that
    /// order), every read is given up, and nothing rings any more. No
    /// network is waited on. The caller ends access after this whatever
    /// became of the `call.end`.
    pub async fn end_access<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist) {
        if let Some(p) = self.placing.take() {
            p.wish.withdraw();
        }
        self.session = false;
        let mut out = self.engine.end_access();
        out.extend(self.give_up_all(access, CallError::NoSession));
        self.run_mode(access, s, store, out, false).await;
    }

    /// The sweep of stale calls (§10.10 "Liveness"): one `call.list`
    /// asked, and at its answer the calls the vault still holds with this
    /// device as their device ended. Asked after a collect that got
    /// through, with a live session (the access session is looked at too,
    /// here and at the answer); once done, it does nothing. With a call
    /// here (placed, ringing or active) it asks nothing; if a call came up
    /// before the answer ([`CallEngine::sweep`] answers `None`) it asks
    /// again, with a fresh `call.list`, once no call is here. One with no
    /// answer in time, or refused for now, is asked again after
    /// [`SWEEP_RETRY`]; `unsupported_type` (no calls at this vault) and
    /// `bad_request` end it. It is done once its `call.end`s are stored.
    pub async fn sweep<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist) {
        let Sweep::Due { not_before } = self.sweep else { return };
        let now = self.now();
        if !self.session || !access.active_at(now.wall) || self.holds_call() || not_before.is_some_and(|nb| !passed(nb, now)) {
            return;
        }
        let Some(own) = s.device_id().map(str::to_owned) else {
            // No device id: no call can name this device.
            self.sweep = Sweep::Done;
            return;
        };
        self.sweep = Sweep::Asked;
        let out = self.read(access, s, store, CallRequest::List, SWEEP_LIST, Slot::Sweep, None, For::Sweep { own }).await;
        self.run(access, s, store, out).await;
    }

    fn sweep_retry(&self) -> Sweep {
        Sweep::Due { not_before: Some(later(self.now(), SWEEP_RETRY)) }
    }

    /// The sweep's `call.list` answer `m`, for this device's id `own`.
    async fn swept_list<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, own: &str, m: &Inner) {
        access.learn_held_answer(m);
        self.sweep = match m.response.as_ref().map(|r| &r.status) {
            Some(Status::Ok) => match self.engine.sweep(&m.body, own) {
                Some(ended) => {
                    if self.run(access, s, store, ended).await {
                        Sweep::Done
                    } else {
                        Sweep::Ending
                    }
                }
                // Skipped: a call is here; again once none is.
                None => Sweep::Due { not_before: None },
            },
            Some(Status::Error { code, .. }) if code == "unsupported_type" || code == "bad_request" => Sweep::Done,
            _ => self.sweep_retry(),
        };
    }

    /// Try again to store the `call.end`s that couldn't be.
    async fn store_ends<T: Transport, C: Clock>(&mut self, s: &mut Session<T, C>, store: &mut impl Persist) {
        let mut keep = VecDeque::new();
        for body in std::mem::take(&mut self.ends) {
            match s.send(store, TYPE_END, &body, false).await {
                // Stored; or this device is refused, and nothing goes.
                Ok(_) | Err(SessionError::Refused) => {}
                Err(_) => keep.push_back(body),
            }
        }
        self.ends = keep;
    }

    // -----------------------------------------------------------------------
    // The actions.

    /// Carry out `actions` one at a time, in order (see
    /// [`CallDriver::run_mode`]), depositing what is stored.
    async fn run<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, actions: Vec<Action>) -> bool {
        self.run_mode(access, s, store, actions, true).await
    }

    /// Carry out `actions` one at a time, in order; what each gives back
    /// comes after the ones already queued. Each list the engine gives is
    /// tagged, so that nothing later in a list is carried out once its
    /// `call.answer` surely never went. Without `deposit`, a `call.end` is
    /// only stored. `true` if every `call.end` was stored; one that wasn't
    /// is tried again at each tick.
    async fn run_mode<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, actions: Vec<Action>, deposit: bool) -> bool {
        let mut stored = true;
        let mut queue = Queue::new();
        let mut next_list = 0;
        enqueue(&mut queue, &mut next_list, actions);
        while let Some((list, a)) = queue.pop_front() {
            match a {
                Action::Start { call_id, body } => {
                    let exp = self.now().wall + START_GIVE_UP + STATUS_EXP_MARGIN;
                    let _ = s.send_call_request(store, CallRequest::Start, None, &body, exp).await;
                    // Sent, or it may have arrived: its id is kept; surely
                    // never went: none. Its answer comes with a collect.
                    let done = match s.last_request_id().map(str::to_owned) {
                        Some(id) => {
                            self.remember_exp(&id, &call_id, exp);
                            self.engine.started(&call_id, &id, self.now())
                        }
                        None => self.engine.start_failed(&call_id),
                    };
                    enqueue(&mut queue, &mut next_list, done);
                }
                Action::Retransmit { id, body } => {
                    // Under the first one's id and exp, or not at all; a
                    // failure is no matter (the give-up at 30 s stands).
                    if let Some(exp) = self.exp_of(&id) {
                        let _ = s.send_call_request(store, CallRequest::Start, Some(&id), &body, exp).await;
                    }
                }
                Action::Send { kind: TYPE_ANSWER, body } => match s.send_call_once(store, CallSend::Answer, &body, None).await {
                    // Sent, or it may have arrived: never sent again (a
                    // repeat has a new id).
                    Ok(_) | Err(SessionError::MaybeSent(_)) => {}
                    Err(_) => {
                        // Surely never went: nothing later in its list (the
                        // Connected, the keep-alive, the candidates), and
                        // the call ends `failed`.
                        queue.retain(|(l, _)| *l != list);
                        if let Some(call_id) = body_call_id(&body) {
                            let out = self.engine.answer_failed(&call_id);
                            enqueue(&mut queue, &mut next_list, out);
                        }
                    }
                },
                Action::Send { kind, body } => {
                    // Durable (`call.end`): stored in the outbox, which
                    // keeps trying; one that can't be stored is kept and
                    // tried again at each tick.
                    let r = if !deposit && kind == TYPE_END { s.store_call_end(store, &body).map(drop) } else { s.send(store, kind, &body, false).await.map(drop) };
                    match r {
                        Ok(()) | Err(SessionError::Refused) => {}
                        Err(_) => {
                            stored = false;
                            if kind == TYPE_END && self.ends.len() < ENDS_KEEP {
                                self.ends.push_back(body);
                            }
                        }
                    }
                }
                Action::SendOnce { kind: TYPE_KEEPALIVE, body, exp } => {
                    // A keep-alive whose send fails is not sent again and
                    // not reported: the next goes 30 s after it.
                    let _ = s.send_call_once(store, CallSend::Keepalive, &body, Some(exp)).await;
                }
                // The engine sends no other type once; none other goes.
                Action::SendOnce { .. } => {}
                Action::Update { call_id, body } => {
                    let Some((seq, role)) = update_seq_role(&body) else { continue };
                    let exp = self.now().wall + update_ttl(role);
                    let _ = s.send_call_request(store, CallRequest::Update, None, &body, exp).await;
                    match s.last_request_id().map(str::to_owned) {
                        Some(id) => {
                            self.remember_exp(&id, &call_id, exp);
                            self.engine.update_sent(&call_id, seq, role, &id, self.now());
                        }
                        None => {
                            let out = self.engine.update_failed(&call_id, seq, role, self.now());
                            enqueue(&mut queue, &mut next_list, out);
                        }
                    }
                }
                Action::RetransmitUpdate { id, body } => {
                    // Under the first one's id and exp, or not at all.
                    let (Some(exp), Some(call_id)) = (self.exp_of(&id), body_call_id(&body)) else { continue };
                    let _ = s.send_call_request(store, CallRequest::Update, Some(&id), &body, exp).await;
                    if s.last_request_id().is_none() {
                        // It surely never went: again at the next tick.
                        self.resends.push((id, call_id, body, exp));
                    }
                }
                Action::Ended { call_id, cause: Cause::Refused(code) } if code == "bad_request" && self.placing.as_ref().is_some_and(|p| p.call_id == call_id) => {
                    self.forget_call(&call_id);
                    let out = self.refused(access, s, store, call_id).await;
                    enqueue(&mut queue, &mut next_list, out);
                }
                Action::Ended { call_id, cause } => {
                    // Placed and ended: nothing more to place again.
                    if self.placing.as_ref().is_some_and(|p| p.call_id == call_id) {
                        self.placing = None;
                    }
                    self.forget_call(&call_id);
                    self.take_reads(|r| r.call.as_deref() == Some(call_id.as_str()));
                    // `Cause::Held`: Access learned the hold from the same
                    // answer (observe).
                    // DC3 (choice 3a): for `Cause::Superseded` (glare) the
                    // cause is kept in the event and nothing is answered;
                    // answering the winning call unasked, with never more
                    // than its media, comes with DC3's media.
                    self.event(CallEvent::Ended { call_id, cause });
                }
                Action::Placed { call_id, ice, withheld } => {
                    // The start answer: the parties and the SDP aren't
                    // needed any more.
                    if self.placing.as_ref().is_some_and(|p| p.call_id == call_id) {
                        self.placing = None;
                    }
                    self.event(CallEvent::Placed { call_id, ice, withheld });
                }
                Action::Ring { call_id, media, until } => self.event(CallEvent::Ring { call_id, media, until }),
                Action::StopRinging { call_id } => self.event(CallEvent::StopRinging { call_id }),
                Action::PeerRinging { call_id } => self.event(CallEvent::PeerRinging { call_id }),
                Action::Connected { call_id, established } => self.event(CallEvent::Connected { call_id, established }),
                Action::Candidates { call_id, body } => self.event(CallEvent::Candidates { call_id, body }),
                Action::UpdateEvent { call_id, event } => self.event(CallEvent::UpdateEvent { call_id, event }),
            }
        }
        stored
    }

    /// A call ended: its requests' `exp`s and resends are let go.
    fn forget_call(&mut self, call_id: &str) {
        self.exps.retain(|(_, c, _)| c != call_id);
        self.resends.retain(|(_, c, _, _)| c != call_id);
    }
}

#[cfg(test)]
mod tests;
