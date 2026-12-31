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
//!   views; `call.*` types never reach the views. An offer is checked
//!   ([`engine::offer_fields`], then [`Incoming::check_offer`], which reads
//!   the connection) before [`CallEngine::on_offer`]; an answer is
//!   confirmed ([`CallEngine::take_ringing`], then [`Incoming::confirm`])
//!   before [`CallEngine::answer`], or goes to
//!   [`CallEngine::not_confirmed`] when the read refuses.
//! - **The actions**, one at a time, in order, as the engine's contract
//!   says: `call.start` and `call.update` as requests from memory only,
//!   with an envelope `exp` (a retransmission under the same id keeps the
//!   first one's), reported with [`CallEngine::started`] or
//!   [`CallEngine::start_failed`], [`CallEngine::update_sent`] or
//!   [`CallEngine::update_failed`] (with its `seq` and role); `call.answer`
//!   once from memory (`MaybeSent` counts as sent; one that surely never
//!   went ends the call with [`CallEngine::answer_failed`], and nothing
//!   later in its list of actions is carried out); `call.end` durable (the
//!   stored outbox); `call.keepalive` once, with its `exp`, a failure not
//!   retried and not reported. A refused `call.start` that is held is
//!   learned by [`Access`] from the same answer; one refused `bad_request`
//!   is placed once more per call ([`Outgoing::after_refusal`]), only while
//!   the member still wants it ([`CallWish`]). The rest are
//!   [`CallEvent`]s.
//! - **Time.** [`CallDriver::tick`] every round; the link caps its wait at
//!   [`TICK_EVERY`] while [`CallDriver::holds_call`].
//! - **Sessions.** [`CallDriver::set_session`] follows the link's;
//!   [`CallDriver::end_access`] hangs up first; [`CallDriver::sweep`] runs
//!   after the first collect that got through, and again, with a fresh
//!   `call.list`, if it was skipped for a call here.
//!
//! # Reads under the link's lock
//!
//! The level (`call.list`, once per unlock), an offer's check and an
//! answer's confirmation (`connection.get`), a call placed
//! (`connection.get`, and the place again after `bad_request`) and the
//! sweep's `call.list` each wait for the vault's answer while the link's
//! lock is held (choice 2a), as [`Session::request`] waits. **The longest
//! hold of one read is its deposit (the relay client gives a call at most
//! 30 s), then [`REQUEST_TIMEOUT`] (30 s) of waiting, ending with a
//! collect of at most 1 s**: about 31 s past the deposit for a vault that
//! doesn't answer; one that answers takes a round trip. One call of the
//! driver makes at most two reads in a row (the level, then the
//! connection), so it holds the lock about 62 s past its deposits at the
//! most. A call's own requests (`call.start`, `call.update`) wait for no
//! answer: one collect of at most 1 s ([`SEND_WAIT`]); their answers come
//! with later collects.
//!
//! The call's timers are not hurt by that, because the deadlines due are
//! applied after **every** read, before its result is used (and the
//! messages the read collected before them): a timer is late by at most
//! one read, never by a whole driver call.
//! - A `call.keepalive` goes at most one read late: at most about 61 s
//!   after the last one while the relay takes deposits promptly, inside
//!   the vault's 90 s (§10.10 "Liveness"). A relay that takes 30 s for a
//!   deposit would hold the keep-alive's own deposit as long anyway.
//! - The give-up of a `call.start` at 30 s is applied before anything
//!   else ([`CallEngine::tick`]), so a call not placed ends at most one
//!   read late; a retransmission sent late is no harm.
//! - A ring's end, either side, is applied at most one read late, and the
//!   engine applies the deadlines due before it uses any message or
//!   answer: no answer after its ring is used, and an offer whose ring is
//!   over by the end of its check doesn't ring. The screen has the ring's
//!   own end ([`CallEvent::Ring`]'s `until`).
//! - The update timers likewise: no answer is made to a peer offer past
//!   its window.
//!
//! After each read the driver checks again that what it read for still
//! stands, and acts only if it does: what the read collected meanwhile is
//! taken first (a `call.end` for an offer being checked ends it, and the
//! offer then doesn't ring), the access session is looked at again (no
//! session: nothing rings, [`CallEngine::set_session`]), and the engine
//! checks the call, the session and its time again
//! ([`CallEngine::on_offer`], [`CallEngine::answer`]); a call is placed,
//! or placed again, only while the member's [`CallWish`] stands.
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

use super::engine::{self, Action, CallEngine, Cause, Established, NotAnswered, Now, SdpCheck, UpdateEvent, START_GIVE_UP, TYPE_ANSWER, TYPE_KEEPALIVE, TYPE_OFFER, TYPE_START, TYPE_UPDATE, UPDATE_GRACE};
use super::{CallError, CallLevel, CallLevels, Incoming, Outgoing, TYPE_CALL_LIST};
use crate::access::{Access, AccessError, AccessEvent, STATUS_EXP_MARGIN};
use crate::pairing::Clock;
use crate::session::{CallSend, Session, SessionError, REQUEST_TIMEOUT};
use crate::store::Persist;
use crate::transport::Transport;

/// A call's own request (`call.start`, `call.update`) waits for no
/// answer: one collect of at most 1 s, then its answer comes with a later
/// collect (the engine takes it however late).
pub const SEND_WAIT: TimeDelta = TimeDelta::zero();

/// While a call is placed, rings or is active here, the link's loop runs
/// at least this often, for the call's timers.
pub const TICK_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// The sweep's `call.list`: the most calls a vault lists (1–200), newest
/// first, where a live one is.
pub const SWEEP_LIST: &str = r#"{"limit":200}"#;

/// A sweep whose `call.list` went unanswered, or was refused for now, is
/// tried again no sooner than this.
pub const SWEEP_RETRY: TimeDelta = TimeDelta::seconds(60);

/// At most this many events wait for the screen; past it the oldest go.
pub const EVENTS_KEEP: usize = 256;

/// At most this many own requests' `exp`s are kept for their
/// retransmissions (the newest).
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
    /// The vault placed the call: it rings at the peer.
    Placed { call_id: String, ice: IceConfig, withheld: bool },
    /// The vault refused the call (`bad_request`) after a key changed: it
    /// was placed once more, as `new_call_id` (§10.10).
    PlacedAgain { call_id: String, new_call_id: String },
    PeerRinging { call_id: String },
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
            Self::Placed { call_id, withheld, .. } => write!(f, "Placed({call_id}, withheld: {withheld})"),
            Self::PlacedAgain { call_id, new_call_id } => write!(f, "PlacedAgain({call_id} -> {new_call_id})"),
            Self::PeerRinging { call_id } => write!(f, "PeerRinging({call_id})"),
            Self::Connected { call_id, .. } => write!(f, "Connected({call_id})"),
            Self::Candidates { call_id, .. } => write!(f, "Candidates({call_id})"),
            Self::UpdateEvent { call_id, event } => write!(f, "UpdateEvent({call_id}, {event:?})"),
            Self::Ended { call_id, cause } => write!(f, "Ended({call_id}, {cause:?})"),
        }
    }
}

/// A message one of the driver's reads collected that is not a call's
/// to take as it comes (an offer, or none of the calls'), with what
/// [`Access::observe`] made of it: the driver observed it already. The
/// link takes it as any other message from there on (the offer back to
/// [`CallDriver::on_message`], the rest to the views).
pub struct Aside {
    pub message: Inner,
    pub observed: Result<Option<AccessEvent>, AccessError>,
}

impl std::fmt::Debug for Aside {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Aside({})", self.message.kind)
    }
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
    /// ([`Outgoing::after_refusal`] holds this too, for the call placed
    /// again).
    again: bool,
}

/// The sweep of stale calls (§10.10 "Liveness").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sweep {
    /// Still to run, not before `not_before` if a try failed.
    Due { not_before: Option<Now> },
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
    /// still says after each read).
    session: bool,
    placing: Option<Placing>,
    /// Each own request's inner id and envelope `exp`, newest last.
    exps: VecDeque<(String, DateTime<Utc>)>,
    /// Resends of an update that couldn't go out: sent again at each tick
    /// while their `exp` runs (§10.10 has the answer sent once more).
    resends: Vec<(String, Zeroizing<String>, DateTime<Utc>)>,
    events: VecDeque<CallEvent>,
    /// What a read collected for the link ([`CallDriver::take_aside`]).
    aside: Vec<Aside>,
    sweep: Sweep,
    /// How long the sweep's `call.list` waits for its answer.
    read_wait: TimeDelta,
}

impl std::fmt::Debug for CallDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallDriver")
            .field("engine", &self.engine)
            .field("levels", &self.levels)
            .field("session", &self.session)
            .field("placing", &self.placing.is_some())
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

/// A `call.*` message the engine takes as it comes (not an offer, which
/// is checked first).
fn engine_message(m: &Inner) -> bool {
    m.kind.starts_with("call.") && !is_offer(m)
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
            events: VecDeque::new(),
            aside: Vec::new(),
            sweep: Sweep::Due { not_before: None },
            read_wait: REQUEST_TIMEOUT,
        }
    }

    /// The sweep's `call.list` waits `wait` for its answer
    /// ([`REQUEST_TIMEOUT`] otherwise).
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

    /// A call is placed, rings or is active here: its timers need a tick
    /// at least every [`TICK_EVERY`].
    pub fn holds_call(&self) -> bool {
        self.engine.outgoing().is_some() || self.engine.active().is_some() || self.engine.ringing().next().is_some()
    }

    /// Whether the sweep has run (or is skipped for good).
    pub fn swept(&self) -> bool {
        self.sweep == Sweep::Done
    }

    /// The events for the screen and the media since the last call.
    pub fn take_events(&mut self) -> Vec<CallEvent> {
        self.events.drain(..).collect()
    }

    /// What the driver's reads collected for the link (see [`Aside`]), in
    /// order, since the last call.
    pub fn take_aside(&mut self) -> Vec<Aside> {
        std::mem::take(&mut self.aside)
    }

    fn event(&mut self, e: CallEvent) {
        self.events.push_back(e);
        while self.events.len() > EVENTS_KEEP {
            self.events.pop_front();
        }
    }

    fn remember_exp(&mut self, id: &str, exp: DateTime<Utc>) {
        self.exps.retain(|(i, _)| i != id);
        self.exps.push_back((id.to_owned(), exp));
        while self.exps.len() > EXPS_KEEP {
            self.exps.pop_front();
        }
    }

    fn exp_of(&self, id: &str) -> Option<DateTime<Utc>> {
        self.exps.iter().find(|(i, _)| i == id).map(|(_, e)| *e)
    }

    // -----------------------------------------------------------------------
    // Feeding it.

    /// The link's session is live or not (§6.8): nothing rings without
    /// one, and a call that rings stops, with nothing sent.
    pub async fn set_session<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, live: bool) {
        self.session = live;
        let out = self.engine.set_session(live);
        self.run(access, s, store, out).await;
    }

    /// The time passed: the deadlines due at `now`.
    pub async fn tick<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, now: Now) {
        // A resend that couldn't go out goes again while its `exp` runs.
        let again: Vec<Action> = std::mem::take(&mut self.resends)
            .into_iter()
            .filter(|(_, _, exp)| now.wall < *exp)
            .map(|(id, body, _)| Action::RetransmitUpdate { id, body })
            .collect();
        self.run(access, s, store, again).await;
        let out = self.engine.tick(now);
        self.run(access, s, store, out).await;
    }

    /// A message a collect or a tend returned, after [`Access::observe`]:
    /// a call's goes to the engine (an offer once checked); any other is
    /// left alone.
    pub async fn on_message<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, m: &Inner) {
        if is_offer(m) {
            return self.offer(access, s, store, m).await;
        }
        if !engine_message(m) {
            return;
        }
        // An `owner_check_required` answer was learned by observe.
        let out = self.engine.on_message(m, &s.vault_ik(), self.now());
        self.run(access, s, store, out).await;
    }

    /// An offer: its level and connection read, then to the engine.
    async fn offer<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, m: &Inner) {
        let received = self.now();
        let Some(f) = engine::offer_fields(m) else { return };
        // No ring without a session (§6.8): nothing is read for it.
        if !self.session {
            return;
        }
        // Nor for an offer whose SDP the check refuses: it can't ring,
        // whatever the reads say (the engine checks it again). Until DC3
        // the check refuses every SDP, so a member's build reads nothing
        // for an offer and holds the link's lock for none.
        if !self.sdp_could_ring(m) {
            return;
        }
        let level = match self.levels.known(access) {
            Some(level) => level,
            None => {
                let r = self.levels.level(access, s, store).await;
                self.after_read(access, s, store).await;
                match r {
                    Ok(level) => level,
                    Err(_) => return,
                }
            }
        };
        if level != CallLevel::Form2 || !self.session {
            return;
        }
        let checked = Incoming::check_offer(level, access, s, store, f.connection_id(), &f.share()).await;
        // What came meanwhile first: a `call.end` for this call is taken
        // before the offer could ring.
        self.after_read(access, s, store).await;
        let Ok(checked) = checked else { return };
        // The engine checks again that the offer stands: the session, a
        // call.end taken meanwhile, its ring time.
        let out = self.engine.on_offer(m, checked, &s.vault_ik(), received, self.now());
        self.run(access, s, store, out).await;
    }

    /// Whether the offer's SDP passes the SDP check (the media as named;
    /// the engine checks it again with the offer's own reading).
    fn sdp_could_ring(&self, m: &Inner) -> bool {
        let Ok(b) = strict_json::parse_object(m.body.as_bytes()) else { return false };
        let (Ok(media), Ok(sdp)) = (b.string("media"), b.string("sdp")) else { return false };
        let sdp = Zeroizing::new(sdp);
        Media::parse(&media).is_some_and(|media| (self.sdp_ok)(media, &sdp))
    }

    /// The messages a read collected, taken now, in order: a call's to the
    /// engine (after [`Access::observe`], as the link would), the rest kept
    /// for the link ([`CallDriver::take_aside`]). Then the access session
    /// is looked at again (it may have ended meanwhile: then nothing
    /// rings), and the deadlines due are applied. Their actions are
    /// returned, to run.
    fn held<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist) -> Vec<Action> {
        let mut out = Vec::new();
        for m in s.take_held() {
            let observed = access.observe(s, store, &m);
            if engine_message(&m) {
                out.extend(self.engine.on_message(&m, &s.vault_ik(), self.now()));
            } else {
                self.aside.push(Aside { message: m, observed });
            }
        }
        let now = self.now();
        if self.session && !access.active_at(now.wall) {
            self.session = false;
            out.extend(self.engine.set_session(false));
        }
        out.extend(self.engine.tick(now));
        out
    }

    /// After a read: what it collected meanwhile, then the deadlines due.
    async fn after_read<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist) {
        let out = self.held(access, s, store);
        self.run(access, s, store, out).await;
    }

    // -----------------------------------------------------------------------
    // The member's choices (DC3 calls them; no command does yet).

    /// Place a call to `connection_id`: the level and the connection read
    /// (§10.10), then `call.start`. `Ok(None)`: the member withdrew `wish`
    /// during a read, and nothing was placed. The call's id otherwise.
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
    ) -> Result<Option<String>, CallError> {
        if !self.session {
            return Err(CallError::NoSession);
        }
        if self.engine.outgoing().is_some() || self.engine.active().is_some() {
            return Err(CallError::Busy);
        }
        let level = self.levels.level(access, s, store).await;
        self.after_read(access, s, store).await;
        let level = level?;
        if !wish.stands() {
            return Ok(None);
        }
        let to = Outgoing::place(level, access, s, store, connection_id).await;
        self.after_read(access, s, store).await;
        let to = to?;
        // Still wanted: the engine checks the session and that no other
        // call came up meanwhile.
        if !wish.stands() {
            return Ok(None);
        }
        let now = self.now();
        let call_id = new_ulid(now.wall).map_err(|_| CallError::Invalid)?;
        let out = self.engine.place(device, &to, &call_id, media, sdp, now)?;
        self.placing = Some(Placing { call_id: call_id.clone(), outgoing: Some(to), device: device.clone(), media, sdp: Zeroizing::new(sdp.to_owned()), wish: wish.clone(), again: false });
        self.run(access, s, store, out).await;
        Ok(Some(call_id))
    }

    /// Answer `call_id`, which rings here, with this device's `sdp`: the
    /// connection read again ([`Incoming::confirm`]), then `call.answer`.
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
        let confirmed = incoming.confirm(access, s, store).await;
        // A call.end that came meanwhile is taken first: then the offer
        // no longer waits, and nothing is answered.
        let held = self.held(access, s, store);
        let out = match confirmed {
            Ok(offer) => match self.engine.answer(device, offer, sdp, self.now()) {
                Ok(out) => out,
                Err(e) => {
                    self.run(access, s, store, held).await;
                    return Err(e);
                }
            },
            Err(why) => self.engine.not_confirmed(call_id, why),
        };
        let mut all = held;
        all.extend(out);
        self.run(access, s, store, all).await;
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
    /// `call.end{unavailable}` stored in the outbox and its deposit tried
    /// once (no answer is waited for), and nothing rings any more. The
    /// caller ends access after this whatever became of the `call.end`.
    pub async fn end_access<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist) {
        if let Some(p) = self.placing.take() {
            p.wish.withdraw();
        }
        self.session = false;
        let out = self.engine.end_access();
        self.run(access, s, store, out).await;
    }

    /// The sweep of stale calls (§10.10 "Liveness"): one `call.list` read,
    /// and the calls the vault still holds with this device as their device
    /// ended. Run after a collect that got through, with a live session;
    /// once done, it does nothing. With a call here (placed, ringing or
    /// active) it doesn't read; if a call came up during the read
    /// ([`CallEngine::sweep`] answers `None`) it runs again, with a fresh
    /// `call.list`, once no call is here. An unanswered `call.list`, or one
    /// refused for now, is tried again after [`SWEEP_RETRY`];
    /// `unsupported_type` (no calls at this vault) and `bad_request` end it.
    pub async fn sweep<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist) {
        let Sweep::Due { not_before } = self.sweep else { return };
        let now = self.now();
        if !self.session || self.holds_call() || not_before.is_some_and(|nb| now.mono < nb.mono && now.wall < nb.wall) {
            return;
        }
        let Some(own) = s.device_id().map(str::to_owned) else {
            // No device id: no call can name this device.
            self.sweep = Sweep::Done;
            return;
        };
        let r = s.request_expiring(store, TYPE_CALL_LIST, SWEEP_LIST, self.read_wait, self.read_wait + STATUS_EXP_MARGIN).await;
        // What came meanwhile first: a call that came up meanwhile stops
        // the sweep (the engine checks).
        let mut out = self.held(access, s, store);
        let now = self.now();
        let retry = Sweep::Due { not_before: Some(Now { wall: now.wall + SWEEP_RETRY, mono: now.mono + SWEEP_RETRY.to_std().unwrap_or_default() }) };
        self.sweep = match &r {
            Ok(answer) => {
                access.learn_held_answer(answer);
                match answer.response.as_ref().map(|r| &r.status) {
                    Some(Status::Ok) => match self.engine.sweep(&answer.body, &own) {
                        Some(ended) => {
                            out.extend(ended);
                            Sweep::Done
                        }
                        // Skipped: a call is here; again once none is.
                        None => Sweep::Due { not_before: None },
                    },
                    Some(Status::Error { code, .. }) if code == "unsupported_type" || code == "bad_request" => Sweep::Done,
                    _ => retry,
                }
            }
            Err(_) => retry,
        };
        self.run(access, s, store, out).await;
    }

    // -----------------------------------------------------------------------
    // The actions.

    /// A response this driver's own request got while it waited: to
    /// [`Access`] (a held vault), then the engine.
    fn answered<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &Session<T, C>, answer: &Inner) -> Vec<Action> {
        access.learn_held_answer(answer);
        self.engine.on_message(answer, &s.vault_ik(), self.now())
    }

    /// Carry out `actions` one at a time, in order; what each gives back
    /// comes after the ones already queued. Each list the engine gives is
    /// tagged, so that nothing later in a list is carried out once its
    /// `call.answer` surely never went.
    async fn run<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, actions: Vec<Action>) {
        let mut queue = Queue::new();
        let mut next_list = 0;
        enqueue(&mut queue, &mut next_list, actions);
        while let Some((list, a)) = queue.pop_front() {
            match a {
                Action::Start { call_id, body } => {
                    let exp = self.now().wall + START_GIVE_UP + STATUS_EXP_MARGIN;
                    let r = s.request_at(store, None, TYPE_START, &body, SEND_WAIT, exp).await;
                    // Sent, or it may have arrived: its id is kept; surely
                    // never went: none.
                    let done = match s.last_request_id().map(str::to_owned) {
                        Some(id) => {
                            self.remember_exp(&id, exp);
                            self.engine.started(&call_id, &id, self.now())
                        }
                        None => self.engine.start_failed(&call_id),
                    };
                    enqueue(&mut queue, &mut next_list, done);
                    if let Ok(answer) = &r {
                        let out = self.answered(access, s, answer);
                        enqueue(&mut queue, &mut next_list, out);
                    }
                    let out = self.held(access, s, store);
                    enqueue(&mut queue, &mut next_list, out);
                }
                Action::Retransmit { id, body } => {
                    // Under the first one's id and exp; a failure is no
                    // matter (the give-up at 30 s stands).
                    let exp = self.exp_of(&id).unwrap_or_else(|| self.now().wall + START_GIVE_UP + STATUS_EXP_MARGIN);
                    if let Ok(answer) = s.request_at(store, Some(&id), TYPE_START, &body, SEND_WAIT, exp).await {
                        let out = self.answered(access, s, &answer);
                        enqueue(&mut queue, &mut next_list, out);
                    }
                    let out = self.held(access, s, store);
                    enqueue(&mut queue, &mut next_list, out);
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
                    // keeps trying.
                    let _ = s.send(store, kind, &body, false).await;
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
                    let r = s.request_at(store, None, TYPE_UPDATE, &body, SEND_WAIT, exp).await;
                    match s.last_request_id().map(str::to_owned) {
                        Some(id) => {
                            self.remember_exp(&id, exp);
                            self.engine.update_sent(&call_id, seq, role, &id, self.now());
                        }
                        None => {
                            let out = self.engine.update_failed(&call_id, seq, role, self.now());
                            enqueue(&mut queue, &mut next_list, out);
                        }
                    }
                    if let Ok(answer) = &r {
                        let out = self.answered(access, s, answer);
                        enqueue(&mut queue, &mut next_list, out);
                    }
                    let out = self.held(access, s, store);
                    enqueue(&mut queue, &mut next_list, out);
                }
                Action::RetransmitUpdate { id, body } => {
                    let exp = self.exp_of(&id).unwrap_or_else(|| {
                        let role = update_seq_role(&body).map_or(UpdateRole::Answer, |(_, r)| r);
                        self.now().wall + update_ttl(role)
                    });
                    let r = s.request_at(store, Some(&id), TYPE_UPDATE, &body, SEND_WAIT, exp).await;
                    if s.last_request_id().is_none() {
                        // It surely never went: again at the next tick.
                        self.resends.push((id, body, exp));
                    } else if let Ok(answer) = &r {
                        let out = self.answered(access, s, answer);
                        enqueue(&mut queue, &mut next_list, out);
                    }
                    let out = self.held(access, s, store);
                    enqueue(&mut queue, &mut next_list, out);
                }
                Action::Ended { call_id, cause: Cause::Refused(code) } if code == "bad_request" && self.placing.as_ref().is_some_and(|p| p.call_id == call_id) => {
                    let (out, again) = self.place_again(access, s, store, &call_id).await;
                    match again {
                        Some(new_call_id) => self.event(CallEvent::PlacedAgain { call_id, new_call_id }),
                        None => {
                            self.placing = None;
                            self.event(CallEvent::Ended { call_id, cause: Cause::Refused(code) });
                        }
                    }
                    enqueue(&mut queue, &mut next_list, out);
                }
                Action::Ended { call_id, cause } => {
                    // Placed and ended: nothing more to place again.
                    if self.placing.as_ref().is_some_and(|p| p.call_id == call_id) {
                        self.placing = None;
                    }
                    // `Cause::Held`: Access learned the hold from the same
                    // answer (observe, or `answered` for one this driver
                    // waited for).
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
    }

    /// The vault refused the call placed as `call_id` with `bad_request`:
    /// after a rotation of either vault's key, read the connection once
    /// more and place the call once more (§10.10), once per call (a
    /// refusal of a retransmission, or of the call placed again, places
    /// nothing more). Only while the member still wants it, with a live
    /// session and no other call here, before the read and after it. The
    /// actions to run, and the new call's id if it was placed again.
    async fn place_again<T: Transport, C: Clock>(&mut self, access: &mut Access, s: &mut Session<T, C>, store: &mut impl Persist, call_id: &str) -> (Vec<Action>, Option<String>) {
        let Some(p) = self.placing.as_mut().filter(|p| p.call_id == call_id && !p.again) else { return (Vec::new(), None) };
        p.again = true;
        let Some(to) = p.outgoing.take() else { return (Vec::new(), None) };
        let wanted = |d: &Self| d.session && d.engine.outgoing().is_none() && d.engine.active().is_none() && d.placing.as_ref().is_some_and(|p| p.call_id == call_id && p.wish.stands());
        if !wanted(self) {
            return (Vec::new(), None);
        }
        let read = to.after_refusal(access, s, store).await;
        // What came meanwhile first.
        let mut out = self.held(access, s, store);
        let Ok(Some(to)) = read else { return (out, None) };
        if !wanted(self) {
            return (out, None);
        }
        let now = self.now();
        let Ok(new_call_id) = new_ulid(now.wall) else { return (out, None) };
        let p = self.placing.as_mut().expect("wanted");
        match self.engine.place(&p.device, &to, &new_call_id, p.media, &p.sdp, now) {
            Ok(start) => {
                p.call_id = new_call_id.clone();
                p.outgoing = Some(to);
                out.extend(start);
                (out, Some(new_call_id))
            }
            Err(_) => (out, None),
        }
    }
}

#[cfg(test)]
mod tests;
