//! Two engines and a modelled pair of vaults, run against each other with
//! offline gaps, lost requests, and late and repeated responses and
//! updates, then quiet: at the end both sides have applied the same
//! exchange (§10.10 "Changing a call", "What a device does").
//!
//! The vaults are modelled as one call record (the vault-to-vault leg is
//! instant): the highest `seq`, the one open offer, `busy`, a stale `seq`
//! answered with `{highest}`, an answer only within its offer's `exp`, a
//! request id answered again as it was the first time. The driver answers
//! every peer offer at once, sends a resend that couldn't go out once
//! back online, makes a restore when asked, offers an ICE
//! restart now and then, and does nothing about a failed offer: what has
//! to be restored, the engine asks for.

use std::collections::{HashMap, VecDeque};

use super::*;

/// A small seeded generator (xorshift64*), so that every run repeats.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// True `pct` times in 1,000.
    fn per_mille(&mut self, pct: u64) -> bool {
        self.next() % 1000 < pct
    }

    fn between(&mut self, lo: i64, hi: i64) -> i64 {
        lo + (self.next() % (hi - lo + 1) as u64) as i64
    }
}

struct Open {
    from_a: bool,
    seq: u64,
    exp: DateTime<Utc>,
}

/// The call's record at the two vaults.
#[derive(Default)]
struct Vaults {
    highest: u64,
    open: Option<Open>,
    /// What each request id was answered, for a request sent again.
    answered: HashMap<String, (Status, String)>,
}

impl Vaults {
    /// A device's `call.update` request at `now`: the response, and what
    /// is forwarded to the other device.
    fn request(&mut self, w: &World, from_a: bool, id: &str, body: &str, now: DateTime<Utc>) -> ((Status, String), Option<Inner>) {
        if let Some(r) = self.answered.get(id) {
            return (r.clone(), None);
        }
        if self.open.as_ref().is_some_and(|o| now >= o.exp + UPDATE_GRACE) {
            self.open = None;
        }
        let seq = field_uint(body, "seq");
        let err = |code: &str| Status::Error { code: code.into(), message: None };
        let (r, fwd) = if field(body, "role") == "offer" {
            if self.open.as_ref().is_some_and(|o| now < o.exp) {
                ((err("busy"), "{}".to_owned()), None)
            } else if seq <= self.highest || seq > self.highest + MAX_SEQ_JUMP {
                ((err("bad_request"), Builder::new().uint("highest", self.highest).finish()), None)
            } else {
                let exp = now + TimeDelta::seconds(30);
                self.highest = seq;
                self.open = Some(Open { from_a, seq, exp });
                let window = Builder::new().string("exp", &format_ts(exp)).string("now", &format_ts(now)).finish();
                ((Status::Ok, window), Some(relay(w, body, from_a, Some((exp, now)), now)))
            }
        } else if self.open.as_ref().is_some_and(|o| o.from_a != from_a && o.seq == seq && now < o.exp) {
            self.open = None;
            ((Status::Ok, "{}".to_owned()), Some(relay(w, body, from_a, None, now)))
        } else {
            ((err("bad_request"), "{}".to_owned()), None)
        };
        self.answered.insert(id.to_owned(), r.clone());
        (r, fwd)
    }
}

struct Device {
    engine: CallEngine,
    from_a: bool,
    /// The `seq` of the last exchange this side applied.
    applied: u64,
    offline_until: DateTime<Utc>,
    /// Messages from its vault, with when they arrive.
    inbox: Vec<(DateTime<Utc>, Inner)>,
    restore: bool,
    /// Resends that couldn't go out: sent once back online, while their
    /// `exp` runs.
    resends: Vec<(DateTime<Utc>, String, String)>,
}

struct Run {
    w: World,
    rng: Rng,
    vaults: Vaults,
    devices: [Device; 2],
    /// Requests on their way to the vaults: when they arrive, from A, id,
    /// body.
    requests: VecDeque<(DateTime<Utc>, bool, String, String)>,
    ids: u64,
    /// Chaos on: losses, delays, gaps, restarts.
    chaos: bool,
}

impl Run {
    fn new(seed: u64) -> Run {
        let w = World::new();
        let (a, b) = connected(&w);
        let device = |engine, from_a| Device { engine, from_a, applied: 0, offline_until: t0(), inbox: Vec::new(), restore: false, resends: Vec::new() };
        Run { rng: Rng(seed | 1), vaults: Vaults::default(), devices: [device(a, true), device(b, false)], w, requests: VecDeque::new(), ids: 0, chaos: true }
    }

    fn online(&self, d: usize, now: DateTime<Utc>) -> bool {
        now >= self.devices[d].offline_until
    }

    /// A message from its vault to device `d`: late or repeated, in chaos.
    fn deliver(&mut self, d: usize, m: Inner, now: DateTime<Utc>) {
        let late = self.chaos && self.rng.per_mille(150);
        let delay = if late { self.rng.between(31, 120) } else { self.rng.between(0, 2) };
        if self.chaos && self.rng.per_mille(50) {
            self.devices[d].inbox.push((now + TimeDelta::seconds(delay + self.rng.between(1, 60)), m.clone()));
        }
        self.devices[d].inbox.push((now + TimeDelta::seconds(delay), m));
    }

    /// Device `d`'s driver carries out `out`.
    fn carry(&mut self, d: usize, out: Vec<Action>, now: DateTime<Utc>) {
        let mut queue: VecDeque<Action> = out.into();
        while let Some(action) = queue.pop_front() {
            match action {
                Action::Update { body, .. } => {
                    let (seq, role) = (field_uint(&body, "seq"), if field(&body, "role") == "offer" { UpdateRole::Offer } else { UpdateRole::Answer });
                    if !self.online(d, now) {
                        queue.extend(self.devices[d].engine.update_failed(CALL, seq, role, at(now)));
                        continue;
                    }
                    self.ids += 1;
                    let id = format!("req-{}", self.ids);
                    self.devices[d].engine.update_sent(CALL, seq, role, &id, at(now));
                    self.send(d, id, body.to_string(), now);
                }
                Action::RetransmitUpdate { id, body } => {
                    if self.online(d, now) {
                        self.send(d, id, body.to_string(), now);
                    } else {
                        let exp = now + MAX_UPDATE_EXP + UPDATE_GRACE;
                        self.devices[d].resends.push((exp, id, body.to_string()));
                    }
                }
                Action::UpdateEvent { event, .. } => match event {
                    UpdateEvent::PeerOffer { seq, .. } => {
                        let device = if self.devices[d].from_a { &self.w.a_device } else { &self.w.b_device };
                        if let Ok(out) = self.devices[d].engine.update_answer(device, CALL, seq, Media::Audio, "v=0 answer", at(now)) {
                            queue.extend(out);
                        }
                    }
                    UpdateEvent::Answered { seq, .. } | UpdateEvent::AnswerAccepted { seq } => self.devices[d].applied = seq,
                    UpdateEvent::Restore => self.devices[d].restore = true,
                    _ => {}
                },
                _ => {}
            }
        }
    }

    /// A request on its way: lost now and then, in chaos.
    fn send(&mut self, d: usize, id: String, body: String, now: DateTime<Utc>) {
        if self.chaos && self.rng.per_mille(50) {
            return;
        }
        let when = now + TimeDelta::seconds(self.rng.between(0, 2));
        self.requests.push_back((when, self.devices[d].from_a, id, body));
    }

    fn offer(&mut self, d: usize, now: DateTime<Utc>) -> bool {
        let device = if self.devices[d].from_a { &self.w.a_device } else { &self.w.b_device };
        match self.devices[d].engine.update(device, CALL, Media::Audio, "v=0 offer", at(now)) {
            Ok(out) => {
                self.carry(d, out, now);
                true
            }
            Err(_) => false,
        }
    }

    fn second(&mut self, now: DateTime<Utc>) {
        // The vaults take what has arrived.
        let mut later = VecDeque::new();
        while let Some((when, from_a, id, body)) = self.requests.pop_front() {
            if when > now {
                later.push_back((when, from_a, id, body));
                continue;
            }
            let (from, to) = if from_a { (0, 1) } else { (1, 0) };
            let ((status, rbody), fwd) = self.vaults.request(&self.w, from_a, &id, &body, now);
            self.deliver(from, reply(&id, status, &rbody, now), now);
            if let Some(f) = fwd {
                self.deliver(to, f, now);
            }
        }
        self.requests = later;
        for d in 0..2 {
            if self.chaos && self.online(d, now) && self.rng.per_mille(5) {
                self.devices[d].offline_until = now + TimeDelta::seconds(self.rng.between(5, 60));
            }
            if self.online(d, now) {
                for (exp, id, body) in std::mem::take(&mut self.devices[d].resends) {
                    if now < exp {
                        self.send(d, id, body, now);
                    }
                }
                let (due, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.devices[d].inbox).into_iter().partition(|(when, _)| *when <= now);
                self.devices[d].inbox = rest;
                let ik = if d == 0 { ik_a() } else { ik_b() };
                for (_, m) in due {
                    let out = self.devices[d].engine.on_message(&m, &ik, at(now));
                    self.carry(d, out, now);
                }
            }
            let out = self.devices[d].engine.tick(at(now));
            self.carry(d, out, now);
            if std::mem::take(&mut self.devices[d].restore) {
                // A restore that meets Busy is asked for again later.
                let _ = self.offer(d, now);
            }
            if self.chaos && self.rng.per_mille(8) {
                // The network changed: an ICE restart, if an offer can go.
                let _ = self.offer(d, now);
            }
        }
    }
}

/// Of the runs, how many end with the two sides apart.
fn apart(seeds: std::ops::Range<u64>) -> Vec<u64> {
    let mut apart = Vec::new();
    for seed in seeds {
        let mut run = Run::new(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut now = t(10);
        // Chaos for five minutes, then fifteen quiet ones: everything
        // arrives, nothing is lost, nothing new is offered.
        for _ in 0..300 {
            run.second(now);
            now += TimeDelta::seconds(1);
        }
        run.chaos = false;
        for d in &mut run.devices {
            d.offline_until = now;
        }
        for _ in 0..900 {
            run.second(now);
            now += TimeDelta::seconds(1);
        }
        if run.devices[0].applied != run.devices[1].applied {
            apart.push(seed);
        }
    }
    apart
}

/// 50 seeds: with a restoring offer that fails forgotten (the restore not
/// owed again), five of them end apart.
#[test]
fn two_engines_with_gaps_and_late_messages_end_in_agreement() {
    assert_eq!(apart(0..50), Vec::<u64>::new());
}
