//! One running number for the order of what happens with the relay in
//! this process: when a collect starts, when the relay took a deposit, a
//! failure, a refused clock, a wake from sleep. Evidence counts by this
//! order, never by a clock: "a collect that started after the deposit"
//! is a collect whose number is greater than the deposit's. Two events
//! never share a number, so an equal tick (a coarse clock, tokio's paused
//! clock in the tests) can't make one look like it came after the other.

use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, TimeDelta, Utc};

static NEXT: AtomicU64 = AtomicU64::new(1);

/// The next number: greater than every number given before it.
pub fn next() -> u64 {
    NEXT.fetch_add(1, Ordering::SeqCst)
}

/// How far the wall clock may drift from the monotonic one after a
/// [`Stamp`] (a time sync's slew) and the stamp still hold.
pub const CLOCK_TOLERANCE: TimeDelta = TimeDelta::seconds(2);

/// A signed relay call: its number, and this computer's wall and
/// monotonic time when it was signed (the time the relay checks).
///
/// A transport that retries within one call, or sends a second attempt
/// on a new connection, signs each attempt again. A deposit's stamp takes
/// the time of the attempt the relay took when the transport tells it
/// ([`Stamp::signed_at`]); otherwise it is the call's start. Then one
/// step of the wall clock between two attempts only loses the
/// confirmation (the stamp no longer holds), and only two opposite steps
/// within one call, back where the call started, could let a refused
/// attempt's clock pass as confirmed: accepted, as the relay took a call
/// signed with the clock as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub n: u64,
    pub wall: DateTime<Utc>,
    pub mono: tokio::time::Instant,
}

impl Stamp {
    /// Numbered now, with the wall time `wall` (read now) and the
    /// monotonic time now.
    pub fn at(wall: DateTime<Utc>) -> Self {
        Stamp { n: next(), wall, mono: tokio::time::Instant::now() }
    }

    /// The same number, with the time the attempt the relay took was
    /// signed, when the transport knows it (a later attempt keeps the
    /// earlier number: older evidence, never newer).
    pub fn signed_at(self, at: Option<vettid_relay::client::Signed>) -> Self {
        match at {
            Some(s) => Stamp { wall: s.wall, mono: s.mono, ..self },
            None => self,
        }
    }

    /// Whether the wall clock, read now as `wall_now`, is still the one
    /// this stamp was taken with: both clocks moved on by the same amount
    /// since, within [`CLOCK_TOLERANCE`]. A step of the wall clock ends it,
    /// noticed or not. (Where the monotonic clock counts a sleep, as on
    /// Windows, both move on together over it, and the stamp holds.)
    pub fn holds(&self, wall_now: DateTime<Utc>) -> bool {
        self.holds_at(Stamp { n: self.n, wall: wall_now, mono: tokio::time::Instant::now() })
    }

    /// The same, against `now`, a later sample (its wall and monotonic
    /// time taken together).
    pub fn holds_at(&self, now: Stamp) -> bool {
        let mono = TimeDelta::from_std(now.mono.saturating_duration_since(self.mono)).unwrap_or(TimeDelta::MAX);
        ((now.wall - self.wall) - mono).abs() <= CLOCK_TOLERANCE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both clocks moving on by the same amount (an hour of sleep where the
    /// monotonic clock counts it) keep the stamp; a step of the wall clock,
    /// either way, or a drift past the tolerance, ends it.
    #[tokio::test(start_paused = true)]
    async fn a_stamp_holds_while_both_clocks_move_together() {
        let w = Utc::now();
        let s = Stamp::at(w);
        assert!(s.holds(w));
        tokio::time::advance(std::time::Duration::from_secs(3600)).await;
        assert!(s.holds(w + TimeDelta::hours(1)));
        assert!(s.holds(w + TimeDelta::hours(1) + CLOCK_TOLERANCE));
        assert!(!s.holds(w + TimeDelta::hours(1) + CLOCK_TOLERANCE + TimeDelta::milliseconds(1)));
        assert!(!s.holds(w), "the wall clock stood still for an hour: set back");
        assert!(!s.holds(w + TimeDelta::hours(2)));
    }

    /// The extremes of the wall clock don't overflow, and the tolerance is
    /// the same either way.
    #[tokio::test(start_paused = true)]
    async fn a_stamp_at_the_extremes() {
        let w = Utc::now();
        let s = Stamp::at(w);
        assert!(!s.holds(w - TimeDelta::days(4000)));
        assert!(!s.holds(DateTime::<Utc>::MIN_UTC));
        assert!(!s.holds(DateTime::<Utc>::MAX_UTC));
        assert!(s.holds(w - CLOCK_TOLERANCE));
        assert!(!s.holds(w - CLOCK_TOLERANCE - TimeDelta::milliseconds(1)));
        let far = Stamp { wall: DateTime::<Utc>::MAX_UTC, ..s };
        assert!(!far.holds(DateTime::<Utc>::MIN_UTC));
    }

    #[test]
    fn numbers_only_grow() {
        let a = super::next();
        let b = super::next();
        assert!(b > a);
    }
}
