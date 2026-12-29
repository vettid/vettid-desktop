//! One running number for the order of what happens with the relay in
//! this process: when a collect starts, when the relay took a deposit, a
//! failure, a refused clock, a wake from sleep. Evidence counts by this
//! order, never by a clock: "a collect that started after the deposit"
//! is a collect whose number is greater than the deposit's. Two events
//! never share a number, so an equal tick (a coarse clock, tokio's paused
//! clock in the tests) can't make one look like it came after the other.

use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(1);

/// The next number: greater than every number given before it.
pub fn next() -> u64 {
    NEXT.fetch_add(1, Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    #[test]
    fn numbers_only_grow() {
        let a = super::next();
        let b = super::next();
        assert!(b > a);
    }
}
