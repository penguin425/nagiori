//! One direction of one MSP1 path. Only an authenticated size acknowledgement
//! establishes a lower bound. Timeouts narrow the current search, never prove
//! a physical link MTU. The caller owns nonce matching, pacing and deadlines.
use super::ENVELOPE;
use nagiori_packet::mtu;
use std::time::Duration;

const GRID: u16 = 16; // WireGuard padding alignment
const ATTEMPTS: u8 = 3;
const REFRESH: Duration = Duration::from_secs(4);
const RETRY_CAP: Duration = Duration::from_secs(12);
const FRESH: Duration = Duration::from_secs(24);

fn base() -> u16 {
    mtu::required_outer(576, ENVELOPE) as u16
}

#[derive(Clone, Debug)]
pub(super) struct Search {
    cap: u16,
    lower: Option<u16>,
    // First excluded grid point for this search only.
    upper: Option<u16>,
    expires: Duration,
    next: u16,
    due: Duration,
    misses: u8,
    retry_cap: Option<Duration>,
}

impl Search {
    pub(super) fn new(inner_mtu: u16) -> Self {
        // The signed MSP1 profile validates the inner MTU before installation.
        debug_assert!((576..=1280).contains(&inner_mtu));
        Self::initial(mtu::required_outer(inner_mtu, ENVELOPE) as u16)
    }

    fn initial(cap: u16) -> Self {
        Self {
            cap,
            lower: None,
            upper: None,
            expires: Duration::MAX,
            next: base(),
            due: Duration::ZERO,
            misses: 0,
            retry_cap: None,
        }
    }

    pub(super) fn reset(&mut self) {
        *self = Self::initial(self.cap);
    }

    pub(super) fn revalidate(&mut self, now: Duration) {
        // A path switch can expedite an ordinary refresh, but cannot
        // bypass the caller's pacing or the backoff for an unusable base.
        if self.confirmed(now).is_some() {
            self.due = self.due.min(now);
        }
    }

    pub(super) fn target(&self, now: Duration) -> Option<u16> {
        if now >= self.expires {
            return Some(base());
        }
        (now >= self.due).then_some(self.next)
    }

    pub(super) fn confirmed(&self, now: Duration) -> Option<u16> {
        self.lower.filter(|_| now < self.expires)
    }

    pub(super) fn limited(&self, now: Duration) -> bool {
        self.upper.is_some() && self.confirmed(now).is_some()
    }

    pub(super) fn state(&self, now: Duration) -> &'static str {
        match self.confirmed(now) {
            None if now < self.expires && self.misses == ATTEMPTS => "unavailable",
            None => "base",
            Some(low) if low == self.cap => "confirmed",
            Some(low) if self.upper == Some(low + GRID) => "limited",
            Some(_) => "search",
        }
    }

    fn expected(&mut self, outer: u16, now: Duration) -> bool {
        if now >= self.expires {
            self.reset();
        }
        self.target(now) == Some(outer)
    }

    pub(super) fn success(&mut self, outer: u16, now: Duration) {
        if !self.expected(outer, now) {
            return;
        }
        self.lower = Some(outer);
        self.expires = now.saturating_add(FRESH);
        if outer == self.cap {
            self.upper = None;
            self.retry_cap = None;
        }
        self.advance(now);
    }

    pub(super) fn timeout(&mut self, outer: u16, now: Duration) {
        if self.expected(outer, now) {
            self.misses = (self.misses + 1).min(ATTEMPTS);
            if self.misses == ATTEMPTS {
                self.reject(outer, now);
            }
        }
    }

    pub(super) fn too_large(&mut self, outer: u16, now: Duration) {
        if self.expected(outer, now) {
            self.reject(outer, now);
        }
    }

    fn reject(&mut self, outer: u16, now: Duration) {
        if outer == base() {
            // No working size. Back off and restart from the minimum.
            self.reset();
            self.misses = ATTEMPTS;
            self.due = now.saturating_add(REFRESH);
            return;
        }
        if self.lower == Some(outer) {
            // The last known working size is no longer usable. Require
            // new evidence at the base before reporting any smaller size.
            self.lower = None;
        }
        self.upper = Some(outer);
        self.retry_cap = None;
        self.advance(now);
    }

    fn advance(&mut self, now: Duration) {
        self.misses = 0;
        self.due = now;
        let Some(low) = self.lower else {
            self.next = base();
            return;
        };
        self.next = self.cap;
        if low == self.cap {
            self.due = now.saturating_add(REFRESH);
            return;
        }
        let Some(high) = self.upper else {
            return;
        };
        let steps = (high - low) / GRID;
        if steps > 1 {
            // A failed size costs three attempts, a success only one. Split
            // near the lower third to bound the most expensive search.
            self.next = low + GRID * ((steps + 1) / 3);
            return;
        }

        // Continue checking the floor. Retrying the cap periodically also
        // reopens the interval for partial improvements below that cap.
        let retry = *self.retry_cap.get_or_insert(now.saturating_add(RETRY_CAP));
        self.due = now.saturating_add(REFRESH).min(retry);
        if self.due < retry {
            self.next = low;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Duration as D;

    // Simulate a paced sender over a link that silently drops oversized
    // probes. Timeouts resolve one second after send, before the next slot.
    fn settle(s: &mut Search, start: D, budget: u16, expected: u16) -> D {
        let state = if expected == s.cap {
            "confirmed"
        } else {
            "limited"
        };
        for slot in 0..25 {
            let now = start + D::from_secs(slot);
            if s.confirmed(now) == Some(expected) && s.state(now) == state {
                return now;
            }
            if let Some(size) = s.target(now) {
                assert!((729..=s.cap).contains(&size));
                assert_eq!((size - 729) % 16, 0);
                if size <= budget {
                    s.success(size, now + D::from_millis(1));
                } else {
                    s.timeout(size, now + D::from_secs(1));
                }
            }
        }
        panic!("search did not settle for {budget}: {s:?}");
    }

    #[test]
    fn converges_after_a_silent_drop_and_recovers_on_every_grid_point() {
        for floor in (729..1433).step_by(16) {
            let mut s = Search::new(1280);
            let full = settle(&mut s, D::ZERO, 1500, 1433);
            assert!(!s.limited(full));
            let limited = settle(&mut s, full, floor + 15, floor);
            assert!(s.limited(limited));
            let restored = settle(&mut s, limited, 1500, 1433);
            assert!(!s.limited(restored));
            assert!(restored - limited <= D::from_secs(15));
        }
    }

    #[test]
    fn reopens_below_the_cap_and_handles_unaligned_signed_mtu() {
        let mut s = Search::new(1231);
        assert_eq!(s.cap, 1385);
        let small = settle(&mut s, D::ZERO, 1100, 1097);
        // The first cap retry can occur twelve seconds after convergence.
        let mut now = small;
        while s.target(now) != Some(s.cap) {
            if let Some(size) = s.target(now) {
                s.success(size, now);
            }
            now += D::from_secs(1);
            assert!(now - small <= D::from_secs(14));
        }
        let larger = settle(&mut s, now, 1300, 1289);
        assert_eq!(mtu::max_inner(1289, ENVELOPE, 1231), Some(1136));
        let full = settle(&mut s, larger, 1400, 1385);
        assert_eq!(mtu::max_inner(1385, ENVELOPE, 1231), Some(1231));
        assert!(!s.limited(full));
    }

    #[test]
    fn switching_expedites_refresh_without_resetting_search_or_backoff() {
        let mut s = Search::new(1280);
        let now = settle(&mut s, D::ZERO, 1400, 1385);
        assert!(s.target(now).is_none());
        s.revalidate(now);
        assert_eq!(s.target(now), Some(1385));
        assert_eq!(s.confirmed(now), Some(1385));
        for i in 1..=3 {
            let t = now + D::from_secs(i);
            s.revalidate(t);
            s.timeout(1385, t);
        }
        let t = now + D::from_secs(3);
        assert_eq!(s.target(t), Some(729));
        assert_eq!(s.confirmed(t), None);
        s.success(729, t);
        assert!(s.limited(t));
        let lower = settle(&mut s, t, 1232, 1225);
        assert!(s.limited(lower));
        s.reset();
        s.too_large(729, lower);
        s.revalidate(lower);
        assert_eq!(s.target(lower), None);
    }

    #[test]
    fn individual_losses_do_not_lower_a_confirmed_size() {
        let mut s = Search::new(1280);
        s.success(729, D::ZERO);
        s.success(1433, D::from_secs(1));
        assert_eq!(s.target(D::from_secs(4)), None);
        for second in [6, 7] {
            let t = D::from_secs(second);
            s.timeout(1433, t);
            assert_eq!(s.confirmed(t), Some(1433));
            assert!(!s.limited(t));
        }
        s.success(1433, D::from_secs(8));
        s.timeout(1433, D::from_secs(13));
        assert_eq!(s.confirmed(D::from_secs(13)), Some(1433));
        s.too_large(1433, D::from_secs(14));
        assert_eq!(s.confirmed(D::from_secs(14)), None);
        assert!(!s.limited(D::from_secs(14)));
        assert_eq!(s.target(D::from_secs(14)), Some(729));
        s.success(729, D::from_secs(15));
        assert!(s.limited(D::from_secs(15)));
    }

    #[test]
    fn no_confirmation_from_missing_base_wrong_size_or_expired_history() {
        let mut s = Search::new(1280);
        s.success(1433, D::ZERO);
        assert_eq!(s.state(D::ZERO), "base");
        for i in 1..=3 {
            s.timeout(729, D::from_secs(i));
        }
        assert_eq!(s.state(D::from_secs(4)), "unavailable");
        assert_eq!(s.confirmed(D::from_secs(4)), None);
        assert_eq!(s.target(D::from_secs(6)), None);
        let start = D::from_secs(7);
        s.success(729, start);
        assert_eq!(s.state(start), "search");
        s.success(1433, start + FRESH);
        assert_eq!(s.confirmed(start + FRESH), None);
        assert_eq!(s.target(start + FRESH), Some(729));
        s.success(729, start + FRESH);
        s.reset();
        assert_eq!(s.confirmed(start + FRESH), None);
        assert_eq!(s.target(start + FRESH), Some(729));
    }

    #[test]
    fn minimum_profile_never_sends_a_larger_probe() {
        let mut s = Search::new(576);
        s.too_large(729, D::ZERO);
        assert_eq!(s.state(D::ZERO), "unavailable");
        assert_eq!(s.target(REFRESH), Some(729));
        s.success(729, REFRESH);
        assert_eq!(s.state(REFRESH), "confirmed");
        assert_eq!(s.target(REFRESH * 2), Some(729));
    }
}
