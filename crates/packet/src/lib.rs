//! Stateful IPv4 filter for one authenticated WireGuard peer.
//!
//! Use a single table for both directions. The caller binds addresses to peer
//! keys, checks policy validity on every packet, and clears the table before
//! changing policy generation. The filter expects no TUN offloads or WireGuard
//! padding. The separate MTU planner budgets for padding on the outer path.
#![forbid(unsafe_code)]

mod ipv4;
pub mod mtu;
mod tcp;

use std::collections::{BTreeSet, HashMap};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct Tuple {
    src: SocketAddrV4,
    dst: SocketAddrV4,
    proto: Protocol,
}

impl Tuple {
    fn reverse(self) -> Self {
        Self {
            src: self.dst,
            dst: self.src,
            proto: self.proto,
        }
    }
}

#[derive(Clone, Copy)]
enum State {
    Udp,
    Tcp(tcp::State),
}

impl State {
    fn timeout(self) -> Duration {
        match self {
            Self::Udp => Duration::from_secs(30),
            Self::Tcp(state) => state.timeout(),
        }
    }
}

/// Both indexes store at most one entry per flow, including under heavy traffic.
pub struct Flows {
    max: usize,
    active: HashMap<Tuple, (State, Duration)>,
    expiry: BTreeSet<(Duration, Tuple)>,
    clock: Duration,
}

impl Flows {
    pub fn new(max: usize) -> Self {
        Self {
            max,
            active: HashMap::new(),
            expiry: BTreeSet::new(),
            clock: Duration::ZERO,
        }
    }

    /// Discard all grants, including established TCP and pending handshakes.
    pub fn clear(&mut self) {
        self.active.clear();
        self.expiry.clear();
    }

    /// Supply a monotonic time including suspend, and expected IPs for this
    /// direction. Only a valid first datagram or initial SYN invokes the ACL.
    pub fn permit(
        &mut self,
        packet: &[u8],
        expected_src: Ipv4Addr,
        expected_dst: Ipv4Addr,
        now: Duration,
        allow_new: impl FnOnce(Protocol, u16) -> bool,
    ) -> bool {
        if now < self.clock {
            self.clear();
            return false;
        }
        self.clock = now;
        let Some((tuple, segment)) = ipv4::parse(packet, expected_src, expected_dst) else {
            return false;
        };
        while let Some(&(deadline, key)) = self.expiry.first() {
            if deadline > now {
                break;
            }
            self.expiry.pop_first();
            self.active.remove(&key);
        }

        let (key, state) = if let Some((&key, &(state, old))) = self
            .active
            .get_key_value(&tuple)
            .or_else(|| self.active.get_key_value(&tuple.reverse()))
        {
            // Invalid packets must never refresh or evict an existing grant.
            let reply = key != tuple;
            let next = match (state, segment) {
                (State::Udp, None) => Some(State::Udp),
                (State::Tcp(tcp), Some(seg)) => match tcp.advance(seg, reply) {
                    tcp::Step::Reject => return false,
                    tcp::Step::Close => None,
                    tcp::Step::Keep(state) => Some(State::Tcp(state)),
                },
                _ => return false,
            };
            self.expiry.remove(&(old, key));
            let Some(next) = next else {
                self.active.remove(&key);
                return true;
            };
            (key, next)
        } else {
            let state = match segment {
                Some(seg) if seg.is_initial() => State::Tcp(tcp::State::new(seg)),
                Some(_) => return false,
                None => State::Udp,
            };
            if self.active.len() >= self.max || !allow_new(tuple.proto, tuple.dst.port()) {
                return false;
            }
            (tuple, state)
        };
        let deadline = now.saturating_add(state.timeout());
        self.active.insert(key, (state, deadline));
        self.expiry.insert((deadline, key));
        true
    }
}

#[cfg(test)]
mod tests;
