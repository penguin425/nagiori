//! Conservative IPv4 preflight budget for one WireGuard data packet.
//! These calculations require a caller-supplied limit. They never send
//! probes or change the signed inner MTU.

const ALIGNMENT: u32 = 16;
const MIN_INNER: u16 = 576;

/// IPv4 without options, UDP, WireGuard data overhead and an optional envelope.
pub fn overhead_bytes(envelope: u16) -> u32 {
    20 + 8 + 32 + u32::from(envelope)
}

/// Allow for WireGuard padding, even when the sender uses less.
pub fn required_outer(inner_mtu: u16, envelope: u16) -> u32 {
    u32::from(inner_mtu).next_multiple_of(ALIGNMENT) + overhead_bytes(envelope)
}

/// Largest supported inner MTU that fits, subject to the caller's profile cap.
pub fn max_inner(outer_mtu: u32, envelope: u16, cap: u16) -> Option<u16> {
    let available = outer_mtu.checked_sub(overhead_bytes(envelope))?;
    let aligned = available / ALIGNMENT * ALIGNMENT;
    let limit = aligned.min(u32::from(cap)) as u16;
    (limit >= MIN_INNER).then_some(limit)
}

/// Called only when a validated configuration exceeds the egress budget.
pub fn preflight_hint(outer_mtu: u32, envelope: u16, cap: u16) -> String {
    match max_inner(outer_mtu, envelope, cap) {
        Some(limit) => format!("maximum inner MTU for this link is {limit} bytes"),
        None => format!("even the minimum inner MTU of {MIN_INNER} bytes exceeds this budget"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supports_only_budgets_that_fit_a_padded_packet() {
        for (envelope, cap) in [(0, 9000), (93, 1280)] {
            for outer in 0..=required_outer(cap, envelope) + 16 {
                match max_inner(outer, envelope, cap) {
                    None => assert!(outer < required_outer(MIN_INNER, envelope)),
                    Some(inner) => {
                        assert!((MIN_INNER..=cap).contains(&inner));
                        assert!(required_outer(inner, envelope) <= outer);
                        assert!(inner == cap || required_outer(inner + 1, envelope) > outer);
                    }
                }
            }
        }
    }

    #[test]
    fn large_values_and_unaligned_caps() {
        assert_eq!(max_inner(u32::MAX, 93, 1231), Some(1231));
        assert_eq!(max_inner(u32::MAX, 0, 575), None);
        assert_eq!(required_outer(u16::MAX, 0), 65536 + 60);
    }
}
