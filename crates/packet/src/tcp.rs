//! TCP connection admission. Linux enforces receive windows and sequence
//! checks for established application data.
use std::time::Duration;

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

#[derive(Clone, Copy)]
pub(super) struct Segment {
    seq: u32,
    ack: u32,
    flags: u8,
    payload: u32,
}

impl Segment {
    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        let header = bytes.get(..20)?;
        let offset = usize::from(header[12] >> 4) * 4;
        let mut options = bytes.get(20..offset)?;
        while let Some(&kind) = options.first() {
            let len = match kind {
                0 => break,
                1 => 1,
                _ => {
                    let len = *options.get(1)?;
                    if len < 2 {
                        return None;
                    }
                    usize::from(len)
                }
            };
            options = options.get(len..)?;
        }
        let flags = header[13] & (FIN | SYN | RST | ACK);
        let payload = (bytes.len() - offset) as u32;
        // No TCP Fast Open, reserved bits, or conflicting control flags.
        if header[12] & 0x0e != 0
            || (flags & (FIN | SYN | RST)).count_ones() > 1
            || (flags & (SYN | RST) != 0 && payload != 0)
            || flags & (SYN | RST | ACK) == 0
        {
            return None;
        }
        Some(Self {
            seq: u32::from_be_bytes(header[4..8].try_into().ok()?),
            ack: u32::from_be_bytes(header[8..12].try_into().ok()?),
            flags,
            payload,
        })
    }

    pub(super) fn is_initial(self) -> bool {
        self.flags == SYN
    }
}

#[derive(Clone, Copy)]
pub(super) struct State {
    client_next: u32,
    server_next: Option<u32>,
    established: bool,
    fin_end: [Option<u32>; 2],
    fin_acked: [bool; 2],
}

pub(super) enum Step {
    Reject,
    Keep(State),
    Close,
}

impl State {
    pub(super) fn new(syn: Segment) -> Self {
        Self {
            client_next: syn.seq.wrapping_add(1),
            server_next: None,
            established: false,
            fin_end: [None; 2],
            fin_acked: [false; 2],
        }
    }

    pub(super) fn timeout(self) -> Duration {
        Duration::from_secs(if !self.established {
            30
        } else if self.fin_end != [None, None] {
            120
        } else {
            2 * 3600 + 240
        })
    }

    pub(super) fn advance(mut self, seg: Segment, reply: bool) -> Step {
        if seg.is_initial() {
            return if !reply && !self.established && seg.seq.wrapping_add(1) == self.client_next {
                Step::Keep(self)
            } else {
                Step::Reject
            };
        }
        if seg.flags == (SYN | ACK) {
            let next = seg.seq.wrapping_add(1);
            if !reply
                || seg.ack != self.client_next
                || self.server_next.is_some_and(|old| old != next)
                || self.fin_end != [None, None]
            {
                return Step::Reject;
            }
            self.server_next = Some(next);
            return Step::Keep(self);
        }
        if seg.flags & RST != 0 {
            return if self.established
                || (reply && seg.flags & ACK != 0 && seg.ack == self.client_next)
                || (!reply && self.server_next.is_some() && seg.seq == self.client_next)
            {
                Step::Close
            } else {
                Step::Reject
            };
        }

        // Every remaining segment has ACK set. The initiator must complete
        // the handshake before we accept data from the responder.
        if !self.established {
            if reply || seg.seq != self.client_next || Some(seg.ack) != self.server_next {
                return Step::Reject;
            }
            self.established = true;
        }
        let side = usize::from(reply);
        if self.fin_end[1 - side] == Some(seg.ack) {
            self.fin_acked[1 - side] = true;
        }
        if seg.flags & FIN != 0 {
            let end = seg.seq.wrapping_add(seg.payload).wrapping_add(1);
            if self.fin_end[side].is_some_and(|old| old != end) {
                return Step::Reject;
            }
            self.fin_end[side] = Some(end);
        }
        if self.fin_acked == [true, true] {
            Step::Close
        } else {
            Step::Keep(self)
        }
    }
}
