//! Opt-in end-to-end relay measurements. The directory sees only the usual
//! FORWARD and DELIVERY envelopes. It cannot authenticate the inner exchange.
use super::{
    random, valid, Addr, Frame, Id, Limit, Peer, Secret, Session, Traffic, ENVELOPE, FORWARD,
    PROBE_INTERVAL, ZERO,
};
use std::{net::UdpSocket, time::Duration};

const VIA_PROBE: u8 = 14;
const VIA_ECHO: u8 = 15;

// These limits survive rekeying, loss of registration and address changes.
#[derive(Default)]
pub(super) struct Budget {
    next: Duration,
    echo: Limit,
}

// This sequence space lasts exactly as long as the pair's TLS exporter.
// In particular a new relay ticket session cannot reopen the replay window.
pub(super) struct Channel {
    key: Secret,
    sequence: Session,
    pending: Option<(Id, Duration)>,
}

impl Channel {
    pub(super) fn new(key: Secret) -> Self {
        Self {
            key,
            sequence: Session::new(ZERO, Duration::ZERO),
            pending: None,
        }
    }
}

// Always send to the signed relay through a live registration. Never use
// the normal data-path selector, a directory candidate or a supplied address.
pub(super) struct ViaRelay<'a> {
    pub socket: &'a UdpSocket,
    pub server: Addr,
    pub ticket: &'a Secret,
    pub session: &'a mut Session,
    pub local: Id,
    pub now: Duration,
}

impl ViaRelay<'_> {
    fn send(&mut self, frame: Frame<'_>, key: &Secret, traffic: &mut Traffic) -> bool {
        let mut bytes = [0; ENVELOPE as usize];
        let Ok(body) = frame.encode(&mut bytes, key) else {
            return false;
        };
        self.session
            .frame(FORWARD, self.local, frame.dst, body)
            .transmit(self.socket, self.server, self.ticket, traffic)
    }
}

impl Peer {
    pub(super) fn cancel_measurement(&mut self) {
        let pending = self
            .route
            .as_mut()
            .and_then(|r| r.measurement.as_mut())
            .and_then(|c| c.pending.take());
        self.stats.relay_probes.reset(pending.is_some());
        if let Some(channel) = self.route.as_mut().and_then(|r| r.discovery.as_mut()) {
            channel.reset_relay();
        }
        if let Some(channel) = self.route.as_mut().and_then(|r| r.fec.as_mut()) {
            channel.invalidate(super::Mode::Relay);
        }
        if let Some(state) = self.route.as_mut().and_then(|r| r.adaptive.as_mut()) {
            *state = Default::default();
        }
    }

    pub(super) fn measure(&mut self, target: Id, mut via: ViaRelay<'_>) {
        let Some(channel) = self.route.as_mut().and_then(|r| r.measurement.as_mut()) else {
            return;
        };
        if via.now < self.measure_budget.next {
            return;
        }
        if let Some((_, sent)) = channel.pending.take() {
            self.stats.relay_probes.timeout(sent);
        }
        self.measure_budget.next = via.now.saturating_add(PROBE_INTERVAL);
        // A diagnostic failure must not interrupt ordinary forwarding.
        let Ok(nonce) = random() else { return };
        let mut request = channel.sequence.frame(VIA_PROBE, via.local, target, &[]);
        request.nonce = nonce;
        if via.send(request, &channel.key, &mut self.stats.relay_probe_control) {
            channel.pending = Some((nonce, via.now));
            self.stats.relay_probes.sent();
        }
    }

    // Called only after checking the outer ticket, relay address, session,
    // sequence, peer identity and key lifetime. Never emit a tunnel packet.
    pub(super) fn receive_measurement(&mut self, outer: &Frame<'_>, mut via: ViaRelay<'_>) {
        let Some(channel) = self.route.as_mut().and_then(|r| r.measurement.as_mut()) else {
            return;
        };
        let Some(frame) = Frame::parse(outer.body) else {
            return;
        };
        if !frame.body.is_empty()
            || frame.src != outer.src
            || frame.dst != via.local
            || frame.nonce == ZERO
            || !valid(outer.body, &channel.key)
        {
            return;
        }
        match frame.kind {
            VIA_PROBE
                if channel.sequence.rx.accept(frame.seq)
                    && self.measure_budget.echo.allows(via.now, 1) =>
            {
                let mut reply = channel.sequence.frame(VIA_ECHO, via.local, frame.src, &[]);
                reply.nonce = frame.nonce;
                via.send(reply, &channel.key, &mut self.stats.relay_probe_control);
            }
            VIA_ECHO => {
                let Some((nonce, sent)) = channel.pending else {
                    return;
                };
                if frame.nonce == nonce
                    && via.now < self.measure_budget.next
                    && channel.sequence.rx.accept(frame.seq)
                {
                    channel.pending = None;
                    self.stats.relay_probes.reply(sent, via.now);
                }
            }
            _ => {}
        }
    }
}
