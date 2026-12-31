//! A bounded byte stream for one full TLS exchange. Only the packet loop
//! handles datagrams, after checking the peer, path and attempt signature.
//! Data frames carry [sequence, cumulative ACK, TLS bytes]. Sequence zero
//! is reserved for ACK-only frames. Neither counter can wrap in one exchange.
use crate::runtime::boot;
use anyhow::{ensure, Result};
use std::{
    collections::{BTreeMap, VecDeque},
    io::{self, Cursor, Read, Write},
    sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender},
    time::Duration,
};

const MAX_BYTES: usize = 32 * 1024;
const MAX_FRAMES: u8 = 96;
const PAYLOAD: usize = 998;
const WINDOW: u8 = 6;
const RETRY: Duration = Duration::from_millis(120);
const MAX_ATTEMPTS: u8 = 16;

pub(super) fn pair(deadline: Duration, payload: usize) -> (Pipe, Stream) {
    // Each channel can hold its entire lifetime budget. Neither the packet
    // loop nor the TLS writer ever needs to block for buffer space.
    let (tx, outgoing) = sync_channel(usize::from(MAX_FRAMES));
    let (incoming, rx) = sync_channel(usize::from(MAX_FRAMES));
    (
        Pipe {
            deadline,
            rx,
            payload: payload.min(PAYLOAD),
            tx,
            pending: Cursor::new(Vec::new()),
            written: 0,
            frames: 0,
        },
        Stream {
            deadline,
            incoming,
            outgoing,
            sent: 0,
            flight: VecDeque::new(),
            received: 0,
            bytes: 0,
            reordered: BTreeMap::new(),
            ack_due: false,
        },
    )
}

pub(super) struct Pipe {
    deadline: Duration,
    rx: Receiver<Vec<u8>>,
    tx: SyncSender<Vec<u8>>,
    pending: Cursor<Vec<u8>>,
    payload: usize,
    written: usize,
    frames: usize,
}

impl Pipe {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_sub(boot())
            .filter(|t| !t.is_zero())
            .ok_or(io::ErrorKind::TimedOut.into())
    }
}

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let remaining = self.remaining()?;
            if self.pending.position() < self.pending.get_ref().len() as u64 {
                return self.pending.read(buf);
            }
            // Recheck the boot clock after suspend, even if recv_timeout's
            // internal clock did not advance during sleep.
            match self
                .rx
                .recv_timeout(remaining.min(Duration::from_millis(100)))
            {
                Ok(bytes) => self.pending = Cursor::new(bytes),
                Err(RecvTimeoutError::Disconnected) => return Err(io::ErrorKind::BrokenPipe.into()),
                Err(RecvTimeoutError::Timeout) => continue,
            }
        }
    }
}

impl Write for Pipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.remaining()?;
        let count = data.len().div_ceil(self.payload);
        if data.len() > MAX_BYTES - self.written || count > usize::from(MAX_FRAMES) - self.frames {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS stream limit",
            ));
        }
        for chunk in data.chunks(self.payload) {
            self.tx
                .try_send(chunk.to_vec())
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        self.written += data.len();
        self.frames += count;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.remaining().map(|_| ())
    }
}

struct Segment {
    seq: u8,
    bytes: Vec<u8>,
    retry: Duration,
    attempts: u8,
}

pub(super) struct Stream {
    deadline: Duration,
    incoming: SyncSender<Vec<u8>>,
    outgoing: Receiver<Vec<u8>>,
    sent: u8,
    flight: VecDeque<Segment>,
    received: u8,
    bytes: usize,
    reordered: BTreeMap<u8, Vec<u8>>,
    ack_due: bool,
}

impl Stream {
    pub(super) fn poll(&mut self, now: Duration) -> Result<Option<Vec<u8>>> {
        ensure!(now < self.deadline, "TLS stream expired");
        let mut due = self.flight.iter().position(|s| s.retry <= now);
        if due.is_none() && self.flight.len() < usize::from(WINDOW) {
            // try_recv drains queued TLS output even when the worker has
            // already finished and dropped its Pipe.
            if let Ok(bytes) = self.outgoing.try_recv() {
                self.sent += 1;
                due = Some(self.flight.len());
                self.flight.push_back(Segment {
                    seq: self.sent,
                    bytes,
                    retry: now,
                    attempts: 0,
                });
            }
        }
        if let Some(index) = due {
            let s = &mut self.flight[index];
            ensure!(s.attempts < MAX_ATTEMPTS, "TLS segment retry limit");
            s.retry = now.saturating_add(RETRY);
            s.attempts += 1;
            self.ack_due = false;
            return Ok(Some([&[s.seq, self.received][..], &s.bytes].concat()));
        }
        if std::mem::take(&mut self.ack_due) {
            return Ok(Some(vec![0, self.received]));
        }
        Ok(None)
    }

    pub(super) fn receive(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(boot() < self.deadline, "TLS stream expired");
        let &[seq, ack, ref body @ ..] = bytes else {
            anyhow::bail!("short TLS segment");
        };
        ensure!(ack <= self.sent, "invalid TLS acknowledgement");
        if seq == 0 {
            ensure!(body.is_empty() && ack > 0, "invalid TLS ACK frame");
        } else {
            ensure!(
                seq <= MAX_FRAMES
                    && seq <= self.received + WINDOW
                    && (1..=PAYLOAD).contains(&body.len()),
                "invalid TLS segment"
            );
            if seq > self.received {
                if let Some(old) = self.reordered.get(&seq) {
                    ensure!(old == body, "inconsistent TLS retransmission");
                } else {
                    ensure!(body.len() <= MAX_BYTES - self.bytes, "TLS stream limit");
                    self.bytes += body.len();
                    self.reordered.insert(seq, body.to_vec());
                }
                while let Some(data) = self.reordered.remove(&(self.received + 1)) {
                    self.incoming
                        .try_send(data)
                        .map_err(|_| anyhow::anyhow!("TLS reader stopped"))?;
                    self.received += 1;
                }
            }
            // A lost ACK causes a retransmitted data frame. Repeat the
            // cumulative ACK without delivering any byte twice.
            self.ack_due = self.received > 0;
        }
        while self.flight.front().is_some_and(|s| s.seq <= ack) {
            self.flight.pop_front();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn future() -> Duration {
        boot() + Duration::from_secs(30)
    }

    #[test]
    fn segments_fit_the_signed_low_mtu() {
        let (mut writer, mut stream) = pair(future(), 529);
        writer.write_all(&[42; 530]).unwrap();
        assert_eq!(stream.poll(boot()).unwrap().unwrap().len(), 531);
        assert_eq!(stream.poll(boot()).unwrap().unwrap().len(), 3);
    }

    #[test]
    fn fragmented_flight_recovers_loss_and_reordering_after_writer_finishes() -> Result<()> {
        let (mut writer, mut a) = pair(future(), PAYLOAD);
        let (mut reader, mut b) = pair(future(), PAYLOAD);
        let data: Vec<u8> = (0..MAX_BYTES).map(|i| i as u8).collect();
        writer.write_all(&data)?;
        drop(writer);

        let t = boot();
        let mut first = Vec::new();
        for _ in 0..WINDOW {
            let frame = a.poll(t)?.unwrap();
            assert_eq!(frame.len(), 1000);
            first.push(frame);
        }
        assert!(a.poll(t)?.is_none());
        for frame in first.iter().skip(1).rev() {
            b.receive(frame)?;
            b.receive(frame)?;
        }
        assert!(b.poll(t)?.is_none());
        assert!(reader.rx.try_recv().is_err());
        let t = t + RETRY;
        let resent = a.poll(t)?.unwrap();
        assert_eq!(resent, first[0]);
        b.receive(&resent)?;
        let ack = b.poll(t)?.unwrap();
        assert_eq!(ack, [0, WINDOW]);
        a.receive(&ack)?;
        a.receive(&ack)?;
        assert!(b.poll(t)?.is_none());

        while let Some(frame) = a.poll(t)? {
            b.receive(&frame)?;
            a.receive(&b.poll(t)?.unwrap())?;
        }
        assert!(a.flight.is_empty());
        assert_eq!(b.bytes, MAX_BYTES);
        let mut received = vec![0; MAX_BYTES];
        for buf in received.chunks_mut(73) {
            reader.read_exact(buf)?;
        }
        assert_eq!(received, data);
        assert!(reader.rx.try_recv().is_err());
        Ok(())
    }

    #[test]
    fn repeated_final_ack_is_safe_and_ack_frames_do_not_loop() -> Result<()> {
        let (mut writer, mut a) = pair(future(), PAYLOAD);
        let (mut reader, mut b) = pair(future(), PAYLOAD);
        let t = boot();
        writer.write_all(b"client final")?;
        drop(writer);
        let data = a.poll(t)?.unwrap();
        b.receive(&data)?;
        let mut out = [0; 12];
        reader.read_exact(&mut out)?;
        assert_eq!(&out, b"client final");
        drop(reader);
        let lost = b.poll(t)?.unwrap();
        assert!(a.poll(t)?.is_none());
        b.receive(&a.poll(t + RETRY)?.unwrap())?;
        let repeated = b.poll(t + RETRY)?.unwrap();
        assert_eq!(repeated, lost);
        a.receive(&repeated)?;
        assert!(a.poll(t + RETRY * 2)?.is_none());
        assert!(b.poll(t + RETRY * 2)?.is_none());
        Ok(())
    }

    #[test]
    fn simultaneous_streams_piggyback_progress() -> Result<()> {
        let (mut x, mut a) = pair(future(), PAYLOAD);
        let (mut y, mut b) = pair(future(), PAYLOAD);
        let t = boot();
        x.write_all(b"x")?;
        b.receive(&a.poll(t)?.unwrap())?;
        y.write_all(b"y")?;
        let frame = b.poll(t)?.unwrap();
        assert_eq!(frame, [1, 1, b'y']);
        a.receive(&frame)?;
        assert!(a.flight.is_empty());
        b.receive(&a.poll(t)?.unwrap())?;
        assert!(b.flight.is_empty());
        let mut buf = [0; 1];
        x.read_exact(&mut buf)?;
        assert_eq!(buf, [b'y']);
        y.read_exact(&mut buf)?;
        assert_eq!(buf, [b'x']);
        Ok(())
    }

    #[test]
    fn invalid_frames_and_over_budget_data_cannot_enter_the_pipe() -> Result<()> {
        let (mut pipe, mut stream) = pair(future(), PAYLOAD);
        for invalid in [
            &[][..],
            &[1],
            &[1, 0],
            &[0, 0],
            &[0, 0, 1],
            &[1, 1, 1],
            &[WINDOW + 1, 0, 1],
            &[1, 0, 1].repeat(334),
        ] {
            assert!(stream.receive(invalid).is_err());
        }
        stream.receive(&[2, 0, 2])?;
        assert!(stream.receive(&[2, 0, 3]).is_err());
        assert!(pipe.rx.try_recv().is_err());
        assert!(pipe.write_all(&vec![0; MAX_BYTES + 1]).is_err());
        assert!(stream.poll(boot())?.is_none());
        for _ in 0..MAX_FRAMES {
            pipe.write_all(&[1])?;
        }
        assert!(pipe.write_all(&[1]).is_err());

        let (_reader, mut r) = pair(future(), PAYLOAD);
        let mut frame = [0; PAYLOAD + 2];
        for seq in 1..=MAX_BYTES / PAYLOAD {
            frame[0] = seq as u8;
            r.receive(&frame)?;
        }
        frame[0] += 1;
        assert!(r.receive(&frame).is_err());
        assert!(r.bytes <= MAX_BYTES);
        Ok(())
    }

    #[test]
    fn cancellation_deadline_and_retransmission_bounds() -> Result<()> {
        let (mut pipe, mut stream) = pair(Duration::ZERO, PAYLOAD);
        assert_eq!(
            pipe.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            pipe.write(&[1]).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(stream.poll(boot()).is_err());
        assert!(stream.receive(&[1, 0, 1]).is_err());
        let (mut pipe, mut stream) = pair(future(), PAYLOAD);
        pipe.write_all(&[1])?;
        let mut t = boot();
        for _ in 0..MAX_ATTEMPTS {
            assert!(stream.poll(t)?.is_some());
            assert!(stream.poll(t)?.is_none());
            t += RETRY;
        }
        assert!(stream.poll(t).is_err());
        drop(stream);
        assert_eq!(
            pipe.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            pipe.write(&[1]).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        Ok(())
    }
}
