//! One short, opaque end-to-end TLS exchange over two outbound TCP streams.
//! The broker sees the two IDs and authenticates its local tickets. TLS must
//! independently verify the *requested* peer, on both sides of the rendezvous.
use anyhow::{ensure, Context, Result};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Write},
    net::{Shutdown, SocketAddrV4, TcpListener, TcpStream},
    sync::{mpsc, Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"MSHRV001";
const REQUEST: &[u8] = b"mesh-vpn/rendezvous/v1/request\0";
const READY: &[u8] = b"mesh-vpn/rendezvous/v1/paired\0";
const AUTH: Duration = Duration::from_millis(950);
const PAIR: Duration = Duration::from_millis(1750);
const CONNECT: Duration = Duration::from_millis(1950);
const LIFETIME: Duration = Duration::from_secs(4);
const STREAM_BYTES: u64 = 64 * 1024;
const MAX_AUTH: usize = 64;
const MAX_WORKERS: usize = 256;
const PER_NODE: usize = 16;
const PER_SECOND: usize = 512;

type Tag = [u8; 32];
type Pair = (String, String);
type Match = (Arc<TcpStream>, Instant);

fn valid_id(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn nonce() -> Result<Tag> {
    let mut bytes = [0; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| anyhow::anyhow!("rendezvous entropy unavailable"))?;
    Ok(bytes)
}

// Separate domains prevent a client proof from serving as the broker's ack.
// Both nonces are covered so a recorded broker challenge cannot replay an ack.
fn proof(
    ticket: &Tag,
    domain: &[u8],
    challenge: &Tag,
    client: &Tag,
    id: &str,
    peer: &str,
) -> Result<Hmac<Sha256>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(ticket)?;
    mac.update(domain);
    mac.update(MAGIC);
    mac.update(challenge);
    mac.update(client);
    mac.update(&[id.len() as u8, peer.len() as u8]);
    mac.update(id.as_bytes());
    mac.update(peer.as_bytes());
    Ok(mac)
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|t| !t.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

// Recompute the shared absolute deadline on every partial read and write.
struct Timed<'a>(&'a TcpStream, Instant);

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.set_read_timeout(Some(remaining(self.1)?))?;
        self.0.read(buf)
    }
}

impl Write for Timed<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.set_write_timeout(Some(remaining(self.1)?))?;
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Returns a blocking stream positioned exactly at the first byte of TLS.
/// The caller enforces its own end-to-end handshake deadline after handoff.
pub fn connect(server: SocketAddrV4, id: &str, peer: &str, ticket: &Tag) -> Result<TcpStream> {
    ensure!(
        valid_id(id) && valid_id(peer) && id != peer && *ticket != [0; 32],
        "invalid rendezvous credentials"
    );
    let deadline = Instant::now() + CONNECT;
    let socket = TcpStream::connect_timeout(&server.into(), AUTH)?;
    socket.set_nodelay(true)?;
    let mut io = Timed(&socket, deadline);
    let mut header = [0; 8];
    io.read_exact(&mut header)?;
    ensure!(&header == MAGIC, "unknown rendezvous version");
    let mut challenge = [0; 32];
    io.read_exact(&mut challenge)?;
    let client = nonce()?;
    let tag = proof(ticket, REQUEST, &challenge, &client, id, peer)?
        .finalize()
        .into_bytes();
    let request = [
        &[id.len() as u8, peer.len() as u8][..],
        id.as_bytes(),
        peer.as_bytes(),
        &client,
        &tag,
    ]
    .concat();
    io.write_all(&request)?;
    let mut reply = [0; 32];
    io.read_exact(&mut reply)?;
    proof(ticket, READY, &challenge, &client, id, peer)?.verify_slice(&reply)?;
    remaining(deadline)?;
    socket.set_read_timeout(None)?;
    socket.set_write_timeout(None)?;
    Ok(socket)
}

struct Waiting {
    socket: Arc<TcpStream>,
    ready: Tag,
    accepted: Instant,
    notify: mpsc::SyncSender<Match>,
}

struct State {
    authenticating: usize,
    // Includes waiting and paired sockets. Only one slot per ordered pair.
    active: BTreeSet<Pair>,
    waiting: BTreeMap<Pair, Waiting>,
    window: Instant,
    arrivals: usize,
}

struct Broker {
    tickets: BTreeMap<String, Zeroizing<Tag>>,
    state: Mutex<State>,
}

// One guard per worker, including the unauthenticated stage. All error paths,
// timeout, and a failed thread spawn return their slot here.
struct Worker {
    broker: Arc<Broker>,
    pair: Option<Pair>,
    accepted: Instant,
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let Ok(mut state) = self.broker.state.lock() {
            if let Some(key) = &self.pair {
                state.active.remove(key);
                state.waiting.remove(key);
            } else {
                state.authenticating -= 1;
            }
        }
    }
}

impl Broker {
    fn new(tickets: BTreeMap<String, Tag>) -> Result<Arc<Self>> {
        ensure!(
            (2..=16).contains(&tickets.len()),
            "expected 2..=16 relay tickets"
        );
        let mut seen = BTreeSet::new();
        for (id, ticket) in &tickets {
            ensure!(
                valid_id(id) && *ticket != [0; 32] && seen.insert(ticket),
                "expected a distinct nonzero relay ticket for every valid ID"
            );
        }
        Ok(Arc::new(Self {
            tickets: tickets
                .into_iter()
                .map(|(id, key)| (id, Zeroizing::new(key)))
                .collect(),
            state: Mutex::new(State {
                authenticating: 0,
                active: BTreeSet::new(),
                waiting: BTreeMap::new(),
                window: Instant::now(),
                arrivals: 0,
            }),
        }))
    }

    fn admit(self: &Arc<Self>) -> Option<Worker> {
        let accepted = Instant::now();
        let mut state = self.state.lock().ok()?;
        if accepted.duration_since(state.window) >= Duration::from_secs(1) {
            state.window = accepted;
            state.arrivals = 0;
        }
        if state.arrivals >= PER_SECOND
            || state.authenticating >= MAX_AUTH
            || state.active.len() + state.authenticating >= MAX_WORKERS
        {
            return None;
        }
        state.arrivals += 1;
        state.authenticating += 1;
        Some(Worker {
            broker: self.clone(),
            pair: None,
            accepted,
        })
    }

    fn authenticate(&self, mut io: Timed<'_>) -> Result<(Pair, Tag)> {
        let challenge = nonce()?;
        io.write_all(&[MAGIC.as_slice(), &challenge].concat())?;
        let mut lengths = [0; 2];
        io.read_exact(&mut lengths)?;
        let id = |len: u8, io: &mut Timed<'_>| -> Result<String> {
            ensure!((1..=63).contains(&len), "invalid rendezvous ID length");
            let mut buf = vec![0; usize::from(len)];
            io.read_exact(&mut buf)?;
            Ok(String::from_utf8(buf)?)
        };
        let from = id(lengths[0], &mut io)?;
        let to = id(lengths[1], &mut io)?;
        let mut client = [0; 32];
        let mut tag = [0; 32];
        io.read_exact(&mut client)?;
        io.read_exact(&mut tag)?;
        let ticket = self.tickets.get(&from).context("unauthorized rendezvous")?;
        proof(ticket, REQUEST, &challenge, &client, &from, &to)?.verify_slice(&tag)?;
        ensure!(from != to && self.tickets.contains_key(&to), "invalid peer");
        let reply = proof(ticket, READY, &challenge, &client, &from, &to)?
            .finalize()
            .into_bytes();
        Ok(((from, to), reply.into()))
    }
}

impl Worker {
    fn pair(&mut self, socket: &Arc<TcpStream>, pair: Pair, ready: Tag) -> Result<Match> {
        let (tx, rx) = mpsc::sync_channel(1);
        let until = self.accepted + PAIR;
        let other = {
            let mut state = self
                .broker
                .state
                .lock()
                .map_err(|_| anyhow::anyhow!("broker unavailable"))?;
            ensure!(
                state.active.iter().filter(|(id, _)| *id == pair.0).count() < PER_NODE,
                "too many requests from node"
            );
            ensure!(state.active.insert(pair.clone()), "duplicate request");
            self.pair = Some(pair.clone());
            state.authenticating -= 1;
            let reverse = (pair.1.clone(), pair.0.clone());
            let Some(other) = state.waiting.remove(&reverse) else {
                state.waiting.insert(
                    pair,
                    Waiting {
                        socket: socket.clone(),
                        ready,
                        accepted: self.accepted,
                        notify: tx,
                    },
                );
                // Do not hold the state lock while waiting on a peer.
                drop(state);
                return Ok(rx.recv_timeout(remaining(until)?)?);
            };
            other
        };
        let earliest = self.accepted.min(other.accepted);
        let until = earliest + PAIR;
        // Both acknowledgements must precede any forwarded TLS bytes.
        Timed(&other.socket, until).write_all(&other.ready)?;
        Timed(socket, until).write_all(&ready)?;
        let end = earliest + LIFETIME;
        other
            .notify
            .send((socket.clone(), end))
            .map_err(|_| anyhow::anyhow!("peer left"))?;
        Ok((other.socket, end))
    }

    fn run(mut self, socket: TcpStream) -> Result<()> {
        socket.set_nonblocking(false)?;
        socket.set_nodelay(true)?;
        let socket = Arc::new(socket);
        let (pair, ready) = self
            .broker
            .authenticate(Timed(&socket, self.accepted + AUTH))?;
        let (dest, until) = self.pair(&socket, pair, ready)?;
        let result = io::copy(
            &mut Timed(&socket, until).take(STREAM_BYTES),
            &mut Timed(&dest, until),
        );
        // Independent half-closes let the last confirmation traverse the
        // reverse direction even when one TLS endpoint has already exited.
        let _ = dest.shutdown(Shutdown::Write);
        let _ = socket.shutdown(Shutdown::Read);
        result?;
        Ok(())
    }
}

/// Accept only reciprocal, authenticated streams. The broker never connects
/// to a caller-selected address and does not process any TLS messages.
pub fn serve(listener: TcpListener, tickets: BTreeMap<String, Tag>) -> Result<()> {
    let broker = Broker::new(tickets)?;
    listener.set_nonblocking(false)?;
    loop {
        let socket = match listener.accept() {
            Ok((socket, _)) => socket,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                ) =>
            {
                continue
            }
            Err(e) => return Err(e.into()),
        };
        if let Some(worker) = broker.admit() {
            // A resource shortage affects this connection only.
            let _ = thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || {
                    let _ = worker.run(socket);
                });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn broker() -> Arc<Broker> {
        Broker::new(BTreeMap::from([
            ("a".into(), [1; 32]),
            ("b".into(), [2; 32]),
            ("c".into(), [3; 32]),
        ]))
        .unwrap()
    }

    #[test]
    fn requests_are_bound_to_direction_lengths_role_and_nonces() {
        let ticket = [1; 32];
        let challenge = [2; 32];
        let client = [3; 32];
        let tag = proof(&ticket, REQUEST, &challenge, &client, "ab", "c")
            .unwrap()
            .finalize()
            .into_bytes();
        for other in [
            proof(&ticket, REQUEST, &challenge, &client, "c", "ab"),
            proof(&ticket, REQUEST, &challenge, &client, "a", "bc"),
            proof(&ticket, READY, &challenge, &client, "ab", "c"),
            proof(&ticket, REQUEST, &[4; 32], &client, "ab", "c"),
            proof(&ticket, REQUEST, &challenge, &[4; 32], "ab", "c"),
        ] {
            assert!(other.unwrap().verify_slice(&tag).is_err());
        }
    }

    #[test]
    fn tickets_are_distinct_and_slow_authentication_is_bounded() {
        for bad in [[0; 32], [1; 32]] {
            assert!(
                Broker::new(BTreeMap::from([("a".into(), [1; 32]), ("b".into(), bad)])).is_err()
            );
        }
        let b = broker();
        let guards: Vec<_> = (0..MAX_AUTH).map(|_| b.admit().unwrap()).collect();
        assert!(b.admit().is_none());
        drop(guards);
        assert!(b.admit().is_some());
    }

    // Run the same worker as serve, with a bounded number of accepts so the
    // test joins all threads and closes the listener deterministically.
    fn loopback(n: usize, clients: impl FnOnce(SocketAddrV4)) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener.local_addr().unwrap().port());
        let broker = broker();
        thread::scope(|s| {
            for _ in 0..n {
                s.spawn(|| {
                    let (socket, _) = listener.accept().unwrap();
                    let _ = broker.admit().unwrap().run(socket);
                });
            }
            clients(address);
        });
        let state = broker.state.lock().unwrap();
        assert_eq!(state.authenticating, 0);
        assert!(state.active.is_empty() && state.waiting.is_empty());
    }

    #[test]
    #[ignore = "requires loopback TCP sockets"]
    fn loopback_pairs_both_directions_with_byte_bound() {
        loopback(2, |addr| {
            thread::scope(|s| {
                s.spawn(|| {
                    let mut a = connect(addr, "a", "b", &[1; 32]).unwrap();
                    a.set_read_timeout(Some(LIFETIME)).unwrap();
                    a.write_all(&[4; 12000]).unwrap();
                    let mut reply = Vec::new();
                    a.read_to_end(&mut reply).unwrap();
                    assert_eq!(reply.len(), STREAM_BYTES as usize);
                    assert!(reply.iter().all(|&byte| byte == 5));
                });
                let mut b = connect(addr, "b", "a", &[2; 32]).unwrap();
                b.set_read_timeout(Some(LIFETIME)).unwrap();
                let mut input = [0; 12000];
                b.read_exact(&mut input).unwrap();
                assert!(input.iter().all(|&byte| byte == 4));
                b.write_all(&vec![5; STREAM_BYTES as usize + 1]).unwrap();
            });
        });
    }

    #[test]
    #[ignore = "requires loopback TCP sockets"]
    fn loopback_rejects_nonreciprocal_and_bad_tickets_then_reclaims_slots() {
        loopback(3, |addr| {
            thread::scope(|s| {
                s.spawn(|| assert!(connect(addr, "a", "b", &[1; 32]).is_err()));
                s.spawn(|| assert!(connect(addr, "b", "c", &[2; 32]).is_err()));
                // An incorrect b ticket cannot complete a's pending request.
                assert!(connect(addr, "b", "a", &[3; 32]).is_err());
            });
        });
    }
}
