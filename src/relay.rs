//! Ticket authentication is for relay resource admission only. The relay
//! never holds the end-to-end WireGuard keys or verifies the node's ACL.
pub mod path;
pub mod rendezvous;

use crate::store;
use anyhow::{ensure, Context, Result};
use nagiori_policy::Network;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{SocketAddrV4, TcpListener, UdpSocket},
    path::Path,
    sync::mpsc,
    thread,
};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ticket {
    id: String,
    public_key: String,
    secret: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    peers: Vec<Ticket>,
}

pub fn validate(net: &Network, server: SocketAddrV4) -> Result<()> {
    let ip = *server.ip();
    ensure!(
        server.port() != 0
            && path::scope(ip).is_some()
            && !net.cidr.contains(&ip)
            && net.nodes.iter().all(|n| n.endpoint != Some(server)),
        "invalid or conflicting relay endpoint"
    );
    ensure!(
        (2..=16).contains(&net.nodes.len())
            && net.mtu <= 1280
            && net
                .nodes
                .iter()
                .all(|n| n.auth_key.is_some() && n.endpoint.is_some()),
        "relay requires v3, 2..=16 nodes and mtu <= 1280"
    );
    Ok(())
}

pub fn provision(dir: &Path, net: &Network, create: bool) -> Result<()> {
    net.validate()?;
    ensure!(
        (2..=16).contains(&net.nodes.len())
            && net.mtu <= 1280
            && net.nodes.iter().all(|n| n.auth_key.is_some()),
        "relay requires v3, 2..=16 nodes and mtu <= 1280"
    );
    if create {
        store::create_dir(dir)?
    }
    let mut peers = vec![];
    for n in &net.nodes {
        let mut k = Zeroizing::new([0; 32]);
        OsRng
            .try_fill_bytes(k.as_mut())
            .map_err(|_| anyhow::anyhow!("OS random source failed"))?;
        let ticket = Ticket {
            id: n.id.clone(),
            public_key: n.public_key.clone(),
            secret: hex::encode(*k),
        };
        store::new_secret_file(
            &dir.join(format!("{}.ticket", n.id)),
            &store::document(&ticket)?,
        )?;
        peers.push(ticket);
    }
    store::new_secret_file(
        &dir.join("relay.json"),
        &store::document(&Registry { peers })?,
    )?;
    Ok(())
}

#[derive(Clone)]
pub struct Access {
    pub server: SocketAddrV4,
    pub secret: Zeroizing<[u8; 32]>,
    pub only: bool,
}

pub fn load(
    file: &Path,
    net: &Network,
    id: &str,
    server: SocketAddrV4,
    only: bool,
) -> Result<Access> {
    validate(net, server)?;
    let raw = Zeroizing::new(store::read_secret_file(file)?);
    let t: Ticket = serde_json::from_slice(&raw)?;
    ensure!(
        t.id == id && t.public_key == net.node(id)?.public_key,
        "ticket does not match this node"
    );
    let secret = Zeroizing::new(store::decode(&t.secret)?);
    ensure!(*secret != [0; 32], "invalid ticket");
    Ok(Access {
        server,
        secret,
        only,
    })
}

pub fn run(listen: SocketAddrV4, file: &Path) -> Result<()> {
    ensure!(listen.port() != 0, "choose a non-zero relay port");
    let raw = Zeroizing::new(store::read_secret_file(file)?);
    let registry: Registry = serde_json::from_slice(&raw)?;
    ensure!(
        (2..=16).contains(&registry.peers.len()),
        "relay expected 2..=16 tickets"
    );
    let mut map = BTreeMap::new();
    let mut unique = BTreeSet::new();
    for t in registry.peers {
        let k = store::decode(&t.secret)?;
        ensure!(
            k != [0; 32] && unique.insert(k) && map.insert(t.id, k).is_none(),
            "invalid or repeated ticket"
        );
    }
    let tcp = TcpListener::bind(listen).context("bind rendezvous TCP")?;
    let udp = UdpSocket::bind(listen).context("bind relay UDP")?;
    eprintln!(
        "nagiori relay listening {listen} TCP+UDP registered={}",
        map.len()
    );
    let (tx, rx) = mpsc::channel();
    let (udp_tx, udp_map) = (tx.clone(), map.clone());
    thread::Builder::new().spawn(move || {
        let _ = udp_tx.send(path::serve(udp, udp_map));
    })?;
    thread::Builder::new().spawn(move || {
        let _ = tx.send(rendezvous::serve(tcp, map));
    })?;
    rx.recv().context("relay stopped")?
}
