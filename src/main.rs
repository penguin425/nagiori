#![forbid(unsafe_code)]
mod auto;
mod console;
#[cfg(any(target_os = "windows", target_os = "macos"))]
mod desktop;
mod pq;
mod relay;
mod review;
mod runtime;
mod sync;
mod traversal;
use pq::Mode;
mod store;

use anyhow::{bail, ensure, Result};
use clap::{Parser, Subcommand};
use nagiori_packet::mtu;
use nagiori_policy::Network;
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
};
use store::{read_json, Role, Store};

#[derive(Parser)]
#[command(
    name = "nagiori",
    version,
    about = "nagiori • self-hosted mesh VPN • experimental lab build"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Args)]
struct PeerRelayArgs {
    /// Sign a v5 payload permitting this member to relay encrypted UDP traffic.
    #[arg(long, value_name = "NODE", requires_all = ["peer_relay_bytes_per_second", "relay", "path_policy"])]
    peer_relay: Option<String>,
    /// Aggregate forwarding limit in bytes per second (8192..=16777216).
    #[arg(long, requires = "peer_relay", value_parser = clap::value_parser!(u32).range(auto::PEER_RELAY_RATE))]
    peer_relay_bytes_per_second: Option<u32>,
}

impl PeerRelayArgs {
    fn signed(self) -> Result<Option<auto::PeerRelay>> {
        match (self.peer_relay, self.peer_relay_bytes_per_second) {
            (Some(node), Some(bytes_per_second)) => Ok(Some(auto::PeerRelay {
                node,
                bytes_per_second,
            })),
            (None, None) => Ok(None),
            _ => bail!("peer relay and bandwidth limit must be specified together"),
        }
    }
}

#[derive(Subcommand)]
enum Command {
    #[command(flatten)]
    Enrollment(sync::enroll::Command),
    /// Run an IPv4 STUN observer with a closed candidate exchange. Never forwards data.
    Observer(traversal::Observer),
    /// Check provisional two-way UDP reachability without starting a VPN or relay.
    NatCheck {
        #[command(flatten)]
        options: traversal::Check,
        /// Report only path type and provisional reachability. Suppress runtime error details.
        #[arg(long)]
        redact: bool,
    },
    /// Calculate the IPv4 MSP1 budget offline for a supplied outer MTU.
    PathMtu {
        /// Outer IPv4 limit in bytes, including IP and UDP headers.
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
        outer_mtu: u16,
        /// Signed inner MTU to check (576 through 1280 bytes).
        #[arg(long, default_value_t = 1280, value_parser = clap::value_parser!(u16).range(576..=1280))]
        inner_mtu: u16,
    },
    /// Initialize a role and print the public key (v1 hex, v2/v3 JSON).
    Init {
        #[arg(long)]
        state: PathBuf,
        #[arg(long, value_enum)]
        role: Role,
        #[arg(long)]
        network: String,
        #[arg(long)]
        owner_key: Option<String>,
        #[arg(long)]
        node: Option<String>,
        /// Pin the security profile at creation; no automatic downgrade.
        #[arg(long, value_enum, default_value = "disabled")]
        pq: Mode,
        #[arg(long)]
        owner_pq_key: Option<String>,
    },
    /// Prepare public KEM ciphertexts for all lexicographically later nodes.
    Offer {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        epoch: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Owner: pin a sender's SHA-256 fingerprint confirmed out of band.
    PinOffer {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        node: String,
        #[arg(long)]
        epoch: u64,
        #[arg(long)]
        digest: String,
    },
    /// Validate and sign an operator-reviewed JSON network with the offline key.
    Sign {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        generation: u64,
        #[arg(long)]
        renew_key: String,
        #[arg(long)]
        renew_pq_key: Option<String>,
        #[arg(long)]
        offers: Option<PathBuf>,
        /// v3 auto only, seconds between fresh exchanges (default 120).
        #[arg(long, value_parser=clap::value_parser!(u64).range(5..=3600))]
        rekey_seconds: Option<u64>,
        /// Signed v3 rendezvous endpoint for both TCP and UDP.
        #[arg(long)]
        relay: Option<SocketAddrV4>,
        /// Sign the path policy (v4 or v5). Only adaptive permits quality-based switching.
        #[arg(long, value_enum)]
        path_policy: Option<auto::PathPolicy>,
        #[command(flatten)]
        peer: PeerRelayArgs,
        #[arg(long, default_value_t = 2592000)]
        ttl: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Publish a short-lived lease bound to this signed generation.
    Renew {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long, default_value_t = 86400)]
        ttl: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Re-export an already committed manifest or lease after interrupted delivery.
    Export {
        /// Also recover the signed enrollment grant for this generation.
        #[arg(long)]
        grant: Option<PathBuf>,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Upload the current verified v3 lease from the renewal state over mTLS.
    Publish {
        /// Activate an approved enrollment after publishing the matching snapshot.
        #[arg(long)]
        enrollment: Option<PathBuf>,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        config: PathBuf,
    },
    /// Fetch signed v3 snapshots and print verified connection requests as JSON lines.
    Sync {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        config: PathBuf,
        /// Output for the latest verified snapshot, including changes awaiting approval.
        #[arg(long)]
        snapshot: PathBuf,
        /// Fetch once and exit without opening a WebSocket.
        #[arg(long)]
        once: bool,
    },
    /// Send a short-lived signed connection request. Does not grant access.
    Request {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        peer: String,
        #[arg(long, default_value="tcp", value_parser=["tcp","udp"])]
        protocol: String,
        #[arg(long, value_parser=clap::value_parser!(u16).range(1..))]
        port: u16,
    },
    /// Verify and durably accept a signed snapshot without connecting.
    Accept {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        snapshot: PathBuf,
    },
    /// Compare effective access. Owners review a draft, v3 nodes a signed snapshot.
    Review {
        #[arg(long)]
        state: PathBuf,
        #[arg(
            long,
            conflicts_with = "snapshot",
            required_unless_present = "snapshot"
        )]
        config: Option<PathBuf>,
        #[arg(long)]
        snapshot: Option<PathBuf>,
    },
    /// Authorize new v3 access locally, bound to the review digest.
    Approve {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        digest: String,
    },
    /// Inspect the last durable checkpoint (not live connectivity).
    Status {
        #[arg(long)]
        state: PathBuf,
    },
    /// Explain a new flow against a local draft, without activating it.
    Eval {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long,default_value="tcp",value_parser=["tcp","udp"])]
        protocol: String,
        #[arg(long,value_parser=clap::value_parser!(u16).range(1..))]
        port: u16,
    },
    /// Open a loopback console with one explicit role for the entire session.
    Console(console::Options),
    /// Provision distinct relay credentials for v3 nodes. Keep the output private.
    RelayInit {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        dir: PathBuf,
    },
    /// Serve a closed TCP rendezvous and UDP relay for enrolled tickets.
    Relay {
        #[arg(long)]
        listen: SocketAddrV4,
        #[arg(long)]
        tickets: PathBuf,
    },
    /// Inspect or activate a verified network. Linux requires inherited TUN fds.
    Up {
        #[command(flatten)]
        direct: traversal::DirectArgs,
        #[arg(long)]
        state: PathBuf,
        /// Input for local mode or dry-run. Replaced by verified output with --sync-config.
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long, default_value = "mesh0")]
        interface: String,
        #[arg(long)]
        listen: Option<SocketAddrV4>,
        #[arg(long)]
        dry_run: bool,
        /// Fetch and watch signed v3 updates while running. Dry-run makes no requests.
        #[arg(long)]
        sync_config: Option<PathBuf>,
        /// Private file for this node only. Required when the manifest has a relay.
        #[arg(long)]
        ticket: Option<PathBuf>,
        /// Suppress direct candidate sharing and direct UDP probes.
        #[arg(long, requires = "ticket")]
        relay_only: bool,
        /// Write local per-peer MSP1 measurements to stderr every two seconds.
        #[arg(long, requires = "ticket")]
        path_stats: bool,
        /// Compare only, even on adaptive networks. Probe via the signed relay and enable --path-stats.
        #[arg(long, requires = "ticket")]
        compare_paths: bool,
        /// Probe outbound IPv4 sizes on Linux MSP1 paths. Both peers must opt in. Enables --path-stats.
        #[arg(long, requires = "ticket")]
        discover_mtu: bool,
        /// Experimental ciphertext parity on direct and operator relay paths. Both peers must opt in. Enables --path-stats.
        #[arg(long, requires = "ticket")]
        adaptive_fec: bool,
        /// Consent to host the signed peer relay, with a local limit (8192..=16777216).
        #[arg(long, value_name = "BYTES_PER_SECOND", requires = "ticket",
            conflicts_with_all = ["relay_only", "no_peer_relay"],
            value_parser = clap::value_parser!(u32).range(auto::PEER_RELAY_RATE))]
        host_peer_relay: Option<u32>,
        /// Disable use of a peer relay on this node.
        #[arg(long, requires = "ticket")]
        no_peer_relay: bool,
    },
    /// Create a disposable three-node lab with fresh keys; no OS changes.
    Demo {
        #[arg(long)]
        dir: PathBuf,
        /// Optional IPv4 /24 base for lab endpoints; otherwise loopback.
        #[arg(long)]
        underlay: Option<Ipv4Addr>,
        /// v3 auto only, seconds between fresh exchanges (default 120).
        #[arg(long, value_parser=clap::value_parser!(u64).range(5..=3600))]
        rekey_seconds: Option<u64>,
        /// Signed v3 rendezvous endpoint for both TCP and UDP.
        #[arg(long)]
        relay: Option<SocketAddrV4>,
        /// Sign the path policy (v4 or v5). Only adaptive permits quality-based switching.
        #[arg(long, value_enum)]
        path_policy: Option<auto::PathPolicy>,
        #[command(flatten)]
        peer: PeerRelayArgs,
        #[arg(long, value_enum, default_value = "disabled")]
        pq: Mode,
    },
}

fn demo(
    dir: &Path,
    underlay: Option<Ipv4Addr>,
    pq: Mode,
    rekey_seconds: Option<u64>,
    relay: Option<SocketAddrV4>,
    path_policy: Option<auto::PathPolicy>,
    peer_relay: Option<auto::PeerRelay>,
) -> Result<()> {
    if let Some(policy) = path_policy {
        ensure!(pq == Mode::Auto, "path policy requires --pq auto");
        policy.check_relay(relay)?;
    }
    ensure!(
        pq == Mode::Auto || relay.is_none(),
        "relay requires --pq auto"
    );
    ensure!(
        pq == Mode::Auto || rekey_seconds.is_none(),
        "rekey interval requires --pq auto"
    );
    if let Some(ip) = underlay {
        ensure!(ip.octets()[3] == 0, "provide a /24 base address");
    }
    let mut net: Network =
        serde_json::from_str(include_str!("../crates/policy/examples/network.json"))?;
    if let Some(peer) = &peer_relay {
        peer.check(&net, path_policy)?;
    }
    store::create_dir(dir)?;
    let owner = dir.join("owner");
    let renew = dir.join("renew");
    let anchor = store::init(&owner, Role::Owner, "lab", None, None, pq, None)?;
    let renewal = store::init(
        &renew,
        Role::Renew,
        "lab",
        Some(&anchor.classical),
        None,
        pq,
        anchor.pq.as_deref(),
    )?;
    for node in &mut net.nodes {
        let keys = store::init(
            &dir.join(&node.id),
            Role::Node,
            "lab",
            Some(&anchor.classical),
            Some(node.id.clone()),
            pq,
            anchor.pq.as_deref(),
        )?;
        node.public_key = keys.classical;
        if pq == Mode::Auto {
            node.auth_key = keys.pq;
        } else {
            node.kem_key = keys.pq;
        }
        if let (Some(ip), Some(ep)) = (underlay, &mut node.endpoint) {
            let [a, b, c, _] = ip.octets();
            ep.set_ip(Ipv4Addr::new(a, b, c, node.ip.octets()[3]));
        }
    }
    if pq == Mode::Auto {
        net.policy.rules.push(nagiori_policy::Rule {
            id: "udp-test".into(),
            action: nagiori_policy::Action::Allow,
            protocol: nagiori_policy::Protocol::Udp,
            port: Some(5300),
            src: "group:users".into(),
            dst: "group:servers".into(),
        });
    }
    if let Some(endpoint) = relay {
        net.mtu = 1280;
        relay::validate(&net, endpoint)?;
        relay::provision(dir, &net, false)?;
    }
    store::publish(&dir.join("network.json"), &net)?;
    let manifest = dir.join("manifest.json");
    let snapshot = dir.join("snapshot.json");
    let mut signer = Store::open(&owner)?;
    let offers = dir.join("offers");
    if pq == Mode::Required {
        store::create_dir(&offers)?;
        let mut ids: Vec<_> = net.nodes.iter().map(|n| n.id.as_str()).collect();
        ids.sort_unstable();
        ids.pop();
        for id in ids {
            let sender = Store::open(&dir.join(id))?;
            let hash = sender.offer(&net, 1, &offers.join(format!("{id}.json")))?;
            signer.pin(id, 1, &hash)?;
        }
    }
    signer.issue(
        &net,
        1,
        &renewal.classical,
        2592000,
        renewal.pq.as_deref(),
        (pq == Mode::Required).then_some(offers.as_path()),
        rekey_seconds,
        relay,
        path_policy,
        peer_relay,
        None,
    )?;
    signer.export(&manifest)?;
    let mut issuer = Store::open(&renew)?;
    issuer.renew(read_json(&manifest)?, 86400)?;
    issuer.export(&snapshot)?;
    for node in &net.nodes {
        accept(&dir.join(&node.id), &snapshot, None)?;
    }
    println!(
        "lab ready: {} (disposable only; all roles on one host)",
        dir.display()
    );
    Ok(())
}

fn accept(state: &Path, snapshot: &Path, approval: Option<&str>) -> Result<()> {
    let mut store = Store::open(state)?;
    ensure!(store.data.role == Role::Node, "expected node state");
    let (a, net) = store.validate(read_json(snapshot)?)?;
    let generation = a.mark.generation;
    // A signed revocation must advance the checkpoint even if we cannot join.
    store.admit(a, &net, approval)?;
    let id = store.local(&net)?;
    if store.data.auto() {
        store.auth_seed(&net)?;
        store.secret(Role::Node)?;
    } else {
        store.check_pairs(&net)?;
    }
    println!("accepted {id} generation={generation}");
    Ok(())
}

fn main() -> Result<std::process::ExitCode> {
    let command = Cli::parse().command;
    #[cfg(target_os = "linux")]
    rustix::thread::set_no_new_privs(true)?;
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    match command {
        Command::Observer(options) => traversal::serve(options)?,
        Command::NatCheck { options, redact } => match traversal::check(options, redact) {
            Ok(()) => {}
            Err(_) if redact => {
                // Avoid anyhow's automatic backtrace, which can include private paths.
                eprintln!("Error: NAT check failed");
                return Ok(std::process::ExitCode::FAILURE);
            }
            Err(err) => return Err(err),
        },
        Command::PathMtu {
            outer_mtu,
            inner_mtu,
        } => {
            let envelope = relay::path::ENVELOPE;
            let outer_mtu = u32::from(outer_mtu);
            let required = mtu::required_outer(inner_mtu, envelope);
            let overhead = mtu::overhead_bytes(envelope);
            let budget = serde_json::json!({
                "profile": "msp1_ipv4",
                "measured": false,
                "outer_mtu": outer_mtu,
                "inner_mtu": inner_mtu,
                "overhead_bytes": overhead,
                "padding_bytes": required - overhead - u32::from(inner_mtu),
                "required_outer_mtu": required,
                "max_inner_mtu": mtu::max_inner(outer_mtu, envelope, 1280),
                "fits": required <= outer_mtu,
            });
            println!("{budget}");
        }
        Command::Enrollment(operation) => operation.run()?,
        Command::Publish {
            state,
            config,
            enrollment,
        } => sync::publish(&state, &config, enrollment.as_deref())?,
        Command::Sync {
            state,
            config,
            snapshot,
            once,
        } => sync::watch(&state, &config, &snapshot, once)?,
        Command::Request {
            state,
            config,
            peer,
            protocol,
            port,
        } => sync::send(&state, &config, &peer, &protocol, port)?,
        Command::Init {
            state,
            role,
            network,
            owner_key,
            node,
            pq,
            owner_pq_key,
        } => {
            let key = store::init(
                &state,
                role,
                &network,
                owner_key.as_deref(),
                node,
                pq,
                owner_pq_key.as_deref(),
            )?;
            if let Some(pq_key) = key.pq {
                println!(
                    "{}",
                    serde_json::json!({"public_key":key.classical,"pq_public_key":pq_key})
                );
            } else {
                println!("{}", key.classical);
            }
        }
        Command::Offer {
            state,
            config,
            epoch,
            out,
        } => {
            let store = Store::open(&state)?;
            println!("{}", store.offer(&read_json(&config)?, epoch, &out)?);
        }
        Command::PinOffer {
            state,
            node,
            epoch,
            digest,
        } => Store::open(&state)?.pin(&node, epoch, &digest)?,
        Command::Sign {
            state,
            config,
            generation,
            renew_key,
            renew_pq_key,
            offers,
            rekey_seconds,
            relay,
            path_policy,
            peer,
            ttl,
            out,
        } => {
            let mut store = Store::open(&state)?;
            store.issue(
                &read_json(&config)?,
                generation,
                &renew_key,
                ttl,
                renew_pq_key.as_deref(),
                offers.as_deref(),
                rekey_seconds,
                relay,
                path_policy,
                peer.signed()?,
                None,
            )?;
            store.export(&out)?;
        }
        Command::Renew {
            state,
            manifest,
            ttl,
            out,
        } => {
            let mut store = Store::open(&state)?;
            store.renew(read_json(&manifest)?, ttl)?;
            store.export(&out)?;
        }
        Command::Export { state, out, grant } => {
            let signer = Store::open(&state)?;
            if let Some(file) = grant {
                sync::enroll::export_approval(&signer, &out, &file)?;
            } else {
                signer.export(&out)?;
            }
        }
        Command::Accept { state, snapshot } => accept(&state, &snapshot, None)?,
        Command::Approve {
            state,
            snapshot,
            digest,
        } => accept(&state, &snapshot, Some(&digest))?,
        Command::Review {
            state,
            config,
            snapshot,
        } => {
            let store = Store::open(&state)?;
            let report = if let Some(config) = config {
                store.preview_config(&read_json(&config)?)?
            } else if let Some(snapshot) = snapshot {
                let (a, net) = store.validate(read_json(&snapshot)?)?;
                store.preview_node(&a, &net)?
            } else {
                bail!("expected config or snapshot")
            };
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Status { state } => {
            let d = Store::read(&state)?;
            let config = d
                .accepted
                .as_ref()
                .map(|a| &a.snapshot.manifest)
                .or(d.issued.as_ref())
                .filter(|m| m.version == 3)
                .map(|m| auto::Config::parse(&m.payload))
                .transpose()?;
            let mark = d.accepted.as_ref().map(|a| &a.mark);
            let now = store::now()?;
            let member = d
                .accepted
                .as_ref()
                .and_then(|a| pq::stored_network(&a.snapshot.manifest).ok())
                .map(|net| {
                    net.nodes.iter().any(|n| {
                        Some(&n.id) == d.node.as_ref()
                            && n.public_key == d.public_key
                            && n.auth_key.as_ref().or(n.kem_key.as_ref())
                                == d.pq.as_ref().map(|profile| &profile.public_key)
                    })
                })
                .filter(|_| d.role == Role::Node);
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "role":d.role,"network":d.network,"node":d.node,"public_key":d.public_key,
                    "relay":config.as_ref().and_then(|c|c.relay),
                    "payload_version":config.as_ref().and_then(|c|c.payload_version),
                    "path_policy":config.as_ref().and_then(|c|c.path_policy),
                    "peer_relay":config.as_ref().and_then(|c|c.peer_relay.as_ref()),
                    "rekey_seconds":config.as_ref().map(|c|c.rekey_seconds),
                    "local_policy_accepted":config.as_ref().filter(|_| d.role==Role::Node).map(|c|member==Some(true) && d.guard.as_ref()==Some(&c.network) && d.path_approved(c)),
                    "pq":if d.auto() {"auto"} else if d.pq.is_some() {"required"} else {"disabled"},
                    "pq_public_key":d.pq.as_ref().map(|p|&p.public_key),
                    "generation":mark.map(|m|m.generation).or_else(||d.issued.as_ref().map(|m|m.generation)),
                    "lease_seconds_left":mark.map(|m|m.expires.saturating_sub(now)),
                    "checkpoint_member":member
                }))?
            );
        }
        Command::Eval {
            config,
            from,
            to,
            protocol,
            port,
        } => {
            let net: Network = read_json(&config)?;
            net.validate()?;
            match net.decide(net.node(&from)?, net.node(&to)?, &protocol, port) {
                Some(id) => println!("allow {id}"),
                None => bail!("deny"),
            }
        }
        Command::Demo {
            dir,
            underlay,
            pq,
            rekey_seconds,
            relay,
            path_policy,
            peer,
        } => demo(
            &dir,
            underlay,
            pq,
            rekey_seconds,
            relay,
            path_policy,
            peer.signed()?,
        )?,
        Command::Console(options) => console::run(options)?,
        Command::RelayInit { config, dir } => relay::provision(&dir, &read_json(&config)?, true)?,
        Command::Relay { listen, tickets } => relay::run(listen, &tickets)?,
        Command::Up {
            direct,
            state,
            snapshot,
            interface,
            listen,
            dry_run,
            sync_config,
            ticket,
            relay_only,
            path_stats,
            compare_paths,
            discover_mtu,
            adaptive_fec,
            host_peer_relay,
            no_peer_relay,
        } => runtime::up(
            &state,
            &snapshot,
            &interface,
            listen,
            dry_run,
            ticket.as_deref(),
            relay_only,
            path_stats,
            compare_paths,
            discover_mtu,
            adaptive_fec,
            host_peer_relay,
            no_peer_relay,
            sync_config.as_deref(),
            direct,
        )?,
    }
    Ok(std::process::ExitCode::SUCCESS)
}
