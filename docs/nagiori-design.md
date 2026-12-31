# nagiori — Design of a self-hosted mesh VPN

**English** · [日本語](nagiori-design.ja.md) · [PDF](nagiori-design.pdf)

**Rev. 0.5 | v0.5.0-rc.1 | December 31, 2026**

nagiori connects nodes at home or at work while preserving existing DNS settings, firewall rules and LAN routes. An administrator approves nodes and traffic rules. Each node independently verifies the configuration it receives and the identity of its peers.

> **Design criteria**\
> An attacker who takes over the distribution server must still be unable to enroll a node or broaden SSH access. Users must be able to inspect proposed changes to their operating system before connecting.

### What to try in v0.5.0-rc.1

From the source tree, run [`make dev`](development.md) to review a pending device, sign its approval and publish a new generation. This local lab uses temporary credentials and creates no VPN interfaces. Live Cloudflare and physical desktop testing remain open.

### How to read this document

| Chapters | Topics | Questions addressed |
|---|---|---|
| 01–03 | Requirements, architecture and threat model | What do we protect, and what do we trust? |
| 04–06 | Node enrollment, signatures and revocation | Who approves membership, and when must traffic stop? |
| 07–09 | Packet processing, ACLs and Linux integration | Which packets get through, and what changes remain on the host? |
| 10–12 | Network paths, operations and implementation | How do we handle failures and limit privileges? |
| 13–15 | Acceptance tests, performance and development plan | What do we measure, and when can we move to the next stage? |
| 16–18 | Compatibility modes and manual key distribution | What do v1 and v2 trust, and how do their keys rotate? |
| 19–21 | Automatic key exchange and local approval | What does v3 require to connect, and what does each node approve? |
| 22–23 | NAT traversal and relay servers | Which path carries traffic, and what can the relay see? |
| 24–25 | Management console, Windows and macOS | What can operators do in the console, and what has been tested on each OS? |
| 26–27 | Gaps and priorities | What remains open and how do we judge completion? |
| 28–31 | Configuration sync and peer connectivity | Who authorizes changes and how do peers connect? |
| 32–33 | Operations and acceptance tests | What evidence do we need before deployment? |

Rev. 0.5 is the design revision. Chapters 01–15 define goals and 16–25 describe the prototype. Chapters 26–27 retain the v0.4.1 baseline. Chapters 28–33 distinguish proposals from development results through this candidate. See the [verification record](verification.md).

## 01 Scope and requirements

The operational issues described in [“I want to stop using Tailscale”](https://mq1.dev/entry/j7zvrsp48lb) inspired this design. The individual reports guide our reproduction tests. This document makes no assessment of any particular current product version.

### Target requirements for the initial release

| Area | Initial requirements | Planned extensions |
|---|---|---|
| R1 Name resolution | Preserve the OS DNS configuration and leave general queries with the existing resolver | Split DNS for a dedicated domain, tests for EDNS and TCP |
| R2 Addressing | Let administrators choose the IPv4 range. Assign a /32 to each node. Apply no blanket restriction to 100.64.0.0/10 | IPv6 /128 addresses and overlap detection |
| R3 Host networking | Manage only the TUN interface and required peer routes. Leave existing firewall rules, NAT, fwmark and the default route unchanged | A proxy for SOCKS5 and SSH, an opt-in Managed mode |
| R4 MTU | Validate the configured value and explain why a value exceeds the outer path's capacity | Probe each path and reassess it when conditions change |
| R5 Access control | Apply ordered allow and deny rules at both ends. Deny unmatched traffic. Show rule changes locally | Separate the authority to draft, approve and publish changes |
| R6 Authentication and operations | Support a local administration CLI, node keys and signed approvals without requiring external SSO | Passkeys, optional OIDC and web administration |
| R7 Connectivity | Carry WireGuard traffic over UDP. Use TCP for v3 key exchange, directly or via a relay | Automatic NAT traversal and rekeying without a relay where possible. Policy-controlled fallback |
| R8 Verifiability | Publish the client, distribution service and signing tools as open source | Authenticated releases, reproducible builds and independent audits |

### Initial deployment assumptions

The initial design assumes a small organization, a single network, Linux hosts and IPv4 both inside and outside the tunnel. In v1 and v2, at least one peer in each pair must listen at a fixed UDP endpoint. Chapters 19–20 and 22–23 describe the requirements for v3. On connection failure, report the last successful step and suggest checks for the operator.

> **Limits of the initial release**\
> The NAT traversal prototype requires both TCP and UDP reachability to the relay. The initial release disables internet exit nodes, forwarding on behalf of a LAN and Layer 2 bridging. Configuration cannot enable them.

## 02 Architecture and trust boundaries

The control service delivers signed configurations and connection requests. VPN traffic travels directly between nodes or through a separate relay. This separation also applies to the cloud deployment in Chapter 28.

```mermaid
flowchart TB
    O["Owner's offline signing machine"] -->|Transfer signed configuration| L["Renewal authority"]
    L -->|Publish manifest and lease| C["Distribution server"]
    C -.->|Node verifies signatures| A["Node A"]
    C -.->|Node verifies signatures| B["Node B"]
    A <-->|WireGuard / UDP| B
    A <-.-> R["Optional relay"]
    R <-.-> B
```

### Proposed roles on a Linux node

| Component | Permitted operations | Restrictions and isolation |
|---|---|---|
| CLI | Query status, display planned changes and request a connection or shutdown | Verify the peer UID on the Unix socket. Separate read access from permission to perform operations |
| Control agent | Submit requests and fetch updates over HTTPS. Keep incoming configurations isolated until verified | Run without privileges. Never give the agent the WireGuard private key or TUN file descriptor |
| Packet engine | Independently verify signatures and expiry, run WireGuard, enforce ACLs and handle TUN and UDP I/O | Run under a dedicated UID. This component is trusted because it handles private keys and decrypted data |
| Network helper | Create the TUN interface, pass its file descriptor to the engine and add or remove a limited set of routes | Confine `CAP_NET_ADMIN` to a small dedicated process. Provide no general-purpose shell |

### Server isolation

The distribution server stores signed documents and connection requests. Development builds also store the signed enrollment applications described in Chapter 04. The renewal authority stores the latest owner-approved generation separately and shares no database or administrator credentials with the distributor. Each node pins the owner’s public keys.

> **Impact of an outage**\
> During a distribution outage, established traffic can continue only while the path, verified manifest, lease and peer keys remain valid. Stop affected traffic as soon as any required authorization or key expires.

## 03 Threat model and limits of protection

The design protects application traffic, node private keys, the mapping between members and permissions, and existing host settings. Treat data from peers, the distribution server and relays as untrusted until verified.

| Threat | Protection | Residual risk |
|---|---|---|
| Interception or tampering in transit | WireGuard between nodes and TLS 1.3 with certificate verification for control traffic | Observers can see timing, outer peer IP addresses and traffic volume. They can also disrupt communication |
| Compromised distribution server | Verify owner and renewal signatures locally. Check local approval of new v3 grants | Exposure of configuration and request metadata, interrupted delivery and stale permissions until expiry |
| Compromised enrolled node | Match the peer key to the source IP at the receiver and restrict destinations and services | The compromised node can use services it already has permission to access |
| Leaked lease signing key | Each node verifies the owner-signed configuration and the expiry of the delegation | Nodes that have missed an update may continue using an old configuration until the delegation expires |
| Leaked owner key | Keep the key offline, encrypt backups and check changes before signing | Loss of the trust anchor requires reconfiguration through an independent channel |
| Compromised host root account, kernel or packet engine | Limit the impact on other nodes through privilege separation, updates and key revocation | The affected node can no longer guarantee the integrity of its plaintext, keys or ACLs |
| Excessive connection requests | Limit input sizes, queue lengths, flow counts and work per node | Link saturation and service outages remain possible |

### Conditions for allowing traffic

1. The network ID and signer match the values pinned at enrollment.
2. The manifest and lease match, are both valid and use a generation at least as recent as the stored generation.
3. Both the local node and the peer are approved. The authenticated peer matches its assigned virtual IP.
4. Both endpoints permit the flow. Drop packets if parsing or policy evaluation fails.

> **Scope of protection**\
> ACLs cover traffic passing through the VPN. Services reachable over the physical LAN and routes the OS selects after the VPN stops require the additional measures in Chapter 09.

## 04 Initial enrollment and management API

v0.4.1 requires [manual enrollment](auto.md). In the development build, an invitation lets a node apply. The owner signs membership and policy changes. Chapter 21 covers local approval of new permissions.

> **Development update beyond v0.4.1 (G01).** [Single-use enrollment](enrollment.md) adds a device to an existing v3 network. Each applicant needs a dedicated, CA-verified mTLS leaf certificate and private key in advance. The certificate must be unregistered. The owner retains sole authority to approve membership. The Worker does not issue client certificates. The client can generate a separate TLS key and certificate signing request with `join-csr`. Automatic certificate issuance remains a proposed extension.

### Enrollment flow

1. **Pin trust anchors.** The owner creates the network ID and signing keys (Chapters 16 and 19). The node administrator verifies the ID, distribution URL, TLS trust information and owner key fingerprints independently. The distributor cannot replace pinned keys.
2. **Generate keys locally.** Create separate WireGuard, node authentication and TLS client keys. Keep private keys on the node. Bind proof of possession to the application.
3. **Submit the request.** Read a single-use invitation from standard input or a protected file. Its default lifetime is 10 minutes. The server stores a digest and marks the invitation as used in an atomic operation.
4. **Verify all public keys.** The owner checks a fingerprint covering the network ID, all submitted public keys and the request ID through an independent channel, then reviews the virtual IP, groups and ACL impact.
5. **Approve enrollment.** The owner signs a new generation and sends it to the renewal authority. The node verifies its own entry and the lease before activation. The WireGuard handshake confirms possession of the peer’s traffic key.

### Enrollment and distribution endpoints

| Operation | Status and authentication | Purpose |
|---|---|---|
| `POST /v1/joins` | Development. Applicant mTLS, signed invitation, token and signed application | Consume one invitation and store one pending application. The node supplies the request ID. |
| `GET /v1/me` | Development. Applicant mTLS | Return only this applicant's request ID and status. |
| `GET /v1/joins/<request_id>` | Development. Publisher mTLS | Retrieve one pending application for offline review. |
| `POST /v1/reject` | Development. Publisher mTLS | Reject a pending application. Its invitation remains spent. |
| `POST /v1/enroll` | Development. Publisher mTLS and offline owner grant | Register the approved certificate only against a current signed snapshot matching the grant and device keys. |
| GET /v1/snapshot | v0.4.1. Registered node certificate over mTLS and current membership | Fetch the signed manifest and lease for local verification |
| POST /v1/publish | v0.4.1. Publisher certificate over mTLS | Publish a snapshot subject to generation and lease checks. Nodes verify signatures |

API certificates authenticate clients. v0.4.1 registers leaf certificate fingerprints separately from VPN keys. Proposed certificate renewal requires proof of the enrolled key and fresh owner approval for a key change. See Chapter 29 for enrollment controls.

## 05 Signed manifests and leases

The owner retains the authority to change policy. Delegating routine lease renewal to an independent service lets the owner keep the signing machine offline between approvals.

### Two signed documents

| Document | Signer and main fields | Verification criteria |
|---|---|---|
| Configuration manifest | Owner. Document type, version, network ID, generation, effective and expiry times, renewal public key, node list and ACL | Pin the owner key. Approval lasts at most 30 days. The contents of a generation are immutable |
| Lease | Renewal authority. Document type, version, network ID, generation, SHA-256 digest of the manifest, issue and expiry times | Verify the signature with the renewal key in the manifest and match the generation and digest. The lease lasts at most 24 hours and expires no later than the manifest |

Each entry specifies an ID, WireGuard key, virtual IP, groups and an endpoint. v3 adds the authentication keys in Chapter 19. Keep API certificate fingerprints separate. Reserve revoked IPs in a registry. Reject duplicate IDs, keys or IPs, undefined groups, unknown permissions and unsupported versions. Members can see the entire signed node list.

### Defining the exact bytes to sign

- The YAML in Chapter 08 illustrates the policy format. The prototype takes JSON as input. Reject duplicate keys, unknown fields, alias references and implicit type conversions. Display the validated contents again before signing.
- The prototype signs a JSON array in a fixed order that includes the document type and version. It computes SHA-256 over the same bytes. Pin the signature scheme at enrollment as described in Chapters 16 and 19. A future migration to CBOR and COSE requires a separate document version.
- Enforce limits on size and structure before processing incoming documents. Interpret only the exact bytes whose signature was verified. Reject arbitrary public keys or algorithms selected by the document.

### Renewal and availability

The proposed schedule issues a lease for the latest approved generation on receipt and every six hours thereafter. Never renew an earlier generation on the distributor’s instruction. In v0.4.1 operators schedule `nagiori renew` and delivery separately. Optional v3 sync polls every 60 seconds by default, with jitter.

> **Operational cost**\
> The owner must sign again within 30 days. Warn the owner seven days and 24 hours before expiry. Shorter leases reduce revocation delays and increase the chance that a control plane outage will interrupt traffic.

## 06 Applying configurations and revoking access

Verify each incoming configuration, persist it and then apply it. A process failure during activation must never restore earlier permissions after the node has accepted a new generation.

### Node states and behavior

| State | Trigger | Traffic and recovery |
|---|---|---|
| Unenrolled or under review | Trust information is missing or approval is pending | Allow only enrollment traffic. Keep the TUN interface and peers inactive |
| Active | Signatures, validity periods, local membership and routes pass verification | Forward permitted flows and schedule the next update |
| Awaiting an update | Distribution outage, damaged document or older generation received | Use the valid local configuration until it expires. Keep its original deadline |
| Forwarding suspended | Applying a generation, a conflict, storage failure or HTTP 401/403 on a sync or snapshot fetch | Stop immediately. Denial alone cannot prove revocation. Reauthenticate and verify a fresh snapshot before resuming |
| Expired or time unknown | A deadline passes or the node cannot establish a trustworthy time after restart | Stop existing traffic too. Resume after verifying the time and a fresh lease |
| Removed or revoked | A valid newer generation excludes the local node | Remove sessions and routes. Require renewed approval before connecting |

### Preventing rollback and partial updates

1. For each network, retain the highest generation, the manifest digest and the latest lease issue time. Reject lower generations, different content for the same generation and older leases for the same generation. Replaying a document must never reset its remaining lifetime.
2. After verifying a new generation, pause forwarding and discard queued packets. The node accepts the generation when it durably saves the new minimum generation and the signed documents in one atomic operation. Reconcile peers, ACLs and routes before resuming. After a crash, keep forwarding disabled until a fresh retrieval and verification succeed.
3. Use the earlier of the manifest and lease expiry times. Check both wall-clock time and `CLOCK_BOOTTIME`, which includes time spent suspended, to prevent clock rollback from extending validity. Check again on resume before sending or receiving. If saved state is lost or a VM is restored, reconfirm the latest generation over an independent channel.

### Revocation example for a lost administrator laptop

Suppose the renewal authority issued the previous lease at 09:00 and committed a new generation excluding the laptop at 09:05. Nodes that receive the update discard the peer, its key state and its existing flows. A node cut off from distribution could retain the old permissions until 09:00 the next day. In an emergency, also disable the account and terminate its sessions at the destination.

## 07 Packet engine and packet processing

Implement the control and packet processing logic in Rust. Use an existing userspace WireGuard implementation for encryption and handshakes. Evaluate interoperability, maintenance, licensing, key handling and the ability to identify the authenticated peer after decryption.

### Packet processing order

```text
Outbound   App → Linux → read TUN → validate source and destination → outbound ACL
           → WireGuard encryption → UDP
Inbound    UDP → WireGuard authentication and decryption → match peer key to source IP
           → verify local destination → inbound ACL → write TUN → Linux → app
```

- **Outbound traffic.** Require the local virtual IP as the source and exactly one peer in the signed manifest as the destination. Reject packets forwarded from the LAN and packets destined for external addresses.
- **Inbound traffic.** Assign each peer a unique /32. Before writing to the TUN interface, drop packets that claim another node's IP or target the host's LAN address, a loopback address or another peer.
- **Input validation.** The initial release carries only TCP and UDP over IPv4 inside the tunnel. Reject inconsistent lengths, IP options, fragments and unknown protocols. Standard ping is outside the scope of this release. For diagnostics, inspect the last handshake time and test a connection to a permitted service.

### Reply traffic and configuration changes

Evaluate the initiating SYN of each new TCP flow and the first datagram of each UDP flow against the ACL. For an allowed flow, record the source and destination IPs and ports, protocol, peer ID, initiating direction and configuration generation. Treat only traffic matching the reverse direction as a reply. Check TCP state transitions and close the UDP reply window after 30 seconds of inactivity.

Limit the total number of flows and the number per peer. At capacity, reject new untracked flows. The initial release clears the entire flow table on a generation change. Even TCP connections that remain permitted must reconnect. A lease-only renewal preserves existing connections.

> **Implementation constraint**\
> Always validate incoming packets between decryption and the TUN write. A library that writes decrypted packets directly to TUN would bypass the inbound ACL.

## 08 Access control example

Evaluate the access control list (ACL) from top to bottom. The first matching rule determines the decision. The default action is always deny. An empty rule list denies all traffic. A missing required field invalidates the document. Resolve groups from the signed membership information.

### Three-node network

| Node | Virtual IP | Group | Role |
|---|---|---|---|
| admin | 10.250.0.2 | trusted | Administrator laptop |
| laptop | 10.250.0.3 | users | General-purpose client |
| server | 10.250.0.5 | servers | SSH and HTTPS server |

```yaml
policy:
  default: deny
  evaluation: first-match
  rules:
    - id: ssh-admin
      action: allow
      src: group:trusted
      dst: group:servers
      protocol: tcp
      port: 22
    - id: ssh-deny
      action: deny
      src: "*"
      dst: group:servers
      protocol: tcp
      port: 22
    - id: web
      action: allow
      src: "*"
      dst: group:servers
      protocol: tcp
      port: 443
```

### Decisions

| New flow | Decision | Reason |
|---|---|---|
| admin → server, TCP 22 | Allow | `ssh-admin` matches first |
| laptop → server, TCP 22 | Deny | `ssh-deny` matches |
| laptop → server, TCP 443 | Allow | `web` matches |
| server → laptop, TCP 443 | Deny | No rule permits a new connection in the reverse direction |

The example limits general access to HTTPS. To implement the article's policy of opening all services except SSH, change the last rule to `protocol: any` and omit `port`. This allows all supported protocols on the target servers while preserving the earlier SSH denial wherever it matches.

## 09 Linux network changes and cleanup

Minimal mode should manage only the interface, local address and peer routes, leaving packet filters intact. In v0.4.1 the [Linux lab launcher](../crates/net/README.md) sets up TUN. The unprivileged engine verifies signatures. The helper and the following preview describe the target design.

### Previewing changes before connecting

```text
$ nagiori up --dry-run
network  lab       generation  42       node  admin
+ TUN    mesh0     mtu  1380
+ addr   10.250.0.2/32
+ route  10.250.0.3/32 dev mesh0
+ route  10.250.0.5/32 dev mesh0
= DNS / default route / ip rules / netfilter / fwmark unchanged
conflicts  0       apply  no
```

### Applying changes and checking for conflicts

1. **Inspect the host.** Use Netlink to inspect links, local addresses, routes and policy routing rules. Report the affected resource and stop if a proposed route overlaps an explicit route, an address is reserved, the outer endpoint would route back into the tunnel or a VRF makes routing ambiguous.
2. **Limit changes.** The helper independently verifies the locally approved address ranges and signed node list. Never reuse the name of an existing interface. Create a nonpersistent TUN interface and pass its file descriptor to the packet engine. Use exclusive creation when adding routes.
3. **Recheck the plan.** Recalculate the changes immediately before applying them. If the plan has changed, pause for another review. Verify route selection after adding routes. On partial failure, undo only the resources created in this operation, in reverse order.
4. **Clean up.** Check link identifiers, creation records and route attributes before removing anything. Delete only matching resources created by nagiori. Preserve and report external changes. Check for resources left behind by a crash at startup.

### Two limits of host isolation

**Traffic arriving through another interface.** Linux can deliver traffic addressed to a virtual IP locally even when it arrives on a different network interface. To restrict a service to the VPN, including services listening on all addresses, use host firewall rules that restrict the incoming interface or run the service in a dedicated network namespace.

**Plaintext traffic after shutdown.** If the TUN interface disappears, the OS may fall back to an ordinary route. Run applications that require strict leak prevention in a namespace with only VPN routes. Minimal mode alone cannot guarantee a kill switch.

## 10 Path selection, MTU and name resolution

Prefer direct connections where signed policy permits. Keep the node ID, WireGuard key and ACL unchanged across paths. Outer IP addresses identify possible routes. Authenticate the peer separately.

### Extending direct connectivity with relays

| Stage | Behavior | Failure handling |
|---|---|---|
| Initial release | The node behind NAT initiates a connection to an approved fixed endpoint and sends keepalives if needed. The listener learns a return address only from authenticated packets | Report enough status for the operator to check the destination, firewall and routes |
| Beta discovery | Use STUN to learn candidate external addresses, exchange them over an authenticated control channel and test reachability from both ends | Limit probe destinations and attempts. Reject unapproved internal targets, special addresses and arbitrary URLs |
| Optional relay | If direct access fails, use only relays permitted by signed policy. Stop when no permitted path works | Bound bandwidth and connections. Recheck permitted direct paths. Never fall back to plaintext |

In relay mode, v0.4.1 uses the relay for TCP key exchange and learns UDP candidates from it (Chapters 22–23). STUN, peer relays and HTTPS relays remain proposals (Chapters 30–31).

### Choosing the MTU

The initial release uses one explicitly configured MTU on a single TUN interface. For an outer IPv4 path with an MTU of 1,500 bytes, the basic overhead is 20 bytes for IPv4 + 8 for UDP + 32 for WireGuard data = 60 bytes. The inner packet can be at most 1,440 bytes before additional encapsulation or padding.

Check the smallest known limit across paths and account for the implementation's padding. Reject values that exceed a known limit. If the end-to-end path MTU is unknown, mark it as unverified and test with real traffic. For automatic discovery, probe different packet sizes following RFC 8899 and repeat the measurements when switching paths. Avoid blanket TCP MSS rewriting.

### Limiting DNS responsibilities

The initial release leaves the OS resolver unchanged. The planned extension will handle only explicitly configured internal zones using per-link settings in systemd-resolved. Keep the feature disabled on unsupported systems. Preserve resolution of general domains and the existing `search` and `ndots` settings. Test EDNS advertised sizes, the TC bit, TCP retries and resolver loops after a restart.

## 11 Deployment, operations and recovery

For v3, v0.4.1 supports file delivery and optional [Cloudflare Workers and D1 sync](sync.md). Chapter 28 also proposes a self-hosted SQLite service. Keep lease renewal in a separate administrative domain and owner keys offline.

### Proposed CLI workflow

The example below sketches the longer-term interface. See [the enrollment guide](enrollment.md) for the current commands and required arguments.

```text
# Apply from the client node and wait for the owner's approval
nagiori join --invite-file /run/nagiori/invite
nagiori status

# Review the changes before connecting
nagiori up --dry-run
nagiori up
nagiori status --peers
nagiori down
```

Display the network name, active generation, remaining lease lifetime, each peer's path and last handshake, MTU and reason for stopping. Never display tokens, private keys or packet contents. Restrict full outer IP addresses and public keys to administrators.

### Incident response

| Incident | Response | Recovery checks |
|---|---|---|
| Lost node | Disable and revoke all its API certificates. Remove its keys in a new generation. Stop renewing the old generation | Confirm that every peer applies the change and closes existing flows |
| Distribution failure | Isolate and restore the API and database. Reconcile them with the latest signed documents held by the renewal authority | Check lease expiry and audit records without rolling back the generation |
| Leaked renewal key | Have the owner sign a manifest with a new renewal public key. Also distribute the new generation through an independent channel | Confirm that every node rejects the previous delegation. Isolate any node whose status remains unconfirmed |
| Leaked owner key | Stop traffic, pin a new trust anchor over an independent channel and review all nodes and permissions again | Verify that nodes reject configurations signed by the old owner key |
| Configuration error | Reapprove the last known good contents under a higher generation number | Confirm that the affected traffic and the existing LAN work again |

### Audit trail and backups

Record enrollments, signing events, generation numbers, revocations, conflicts, reasons for denial and failed updates. Aggregate denials and retain node and rule IDs only as needed. The proposed initial retention period is 30 days. Store the encrypted backup of the owner key, the renewal authority's highest generation and the database separately. After restoring from backup, confirm the latest generation through an independent channel. Maintain a management path outside the VPN for recovery drills.

## 12 Implementation and least privilege

The table proposes a future component layout. v0.4.1 combines several roles in one Rust CLI and implements the optional Worker in JavaScript. Verify every request across process boundaries and review each privilege increase.

### Component responsibilities

| Component | Main responsibilities | Constraints |
|---|---|---|
| `apps/cli`, `apps/agent` | User operations, enrollment requests, configuration retrieval and status display | Expose no API for reading WireGuard private keys |
| `apps/engine` | WireGuard, ACLs and flow tracking | Receive the TUN file descriptor. Run without host administration privileges |
| `apps/net-helper` | Limited Netlink and TUN operations | Restrict supporting logic to signature verification, fixed-format IPC and validation of permitted operations |
| `apps/control` | Enrollment and distribution APIs, SQLite for the self-hosted service | Hold neither owner nor renewal private keys |
| `apps/owner`, `apps/renew` | Offline signing and online lease renewal | Use separate binaries, accounts and keys |
| `crates/policy`, `crates/format` | ACL evaluation, document validation and generation comparison | Keep decision logic in pure functions wherever possible and separate it from network I/O |

### Defensive coding practices

- Use `forbid(unsafe_code)` by default in project code. Isolate any exceptions needed for OS integration in small modules and document the safety rationale and tests. Audit unsafe code in dependencies as well.
- Avoid panics and unbounded allocation when processing external input. Test limits are 1 MiB per document and 1,024 ACL rules. Node limits are 256 for v1, 24 for v2, 64 for v3 and 16 for a v3 network with a relay. Reject the entire update and log an error if it exceeds a limit.
- Assign each service a dedicated UID, restrict write access and drop unnecessary privileges. Check whether the target kernel supports seccomp and Landlock. Disable core dumps for processes that handle private keys.
- Use Unix sockets for privileged helper requests. Never accept arbitrary paths, commands, routing table numbers or file descriptors from callers. Chapter 24 covers the separate loopback console.

### Release integrity

[Verify the archive](release.md) before extraction. On x86-64 Linux, compare `nagiori-0.4.1-linux-x86_64.tar.gz` against `nagiori-0.4.1-SHA256SUMS.txt`. The checksum detects file changes. The release lacks a publisher signature.

CI uses locked dependencies and runs cargo-audit, Clippy and tests. Future releases should add cargo-deny, a software bill of materials and signed artifacts. Use a signing key separate from the owner key. Verify signatures and minimum versions before updating.

## 13 Acceptance tests and pass criteria

Create the three nodes from Chapter 08 in isolated Linux network namespaces. Set up a separate test LAN, existing routes and firewall rules, the distribution server and the renewal authority. Use only synthetic test data when inspecting traffic contents.

### Required tests for the initial release

| ID | Procedure | Pass criteria |
|---|---|---|
| T01 | Capture DNS settings, firewall configuration, routes and routing rules. Connect and disconnect twice | Only declared changes appear during a connection. All additions are gone after shutdown. DNS and firewall settings remain identical |
| T02 | Use 100.100.0.0/20 on the LAN. Start the VPN with a different range, then try a range that overlaps an existing route | LAN SSH sessions continue. The node reports the conflicting destination and rejects the overlap before making any changes |
| T03 | Check the four flows from Chapter 08 at both endpoints. Then apply an empty ACL | Results match the table. Only replies can pass in the reverse direction. With an empty rule list, both new and existing traffic stop |
| T04 | From a test peer, send packets claiming another node's source IP, packets addressed to the LAN and fragmented packets | None of these inner packets reach the TUN interface |
| T05 | Supply unsigned documents, documents from another network, older generations, different contents for the same generation and expired documents | The node rejects all of them without extending the current lease |
| T06 | Remove a node. Test destinations that receive the update and those that miss it. Return HTTP 403 to the removed node | Existing traffic stops on application of the new generation or at expiry. A node receiving 403 stops immediately |
| T07 | Force a crash at each stage of configuration application. Test restarts, clock changes and resume from suspend | No accepted generation rolls back, no expiry is extended and no routes belonging to others are deleted |
| T08 | Test different MTUs, values above the limit, large TCP transfers and UDP datagrams at size boundaries | The node rejects excessive values, transfers data within supported sizes and reports the relevant limits for diagnosis |
| T09 | Reuse an invitation, add a node only on the distribution server and try local operations from UIDs with different CLI permissions | The system rejects duplicate enrollment, traffic with nodes missing from the signed manifest and unauthorized local operations |
| T10 | Exceed the limits on flow table entries, input size and simultaneous enrollment requests | Processes keep running and reject unverified traffic |

### Criteria for a public beta

Also run the tests in Chapter 33 across NAT types, blocked UDP, network switches and relay outages. Verify that ACLs remain in force and the relay sees no application plaintext. Record build, setup, steps and observations.

## 14 Performance evaluation and optimization priorities

First measure how much time the system spends on cryptography, packet I/O, and ACL evaluation. Establish a reproducible baseline and keep the security requirements fixed throughout optimization.

### Benchmark conditions

| Item | Method |
|---|---|
| Systems to compare | Compare ordinary IP traffic, WireGuard in the Linux kernel, the candidate userspace WireGuard implementation on its own, and Nagiori. |
| Traffic | Test single-stream and multistream TCP, small, medium, and near-maximum UDP payloads, and bidirectional traffic. Report direct and relayed results separately. |
| Environment | Record the CPU, core count, NIC, OS, cryptographic instruction support, MTU, offload settings, ACL count, physical path, and packet loss rate. |
| Measurements | After a 10-second warm-up, run five 60-second trials. Record the median and variability, RTT at p50, p95, and p99, packet loss rate, CPU time, and memory usage. |
| Evaluation | Compare results on identical hardware with the same inner packet size. Run the regression tests in Chapter 13 before and after each optimization. |

### Evaluating the initial performance targets

The provisional throughput targets are 0.95 Gbps on 1 GbE, 2.3 Gbps on 2.5 GbE, and 9 Gbps on 10 GbE. For a direct connection on a dedicated LAN, aim for a median increase in RTT of at most 100 µs over the ordinary IP path and idle CPU usage below 1% of one core. These targets exclude relayed traffic.

These estimates predate hardware selection. On 1 GbE in particular, frame and tunnel overhead may put 0.95 Gbps out of reach for TCP goodput. Report the theoretical limit and express throughput as a fraction of the measured throughput for both ordinary IP and kernel WireGuard. Set formal acceptance thresholds once measurements are available.

### Before adding implementation complexity

1. Try buffer reuse, elimination of unnecessary copies, and batching of sends and receives. Measure each small change separately.
2. Try UDP GSO/GRO and multiple queues. Check that validation still covers every packet when the stack coalesces incoming packets.
3. Weigh the privileges, NIC support, and maintenance burden of io_uring and AF_XDP. Adopt changes only when they show a clear benefit.

> **Cryptography**\
> The prototype preserves the WireGuard wire format. Manual distribution in Chapter 17 and automatic exchange in Chapter 20 are experimental. Measure the costs of initialization, rekeying, and signature verification separately from steady-state forwarding performance.

## 15 Development plan and design review

v0.4.1 prototypes features from phases A–C. Chapters 26–27 list the gaps. Evaluate phases B and C against Chapters 13 and 33. Track implementation and acceptance results separately.

### Completion criteria by phase

| Phase | Deliverables | Criteria for advancing |
|---|---|---|
| A · Proof of concept | Two Linux nodes, interoperability with existing WireGuard implementations, TUN, and an unprivileged engine | Demonstrate key-to-source binding, inbound ACL enforcement, file descriptor passing, and route restoration. |
| B · Initial release | Three-node configuration, signing CLI, lease renewal, distribution API, and Minimal mode | Pass T01–T10. Record the results of compromise and recovery exercises. |
| C · Public beta | NAT traversal, encrypted relaying, path switching, diagnostics, and deployment instructions | Test connectivity in restricted environments. Record baseline performance and resolve serious findings. |
| D · Stable release | Fuzzing, update and recovery tests, an external audit, and a channel for vulnerability reports | Resolve release blockers and publish retest results and known limitations. |

### Questions to resolve before a stable release

- **Networking library** — Check whether the actual API can identify an authenticated peer. Compare the maintenance status, audit history, and open source licenses of candidate dependencies.
- **Renewal procedures** — Assess whether the target environment can tolerate a revocation delay of up to 24 hours and owner approval every 30 days. Running distribution and renewal on one machine simplifies deployment but weakens isolation if either service is compromised.
- **Target environment** — Set minimum supported Linux distribution and kernel versions, define trust requirements for time synchronization, and document how to re-enroll after a restore. Review IPv6, other operating systems, and management console privileges separately.

### References

- [WireGuard Protocol & Cryptography](https://www.wireguard.com/protocol/) and [Cryptokey Routing](https://www.wireguard.com/#cryptokey-routing) — Handshakes and peer identification
- [Linux TUN/TAP](https://docs.kernel.org/networking/tuntap.html) and [Linux IPv4 sysctl](https://docs.kernel.org/networking/ip-sysctl.html) — Interface and host behavior
- [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949), [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052), and [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) — CBOR, COSE, and TLS 1.3
- [RFC 8489](https://www.rfc-editor.org/rfc/rfc8489), [RFC 8899](https://www.rfc-editor.org/rfc/rfc8899), [RFC 6891](https://www.rfc-editor.org/rfc/rfc6891), and [RFC 7766](https://www.rfc-editor.org/rfc/rfc7766) — STUN, path MTU, EDNS, and DNS over TCP

## 16 Phased adoption of post-quantum cryptography

Two risks motivate these changes. An attacker could record traffic today and decrypt it in the future. Future signature forgery could also let an attacker change node membership or ACLs without authorization. The design addresses both network traffic and configuration approval.

### Enrollment requirements for v1 and v2 (see Chapter 19 for v3)

| Item | v1 disabled | v2 required |
|---|---|---|
| Selection | Compatibility mode. The default for the original CLI and existing state. | The owner, renewal authority, and every node explicitly select this mode at initialization. |
| Manifest and lease | Each carries an Ed25519 signature. | Each carries both an Ed25519 and an ML-DSA-65 signature. Verify all four signatures. |
| Traffic | WireGuard with X25519 | WireGuard with X25519 plus a pairwise pre-shared key (PSK) established with ML-KEM-768 |
| Trust anchor | Network ID and the owner's Ed25519 public key | The same values plus the owner's ML-DSA public key. The owner approves both public keys of the renewal authority. |
| Network size | 1–256 nodes | 2–24 nodes. The document size limit also applies because the manifest carries ciphertexts for every pair. |

In v2, the owner and the renewal authority each generate two independent signing keys. Each node generates separate WireGuard and ML-KEM key pairs, the latter for key encapsulation. Verify public keys through an independent channel. Never change the trust anchor solely on the strength of a distributed file.

### Preventing signature scheme changes

The signed data includes the document type, a string identifying the scheme, the version, network ID, generation, and validity period. The manifest also covers the delegated keys and network configuration. The lease includes the manifest hash. Both algorithms sign the same data.

The recipient selects the verification scheme from its local enrollment state. It rejects mixed versions, a missing signature, mismatched keys, and unknown schemes. There is no negotiation to switch schemes automatically. Run legacy versions on a separate network if they must coexist.

> **Selecting a mode**\
> In the prototype CLI, `nagiori demo --pq required --dir lab` creates a new three-node configuration. Omitting the mode selects v1. There is no operation that accepts existing v1 data unchanged as v2.

## 17 Pairwise key establishment

In v2, the signed manifest carries ML-KEM ciphertexts before traffic begins. Anyone with the public key can generate a ciphertext, so the owner must verify its source.

### Distribution example with three nodes

| Step | Procedure | Checks |
|---|---|---|
| 1 · Prepare | Sort node IDs in ASCII order. The earlier ID in each pair is the sender. | The three pairs are admin → laptop, admin → server, and laptop → server. Network traffic itself is bidirectional. |
| 2 · Generate | The sender encapsulates a key with the peer's ML-KEM public key, using fresh randomness for each pair. | The ciphertext is 1,088 bytes and the shared secret is 32 bytes. Keep the secret out of the output document. |
| 3 · Verify | An offer is the complete set of ciphertexts from one sender. The owner verifies the fingerprint displayed on the originating node through an independent channel and pins it. | Sign only when all sender fingerprints match, every pair is covered, and the key epochs agree. |
| 4 · Accept | Verify all signatures. The sender reads its stored key material and the recipient decapsulates with its private key. | Verify the key confirmation HMAC. A missing or mismatched secret file prevents forwarding from starting. |
| 5 · Connect | Configure WireGuard with a 32-byte PSK for each peer. | Require a key for every peer. Reject missing, extra, duplicate, or all-zero keys. |

### Separating key purposes

Encode the scheme, network ID, both owner public keys, key epoch, each node's ID, virtual IP and two public keys, and the ciphertext in the prescribed order. Use the SHA-256 digest of this encoding as the HKDF salt to extract an intermediate key from the ML-KEM shared secret.

Use separate HKDF-SHA-256 expansion labels to derive the WireGuard PSK and the HMAC-SHA-256 confirmation key. Compute the confirmation HMAC over the digest above. The sender must protect the stored intermediate key as carefully as the PSK. Checking the confirmation value alone cannot authenticate the sender.

> **Standards and implementation**\
> ML-KEM-768 follows [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203), ML-DSA-65 follows [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204), and HKDF follows [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869). The offer distribution procedure is specific to this prototype and has undergone neither an independent audit nor FIPS certification.

## 18 Key rotation, migration, and acceptance criteria

In v2, the configuration generation and the pairwise key epoch advance independently. This lets the owner make ACL-only changes without requiring every node to generate new keys each time.

### Choosing an update procedure

| Operation | Required changes | Acceptance criteria |
|---|---|---|
| Renew a lease | Attach a new lease with both signatures to the same manifest. | Preserve established flows and stop forwarding if the lease expires. |
| Change the ACL | Increment the configuration generation. Reuse the complete set of offers. | Evaluate traffic under the new rules. Existing connections retain no obsolete permissions. |
| Rotate pairwise keys | Increment the epoch and regenerate every pair. Recheck every sender's fingerprint and increment the configuration generation. | Reject replacement within the same epoch and rollback to earlier epochs. Reconnect with the new keys. |
| Remove a node | Prepare the next epoch with the remaining nodes. In an emergency, distribute deny rules for both directions first. | Deny access to the removed node. Recreate the TUN interface if necessary. |
| Migrate from v1 | Re-enroll everyone with a new trust anchor, separate state directories, and non-overlapping addresses. | v2 nodes reject v1 documents and documents with missing signatures. Shut down the old configuration after migration. |

### Limits of the guarantees

- **Forward secrecy** — An attacker may recover the additional PSK from the recipient's long-term ML-KEM private key and a recorded ciphertext, or from the sender's intermediate key if it still exists for that epoch. There is no guarantee of forward secrecy against quantum attacks.
- **Revocation delay** — A lease can last up to 24 hours. A node cut off from updates may retain its previous permissions. Maintain independent ways to notify nodes of configuration changes and stop traffic in an emergency.
- **Scope** — WireGuard keeps its existing handshake. Protect node secrets, traffic metadata, management APIs and software update channels separately.

### Further testing

Run the tests in Chapter 13 for both v1 and v2. Before deploying in production, verify secure key storage and disposal, audit upstream implementations, measure downtime as nodes join or leave, and test interoperability across implementations. The next chapter covers v3, which experiments with automatic rekeying.

## 19 Enrolling a new v3 network and establishing trust

Initialize with `--pq auto` to use v3 automatic key exchange. The owner still approves nodes and signs manifests. After manual enrollment and initial snapshot acceptance, nodes can use [mTLS sync](sync.md) or continue receiving signed files.

### Participants and signing responsibilities

| Role | Initial enrollment | Checks before connecting |
|---|---|---|
| Owner | Generate Ed25519 and ML-DSA-87 keys offline. Verify the network ID and both public keys through an independent channel. | Include the node list, ACL, both public keys of the renewal authority, and the rekey interval in the manifest. Sign it with both algorithms. |
| Renewal authority | Generate two signing keys of its own in an environment isolated from the distribution service. Register the public keys with the owner. | Verify both owner signatures and sign the lease for the approved manifest with both algorithms. |
| Node | Pin both owner public keys. Generate the node's traffic and authentication keys and give the public keys to the administrator. | Verify all four signatures across the manifest and lease, the generation, the validity periods, and the node's own enrollment. Reject the snapshot if even one signature is missing. |

### Signed node list

- **Size limits** — A network supports 2–64 nodes with fixed endpoints or 2–16 nodes with a relay. Signed documents have a 1 MiB limit. Reject oversized documents even if the node count is within range.
- **Public keys** — Each node's `public_key` is its WireGuard public key. The `auth_key` field is the hex encoding of a 32-byte Ed25519 public key followed by a 2,592-byte ML-DSA-87 public key. The owner verifies the binding between the node ID and both fields through an independent channel.
- **Endpoints** — Register an IPv4 address and port for every node. With the relay configuration in Chapter 22, these serve as logical destinations. v3 requires no v2 offer generation or fingerprint pinning. Neither the manifest nor the node's state file stores pairwise shared secrets.

> **Migration requires re-enrollment**\
> Leave the existing v1 or v2 state intact and initialize the owner, renewal authority, and all nodes for v3 in separate state directories. Nagiori never upgrades a legacy mode automatically or switches modes after a failed connection. Use distinct network IDs and virtual IPs while the networks coexist. Shut down the old configuration once migration is complete.

## 20 Automatic key exchange between nodes

Compare the two node IDs in ASCII order. The node whose ID comes first acts as the TLS client. With fixed endpoints, peers use the same port number for TCP and UDP at the remote endpoint. With a relay, both nodes initiate outbound connections to it. Key exchange traffic is independent of application access permissions.

### Verifying the peer and configuration on each exchange

| Step | Checks | Result |
|---|---|---|
| 1 · Key agreement | Use TLS 1.3 with OpenSSL 3.5. Restrict the key exchange group to `SecP384r1MLKEM1024`. | Combine P-384 and ML-KEM-1024. Disable TLS session resumption so each exchange uses fresh ephemeral keys. |
| 2 · Mutual authentication | Both nodes present self-signed Ed25519 certificates. Each verifies that the peer's public key matches the signed node list. | Bind the TLS peer to an enrolled node ID. |
| 3 · Additional signatures | Both nodes use TLS exporter output dedicated to authentication. They sign and verify ML-DSA-87 proofs bound to the manifest hash, both node IDs, and the direction of transmission. | Prevent reuse of a proof from a different configuration generation, peer, connection, or direction. |
| 4 · PSK derivation | Derive a 32-byte WireGuard pre-shared key (PSK) from a separate TLS exporter output. | Apply the PSK only to the verified peer and keep it in memory only. |

### Key lifetime and failure handling

Set the rekey interval at signing time with `--rekey-seconds`. The default is 120 seconds and the allowed range is 5–3,600 seconds. If rekeying fails, retry the exchange. Stop traffic to and from that peer three intervals after the start of the last successful exchange. With the default interval, the limit is 360 seconds. Block application traffic until the first successful exchange.

Rekeying within the validity window preserves authorized flows. A change in configuration generation resets keys and flows for all peers. Lease expiry stops traffic regardless of the time remaining on pairwise keys.

> **Limits of the guarantees**\
> The aim is to limit the impact on past traffic if long-term keys leak in the future. The procedure combining [TLS exporters](https://www.rfc-editor.org/rfc/rfc8446#section-7.5), additional signatures, and WireGuard is an experimental design specific to Nagiori. It has yet to undergo an independent audit. There is no guarantee of forward secrecy against quantum attacks.

## 21 Access changes and local approval on each node

In v3, each node verifies the network owner's signature and separately checks that the requested access falls within the limits set by its local administrator. The inbound and outbound permissions the node first accepts establish its initial access ceiling. Subsequent checks use the most recently applied permissions as the baseline.

### Reading rule changes in terms of effective access

The owner reviews changes before signing, and each node reviews them before acceptance. Evaluate the ACL from top to bottom and compare the results, accounting for the first matching rule and changes in group membership. Identify gains and losses of access by node ID, direction, protocol, and port range. Both `nagiori review` and `nagiori up --dry-run` leave state unchanged.

```text
nagiori review --state owner --config network.json
nagiori review --state node --snapshot snapshot.json
```

| Example change | Effect on access | Node decision |
|---|---|---|
| Reorder rules | The rule order changes, but the permitted peers and ports stay the same. | No approval for expanded access is necessary. The node still verifies the signatures and generation. |
| Remove a permission | Block connections from laptop to server on TCP port 443. | Accept the restriction and lower the ceiling. Restoring access later requires approval. |
| Change group membership | Adding laptop to trusted gives it access to TCP port 22 on server, which was previously blocked. | Each node needs approval if the change exceeds its own ceiling, outbound on laptop and inbound on server. |

### When a change exceeds the ceiling

An affected node stops forwarding even if the signatures are valid. It keeps the current ceiling and records the highest generation seen to prevent rollback to an older configuration.

With the engine stopped, the node administrator inspects the changes using `nagiori review`. If the administrator agrees to the additional access, they set the DIGEST variable to the displayed digest and run the following command to approve it.

```text
nagiori approve --state node --snapshot snapshot.json --digest "$DIGEST"
```

> **Operational considerations**\
> If the initial configuration is too permissive, the ceiling cannot block traffic within that scope. Reviewing changes on each node takes time, and approval at just one end may leave the connection blocked. The ceiling also loses its protective value if an attacker gains administrative privileges on the node or compromises its state file.

## 22 NAT traversal and automatic path selection

Automatic NAT traversal in v0.4.1 requires a relay reachable by both nodes. In v3, pass the relay’s IPv4 address and port to `nagiori sign` with `--relay`. Nodes connect to that port over TCP and UDP. Receiving a connection request does not trigger path discovery.

### Signed configuration and observed addresses

A relay configuration supports 2–16 nodes and an inner MTU of 576–1,280 bytes. Each node retains a unique `endpoint` as its logical destination. The addresses the relay observes after NAT translation serve as temporary candidates. The signed binding among each node's ID, virtual IP, and WireGuard public key stays intact.

| Phase | Node behavior | Basis for the decision |
|---|---|---|
| 1 · Registration | Return the nonce and observed address received from the relay over the same UDP socket. | Verify the HMAC with the node's ticket and confirm a response from the source address. |
| 2 · Key exchange | Both nodes connect to the relay over TCP and establish end-to-end TLS as described in Chapter 20. | Verify the approved peer and configuration generation. Derive the WireGuard PSK and path validation key from separate TLS exporter outputs. |
| 3 · Reachability check | Exclude addresses in the virtual IP range and ports below 1,024 from the candidates. Send a UDP packet containing a nonce directly to the peer. | Authenticate the response with the path validation key and check its source, nonce, and sequence number. |
| 4 · Path selection | Send ciphertext through the relay until the direct path is verified, then send it directly between nodes. | When the direct path expires, return to the relay if its registration is still valid. |

### Path switching and stop conditions

Check the direct path every 2 seconds. It expires 6 seconds after the last successful check. Request a response from the relay every 4 seconds and re-register after 15 seconds without a response. Setting `--relay-only` on a node disables direct candidate exchange and reachability checks and routes all data through the relay.

> **Failure handling**\
> During a relay outage, a verified direct path remains usable while it responds and the manifest, lease and keys remain valid. Rekeying still requires TCP to the relay. Stop forwarding if both paths fail or any deadline expires. Networks blocking all UDP are unsupported.

## 23 Relay deployment and operation

The relay listens on TCP and UDP on a reachable host. A separate ticket shared with each node authenticates access to the relay. Keep the owner's signing keys, node authentication private keys, and WireGuard PSKs off the relay.

### Creating and distributing tickets by role

```text
nagiori relay-init --config network.json --dir tickets
nagiori relay --listen 192.0.2.1:52200 --tickets tickets/relay.json
```

1. **Administrator** — Use the same node list the owner will sign to generate a unique 32-byte ticket for each node. Give each node only its own file over a separate channel with authentication and encryption.
2. **Relay administrator** — Protect `relay.json`, which contains every node's ticket. In this example the relay listens on TCP and UDP port 52200. Replace 192.0.2.1, a documentation address, with the actual deployment address.
3. **Node administrator** — Verify the relay endpoint signed by the owner and specify the node's ticket at startup. Carrying traffic on Linux also requires TUN and route setup.

```text
nagiori up --state admin --snapshot snapshot.json \
  --ticket tickets/admin.ticket --dry-run
```

### Data handled by the relay

| Transport | Authentication and forwarding | Limits |
|---|---|---|
| TCP | Join streams from two nodes that have selected each other. TLS terminates at the nodes. | From connection acceptance, allow 1.75 seconds for pairing and 4 seconds for transfer completion. Limit each direction to 64 KiB. |
| UDP | Forward packets to authenticated registered endpoints, notify nodes of candidates, and deliver WireGuard ciphertext to nodes. | Expire registrations, check for duplicate sequence numbers, and limit the number of packets sent and received. |

The relay can see node IDs, source addresses, timestamps, and traffic volumes. Reissue compromised tickets and update the relay's list to block connections using old tickets. Follow Chapter 06 to revoke VPN membership.

For a demo, `nagiori demo --dir lab --pq auto --relay 192.0.2.1:52200` automatically generates `lab/relay.json`, `lab/admin.ticket`, and the other ticket files. Never distribute the entire lab directory because it contains secrets for every role.

## 24 Reviewing ACLs in the local management console

Before changing a configuration, administrators can check which nodes would gain access to which services. The local `--snapshot` viewer lets administrators inspect signed configurations and prepare unsigned proposals on the node.

```text
nagiori console --state lab/admin --snapshot lab/snapshot.json
```

### Access and authentication

The console listens only on `127.0.0.1`. By default, the OS selects an available port. Use `--port` to specify one if needed. Open the displayed URL in a browser on the same node.

At each startup, the console generates a token and passes it to the browser in the URL fragment (the part after `#`). The browser attaches a Bearer token to API requests. Never share the URL or expose the console through a forwarding service. Consider who can see the node's screen or browser history.

### From draft to distribution

| Action | What to check | Result |
|---|---|---|
| View with GET | Read the node list and ACL from the verified snapshot. Confirm the target and generation. | The console shows a configuration summary. It does not monitor live connections. |
| Review changes with POST | Validate the draft ACL and calculate the difference in effective access. | Identify affected nodes and services after accounting for rule order and group membership. |
| Save JSON | Check that the changes stay within the intended scope. | Download the draft in the browser and give it to the owner. |

For example, expanding access to TCP port 22 from administrative nodes to all nodes allows previously blocked connections from ordinary nodes. Review the additional permissions before handing over the draft, even if the number of rules stays the same.

> **Who finalizes changes**\
> The snapshot viewer cannot sign, approve or apply changes or rewrite private keys. The owner reviews the draft in the CLI and signs a new generation. The renewal authority issues a lease and delivers the snapshot by file or [sync](sync.md). Chapter 21 covers local approval.

### Membership management in v0.5.0-rc.1 (G03)

The [membership console](management.md) fixes one role at startup. The offline owner issues single-use invitations, checks the application fingerprint through an independent channel and reviews changes to effective access before signing an addition or removal. The publisher uses a separate mTLS session to list, export or reject applications, publish signed changes, activate approved devices and disable API access. Nodes still approve expanded access locally.

The publisher sees the published generation, lease expiry and counts of active and disabled API credentials. These counts cannot establish whether a peer has fetched or applied a change or is connected.

### Disposable local lab

[`make dev`](development.md) starts five loopback consoles for the owner, publisher, administrator, operator and viewer. Miniflare runs the Worker, D1 and the notification object. A local TLS gateway checks client certificates against a temporary CA. The sample network has three members and one pending application. Press Ctrl+C to stop the services and remove the lab. Keep session URLs private. The lab brings these roles together only for testing.

### Organization boundaries and device reports (G04, G05)

[Organization mode](organizations.md) can serve several networks from one Worker. Each network has a dedicated HTTPS hostname, D1 database, client certificate issuer and pair of owner keys. At the edge, use the verified mTLS issuer key identifier and HTTPS origin to select a route. Check its organization, network, issuer, origin and owner pin against D1. Isolate queues, audit records and optional WebSocket objects by network. Check the object ID and session scope again after hibernation. For the original single-network mode, leave the D1 identity table empty. Reapply the schema in both modes before upgrading.

The remote management roles use dedicated mTLS certificates. A `viewer` reads summaries, an `operator` can also fetch and reject applications or disable API access, and an `administrator` can additionally manage other team roles. None of these roles can sign or publish configurations. Keep the offline owner and the publisher separate.

A network can require MFA for all three roles and the publisher. The external identity provider authenticates the user and issues a short-lived access token bound to the mTLS leaf certificate (RFC 8705). The Worker verifies the signature with pinned provider keys and checks the issuer, token lifetime, MFA claim and certificate binding. The audience must match the network origin exactly. Authentication must be less than five minutes old. A token grants no role. The network's D1 requirement and Worker policy must agree before management requests can proceed.

In organization mode, a node can set `"report_status": true` in its [sync configuration](sync.md) to report the exact ETag after local verification and acceptance. Compare the latest report with the current snapshot, including lease renewals. If a node sends no report, whether it applied the snapshot remains unknown. A report is an endpoint claim and cannot establish tunnel connectivity or extend authorization.

### Restore protection and release verification in development builds (G05, G06)

Before restoring D1, [quarantine the affected network](recovery.md) at the Worker, drain active requests and preserve external evidence. Verify the exported copy against a trusted checkpoint before and after committing a new random recovery marker. An expired lease requires a fresh signed renewal on the same authorized manifest. The Worker checks the external marker, generation and audit floors, lease issue time and MFA requirement. Advance the external record after revocations. Changes since the last checkpoint require independent reconciliation.

Release tags also require Worker and sync tests. The publisher signs GitHub provenance for the archives and checksum file. Verify each signed subject against the workflow, tag and commit before publication. Users can [verify a download](release-verification.md) offline with independent trust material and [check host cleanup](platform-check.md) without including addresses in reports. Native code signing, notarization, privilege separation and independent audits remain separate acceptance requirements.

## 25 Connecting on Windows and macOS

Windows and macOS use their native virtual network interfaces. Both platforms share the code for WireGuard, signature and expiry checks, ACL enforcement at both ends, and v3 connections with fixed endpoints or a relay. Chapter 09 describes the Linux design.

### Platform setup and cleanup

| Platform | Before startup | Adding and removing routes |
|---|---|---|
| Windows | Obtain an authentic, signed copy of `wintun.dll` separately and put it in the same protected directory as the matching `nagiori.exe`. Administrator privileges are required. | Check the Wintun adapter GUID and interface index, then create routes in the NetTCPIP ActiveStore. Recheck the attributes of the routes created at startup before removing them on exit. |
| macOS | Use the built-in utun interface and root-owned state. Start with sudo. With the default `mesh0` setting, the OS chooses an available utun name. | Create a dedicated utun interface and add a host route for each node. On exit, remove routes in reverse order, only if their destination and interface still match the values used at creation. |

### Acceptance tests on physical machines

1. **Before changes** — Record existing IPv4 addresses, routes, default gateway, DNS settings, and firewall configuration. Run `nagiori up --dry-run` to check for conflicts and verify the MTU and the /32 addresses of the local node and its peers.
2. **While connected** — Test UDP traffic to fixed endpoints and connections through the signed relay endpoint separately. Check that the existing LAN remains accessible. Verify allowed and denied traffic, rekeying, and key expiry.
3. **After shutdown** — Stop the process with Ctrl+C and confirm that the virtual interface has been released and routes restored. Check that routes modified by other software remain intact. Separately check for leftover settings after forced termination or a reboot.

> **Validation status**\
> Windows and macOS are build targets. Connectivity, driver behavior, and route restoration still await verification on physical machines. The traffic engine also runs with administrative privileges, so test in an isolated environment where access does not depend on an existing remote management path. Signed installers and persistent services are out of scope.

<a name="gap-list"></a>

## 26 Management and configuration gaps

Rev. 0.5 reviews [v0.4.1 at `d7bd567`](https://github.com/penguin425/nagiori/tree/d7bd56774663d1e066d42ac3345a05a906d890269c14e7e978feea6e6c964e03). The version numbers refer to the design and the software respectively. The right-hand column in Chapters 26–27 defines work still to be accepted.

**v0.4.1 baseline · 0 of 12 complete.** Six gaps have a partial implementation, two have only prerequisites in place and four are unimplemented. Completion requires all listed conditions and the corresponding tests in Chapter 33. The review calls for changes and a repeat assessment.

| ID and priority | Evidence in v0.4.1 | Completion criteria |
|---|---|---|
| G01 · P0 Enrollment | **Unimplemented.** Manual key registration and initial acceptance | Consume an invitation once, prove possession of the device keys and obtain independent owner approval. Withhold snapshots and candidates while pending. |
| G02 · P0 Distribution | **Partial.** Operators renew and publish. Enrolled nodes fetch signed snapshots over mTLS. | Isolate automatic renewal, protect the accepted generation and keep legitimate updates available. Distinguish renewal, revocation and additional access. |
| G03 · P1 Console | **Partial.** The local console previews ACL changes and exports drafts. | Show enrollment, revocation and effective permissions by role. Distinguish fetched, pending, applied and connected states. |
| G04 · P1 Tenant isolation | **Unimplemented.** Each network has its own deployment. | Enforce organization, network and role boundaries across data, notifications, caches and audit records. |
| G05 · P1 Recovery | **Partial.** Signed removals, local generation checks and expiry | Track revocation at each peer. Exercise outages, key loss and restoration without rollback or extending trust. |
| G06 · P1 Platform assurance | **Partial.** Linux traffic tests and desktop builds with checksums | Demonstrate cleanup and privilege separation on supported systems, authenticate the publisher and resolve significant independent audit findings. |

P0 covers the isolated, relay-free demonstration. P1 is required before operating a multi-tenant service. P2 extends connectivity. These priorities do not authorize production use.

<a name="connection-gaps"></a>

## 27 Connectivity and relay gaps

**A direct data path can still depend on a relay.** In v0.4.1 relay mode, the relay supplies observed endpoints and carries end-to-end TLS over TCP for the initial key exchange and every rekey. WireGuard data can move to direct UDP. Fixed endpoints can avoid the relay when a peer is already reachable over TCP.

| ID and priority | Evidence in v0.4.1 | Completion criteria |
|---|---|---|
| G07 · P0 Requests | **Partial.** Outbound polls deliver signed requests. Optional WebSockets prompt another poll. | Enforce fair admission, expiry, revocation and replay protection across restarts. A request alone must never authorize traffic. |
| G08 · P0 NAT traversal | **Prerequisite only.** Peers verify relay-observed IPv4 paths after key exchange. | Without a relay, exchange consented LAN and STUN candidates and confirm two-way UDP reachability on the same socket with bounded traffic. |
| G09 · P0 Direct rekey | **Prerequisite only.** Fixed and relayed TCP support authenticated v3 rekeying. | Behind two compatible NATs, complete the first exchange and two rekeys directly. After setup, maintain an authorized flow without coordination or STUN until a validity limit applies. |
| G10 · P1 Path policy | **Partial.** One signed relay, direct checks, fallback and local `--relay-only` | Enforce signed direct-only, relay-allowed and relay-only policies across failure, failover, interface changes and recovery. Explain stops. |
| G11 · P2 Relay options | **Unimplemented.** The existing relay needs TCP and UDP. | Test opt-in peer, operator and HTTPS relays separately, including UDP outages. Preserve end-to-end protection and path restrictions. |
| G12 · P2 Addressing and MTU | **Unimplemented.** IPv4 and a configured MTU | Verify IPv6 and path MTU discovery per link. Require explicit permission for PCP, NAT-PMP or UPnP port mapping. |

### Implementation order

Protect distribution and notifications first (G02, G07). Then add enrollment (G01), candidate validation (G08), direct key exchange (G09) and signed path policy (G10). Finish tenant controls, operator tools, recovery, device tests and external review before offering a service. Evaluate each P2 option separately.

## 28 Control services and VPN traffic

### How v0.4.1 works

After manual enrollment, an administrator can distribute files or use [outbound synchronization](sync.md). Each network has a dedicated Worker, D1 database and hostname. The publisher and each node use separate client certificates. The Worker checks the certificate information supplied by the TLS terminator, the enrolled fingerprint and the permitted role. A client-supplied identity header carries no authority.

| API in v0.4.1 | Effect |
|---|---|
| `POST /v1/publish` | The publisher submits an owner-signed manifest and a signed lease. The Worker checks structure and consistency. Nodes independently verify both signatures on each document. |
| `GET /v1/sync` | A member checks for snapshot changes and its own pending requests. The default poll interval is 60 seconds plus jitter. |
| `GET /v1/snapshot` | A member fetches the signed snapshot. The node processes the current configuration before acting on notifications. |
| `POST /v1/requests` | An enrolled node submits a signed, expiring connection request. Acceptance gives no guarantee of delivery. |
| `GET /v1/events` | Optional WebSocket upgrade. A hibernating Durable Object can send a `sync` hint. HTTPS polling continues if hints are lost. |

Polling alone needs no Durable Object. The service can see network membership, public keys, ACLs, request metadata and timing. The owner, renewal authority and nodes keep their private keys. Application data travels between WireGuard peers, directly or via a relay.

### Proposed deployments

Keep offline file delivery available. A self-hosted HTTPS service with SQLite and a hosted service with D1 should enforce the same admission rules. Neither a multi-tenant service nor a general-purpose self-hosted control server ships in v0.4.1.

A separate operator portal could use [Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/) and [Access](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/). Keep the local console on loopback. Portal login, API credentials, VPN membership and permission to reach an application are four independent decisions.

## 29 Enrollment, distribution and revocation

### Single-use invitations in development builds

The offline owner signs an invitation for one new node ID, the HTTPS origin and the current network generation and manifest hash. The invitation lasts at most ten minutes. The Worker checks the token against its signed digest, verifies the owner's signatures and the applicant's Ed25519 and ML-DSA-87 proofs, and checks that the mTLS certificate matches the application. D1 atomically claims the digest for one application. D1 retains no raw token. Pending applicants receive no snapshots, peer candidates or connection requests.

The owner independently verifies the application fingerprint and reviews the proposed permissions. The offline signature on the next manifest and a separate signed grant bind approval to the exact device and generation. The publisher distributes the signed snapshot with a valid lease before activating the grant. The invited node uses `join-status --snapshot`, `review` and `approve` to establish its initial local baseline. A change to either enrolled VPN key disables the corresponding API credential. Publishing a new generation that removes a device disables all its registered API credentials, including manual registrations. Re-adding the device ID leaves those credentials disabled. See [G01 operations](enrollment.md) for the full procedure.

### Current client behavior

| Event | Decision in v0.4.1 |
|---|---|
| Publish and fetch | An operator runs `renew` and `publish`. A node uses `sync` or `up --sync-config`. Live sync requires a successful initial fetch. |
| Unchanged response | Authenticate and check membership before returning 304. The sync ETag covers the snapshot reference and pending requests. A 304 cannot extend a lease or grant access. |
| New snapshot | Verify signatures, network, generation, hash and validity. Lease-only renewal preserves eligible flows. A new generation resets keys and flows. Stop for review on expanded access. Apply pure revocations without waiting for approval. |
| Denial or outage | HTTP 401 or 403 on sync or snapshot stops that client and its synchronized VPN. A WebSocket failure alone permits polling. Retry transient failures only within the existing validity limits for forwarding. |

### Required safeguards

Separate the renewal process from distribution credentials and storage. Validate the owner's current generation and bind the lease to its hash. Before committing authoritative state, verify both documents against independently trusted keys or require equivalent evidence from an isolated verifier. Advance the generation, membership and snapshot atomically. Identical submissions must be idempotent. Rejected updates must leave the last valid state and the next legitimate publication usable.

On device loss, disable its API credentials, revoke its certificates, remove the node in a signed generation and stop renewing old state. Track application at each peer. An unreachable peer remains unconfirmed. A polling interval gives no revocation guarantee. A lease lasts at most 24 hours and cannot outlive its manifest.

## 30 Outbound requests and NAT traversal

> **Development update beyond v0.4.1 (G08).** [`nat-check` and `observer`](traversal.md) provide an explicit, one-attempt exchange over a shared IPv4 UDP socket. The observer checks the mapped address using a STUN cookie and signs the peer's offer for the requesting node. Both parties sign their consent and fresh challenges with their configured Ed25519 keys. Both must opt into the exact signed LAN pair. No VPN data may flow from this result. The separate G09 requirements in Chapter 31 remain mandatory before activation.

### What a request does today

A device behind NAT obtains notifications through its own outbound HTTPS connection. The sender signs the network, generation, manifest hash, peer IDs, protocol, port, request ID and timestamps with Ed25519 and ML-DSA-87. Both endpoints check the ACL. The recipient verifies both signatures and records accepted IDs locally. A valid request produces a notification only. It cannot start SSH, open a port or establish a UDP path.

Requests live for at most 180 seconds and expire no later than the sender's lease. A recipient can have 16 pending requests. There is no delivery acknowledgment. Disconnection or a crash can cause a missed notification.

### Requirements before attempting a direct connection

1. **Admit fairly.** Check authorization, signatures and validity before assigning shared capacity, or isolate unverified work. Bound work per sender, recipient and network. Keep capacity available for other authorized senders. Record replay decisions durably through expiry.
2. **Obtain consent.** Both peers must agree to this attempt under the current signed policy. Candidate exchange must authenticate the network, generation, manifest, peers, request ID, sequence, endpoints, readiness and expiration. Reject stale or reused information. The v0.4.1 notification API cannot exchange candidates.
3. **Limit destinations.** Use explicitly allowed LAN addresses or externally observed addresses from [STUN](https://www.rfc-editor.org/rfc/rfc8489). Require evidence tying an address to its claimant. Exclude disallowed ports, the local device, loopback, link-local, multicast, broadcast, VPN ranges and private ranges outside explicit local consent. Discard old candidates on network changes.
4. **Confirm reachability.** Use the same UDP socket for discovery and direct checks. Bound candidates, retries, time and bytes. Before address validation, avoid response amplification. Verify a fresh challenge in both directions. Keep the result provisional until peer authentication and the final path check in Chapter 31.

A NAT may assign different ports for different destinations. A valid STUN observation can therefore fail for the actual peer. Report the failure and respect the signed path policy.

## 31 Direct key exchange and relay selection

> **Development update beyond v0.4.1 (G09).** [`up --nat-peer`](direct.md) connects one explicitly selected pair on a signed `direct-only` network. Each peer keeps the UDP socket used for G08 discovery. A bounded byte stream over UDP carries the existing hybrid TLS 1.3 exchange with mutual Ed25519 authentication and ML-DSA-87 proofs. Both peers revalidate the path with separate key material before installing a WireGuard PSK. Subsequent rekeys need no observer. The endpoints stay pinned, so a changed mapping requires a fresh start. QUIC remains deferred. Legacy relay mode still depends on TCP for every exchange.

### Proposed exchange on a verified UDP path

UDP reachability says nothing about TCP reachability or peer identity. In today's relay mode the keys used to validate a direct path come from a prior exchange through the relay. G09 must break this dependency without weakening Chapter 20.

[QUIC with TLS 1.3](https://www.rfc-editor.org/rfc/rfc9001) is a candidate for a feasibility study. Adoption requires all of the following.

1. Negotiate only the existing `SecP384r1MLKEM1024` hybrid group. Require mutual Ed25519 authentication against the approved keys and fresh ML-DSA-87 proofs bound to the TLS exporter, manifest hash, both identities and direction. Disable session resumption and 0-RTT.
2. Derive separate authentication, WireGuard PSK and path validation material. Confirm the authorized peer and generation, then revalidate the actual address pair with the path key. Block application traffic until authentication, ACL, MTU and path checks pass.
3. Check handshake size, amplification limits, packet separation on the shared socket and support on each OS. Subject every changed address, including connection migration, to the same policy and validation. Disable migration if this cannot be enforced.
4. Rekey directly while the configuration and lease remain valid. Never extend the previous key on failure. Stop by the earliest applicable deadline, including three intervals from the **start** of the last successful exchange. If the transport cannot meet a requirement, leave G09 open and reject the weaker negotiation.

### Signed path policy

| Owner policy | Allowed behavior |
|---|---|
| Direct only | No relay registration, key exchange or data via relay. Coordination and STUN may assist discovery. Stop if direct checks fail. |
| Relay allowed | Prefer direct. Use only approved alternatives in the signed order. Return to direct after revalidation. |
| Relay only | No exchange of direct candidates or direct probes. Stop if no authorized relay remains. |
| Adaptive | Each sender can prefer the signed relay over a verified direct path based on quality. Receive checks still apply. |

The [v3 path policy](paths.md) uses signed payload version 4, or 5 for a designated peer relay. Upgrade all clients and the Worker first. A peer relay still requires the operator relay for key exchange. Adding a relay, lifting a direct ban or enabling adaptive routing requires local approval. Multiple operator relays remain a proposal.

## 32 Operations and service costs

### Security review criteria

The following requirements guide review of the proposed service. The first two concern availability. They give no evidence of bypassing node signatures, membership checks or ACLs. Report sensitive findings through the [private reporting process](../SECURITY.md).

| Priority and area | Evidence required for acceptance |
|---|---|
| High · Publication (G02) | Only verified updates can advance authoritative state. Show that a subsequent valid publication succeeds after rejection. |
| High · Queue fairness (G07) | Invalid work cannot consume other senders' reserved capacity. Measure admission and delivery under load. |
| High · Candidate safety (G08) | Require consent, destination validation and traffic limits. Record zero transmissions to prohibited destinations and no amplification. |
| High · Transport change (G09, G10) | Demonstrate cryptographic parity, replay protection and path restrictions across key updates and migration. |
| Medium–high · Session lifetime (G02, G07) | Bound WebSocket lifetime by certificate validity. Recheck membership and revocation before sending hints and on reconnect. Close on denial and measure revocation delay. |
| Medium · Replay state (G05, G07) | Preserve expiration and deduplication across restarts and restore. If time or state is uncertain, suspend affected actions until trusted state is re-established. |
| High · Service readiness (G04, G06) | Prove tenant isolation and recovery on real hosts. Verify publisher signatures independently of checksums and record external audit closure. |

### Isolation and recovery

Derive tenant and network scope from verified identity. Apply it to every operation, cache key, quota and audit entry. Separate viewing, editing, operating and signing roles. Require MFA for sensitive administration. Restore only after reconciling generations and revocations with independent records. Show last sync, actual path and next expiry separately.

A peer relay requires both operator approval and host consent. Restrict it to authenticated peers in the same organization. Explain which addresses, timing and volumes are visible, and cap bandwidth. Under a UDP block, the current relay cannot carry traffic. A future HTTPS relay must preserve end-to-end authentication and carry only protected traffic.

### Budget

At 60-second intervals, 16 nodes make 23,040 polls per day before jitter, including 304 responses. Track Workers requests and CPU, D1 rows read and written, Durable Object activity, reconnections and relay bytes separately. Avoid per-poll writes. Use [current pricing and measured traffic](sync.md) when choosing notifications.

<a name="acceptance-tests"></a>

## 33 Acceptance tests for the proposed design

Keep T01–T10. No additional test passed in full on v0.4.1. The table identifies subsequent development results separately. Each result covers only the stated conditions. See the [verification record](verification.md) for prior measurements.

| Test and scope | Evidence today | Required result in an isolated test |
|---|---|---|
| T11 · G01 | Partial in development. [Local Worker and SQLite tests](enrollment.md) verified concurrent use, both signature checks, pending isolation, rejection and revocation. Live Cloudflare and desktop certificate workflows remain untested. | Concurrent use of one invitation creates one application. Verify key possession. Disclose no snapshots or candidates before approval. |
| T12 · G02 | Partial. [Local mTLS tests](development.md) cover signed snapshots, conditional polling and denial after credential removal. | Only valid renewal extends a lease. Verify publication continuity, rollback rejection and revocation before 304 on both reads. Denial stops forwarding. |
| T13 · G07 | Partial. Local tests cover signed delivery, duplicate suppression and WebSocket closure on disable. | Maintain fair service. Replayed, expired, misdirected or altered requests and candidates grant no access and trigger no probes. Revoke an active session and confirm hints stop. |
| T14 · G08 | v0.4.1 used a relay. The [development IPv4 lab](traversal.md#t14-verification) passed all eight isolated cases. Physical NAT testing remains open. | Behind two compatible NATs with no relay, verify two-way UDP on the shared socket. No forbidden traffic or amplification. |
| T15 · G09 | v0.4.1 required TCP relay behind NAT. In the [isolated Linux lab](direct.md), `tests/direct.py` with `--loss` dropped the first key exchange datagram. The peers connected, kept one TCP flow across two rekeys after observer shutdown, blocked traffic on key expiry and recovered without a relay. | Establish without a relay. Stop coordination and STUN. Preserve a flow through two rekeys with zero relay traffic. Reject identity, proof or generation mismatches. Enforce Chapter 31 deadlines. |
| T16 · G03, G04 | Partial in development. Local tests cover matching node names in two organizations, role restrictions, D1 binding swaps, WebSocket isolation, credential retirement and certificate-bound MFA for all management roles with a test issuer. Live Cloudflare and external provider validation remain open. | Use matching device names in two organizations and vary roles. Prevent cross-tenant access and new traffic before required approvals. |
| T17 · G05 | Partial in development. [Local D1 rehearsals](recovery.md) cover quarantine, exact comparison, seal rotation, lost decisions, expired lease renewal and minimum audit position. Live recovery with real peers remains open. | Restore an older database after revocation. Preserve revocations and replay records. Identify disconnected nodes and stop forwarding at expiry. |
| T18 · G06 | Partial in development. [Release gates](release-verification.md) tested with simulated decisions. [Linux preflight and desktop fixtures](platform-check.md) passed. Check provenance on the published files separately. Physical desktop teardown remains unverified. | Test crash recovery, route restoration and privilege separation on supported hardware. Verify publisher signatures and close major audit findings. |
| T19 · G10 | Partial. [Linux path tests](paths.md) cover switching in isolation. Tests on physical networks remain open. | Repeat outages and recovery across networks under all four policies. No forbidden paths or ACL changes. |
| T20 · G11, G12 | Partial. Peer relaying and IPv4 MTU probes have lab coverage. HTTPS relay and IPv6 remain open. | Test peer, operator and HTTPS relays, UDP blocking, IPv6, path MTU and opt-in port mapping separately. Keep encryption and policy intact. Stop safely when unsupported. |

Evaluate P0 with T11–T15, P1 with T16–T19 and each P2 extension with T20. Record the build, generation, link type, path changes and failure reasons. Include failed attempts in direct success rates. Report median and p95 connection time, recovery time and relay bytes.
