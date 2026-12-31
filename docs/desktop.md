# Connecting on Windows and macOS

**English** · [日本語](desktop.ja.md)

For a local baseline and redacted evidence before and after a test, use the [read-only interface and route observer](platform-check.md).

This experimental CLI uses Wintun on Windows and utun on macOS. Both platforms handle setup directly without the Linux TUN launcher. On startup, the CLI creates a virtual interface, assigns the node's IPv4 address and adds a `/32` route to each peer. It leaves DNS, the default route and firewall settings unchanged.

**Use an isolated lab.** The desktop engine runs with the administrative privileges needed to configure the network. The privilege separation available on Linux has yet to be implemented on desktop platforms. See the [verification record](verification.md) for the extent of testing on real machines.

Release archives contain `bin\nagiori.exe` for Windows x64 and `bin/nagiori` for Apple Silicon and Intel Macs running macOS 13 or later. The [release workflow](release.md) builds each binary on its target OS. The binaries lack publisher code signatures and Apple notarization. If your OS blocks a binary, build it from trusted source on that OS.

## Prerequisites

| Requirement | Windows | macOS |
|---|---|---|
| Tunnel device | Signed `wintun.dll` from the [official Wintun distribution](https://www.wintun.net/). Match the executable's CPU architecture. | Built-in utun. No additional driver is required. |
| System tools and storage | Windows PowerShell 5.1, NetAdapter, NetTCPIP and local NTFS storage. Windows must be installed at `C:\Windows`. | `/sbin/ifconfig`, `/sbin/route`, `/usr/sbin/netstat` |
| Live connection | Run as administrator using the account that created the state. | Use root-owned state and run with `sudo`. |
| Interface name | Defaults to `mesh0`. The CLI rejects names already in use. | The default `mesh0` asks the OS to assign a name such as `utun7`. You can also request an unused `utunN` name explicitly. |

To build from source, install stable Rust, Cargo, a C toolchain, Perl and build tools on the target OS. On Windows, use a developer shell with the Visual Studio C++ Build Tools and Windows SDK. On macOS, use the Xcode Command Line Tools. Desktop builds compile OpenSSL from source.

```text
cargo build --release --locked
```

The build produces `target\release\nagiori.exe` on Windows or `target/release/nagiori` on macOS. For live connections, keep the executable, DLL and working directory in locations that unprivileged users cannot modify. On Windows, the CLI loads `wintun.dll` from an absolute path next to the running executable. It requires a regular file and checks its signature and publisher at load time. It never searches the current directory or `PATH` for Wintun.

## Preview the configuration without changing the network

Run the demo in a fresh, disposable directory. These commands need no administrative privileges. Keep the directory private because it contains state and private keys for every demo node.

### Windows PowerShell

```powershell
$nagiori = 'C:\Program Files\nagiori\nagiori.exe'
$lab = Join-Path $env:LOCALAPPDATA ('nagiori-lab-' + [guid]::NewGuid())
& $nagiori demo --pq auto --dir $lab
& $nagiori up --dry-run --state "$lab\admin" --snapshot "$lab\snapshot.json"
```

### macOS

```bash
lab="$(mktemp -d)/lab"
/usr/local/sbin/nagiori demo --pq auto --dir "$lab"
/usr/local/sbin/nagiori up --dry-run --state "$lab/admin" --snapshot "$lab/snapshot.json"
```

For `admin`, expect the virtual address `10.250.0.2/32` and proposed routes to `10.250.0.3/32` and `10.250.0.5/32`. The CLI stops if a virtual IP overlaps an existing nondefault route or interface address or matches a gateway. It also stops if an encapsulated packet would exceed the known outbound MTU. A successful dry run leaves driver loading, administrative privileges and network reachability untested.

## Connect to another machine

Follow the [automatic key exchange guide](auto.md) to create a new network. Generate each machine's keys locally. The examples below configure `admin` for a direct v3 connection. Verify both public keys in `owner-public.json` with the owner over a separate channel. The owner enters each node's public keys and a reachable fixed IPv4 address and port in the configuration. The demo's loopback endpoints are reachable only on the same machine.

### Windows

Place the owner's public information in your working directory. Run these commands in an elevated PowerShell session under the same account you will use to connect. The `node` state directory must be absent at initialization. Restrict access to secret files to the account running the CLI.

```powershell
$nagiori = 'C:\Program Files\nagiori\nagiori.exe'
$owner = Get-Content -LiteralPath .\owner-public.json -Raw | ConvertFrom-Json
& $nagiori init --role node --node admin --state node --network office --pq auto `
  --owner-key $owner.public_key --owner-pq-key $owner.pq_public_key |
  Set-Content -Encoding ascii -LiteralPath .\admin-public.json
```

Send only `admin-public.json` back to the owner and obtain the signed `snapshot.json` from the renewal authority. Check the node's incoming and outgoing permissions and the proposed routes.

```powershell
& $nagiori review --state node --snapshot .\snapshot.json
& $nagiori up --dry-run --state node --snapshot .\snapshot.json
```

Once you have reviewed the plan, start the engine with the same state and snapshot.

```powershell
& $nagiori up --state node --snapshot .\snapshot.json
```

On Windows, the CLI checks the adapter index and the newly generated GUID before applying any settings. It stops if Wintun returns an adapter with a different GUID. It creates the IPv4 address and routes in `ActiveStore`. Existing adapter names and the default gateway stay unchanged.

### macOS

Create the state for live connections as root from the start. In a protected working directory, set `owner_ed` and `owner_pq` to the verified values. Use mode `0700` for the state directory and `0600` for secret files. On macOS, the CLI rejects private state with any additional ACL entries, including inherited entries.

```bash
sudo /usr/local/sbin/nagiori init --role node --node admin --state node \
  --network office --pq auto --owner-key "$owner_ed" --owner-pq-key "$owner_pq" \
  > admin-public.json
```

Send only the public information to the owner and obtain the signed snapshot from the renewal authority. Check this node's incoming and outgoing permissions and the proposed routes.

```bash
sudo /usr/local/sbin/nagiori review --state node --snapshot snapshot.json
sudo /usr/local/sbin/nagiori up --dry-run --state node --snapshot snapshot.json
```

After reviewing the plan, start the engine. The CLI prints the assigned interface name to standard error.

```bash
sudo /usr/local/sbin/nagiori up --state node --snapshot snapshot.json
```

### Use a relay specified in the signed manifest

Relaying supports v3 networks of 2 to 16 nodes with an inner MTU of at most 1,280 bytes. Deliver each node's own ticket securely. For `admin`, add `--ticket admin.ticket` to both `up` and `up --dry-run` above. The startup checks use the route and MTU to the relay server. The relay must be reachable over TCP and UDP on the same port number.

After the [TCP key exchange](rendezvous.md), [UDP path selection](paths.md) checks whether the peers can communicate directly. To disable direct path discovery, also specify `--relay-only` on both nodes. Protect files containing tickets as carefully as the state directory.

## Verify connectivity and cleanup

1. Make sure both nodes have the same configuration generation and a valid lease. For direct v3 connections, TCP key exchange and UDP WireGuard traffic use the same external port number at each endpoint. Existing network policy must allow both protocols.
2. Compare the routing table before startup, while connected and after shutdown. Use `Get-NetRoute -AddressFamily IPv4` on Windows or `/usr/sbin/netstat -rn -f inet` on macOS. While connected, each peer's `/32` route should point to the new interface and the default route should remain unchanged.
3. Connect to a permitted service. For example, if `server` listens for HTTPS on its virtual IP, test TCP connectivity with `Test-NetConnection 10.250.0.5 -Port 443` on Windows or `nc -vz 10.250.0.5 443` on macOS. ICMP is unsupported, so `ping` cannot verify connectivity.
4. Press Ctrl+C to stop the foreground CLI. During normal shutdown, the CLI checks the attributes of the routes it added, removes those routes and releases the virtual device. Check the routing table and diagnostics again after a forced shutdown, an external configuration change or a cleanup error.

**Limitations.** The CLI checks existing routes and MTUs at startup. Network changes, multiple equal-cost routes and OS routing policies can affect the actual path. The checks cannot establish the end-to-end path MTU. The CLI does not control traffic outside the tunnel, prevent plaintext traffic after shutdown or start automatically as an OS service.
