# Linux network planning and TUN setup for testing

**English** · [日本語](README.ja.md)

`nagiori-net` runs read-only `iproute2` commands using an absolute path on Linux. It stops if it finds IPv4 policy routing rules beyond the three standard rules, a VRF, an existing route or address that conflicts with a virtual IP, or an outer route through the tunnel. `Plan::inspect` proposes only a `/32` route for each peer. It checks the maximum outer IPv4 packet size against the interface MTU and known route information. Test end-to-end reachability separately.

`verify_active` checks `/proc/self/fdinfo` to confirm that standard input and standard output both refer to the expected TUN device. It checks that the device is nonpersistent, uses one queue and omits the packet information header. It also verifies the MTU, the local `/32` address, and the route and source address for each peer. It does not monitor routing changes made by other processes after startup.

## Run a node in an isolated lab

For routine testing, use `tests/netns.py` from the repository root. To run an individual node manually, use the [lab launcher](scripts/run-lab.py). It requires Linux on x86-64 or AArch64, `/dev/net/tun`, `/usr/sbin/ip` and Python 3.10 or later. First set up a disposable network namespace with working IPv4 connectivity outside the tunnel, a dedicated unprivileged account and a signed configuration.

This example uses the namespace `lab-admin` and the dedicated account `nagiorilab`. An administrator should review the script and executable and install them at absolute paths that unprivileged users cannot modify. Preview the plan in the same namespace under the dedicated account.

```sh
sudo ip netns exec lab-admin runuser -u nagiorilab -- \
  /opt/nagiori/nagiori up --state /var/lib/nagiorilab/admin \
  --snapshot /var/lib/nagiorilab/snapshot.json --interface mesh0 \
  --listen 0.0.0.0:51101 --dry-run
```

Compare the plan with the signed configuration. Supply the local virtual IP, every peer's virtual IP, the outer IP addresses of the remote endpoints and the MTU manually. The example uses outer IP addresses reserved for documentation. Keep the test within the isolated lab.

```sh
sudo ip netns exec lab-admin /usr/bin/python3 -I /opt/nagiori/run-lab.py \
  --user nagiorilab --interface mesh0 --mtu 1380 \
  --address 10.250.0.2 --peer 10.250.0.3 --peer 10.250.0.5 \
  --endpoint 192.0.2.3 --endpoint 192.0.2.5 \
  -- /opt/nagiori/nagiori up --state /var/lib/nagiorilab/admin \
  --snapshot /var/lib/nagiorilab/snapshot.json --interface mesh0 \
  --listen 0.0.0.0:51101
```

The launcher refuses to run in the network namespace used by PID 1. This check alone cannot guarantee isolation or safety. After checking the local arguments and existing routes, it creates a TUN device with exclusive access and adds the address and peer routes only to that interface. It drops supplementary groups and administrative privileges and prevents further privilege gains before starting the engine. Standard input and output carry only TUN packets. Diagnostics go to standard error. Closing the last file descriptor removes the TUN device and the routes tied to it.

The lab launcher performs no independent signature verification or continuous monitoring. The unprivileged engine verifies signatures. Do not use the launcher as a permanent privileged service or delegate access to it through `sudo`. The OS may select another route when the VPN stops.

### Use a relay with v3

Check the signed relay endpoint using the [relay setup guide](../../docs/relay.md). Add `--ticket /var/lib/nagiorilab/admin.ticket` to the `nagiori up` dry run above. The launcher's `--relay` flag adjusts the outer MTU check. Pass only the relay's IP address to `--endpoint`. The engine decides whether to use the relay based on the signed manifest.

```sh
sudo ip netns exec lab-admin /usr/bin/python3 -I /opt/nagiori/run-lab.py \
  --user nagiorilab --interface mesh0 --mtu 1280 \
  --address 10.250.0.2 --peer 10.250.0.3 --peer 10.250.0.5 \
  --relay --endpoint 192.0.2.1 \
  -- /opt/nagiori/nagiori up --state /var/lib/nagiorilab/admin \
  --snapshot /var/lib/nagiorilab/snapshot.json --interface mesh0 \
  --ticket /var/lib/nagiorilab/admin.ticket
```
