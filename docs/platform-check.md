# Check interface and route cleanup (G06, T18)

**English** · [日本語](platform-check.ja.md)

Use [platform_check.py](../scripts/platform_check.py) with Python 3.11+ in a disposable lab. It reads a plan and local OS network tables. It never starts or stops a VPN, changes routes, probes hosts or reads signing keys. Run the observer in a separate terminal on the same computer, in the same network namespace. Keep it running through the entire exercise. On Linux use the [isolated TUN launcher](../crates/net/README.md). On Windows or macOS follow the [desktop guide](desktop.md) for the engine.

## Automated live desktop rehearsal

The [Desktop tunnel lab](https://github.com/penguin425/nagiori/actions/workflows/desktop-lab.yml) runs separately from release builds. **Use only disposable VMs.** It starts a real engine, adds two host routes and creates an adapter. On Windows the signed driver may remain installed until the VM is discarded. The harness refuses to start on Linux or without explicit `--disposable-vm` and administrator privileges.

Maintainers can dispatch the workflow on trusted `main` after merge. A push touching the workflow or its harness on a trusted `lab/desktop/**` branch in the original repository also runs it. It does not run on pull request events. Review any lab branch before pushing. The harness runs with elevated privileges. Only the download and provenance step receives a read-only GitHub token. Use new hosted VMs for every job.

The workflow verifies the published rc.2 archives against their fixed tag and full commit with [the release verifier](release-verification.md). It checks the Windows dependency against the package checksum in `Cargo.lock`, the x64 DLL digest and the WireGuard LLC signature. Wintun stays outside the distributed archives. To test a later release, update and review both pins in the workflow.

[desktop_lifecycle.py](../tests/desktop_lifecycle.py) uses fresh demo state per run and accepts only the three expected loopback endpoints. The admin engine binds TCP and UDP on loopback. The other two nodes stay offline. The lab checks the exact plan and a clear baseline, observes the active interface, MTU, host routes and defaults, then stops only its own process. Normal mode uses SIGTERM on macOS and a targeted Ctrl+Break on Windows. Forced mode kills the child directly. The observer allows up to 45 seconds for asynchronous adapter removal and never deletes routes itself.

Require exit 0, `scenario=desktop_lifecycle`, `result=pass` and all twelve checks true for each mode. Timeout, premature exit or a cleanup warning cannot establish a pass. Save the redacted JSON and workflow URL for each OS. These runs cover tunnel setup and teardown, with no peer traffic. Use separate hosts for end-to-end traffic.

## Check a native build without opening a tunnel

Run [platform_preflight.py](../tests/platform_preflight.py) from the repository or extracted archive with a trusted native binary. Use Python 3.13 as in CI. No elevation, Wintun DLL or TUN launcher is required. The test creates disposable keys in a private temporary directory, runs `demo --pq auto` and three `up --dry-run` commands, then removes the directory. Keep the temporary location private if interrupted.

These examples use the archive paths. For a local build, substitute the path to your executable.

```sh
binary=bin/nagiori
python3.13 -I tests/platform_preflight.py "$binary" > native-preflight.json
```

```powershell
$binary = '.\bin\nagiori.exe'
py -3.13 -I tests/platform_preflight.py $binary | Set-Content -Encoding utf8 .\native-preflight.json
if ($LASTEXITCODE -ne 0) { throw "Inspect the preflight report" }
```

Save only the redacted JSON. Expect scenario `native_preflight`, exit 0, `ready` and nine true checks.

* `baseline_clear` and `overlay_clear` check for conflicts with the demo before and after the commands.
* `plan_1`, `plan_2` and `plan_3` correspond to admin, laptop and server. Each must specify the platform interface, its own /32, exactly the two other /32s, MTU 1380 and the expected list of settings to leave unchanged.
* `defaults_unchanged`, `links_unchanged`, `addresses_unchanged` and `routes_unchanged` compare the two OS samples. A changed default route, overlay conflict or mismatched plan fails the check. Other inventory drift is inconclusive. Both outcomes block a successful build check.

On collection or execution errors, `stage` and `reason` identify the failure without logging native output. For `before` or `after`, check permission to read Linux iproute2 tables, macOS `ifconfig` and `netstat`, or Windows PowerShell 5.1 NetAdapter and NetTCPIP. For `demo` check the temporary directory permissions, including inherited ACLs on macOS and local NTFS storage on Windows. For `dry_run_N` check the native CLI and host routing prerequisites. For `plan_N` check the plan format. Missing checks remain unverified. The test never exercises live traffic or cleanup of a running VPN.

## Record a live run

Use a private directory outside the repository. Set `tool` to the absolute path of the script. Generate a fresh plan with the same options you will use for the connection, including the interface and relay ticket if applicable. The plan contains private network addresses. Do not attach it to the test report. Retain the normal privileges of each program. The observer needs only permission to read the network tables and plan.

Run the commands individually, stopping on any error. On macOS, run the dry run under the same account as the engine, using `sudo` for that command if required. The example below assumes `nagiori` is in the command search path.

```sh
umask 077
nagiori up --dry-run --state node --snapshot snapshot.json > plan.json
python3 -I "$tool" preflight --plan plan.json > preflight.json
python3 -I "$tool" normal --plan plan.json > normal.json
```

On Windows set `$nagiori` and `$tool` to trusted absolute paths. Use a private NTFS directory.

```powershell
& $nagiori up --dry-run --state node --snapshot .\snapshot.json |
  Set-Content -Encoding ascii -LiteralPath .\plan.json
if ($LASTEXITCODE -ne 0) { throw "Dry run failed" }
py -3 -I $tool preflight --plan .\plan.json | Set-Content -Encoding utf8 .\preflight.json
if ($LASTEXITCODE -ne 0) { throw "Check the baseline" }
py -3 -I $tool normal --plan .\plan.json | Set-Content -Encoding utf8 .\normal.json
```

1. `preflight` checks for existing interface, address, gateway and route conflicts. Expect `ready`. It does not test cleanup.
2. `normal` takes its own baseline and prompts on standard error. In the other terminal start the VPN, check an allowed connection and confirm the expected interface. Enter `active` in the observer while the VPN is running. Wait for the second prompt.
3. Stop the VPN with Ctrl+C in its own terminal. After the OS has released the tunnel, enter `stopped` in the observer. Check the exit code and redacted JSON.
4. Repeat from a clean baseline in a separate, approved crash rehearsal using `forced` instead of `normal`. Terminate only the disposable VPN process according to the lab procedure. The scenario is an operator label. The observer cannot determine the cause of exit. Keep the evidence for the two runs separate.

```sh
python3 -I "$tool" forced --plan plan.json > forced.json
```

## Interpret the report

The observer uses Linux iproute2 JSON, macOS `ifconfig` and `netstat`, or Windows PowerShell NetAdapter and NetTCPIP ActiveStore. During the run it checks the new interface, planned local /32, MTU and a single directly connected host route to each peer. Windows requires route metric 321. On macOS `utunN` means an automatically assigned interface matched by the local address. It compares the IPv4 default routes at both checkpoints. After shutdown it checks for residual overlay interfaces, addresses and routes, and compares the normalized interface, IPv4 address and route inventories with the baseline.

| Result | Exit | Action |
|---|---|---|
| `ready` | 0 | Baseline clear. Run the full exercise. |
| `pass` | 0 | All observed checks passed. Save the report. |
| `fail` | 1 | Inspect the false checks. Isolate the lab and investigate before repeating. |
| `inconclusive` | 2 | Check the plan, tool availability, permissions and prompts. Other network changes can prevent exact restoration. Repeat from a stable baseline. |

Missing output, interruption or unsupported OS data cannot establish success. Never delete routes or adapters automatically on a mismatch. The report includes the scenario, platform, UTC time and boolean results. It omits addresses, adapter names, peer identifiers and raw output. Keep the reports with the independently verified release digest, OS version and operator record. They are local observations and can be modified.

**T18 remains partial.** Samples can miss transient changes. Check DNS, firewall state, routing policy, traffic, privilege separation, driver signatures, storage permissions and restart behavior independently. In particular the observer cannot prove interface ownership or the actual path used by traffic. Linux collection and offline desktop fixtures do not establish successful teardown on real Windows and macOS systems.
