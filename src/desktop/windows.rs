use super::Spec;
use anyhow::{ensure, Context, Result};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use std::{
    net::Ipv4Addr,
    pin::Pin,
    process::Command,
    task::{Context as TaskContext, Poll, Waker},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tun::AbstractDevice;

pub(super) fn planned_name(name: &str) -> &str {
    name
}

// Fixed command source and module search path. Values from the network or
// CLI never become PowerShell syntax. NetTCPIP applies only ActiveStore rows.
fn powershell(script: &str, vars: &[(&str, &str)]) -> Result<String> {
    let program = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let modules = r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules";
    let prelude =
        "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)";
    let output = Command::new(program)
        .current_dir(r"C:\Windows\System32")
        .env("PSModulePath", modules)
        .env("PATH", r"C:\Windows\System32;C:\Windows")
        .envs(vars.iter().copied())
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!("{prelude}; {script}"))
        .output()
        .context("run Windows PowerShell")?;
    ensure!(
        output.status.success(),
        "NetTCPIP: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8(output.stdout)?)
}

#[derive(Deserialize)]
struct Snapshot {
    interfaces: Vec<String>,
    addresses: Vec<String>,
    routes: Vec<Route>,
}

#[derive(Deserialize)]
struct Route {
    prefix: String,
    gateway: Ipv4Addr,
    mtu: u32,
}

const INSPECT: &str = r#"
$mtus = @{}
Get-NetIPInterface -AddressFamily IPv4 -PolicyStore ActiveStore | ForEach-Object {
    $mtus[[int]$_.InterfaceIndex] = [uint32]$_.NlMtuBytes
    if (-not $mtus[[int]$_.InterfaceIndex]) {
        $mtus[[int]$_.InterfaceIndex] = [uint32]$_.NlMtu
    }
}
[pscustomobject]@{
    interfaces = @(Get-NetAdapter -IncludeHidden | ForEach-Object { $_.Name })
    addresses = @(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore |
        ForEach-Object { $_.IPAddress + '/' + $_.PrefixLength })
    routes = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
        ForEach-Object { [pscustomobject]@{
            prefix=$_.DestinationPrefix
            gateway=$_.NextHop
            mtu=[uint32]$mtus[[int]$_.InterfaceIndex]
        }})
} | ConvertTo-Json -Depth 4 -Compress
"#;

pub(super) fn inspect(spec: &Spec) -> Result<()> {
    let state: Snapshot = serde_json::from_str(&powershell(INSPECT, &[])?)?;
    check(spec, state)
}

fn check(spec: &Spec, state: Snapshot) -> Result<()> {
    ensure!(
        !state
            .interfaces
            .iter()
            .any(|name| name.eq_ignore_ascii_case(spec.interface)),
        "interface {} already exists",
        spec.interface
    );
    for address in state.addresses {
        let net = address.parse()?;
        spec.check_prefix(net)?;
        spec.check_prefix(ipnet::Ipv4Net::new(net.addr(), 32)?)?;
    }
    let mut routes = Vec::new();
    for route in state.routes {
        let net = route.prefix.parse()?;
        spec.check_prefix(net)?;
        spec.check_gateway(route.gateway)?;
        routes.push((net, route.mtu));
    }
    for ep in &spec.endpoints {
        let (_, mtu) = routes
            .iter()
            .filter(|(net, _)| net.contains(ep))
            .max_by_key(|(net, mtu)| (net.prefix_len(), std::cmp::Reverse(*mtu)))
            .with_context(|| format!("no egress route for {ep}"))?;
        spec.check_mtu(*ep, *mtu)?;
    }
    Ok(())
}

// The driver may open a pre-existing adapter of the same name. Bind every
// mutation to a fresh GUID as well as the kernel-assigned interface index.
const CONFIGURE: &str = r#"
$index = [int]$env:MESH_INDEX
$adapter = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.ifIndex -eq $index })
if ($adapter.Count -ne 1 -or [guid]$adapter[0].InterfaceGuid -ne [guid]$env:MESH_GUID) {
    throw 'unexpected Wintun GUID, refusing configuration'
}
$targets = @($env:MESH_TARGETS -split ',' | Where-Object { $_ })
if ($env:MESH_OP -eq 'clear') {
    Get-NetRoute -AddressFamily IPv4 -InterfaceIndex $index -PolicyStore ActiveStore |
        Where-Object {
            $_.DestinationPrefix -in $targets -and $_.NextHop -eq '0.0.0.0' -and
            $_.RouteMetric -eq 321
        } | Remove-NetRoute -Confirm:$false
    return
}
if ($env:MESH_OP -ne 'install') { throw 'invalid route operation' }
Set-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $index -NlMtuBytes ([int]$env:MESH_MTU) -PolicyStore ActiveStore
New-NetIPAddress -AddressFamily IPv4 -IPAddress $env:MESH_LOCAL -PrefixLength 32 -InterfaceIndex $index -PolicyStore ActiveStore | Out-Null
$address = @(Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $index -PolicyStore ActiveStore |
    Where-Object { $_.IPAddress -eq $env:MESH_LOCAL -and $_.PrefixLength -eq 32 })
$link = Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $index -PolicyStore ActiveStore
if ($address.Count -ne 1 -or ([int]$link.NlMtuBytes -ne [int]$env:MESH_MTU -and
    [int]$link.NlMtu -ne [int]$env:MESH_MTU)) {
    throw 'unexpected Wintun address or MTU'
}
$made = @()
try {
    foreach ($target in $targets) {
        $made += New-NetRoute -DestinationPrefix $target -InterfaceIndex $index -NextHop 0.0.0.0 -RouteMetric 321 -PolicyStore ActiveStore
    }
    $rows = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
        Where-Object { $_.DestinationPrefix -in $targets })
    if ($rows.Count -ne $targets.Count -or @($rows | Where-Object {
        $_.InterfaceIndex -ne $index -or $_.NextHop -ne '0.0.0.0' -or $_.RouteMetric -ne 321
    }).Count -ne 0) { throw 'unexpected Wintun route selection' }
} catch {
    $made | Remove-NetRoute -Confirm:$false -ErrorAction Continue
    throw
}
"#;

pub(super) struct Tunnel {
    device: tun::AsyncDevice,
    guid: String,
    index: String,
    targets: String,
}

impl Tunnel {
    pub(super) fn open(spec: &Spec) -> Result<Self> {
        let dll = std::env::current_exe()?.with_file_name("wintun.dll");
        ensure!(
            dll.is_absolute() && dll.is_file() && !dll.is_symlink(),
            "install the official signed wintun.dll next to nagiori.exe"
        );
        let mut bytes = [0u8; 16];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| anyhow::anyhow!("OS entropy unavailable"))?;
        bytes[6] = (bytes[6] & 15) | 64;
        bytes[8] = (bytes[8] & 63) | 128;
        let guid = hex::encode(bytes);
        let mut config = tun::configure();
        config.tun_name(spec.interface).platform_config(|p| {
            p.wintun_file(dll);
            p.device_guid(u128::from_be_bytes(bytes));
        });
        let device = tun::create_as_async(&config).context("create signed Wintun adapter")?;
        ensure!(
            device.tun_name()?.eq_ignore_ascii_case(spec.interface),
            "unexpected Wintun name"
        );
        let index = device.tun_index()?.to_string();
        let targets = spec
            .peers
            .iter()
            .map(|ip| format!("{ip}/32"))
            .collect::<Vec<_>>()
            .join(",");
        powershell(
            CONFIGURE,
            &[
                ("MESH_OP", "install"),
                ("MESH_GUID", &guid),
                ("MESH_INDEX", &index),
                ("MESH_TARGETS", &targets),
                ("MESH_LOCAL", &spec.own.to_string()),
                ("MESH_MTU", &spec.mtu.to_string()),
            ],
        )?;
        Ok(Self {
            device,
            guid,
            index,
            targets,
        })
    }

    // Keep one pending read inside AsyncDevice. Polling a fresh recv() future
    // on every loop would queue a new blocking Windows wait each time.
    pub(super) fn receive(&mut self, buf: &mut [u8]) -> Result<usize> {
        let mut cx = TaskContext::from_waker(Waker::noop());
        let mut read = ReadBuf::new(buf);
        match Pin::new(&mut self.device).poll_read(&mut cx, &mut read) {
            Poll::Pending => Ok(0),
            Poll::Ready(result) => {
                result?;
                ensure!(!read.filled().is_empty(), "Wintun session closed");
                Ok(read.filled().len())
            }
        }
    }

    pub(super) fn send(&mut self, packet: &[u8]) -> Result<()> {
        // Wintun does not require waiting for transmit readiness.
        let n = tun::Device::send(&self.device, packet)?;
        ensure!(n == packet.len(), "short Wintun write");
        Ok(())
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        let mut cx = TaskContext::from_waker(Waker::noop());
        let _ = Pin::new(&mut self.device).poll_shutdown(&mut cx);
        if let Err(e) = powershell(
            CONFIGURE,
            &[
                ("MESH_OP", "clear"),
                ("MESH_GUID", &self.guid),
                ("MESH_INDEX", &self.index),
                ("MESH_TARGETS", &self.targets),
            ],
        ) {
            eprintln!("Wintun route cleanup failed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_routes_include_unsigned_loopback_mtu() -> Result<()> {
        let mut spec = Spec {
            interface: "mesh0",
            own: "10.250.0.2".parse()?,
            peers: vec!["10.250.0.3".parse()?],
            endpoints: vec!["127.0.0.1".parse()?],
            mtu: 1380,
            relay: false,
        };
        let snapshot = r#"{
            "interfaces":["Ethernet","Mesh1"],
            "addresses":["192.168.1.25/24","127.0.0.1/8"],
            "routes":[
                {"prefix":"127.0.0.0/8","gateway":"0.0.0.0","mtu":4294967295},
                {"prefix":"0.0.0.0/0","gateway":"192.168.1.1","mtu":1400}
            ]
        }"#;
        check(&spec, serde_json::from_str(snapshot)?)?;
        spec.interface = "mesh1";
        assert!(check(&spec, serde_json::from_str(snapshot)?).is_err());
        spec.interface = "mesh0";
        spec.endpoints = vec!["192.0.2.1".parse()?];
        assert!(check(&spec, serde_json::from_str(snapshot)?).is_err());
        spec.mtu = 1280;
        check(&spec, serde_json::from_str(snapshot)?)?;
        spec.peers.push("192.168.1.39".parse()?);
        assert!(check(&spec, serde_json::from_str(snapshot)?).is_err());
        Ok(())
    }
}
