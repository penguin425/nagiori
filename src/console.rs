//! Each session uses one role and network selected at startup.
//! HTTP requests cannot choose the role, origin or a filesystem path.
mod admin;
use crate::store::{self, Accepted, Role, Store};
use anyhow::{Context, Result};
use nagiori_policy::{access_changes, Network, Policy};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const HEADER_LIMIT: usize = 16 * 1024;
const BODY_LIMIT: usize = 1024 * 1024;
const WORKERS: usize = 8;
const TIMEOUT: Duration = Duration::from_secs(4);
const JSON: &str = "application/json; charset=utf-8";

#[derive(clap::Args)]
#[command(group(clap::ArgGroup::new("mode").required(true).args(["snapshot","owner_origin","publisher_config","operator_config"])))]
pub(crate) struct Options {
    #[arg(
        long,
        required_unless_present = "operator_config",
        conflicts_with = "operator_config"
    )]
    state: Option<PathBuf>,
    /// Read-only node viewer and ACL draft editor.
    #[arg(long)]
    snapshot: Option<PathBuf>,
    /// Offline v3 owner. Pin the HTTPS origin for issuing and reviewing invitations.
    #[arg(long, requires = "outbox")]
    owner_origin: Option<String>,
    /// Private output directory for invitations and signed files.
    #[arg(long, requires = "owner_origin")]
    outbox: Option<PathBuf>,
    /// v3 renewal state and trusted publisher mTLS config.
    #[arg(long)]
    publisher_config: Option<PathBuf>,
    /// Team mTLS configuration. No owner, renewal or node state is opened.
    #[arg(long, requires_all=["organization","network","owner_keys"])]
    operator_config: Option<PathBuf>,
    /// Expected organization for team and multi-network publisher sessions.
    #[arg(long, conflicts_with_all=["owner_origin","snapshot"])]
    organization: Option<String>,
    /// Expected signed network ID for team sessions.
    #[arg(long, requires = "operator_config")]
    network: Option<String>,
    /// Verified owner-public.json for the team's network.
    #[arg(long, requires = "operator_config")]
    owner_keys: Option<PathBuf>,
    /// Bind only to 127.0.0.1. Zero selects a free port.
    #[arg(long, default_value_t = 0)]
    port: u16,
}

enum Mode {
    Viewer { state: PathBuf, snapshot: PathBuf },
    Team(Box<admin::Team>),
    Manage(Box<admin::Session>),
}

struct Console {
    mode: Mode,
    host: String,
    authorization: Zeroizing<String>,
}

struct View {
    store: Store,
    accepted: Accepted,
    net: Network,
}

impl View {
    fn load(state: &Path, snapshot: &Path) -> Result<Self> {
        let store = Store::view(state)?;
        anyhow::ensure!(store.data.role == Role::Node, "console requires node state");
        let (accepted, net) = store.validate(store::read_json(snapshot)?)?;
        store.local(&net)?;
        Ok(Self {
            store,
            accepted,
            net,
        })
    }

    fn summary(&self) -> Result<Value> {
        let data = &self.store.data;
        let mark = &self.accepted.mark;
        let config = data
            .auto()
            .then(|| crate::auto::Config::parse(&self.accepted.snapshot.manifest.payload))
            .transpose()?;
        let profile = if data.auto() {
            "auto"
        } else if data.pq.is_some() {
            "required"
        } else {
            "disabled"
        };
        let mut nodes = Vec::with_capacity(self.net.nodes.len());
        for n in &self.net.nodes {
            let fingerprint = crate::auto::identity_fingerprint(n);
            nodes.push(json!({
                "id":n.id, "ip":n.ip, "groups":n.groups,
                "endpoint":n.endpoint, "fingerprint":fingerprint
            }));
        }
        Ok(json!({
            "name":data.network, "node":data.node, "profile":profile,
            "digest":mark.manifest_hash, "expires":mark.expires,
            "generation":mark.generation,
            "rekey_seconds":config.as_ref().map(|cfg| cfg.rekey_seconds),
            "relay":config.as_ref().and_then(|cfg| cfg.relay),
            "path_policy":config.as_ref().and_then(|cfg| cfg.path_policy),
            "peer_relay":config.as_ref().and_then(|cfg| cfg.peer_relay.as_ref()),
            "payload_version":config.as_ref().and_then(|cfg| cfg.payload_version),
            "local_policy_accepted":config.as_ref()
                .map(|cfg| data.guard.as_ref() == Some(&self.net) && data.path_approved(cfg)),
            "network":{"cidr":self.net.cidr,"mtu":self.net.mtu,
                       "nodes":nodes,"policy":self.net.policy},
        }))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    digest: String,
    policy: Policy,
    review: Option<String>,
}

#[derive(Debug, PartialEq)]
enum Error {
    Bad,
    Unauthorized,
    Forbidden,
    Unknown,
    Method,
    Large,
    Type,
    Stale,
    Invalid,
    Unavailable,
    Management(&'static str, &'static str),
}

type Http<T> = std::result::Result<T, Error>;

impl Error {
    fn response(&self) -> Response {
        use Error::*;
        let (status, message) = match self {
            Management(code, msg) => (*code, *msg),
            Bad => ("400 Bad Request", "Invalid request format."),
            Unauthorized => ("401 Unauthorized", "Authentication required."),
            Forbidden => ("403 Forbidden", "This action is not allowed."),
            Unknown => ("404 Not Found", "Page not found."),
            Method => ("405 Method Not Allowed", "Unsupported request method."),
            Large => ("413 Content Too Large", "The request exceeds the size limit."),
            Type => ("415 Unsupported Media Type", "Expected a JSON request."),
            Stale => (
                "409 Conflict",
                "Configuration or draft changed. Refresh and review again.",
            ),
            Invalid => (
                "422 Unprocessable Content",
                "Check the rule format, group names, duplicate IDs and the number of access changes.",
            ),
            Unavailable => (
                "503 Service Unavailable",
                "Cannot verify the configuration. Check the signatures, expiration time, generation and device registration.",
            ),
        };
        Response {
            status,
            mime: JSON,
            body: json!({"error":message}).to_string().into_bytes(),
            download: false,
        }
    }
}

struct Response {
    status: &'static str,
    mime: &'static str,
    body: Vec<u8>,
    download: bool,
}

impl Response {
    fn ok(mime: &'static str, body: Vec<u8>) -> Self {
        Self {
            status: "200 OK",
            mime,
            body,
            download: false,
        }
    }

    fn json(data: Value) -> Self {
        Self::ok(JSON, data.to_string().into_bytes())
    }

    fn write(&self, mut out: impl Write) -> io::Result<()> {
        write!(out, "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n\
            Connection: close\r\nCache-Control: no-store\r\n\
            Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'\r\n\
            X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n\
            Referrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\n",
            self.status, self.mime, self.body.len())?;
        if self.download {
            out.write_all(b"Content-Disposition: attachment; filename=\"network.json\"\r\n")?;
        }
        out.write_all(b"\r\n")?;
        out.write_all(&self.body)
    }
}

fn change(net: &Network, base: &str, input: &[u8], export: bool) -> Http<Response> {
    let draft: Draft = serde_json::from_slice(input).map_err(|_| Error::Bad)?;
    if draft.digest != base {
        return Err(Error::Stale);
    }
    let mut updated = net.clone();
    updated.policy = draft.policy;
    // access_changes validates both sides and bounds work and output ranges.
    let changes = access_changes(net, &updated).map_err(|_| Error::Invalid)?;
    let digest = hex::encode(Sha256::digest(
        serde_json::to_vec(&("mesh-vpn/console/acl-review/v1", base, &updated.policy))
            .map_err(|_| Error::Invalid)?,
    ));
    if export {
        if draft.review.as_deref() != Some(digest.as_str()) {
            return Err(Error::Stale);
        }
        let bytes = store::document(&updated).map_err(|_| Error::Large)?;
        Ok(Response {
            download: true,
            ..Response::ok(JSON, bytes)
        })
    } else {
        if draft.review.is_some() {
            return Err(Error::Bad);
        }
        Ok(Response::json(json!({"digest":digest,"changes":changes})))
    }
}

// Read a single strict HTTP/1.1 header block. The limited reader wraps the
// existing buffer so bytes prefetched from a POST remain available afterwards.
fn head(input: &mut impl BufRead) -> Http<String> {
    let mut bytes = Vec::new();
    let mut limited = input.take(HEADER_LIMIT as u64);
    loop {
        let size = limited
            .read_until(b'\n', &mut bytes)
            .map_err(|_| Error::Bad)?;
        if size == 0 || !bytes.ends_with(b"\r\n") {
            return Err(if limited.limit() == 0 {
                Error::Large
            } else {
                Error::Bad
            });
        }
        if size == 2 {
            break;
        }
    }
    if bytes.len() < 4 || !bytes.is_ascii() {
        return Err(Error::Bad);
    }
    bytes.truncate(bytes.len() - 4);
    String::from_utf8(bytes).map_err(|_| Error::Bad)
}

impl Console {
    fn request(&self, mut input: impl BufRead) -> Http<Response> {
        let bytes = head(&mut input)?;
        let mut lines = bytes.split("\r\n");
        let mut request = lines.next().ok_or(Error::Bad)?.split(' ');
        let method = request.next().ok_or(Error::Bad)?;
        let path = request.next().ok_or(Error::Bad)?;
        if request.next() != Some("HTTP/1.1") || request.next().is_some() || !path.starts_with('/')
        {
            return Err(Error::Bad);
        }
        let mut headers = BTreeMap::new();
        for line in lines {
            let (name, value) = line.split_once(':').ok_or(Error::Bad)?;
            if name.is_empty()
                || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                || value.bytes().any(|c| c.is_ascii_control() && c != b'\t')
                || headers
                    .insert(name.to_ascii_lowercase(), value.trim())
                    .is_some()
            {
                return Err(Error::Bad);
            }
        }
        let header = |name: &str| headers.get(name).copied();
        if header("transfer-encoding").is_some()
            || header("expect").is_some()
            || header("upgrade").is_some()
        {
            return Err(Error::Bad);
        }
        if header("host") != Some(self.host.as_str())
            || header("origin").is_some_and(|o| o != format!("http://{}", self.host))
            || header("access-control-request-method").is_some()
            || header("access-control-request-headers").is_some()
        {
            return Err(Error::Forbidden);
        }
        let api = path.starts_with("/api/");
        if api {
            if header("sec-fetch-site").is_some_and(|value| value != "same-origin") {
                return Err(Error::Forbidden);
            }
            let candidate = header("authorization").ok_or(Error::Unauthorized)?;
            let expected = self.authorization.as_bytes();
            if candidate.len() != expected.len()
                || !openssl::memcmp::eq(candidate.as_bytes(), expected)
            {
                return Err(Error::Unauthorized);
            }
        }
        let len = header("content-length").unwrap_or("0");
        if !len.bytes().all(|c| c.is_ascii_digit()) {
            return Err(Error::Bad);
        }
        let len: usize = len.parse().map_err(|_| Error::Bad)?;
        let management = !matches!(self.mode, Mode::Viewer { .. });
        if management && api {
            if !path.starts_with("/api/admin/") && path != "/api/admin" {
                return Err(Error::Forbidden);
            }
            if method == "POST"
                && header("origin") != Some(format!("http://{}", self.host).as_str())
            {
                return Err(Error::Forbidden);
            }
        } else if path.starts_with("/api/admin") {
            return Err(Error::Forbidden);
        }
        let limit =
            if management && matches!(path, "/api/admin/publish-review" | "/api/admin/publish") {
                3 * BODY_LIMIT
            } else if management {
                64 * 1024
            } else {
                BODY_LIMIT
            };
        if len > limit {
            return Err(Error::Large);
        }
        let body = match method {
            "GET" if len == 0 => Vec::new(),
            "GET" => return Err(Error::Bad),
            "POST"
                if matches!(path, "/api/review" | "/api/export")
                    || (management && path.starts_with("/api/admin/")) =>
            {
                if !header("content-type")
                    .is_some_and(|v| v.eq_ignore_ascii_case("application/json"))
                {
                    return Err(Error::Type);
                }
                if len == 0 {
                    return Err(Error::Bad);
                }
                let mut buf = vec![0; len];
                input.read_exact(&mut buf).map_err(|_| Error::Bad)?;
                buf
            }
            _ => return Err(Error::Method),
        };
        if management {
            return match path {
                "/" => Ok(Response::ok(
                    "text/html; charset=utf-8",
                    include_bytes!("../ui/manage.html").to_vec(),
                )),
                "/manage.js" => Ok(Response::ok(
                    "text/javascript; charset=utf-8",
                    include_bytes!("../ui/manage.js").to_vec(),
                )),
                "/manage.css" => Ok(Response::ok(
                    "text/css; charset=utf-8",
                    include_bytes!("../ui/manage.css").to_vec(),
                )),
                _ if api => match &self.mode {
                    Mode::Manage(session) => session.request(method, path, &body),
                    Mode::Team(session) => session.request(method, path, &body),
                    Mode::Viewer { .. } => Err(Error::Forbidden),
                }
                .map(Response::json),
                _ => Err(Error::Unknown),
            };
        }
        match path {
            "/" => {
                return Ok(Response::ok(
                    "text/html; charset=utf-8",
                    include_bytes!("../ui/index.html").to_vec(),
                ))
            }
            "/app.js" => {
                return Ok(Response::ok(
                    "text/javascript; charset=utf-8",
                    include_bytes!("../ui/app.js").to_vec(),
                ))
            }
            "/style.css" => {
                return Ok(Response::ok(
                    "text/css; charset=utf-8",
                    include_bytes!("../ui/style.css").to_vec(),
                ))
            }
            "/api/network" => {}
            "/api/review" | "/api/export" if method == "POST" => {}
            "/api/review" | "/api/export" => return Err(Error::Method),
            _ => return Err(Error::Unknown),
        }
        let Mode::Viewer { state, snapshot } = &self.mode else {
            return Err(Error::Forbidden);
        };
        let view = View::load(state, snapshot).map_err(|_| Error::Unavailable)?;
        if path == "/api/network" {
            Ok(Response::json(
                view.summary().map_err(|_| Error::Unavailable)?,
            ))
        } else {
            change(
                &view.net,
                &view.accepted.mark.manifest_hash,
                &body,
                path == "/api/export",
            )
        }
    }
}

struct Timed(TcpStream, Instant);

impl Timed {
    fn remaining(&self) -> io::Result<Duration> {
        self.1
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.set_read_timeout(Some(self.remaining()?))?;
        self.0.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.set_write_timeout(Some(self.remaining()?))?;
        self.0.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn run(options: Options) -> Result<()> {
    let Options {
        state,
        snapshot,
        owner_origin,
        outbox,
        publisher_config,
        operator_config,
        organization,
        network,
        owner_keys,
        port,
    } = options;
    let mode =
        if let Some(config) = operator_config {
            Mode::Team(Box::new(admin::Team::open(
                &config,
                organization.context("missing organization")?,
                network.context("missing network")?,
                &owner_keys.context("missing owner keys")?,
            )?))
        } else {
            let state = state.context("missing console state")?;
            match (snapshot, owner_origin, outbox, publisher_config) {
                (Some(snapshot), None, None, None) => {
                    View::load(&state, &snapshot).context("verify console snapshot")?;
                    Mode::Viewer { state, snapshot }
                }
                (None, Some(origin), Some(dir), None) => {
                    Mode::Manage(Box::new(admin::Session::owner(&state, origin, dir)?))
                }
                (None, None, None, Some(config)) => Mode::Manage(Box::new(
                    admin::Session::publisher(&state, &config, organization)?,
                )),
                _ => anyhow::bail!("choose one console role"),
            }
        };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    let host = listener.local_addr()?.to_string();
    let mut token = Zeroizing::new([0; 32]);
    OsRng
        .try_fill_bytes(token.as_mut())
        .map_err(|_| anyhow::anyhow!("OS entropy unavailable"))?;
    let token = Zeroizing::new(hex::encode(*token));
    let console = Arc::new(Console {
        mode,
        host: host.clone(),
        authorization: Zeroizing::new(format!("Bearer {}", token.as_str())),
    });
    println!("http://{host}/#{}", token.as_str());
    io::stdout().flush()?;
    loop {
        let (stream, addr) = match listener.accept() {
            Ok(pair) => pair,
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
        // Only the accept loop creates worker references. One additional
        // strong reference belongs to the listener itself.
        if !addr.ip().is_loopback() || Arc::strong_count(&console) > WORKERS {
            continue;
        }
        let server = console.clone();
        let mut io = Timed(stream, Instant::now() + TIMEOUT);
        let _ = thread::Builder::new().spawn(move || {
            let response = server
                .request(BufReader::new(&mut io))
                .unwrap_or_else(|e| e.response());
            // A bounded mTLS operation may take longer than the HTTP input deadline.
            io.1 = Instant::now() + TIMEOUT;
            let _ = response.write(io);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(raw: &str) -> Http<Response> {
        Console {
            mode: Mode::Viewer {
                state: PathBuf::new(),
                snapshot: PathBuf::new(),
            },
            host: "127.0.0.1:4040".into(),
            authorization: Zeroizing::new("Bearer test-token".into()),
        }
        .request(raw.as_bytes())
    }

    #[test]
    fn malformed_or_ambiguous_headers_are_rejected() {
        for raw in [
            "\r\n",
            "\r\n\r\n",
            "GET / HTTP/1.1\n\n",
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:4040\r\n",
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:4040\r\nhOSt: 127.0.0.1:4040\r\n\r\n",
            "GET / HTTP/1.1\r\nHost : 127.0.0.1:4040\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:4040\r\nTransfer-Encoding: chunked\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:4040\r\nContent-Length: 0\r\ncontent-length: 0\r\n\r\n",
        ] {
            assert!(matches!(request(raw), Err(Error::Bad)), "{raw:?}");
        }
        assert!(matches!(
            request(&"a".repeat(HEADER_LIMIT)),
            Err(Error::Large)
        ));
    }

    #[test]
    fn private_api_requires_local_host_same_origin_and_bearer() {
        let fetch = |headers: &str| {
            request(&format!("GET /api/network HTTP/1.1\r\n{headers}\r\n\r\n")).err()
        };
        let auth = "Host: 127.0.0.1:4040\r\nAuthorization: Bearer test-token";
        assert_eq!(fetch("Host: hostile.test:4040"), Some(Error::Forbidden));
        assert_eq!(fetch("Host: 127.0.0.1:4040"), Some(Error::Unauthorized));
        assert_eq!(
            fetch(&auth.replace("test-token", "fake-token")),
            Some(Error::Unauthorized)
        );
        for header in [
            "Origin: http://127.0.0.1:4041",
            "Origin: null",
            "Sec-Fetch-Site: cross-site",
            "Access-Control-Request-Method: POST",
        ] {
            assert_eq!(
                fetch(&format!("{auth}\r\n{header}")),
                Some(Error::Forbidden)
            );
        }
        // Correctly authenticated requests reach snapshot verification, which
        // fails closed with an unavailable state directory.
        assert_eq!(fetch(auth), Some(Error::Unavailable));
        assert_eq!(
            fetch(&format!("{auth}\r\nOrigin: http://127.0.0.1:4040")),
            Some(Error::Unavailable)
        );
    }

    #[test]
    fn post_requires_bounded_json() {
        let post = |mime: &str, len: usize| {
            request(&format!("POST /api/review HTTP/1.1\r\nHost: 127.0.0.1:4040\r\nAuthorization: Bearer test-token\r\nContent-Type: {mime}\r\nContent-Length: {len}\r\n\r\n{{}}")).err()
        };
        assert_eq!(post("text/plain", 2), Some(Error::Type));
        assert_eq!(post("application/json", BODY_LIMIT + 1), Some(Error::Large));
        assert_eq!(post("application/json", 0), Some(Error::Bad));
        assert_eq!(post("application/json", 3), Some(Error::Bad));
        assert_eq!(post("application/json", 2), Some(Error::Unavailable));
    }

    #[test]
    fn ui_and_errors_do_not_expose_token_or_allow_embedding() {
        let page = request("GET / HTTP/1.1\r\nHost: 127.0.0.1:4040\r\n\r\n").unwrap();
        for response in [page, Error::Unauthorized.response()] {
            let mut buf = Vec::new();
            response.write(&mut buf).unwrap();
            let raw = String::from_utf8(buf).unwrap();
            let (head, body) = raw.split_once("\r\n\r\n").unwrap();
            assert_eq!(body.len(), response.body.len());
            assert!(!raw.contains("test-token"));
            for value in [
                "Connection: close",
                "Cache-Control: no-store",
                "frame-ancestors 'none'",
                "X-Frame-Options: DENY",
                "Referrer-Policy: no-referrer",
                "X-Content-Type-Options: nosniff",
            ] {
                assert!(head.contains(value));
            }
        }
    }

    #[test]
    fn export_requires_valid_review_bound_to_snapshot_and_exact_policy() {
        let net: Network =
            serde_json::from_str(include_str!("../crates/policy/examples/network.json")).unwrap();
        let mut updated = net.clone();
        updated.policy.rules.remove(0);
        let mut draft = json!({"digest":"base","policy":updated.policy});
        let submit = |draft: &Value, base, export| {
            change(&net, base, &serde_json::to_vec(draft).unwrap(), export)
        };
        assert!(matches!(
            submit(&draft, "different", false),
            Err(Error::Stale)
        ));
        assert!(matches!(submit(&draft, "base", true), Err(Error::Stale)));
        let report: Value =
            serde_json::from_slice(&submit(&draft, "base", false).unwrap().body).unwrap();
        assert_eq!(
            report["changes"],
            json!([{"src":"admin","dst":"server","protocol":"tcp",
            "port_start":22,"port_end":22,"granted":false}])
        );
        draft["review"] = report["digest"].clone();
        let export = submit(&draft, "base", true).unwrap();
        assert!(export.download);
        assert_eq!(
            serde_json::from_slice::<Network>(&export.body).unwrap(),
            updated
        );
        draft["digest"] = json!("new");
        assert!(matches!(submit(&draft, "new", true), Err(Error::Stale)));
        draft["digest"] = json!("base");
        draft["policy"] = json!(net.policy);
        assert!(matches!(submit(&draft, "base", true), Err(Error::Stale)));
        draft["policy"]["rules"][0]["id"] = json!("web");
        assert!(matches!(submit(&draft, "base", true), Err(Error::Invalid)));
        draft["nodes"] = json!([]);
        assert!(matches!(submit(&draft, "base", true), Err(Error::Bad)));
    }
}
