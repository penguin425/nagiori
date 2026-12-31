//! One mTLS origin. HTTP calls and the notification stream use independent
//! connections. Neither API follows redirects or consults proxy variables.
use crate::store;
use anyhow::{bail, ensure, Context, Result};
use openssl::{
    pkey::PKey,
    ssl::{
        SslConnector, SslMethod, SslOptions, SslSessionCacheMode, SslStream, SslVerifyMode,
        SslVersion,
    },
    x509::{store::X509StoreBuilder, X509},
};
use std::{
    io::{self, Read, Write},
    net::{Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs},
    path::{Path, PathBuf},
    sync::mpsc::{self, SyncSender},
    thread,
    time::{Duration, Instant},
};
use tungstenite::{
    client::client_with_config, protocol::WebSocketConfig, Error as WsError, Message,
};
use ureq_proto::{
    client::{Call, RecvResponseResult, SendRequestResult},
    http::{header, HeaderMap, Request, Uri},
    BodyMode,
};
use zeroize::Zeroizing;

const DNS_TIMEOUT: Duration = Duration::from_secs(4);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const TRANSACTION: Duration = Duration::from_secs(20);
const IDLE: Duration = Duration::from_secs(45);
const PONG_WAIT: Duration = Duration::from_secs(15);
const MAX_BODY: usize = 8 * 1024 * 1024;
const MAX_HEAD: usize = 32 * 1024;

pub(super) struct Response {
    pub(super) status: u16,
    pub(super) body: Vec<u8>,
    pub(super) etag: Option<String>,
}

type Resolution = SyncSender<io::Result<Vec<SocketAddr>>>;

#[derive(Clone)]
pub(super) struct Client {
    pub(super) fingerprint: String,
    pub(super) admin_token_file: Option<PathBuf>,
    tls: SslConnector,
    authority: String,
    host: String,
    dns: SyncSender<Resolution>,
}

// Require a bare origin. Keep the port and brackets for Host, strip them for
// DNS, SNI and the certificate check. Never silently discard URI userinfo.
pub(super) fn origin_parts(origin: &str) -> Result<(String, String, u16)> {
    ensure!(
        origin.len() <= 300 && origin.starts_with("https://"),
        "expected HTTPS origin"
    );
    let uri = origin.parse::<Uri>()?;
    let authority = uri.authority().context("missing HTTPS authority")?;
    let raw = authority.as_str();
    ensure!(
        origin.trim_end_matches('/') == format!("https://{raw}")
            && !origin.ends_with("//")
            && !raw.contains('@'),
        "expected origin without credentials, path, query or fragment"
    );
    let name = authority.host();
    let port = authority.port_u16().unwrap_or(443);
    ensure!(
        port != 0 && (raw == name || raw == format!("{name}:{port}")),
        "invalid HTTPS port"
    );
    let host = if let Some(ip) = name.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        ip.parse::<Ipv6Addr>()?.to_string()
    } else {
        ensure!(
            name.len() <= 253
                && name.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|v| v.is_ascii_alphanumeric() || v == b'-')
                }),
            "invalid HTTPS hostname"
        );
        name.to_owned()
    };
    Ok((raw.to_owned(), host, port))
}

// DNS via the OS resolver can block beyond any socket timeout. One bounded
// worker per client prevents retries from spawning unbounded resolver threads.
fn resolver(host: String, port: u16) -> Result<SyncSender<Resolution>> {
    let (tx, rx) = mpsc::sync_channel::<Resolution>(2);
    thread::Builder::new()
        .name("sync-dns".into())
        .spawn(move || {
            for reply in rx {
                let result = (host.as_str(), port)
                    .to_socket_addrs()
                    .map(|a| a.take(16).collect());
                let _ = reply.send(result);
            }
        })?;
    Ok(tx)
}

// Enforce a wall-time budget even on a slow stream. This sits underneath
// OpenSSL so that TLS handshakes and partial TLS records have the same limit.
struct Socket {
    tcp: TcpStream,
    until: Instant,
}

fn remaining(until: Instant) -> io::Result<Duration> {
    until
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

impl Read for Socket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tcp.set_read_timeout(Some(remaining(self.until)?))?;
        self.tcp.read(buf)
    }
}

impl Write for Socket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tcp
            .set_write_timeout(Some(remaining(self.until)?.min(Duration::from_secs(5))))?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

impl Client {
    pub(super) fn new(origin: &str, ca: Option<&Path>, cert: &Path, key: &Path) -> Result<Self> {
        let (authority, host, port) = origin_parts(origin)?;
        let mut tls = SslConnector::builder(SslMethod::tls_client())?;
        tls.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        tls.set_max_proto_version(Some(SslVersion::TLS1_3))?;
        tls.set_verify(SslVerifyMode::PEER);
        tls.set_session_cache_mode(SslSessionCacheMode::OFF);
        tls.set_options(SslOptions::NO_TICKET | SslOptions::NO_COMPRESSION);
        tls.set_alpn_protos(b"\x08http/1.1")?;
        if let Some(path) = ca {
            // Explicit trust replaces the default OpenSSL roots.
            let mut roots = X509StoreBuilder::new()?;
            let anchors = X509::stack_from_pem(&store::read_bytes(path)?)?;
            ensure!(!anchors.is_empty(), "empty server CA bundle");
            for cert in anchors {
                roots.add_cert(cert)?;
            }
            tls.set_cert_store(roots.build());
        }
        let mut chain = X509::stack_from_pem(&store::read_bytes(cert)?)?.into_iter();
        let leaf = chain.next().context("missing client certificate")?;
        tls.set_certificate(&leaf)?;
        for intermediate in chain {
            tls.add_extra_chain_cert(intermediate)?;
        }
        let pem = Zeroizing::new(store::read_secret_file(key)?);
        // No interactive passphrase callback in a background service.
        let private = PKey::private_key_from_pem_callback(&pem, |_| Ok(0))
            .map_err(|_| anyhow::anyhow!("invalid client private key"))?;
        tls.set_private_key(&private)?;
        tls.check_private_key()?;
        Ok(Self {
            admin_token_file: None,
            fingerprint: hex::encode(leaf.digest(openssl::hash::MessageDigest::sha256())?),
            tls: tls.build(),
            dns: resolver(host.clone(), port)?,
            host,
            authority,
        })
    }

    fn connect(&self) -> Result<SslStream<Socket>> {
        let until = Instant::now() + TRANSACTION;
        let (tx, rx) = mpsc::sync_channel(1);
        self.dns
            .try_send(tx)
            .map_err(|_| anyhow::anyhow!("resolver unavailable"))?;
        let addresses = rx
            .recv_timeout(DNS_TIMEOUT)
            .context("server lookup timed out")??;
        for addr in addresses {
            let wait = remaining(until)?.min(CONNECT_TIMEOUT);
            if let Ok(tcp) = TcpStream::connect_timeout(&addr, wait) {
                // SslConnector verifies the host (including IP SANs) by default.
                return self
                    .tls
                    .connect(&self.host, Socket { tcp, until })
                    .map_err(|_| anyhow::anyhow!("sync server TLS handshake failed"));
            }
        }
        bail!("cannot connect to sync server")
    }

    pub(super) fn request(
        &self,
        path: &str,
        post: Option<&[u8]>,
        etag: Option<&str>,
        limit: usize,
    ) -> Result<Response> {
        let mut request = make_request(&self.authority, path, post, etag)?;
        if let Some(file) = &self.admin_token_file {
            // Only attach a short-lived access token to administrative
            // requests at this configured origin. No redirects or cookies.
            ensure!(
                matches!(
                    path,
                    "/v1/admin"
                        | "/v1/disable"
                        | "/v1/reject"
                        | "/v1/enroll"
                        | "/v1/role"
                        | "/v1/retire"
                        | "/v1/publish"
                ) || path.starts_with("/v1/joins/"),
                "administrative credentials cannot be used for this request"
            );
            let raw = Zeroizing::new(store::read_secret_file(file)?);
            let jwt = std::str::from_utf8(&raw)?.trim_end_matches(['\r', '\n']);
            ensure!(
                (1..=8192).contains(&jwt.len())
                    && jwt.split('.').count() == 3
                    && jwt
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
                "invalid administrative access token"
            );
            let value = Zeroizing::new(format!("Bearer {jwt}"));
            let mut auth = header::HeaderValue::from_bytes(value.as_bytes())?;
            auth.set_sensitive(true);
            request.headers_mut().insert(header::AUTHORIZATION, auth);
        }
        exchange(
            &mut self.connect()?,
            request,
            post.unwrap_or_default(),
            limit.min(MAX_BODY),
        )
    }

    pub(super) fn events(&self, mut notify: impl FnMut()) -> Result<()> {
        let url = format!("wss://{}/v1/events", self.authority);
        let config = WebSocketConfig::default()
            .read_buffer_size(4096)
            .write_buffer_size(0)
            .max_write_buffer_size(8192)
            .max_frame_size(Some(1024))
            .max_message_size(Some(1024));
        let (mut ws, _) = client_with_config(url, self.connect()?, Some(config))
            .map_err(|_| anyhow::anyhow!("sync WebSocket upgrade failed"))?;
        notify();
        let mut pong_by = None;
        loop {
            let until = pong_by.unwrap_or_else(|| Instant::now() + IDLE);
            remaining(until).context("sync WebSocket heartbeat expired")?;
            ws.get_mut().get_mut().until = until;
            match ws.read() {
                Ok(Message::Text(text)) if text.as_str() == "sync" => notify(),
                // Tungstenite queues the matching response automatically.
                Ok(Message::Ping(_)) => ws.flush()?,
                Ok(Message::Pong(payload)) if payload.is_empty() => pong_by = None,
                Ok(Message::Close(_)) => {
                    let _ = ws.flush();
                    return Ok(());
                }
                Ok(_) => {}
                Err(WsError::Io(e))
                    if pong_by.is_none()
                        && matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                {
                    let deadline = Instant::now() + PONG_WAIT;
                    ws.get_mut().get_mut().until = deadline;
                    ws.send(Message::Ping(Default::default()))?;
                    pong_by = Some(deadline);
                }
                Err(_) => bail!("sync WebSocket disconnected"),
            }
        }
    }
}

fn valid_tag(tag: &str) -> bool {
    let value = tag.strip_prefix("W/").unwrap_or(tag);
    (2..=512).contains(&value.len())
        && value.starts_with('"')
        && value.ends_with('"')
        && value.as_bytes()[1..value.len() - 1]
            .iter()
            .all(|b| b.is_ascii_graphic() && *b != b'"')
}

fn make_request(
    authority: &str,
    path: &str,
    post: Option<&[u8]>,
    etag: Option<&str>,
) -> Result<Request<()>> {
    ensure!(
        path.starts_with('/')
            && !path.starts_with("//")
            && path.len() <= 2048
            && !path.contains(['#', '\\']),
        "invalid sync request path"
    );
    let url = format!("https://{authority}{path}");
    let mut builder = if let Some(bytes) = post {
        ensure!(bytes.len() <= MAX_BODY, "upload too large");
        Request::post(url)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_LENGTH, bytes.len())
    } else {
        Request::get(url)
    };
    if let Some(tag) = etag {
        ensure!(valid_tag(tag), "invalid sync ETag");
        builder = builder.header(header::IF_NONE_MATCH, tag);
    }
    Ok(builder
        .header(header::ACCEPT_ENCODING, "identity")
        .header(header::CONNECTION, "close")
        .body(())?)
}

// Only explicitly framed, uncompressed responses. No connection reuse, no
// combining conflicting headers and no accepting a truncated body on EOF.
fn check_headers(headers: &HeaderMap) -> Result<Option<String>> {
    for name in [
        header::ETAG,
        header::CONTENT_LENGTH,
        header::TRANSFER_ENCODING,
        header::CONTENT_ENCODING,
    ] {
        ensure!(
            headers.get_all(name).iter().count() <= 1,
            "duplicate sync response header"
        );
    }
    if let Some(coding) = headers.get(header::TRANSFER_ENCODING) {
        ensure!(
            !headers.contains_key(header::CONTENT_LENGTH)
                && coding.as_bytes().eq_ignore_ascii_case(b"chunked"),
            "ambiguous HTTP body framing"
        );
    }
    if let Some(coding) = headers.get(header::CONTENT_ENCODING) {
        ensure!(
            coding.as_bytes().eq_ignore_ascii_case(b"identity"),
            "unexpected content encoding"
        );
    }
    let tag = headers.get(header::ETAG).map(|h| h.to_str()).transpose()?;
    ensure!(tag.is_none_or(valid_tag), "invalid server ETag");
    Ok(tag.map(str::to_owned))
}

fn exchange(
    io: &mut (impl Read + Write),
    request: Request<()>,
    upload: &[u8],
    limit: usize,
) -> Result<Response> {
    let mut request = Call::new(request)?.proceed();
    let mut output = [0u8; 8192];
    let n = request.write(&mut output)?;
    io.write_all(&output[..n])?;
    let mut response = match request.proceed()? {
        Some(SendRequestResult::SendBody(mut call)) => {
            call.consume_direct_write(upload.len())?;
            io.write_all(upload)?;
            call.proceed().context("incomplete upload")?
        }
        Some(SendRequestResult::RecvResponse(call)) if upload.is_empty() => call,
        _ => bail!("invalid sync request state"),
    };
    io.flush()?;

    // ureq-proto owns incremental HTTP/1.1 parsing, including interim
    // responses and chunk decoding. Bound header, wire and decoded sizes.
    let mut wire = io.take((MAX_HEAD * 2 + 8 * limit) as u64);
    let mut input = vec![0; MAX_HEAD];
    let mut filled = 0;
    let mut interim = 0;
    let head = loop {
        let (used, parsed) = response.try_response(&input[..filled], false)?;
        if used > 0 {
            input.copy_within(used..filled, 0);
            filled -= used;
            if let Some(head) = parsed {
                break head;
            }
            interim += 1;
            ensure!(interim <= 8, "too many informational responses");
        } else {
            ensure!(filled < MAX_HEAD, "sync response headers too long");
            let n = wire.read(&mut input[filled..])?;
            ensure!(n != 0, "incomplete sync response");
            filled += n;
        }
    };
    let status = head.status().as_u16();
    // Access denial must stop the feed even if a WAF supplies an oversized,
    // compressed or incomplete HTML error page. Discard the connection and
    // never decode its body or use an error page's cache validator.
    if matches!(status, 401 | 403) {
        return Ok(Response {
            status,
            body: Vec::new(),
            etag: None,
        });
    }
    ensure!(
        !head.status().is_informational() && (!head.status().is_redirection() || status == 304),
        "unexpected HTTP status {status}"
    );
    let etag = check_headers(head.headers())?;
    let mut body = Vec::new();
    if let Some(RecvResponseResult::RecvBody(mut call)) = response.proceed() {
        match call.body_mode() {
            BodyMode::CloseDelimited => bail!("missing HTTP response length"),
            BodyMode::LengthDelimited(n) => ensure!(n <= limit as u64, "sync body too large"),
            _ => {}
        }
        while !call.can_proceed() {
            let (used, written) = call.read(&input[..filled], &mut output)?;
            ensure!(written <= limit - body.len(), "sync body too large");
            body.extend_from_slice(&output[..written]);
            if used > 0 {
                input.copy_within(used..filled, 0);
                filled -= used;
            } else {
                ensure!(filled < MAX_HEAD, "invalid sync HTTP chunk");
                let n = wire.read(&mut input[filled..])?;
                ensure!(n != 0, "truncated sync body");
                filled += n;
            }
        }
    }
    ensure!(filled == 0, "unexpected bytes after sync body");
    Ok(Response { status, body, etag })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fragment reads independently of HTTP delimiters and capture what was
    // actually serialized. No sockets or credentials needed for these tests.
    struct Fixture<'a> {
        input: &'a [u8],
        chunk: usize,
        sent: Vec<u8>,
    }
    impl Read for Fixture<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let len = buf.len().min(self.chunk);
            self.input.read(&mut buf[..len])
        }
    }
    impl Write for Fixture<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.sent.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn get(input: &[u8], chunk: usize, limit: usize) -> Result<Response> {
        let mut io = Fixture {
            input,
            chunk,
            sent: vec![],
        };
        let request = make_request("example.test:8443", "/v1/current", None, Some("\"a\""))?;
        let response = exchange(&mut io, request, &[], limit)?;
        let headers = String::from_utf8(io.sent)?.to_ascii_lowercase();
        assert!(headers.starts_with("get /v1/current http/1.1\r\n"));
        assert!(headers.contains("host: example.test:8443\r\n"));
        assert!(headers.contains("if-none-match: \"a\"\r\n"));
        Ok(response)
    }

    #[test]
    fn bare_https_origins_and_quoted_validators() -> Result<()> {
        assert_eq!(origin_parts("https://sync.example/")?.2, 443);
        assert_eq!(
            origin_parts("https://[::1]:8443")?,
            ("[::1]:8443".into(), "::1".into(), 8443)
        );
        for origin in [
            "http://sync.example",
            "https://example.com:0",
            "https://example.com:65536",
            "https://example.com:abc",
            "https://user@example.com",
            "https://example.com/a",
            "https://example.com#x",
            "https://example.com?x",
            "https://a..b",
            "https://a//",
        ] {
            assert!(origin_parts(origin).is_err(), "{origin}");
        }
        for path in [
            "https://different.test/",
            "//different.test",
            "/x#y",
            "/\r\nX: test",
        ] {
            assert!(make_request("example.test", path, None, None).is_err());
        }
        for tag in ["*", "x", "\"a\",\"b\"", "\"x\r\ny\""] {
            assert!(make_request("example.test", "/", None, Some(tag)).is_err());
        }
        Ok(())
    }

    #[test]
    fn fragmented_chunked_response_and_conditional_get() -> Result<()> {
        let input = b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nETag: W/\"b\"\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        for chunk in [1, 3, 19, 16384] {
            let response = get(input, chunk, 5)?;
            assert_eq!(response.status, 200);
            assert_eq!(response.etag.as_deref(), Some("W/\"b\""));
            assert_eq!(response.body, b"abcde");
            assert!(get(input, chunk, 4).is_err());
        }
        let unchanged = get(
            b"HTTP/1.1 304 Not Modified\r\nETag: \"a\"\r\nContent-Length: 123\r\n\r\n",
            1,
            0,
        )?;
        assert_eq!(unchanged.status, 304);
        assert!(unchanged.body.is_empty());
        Ok(())
    }

    #[test]
    fn post_is_json_with_explicit_length() -> Result<()> {
        let mut io = Fixture {
            input: b"HTTP/1.1 204 No Content\r\n\r\n",
            chunk: 8,
            sent: vec![],
        };
        let body = br#"{"node":"a"}"#;
        let request = make_request("sync.example", "/v1/status", Some(body), None)?;
        let response = exchange(&mut io, request, body, 0)?;
        assert_eq!(response.status, 204);
        let sent = String::from_utf8(io.sent)?.to_ascii_lowercase();
        assert!(sent.starts_with("post /v1/status http/1.1\r\n"));
        assert!(sent.contains("content-type: application/json\r\n"));
        assert!(sent.contains(&format!("content-length: {}\r\n", body.len())));
        assert!(sent.ends_with("\r\n\r\n{\"node\":\"a\"}"));
        Ok(())
    }

    #[test]
    fn denial_precedes_error_page_handling() -> Result<()> {
        let page = vec![b'x'; MAX_HEAD * 4];
        for status in [401, 403] {
            for headers in [
                format!("Content-Length: {}", page.len()),
                "Content-Encoding: br\r\nTransfer-Encoding: chunked".to_owned(),
                "Content-Encoding: gzip\r\nContent-Length: 4294967296".to_owned(),
                "Content-Encoding: unknown".to_owned(),
            ] {
                let head = format!(
                    "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 {status} Denied\r\n\
                     Content-Type: text/html\r\nETag: \"ignore\"\r\n{headers}\r\n\r\n"
                );
                // A complete denial head is sufficient even without body bytes.
                let denial = get(head.as_bytes(), 1, 0)?;
                assert_eq!(denial.status, status);
                let data = [head.as_bytes(), &page].concat();
                let mut io = Fixture {
                    input: &data,
                    chunk: MAX_HEAD,
                    sent: vec![],
                };
                let req = make_request("example.test", "/v1/snapshot", None, None)?;
                let denial = exchange(&mut io, req, &[], 128)?;
                assert_eq!(denial.status, status);
                assert!(denial.body.is_empty() && denial.etag.is_none());
                assert_eq!(io.input.len(), data.len() - MAX_HEAD);
            }
        }
        Ok(())
    }

    #[test]
    fn websocket_upgrade_is_bounded_before_message_limits_apply() {
        // Exercise Tungstenite's handshake limit independently of its frame
        // cap. An unterminated oversized header must stop before EOF.
        let mut response = b"HTTP/1.1 101 Switching Protocols\r\nX-Fill: ".to_vec();
        response.resize(256 * 1024, b'x');
        let mut io = Fixture {
            input: &response,
            chunk: 4096,
            sent: vec![],
        };
        let result = client_with_config("wss://example.test/v1/events", &mut io, None);
        assert!(matches!(
            result,
            Err(tungstenite::handshake::HandshakeError::Failure(
                WsError::AttackAttempt
            ))
        ));
        assert!(response.len() - io.input.len() <= 65536 + 4096);
    }

    #[test]
    fn reject_ambiguity_truncation_redirects_and_oversize() -> Result<()> {
        let input = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
        assert_eq!(get(input, 1, 3)?.body, b"abc");
        assert!(get(input, 1, 2).is_err());
        for data in [
            "302 Found\r\nLocation: https://different.test/\r\nContent-Length: 0\r\n\r\n",
            "200 OK\r\n\r\ntruncated",
            "200 OK\r\nContent-Length: 8\r\n\r\nabc",
            "200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na",
            "200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n0\r\n\r\n",
            "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n",
            "200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 1\r\n\r\na",
        ] {
            assert!(
                get(format!("HTTP/1.1 {data}").as_bytes(), 7, 8).is_err(),
                "{data}"
            );
        }
        Ok(())
    }
}
