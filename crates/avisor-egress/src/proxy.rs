//! The per-connection proxy flow: CONNECT admission, TLS termination,
//! per-request validation and injection, and the upstream relay.
//!
//! One blocking thread per connection (capped), mirroring the Gofer's
//! synchronous discipline. The flow enforces the design doc's Milestone-1
//! rules on *every* request, including reused keep-alive connections:
//!
//! - the CONNECT authority must match a configured route exactly;
//! - the TLS name (SNI) must match the tunnel authority (enforced by the
//!   certificate resolver in [`crate::ca`]);
//! - each request's `Host` must match the tunnel authority (no cross-host
//!   smuggling over a reused tunnel);
//! - the request target must match the route's path prefix;
//! - credential injection happens per request ([`crate::inject`]);
//! - the upstream dial target and TLS verification name come from the route
//!   config, and resolved addresses must satisfy the route's `allow_addr`
//!   deployment policy;
//! - responses relay verbatim — the gateway never follows redirects, so no
//!   credential-bearing second request is ever generated.
//!
//! Logging never includes tokens, placeholders, or credential header values.

use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;

use crate::ca::CaAuthority;
use crate::config::{Config, Mode, Route};
use crate::http::{
    self, BodyFraming, RequestHead, ResponseHead,
};
use crate::inject::{self, Credential};
use crate::script::{self, Decision};

/// Maximum concurrent proxied connections (design doc: bounded connections).
const MAX_CONNECTIONS: usize = 64;
/// Idle read timeout on either side of the relay.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Hard cap on one connection's total lifetime.
const MAX_LIFETIME: Duration = Duration::from_secs(600);
/// Connect timeout for one upstream address attempt.
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Log a line to stderr without any credential material.
macro_rules! log {
    ($($arg:tt)*) => {
        eprintln!("[avisor-egress] {}", format_args!($($arg)*))
    };
}

/// A route's per-request policy engine.
enum Inspector {
    /// Declarative inject/replace with the loaded token.
    Token(Credential),
    /// A Lua hook; each connection builds its own VM from this definition.
    Script(script::ScriptDef),
}

/// One admitted route with its loaded secrets and upstream TLS config.
struct RouteContext {
    /// The parsed route policy.
    route: Route,
    /// The route's policy engine.
    inspector: Inspector,
    /// Upstream TLS client configuration (roots from `upstream_ca`).
    tls_client: Arc<rustls::ClientConfig>,
}

/// Shared gateway state; immutable after startup.
pub struct Context {
    /// Admitted routes with their secrets.
    routes: Vec<RouteContext>,
    /// The interception CA.
    authority: CaAuthority,
    /// Live connection count (for the cap).
    active: AtomicUsize,
}

impl Context {
    /// Load per-route credentials/scripts and upstream root stores.
    pub fn new(config: Config, authority: CaAuthority) -> Result<Self, String> {
        let mut routes = Vec::new();
        for route in config.routes {
            // A broken script or unreadable secret must fail here, at
            // startup — never as a serving-time surprise on the first
            // request of a sandbox run.
            let inspector = match &route.mode {
                Mode::Script { script, secrets } => {
                    Inspector::Script(script::ScriptDef::load(&route.host, script, secrets)?)
                }
                Mode::Inject { .. } | Mode::Replace { .. } => {
                    Inspector::Token(Credential::load(&route)?)
                }
            };
            let roots = crate::ca::root_store_from_pem(&route.upstream_ca)?;
            let tls_client = Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            );
            routes.push(RouteContext {
                route,
                inspector,
                tls_client,
            });
        }
        Ok(Self {
            routes,
            authority,
            active: AtomicUsize::new(0),
        })
    }

    /// Find the route admitting exactly `host:port`.
    fn route_for(&self, host: &str, port: u16) -> Option<&RouteContext> {
        self.routes
            .iter()
            .find(|r| r.route.port == port && r.route.host.eq_ignore_ascii_case(host))
    }

    /// Return the public CA certificate for the supervisor startup handshake.
    pub(crate) fn ca_pem(&self) -> String {
        self.authority.ca_pem()
    }
}

/// Decrements the connection counter on drop.
struct ActiveGuard<'a>(&'a AtomicUsize);

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Accept connections forever, spawning one bounded thread per connection.
/// With `guest` set, accept raw TLS only from the dedicated guest address;
/// otherwise require HTTP `CONNECT` before TLS.
///
/// Never returns: sandbox teardown is handled by the supervisor-socket
/// watchdog in `crate::serve`, which exits the process.
pub fn accept_loop(listener: TcpListener, context: Context, guest: Option<Ipv4Addr>) -> ! {
    let context = Arc::new(context);
    loop {
        let stream = match listener.accept() {
            Ok((stream, peer)) if guest.is_none_or(|ip| peer.ip() == IpAddr::V4(ip)) => stream,
            Ok(_) => continue,
            Err(error) => {
                log!("accept failed: {error}");
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        if context.active.fetch_add(1, Ordering::Relaxed) >= MAX_CONNECTIONS {
            context.active.fetch_sub(1, Ordering::Relaxed);
            if guest.is_some() {
                // The transparent peer expects TLS, never a plaintext HTTP error.
                continue;
            }
            let mut stream = stream;
            let _ = write_plain_response(
                &mut stream,
                503,
                "Service Unavailable",
                "connection limit reached",
            );
            continue;
        }
        let context = Arc::clone(&context);
        std::thread::spawn(move || {
            let _guard = ActiveGuard(&context.active);
            if let Err(error) = handle_connection(stream, &context, guest.is_some()) {
                log!("connection ended with error: {error}");
            }
        });
    }
}

/// Write a small plaintext HTTP error response (pre-TLS phase only).
fn write_plain_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    note: &str,
) -> io::Result<()> {
    let body = format!("{note}\n");
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    Ok(())
}

/// Write a small error response inside the established TLS tunnel. A script
/// deny may carry a short body for the guest; gateway refusals pass `None`.
fn write_tunnel_response<W: Write>(
    writer: &mut W,
    status: u16,
    reason: &str,
    body: Option<&str>,
) -> io::Result<()> {
    let body = body.unwrap_or("");
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    writer.write_all(head.as_bytes())?;
    writer.write_all(body.as_bytes())?;
    writer.flush()
}

/// A canonical reason phrase for the statuses a script may return; anything
/// else gets a neutral word (the phrase is cosmetic per RFC 9112 §4.1).
fn reason_for(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Denied",
    }
}

/// Bind the gateway listener with `SO_REUSEADDR`.
///
/// std's `TcpListener::bind` does not set it, and without it a restarting
/// gateway (one `avisor run` after another on the same veth address) can
/// fail `EADDRINUSE` on lingering TIME_WAIT pairs from the previous run.
pub fn bind_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    use std::os::unix::io::FromRawFd;
    let (domain, storage, len) = sockaddr_of(addr);
    // SAFETY: the whole sequence operates on a fresh socket fd owned by this
    // function until it is handed to TcpListener; every failure path closes.
    unsafe {
        let fd = libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let result = (|| {
            let one: libc::c_int = 1;
            if libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&one as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::bind(fd, (&storage as *const libc::sockaddr_storage).cast(), len) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::listen(fd, 128) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        if let Err(error) = result {
            libc::close(fd);
            return Err(error);
        }
        Ok(TcpListener::from_raw_fd(fd))
    }
}

/// Build a `sockaddr_storage` for a Rust `SocketAddr`.
fn sockaddr_of(addr: SocketAddr) -> (i32, libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: sockaddr_storage is plain C data; zeroing is a valid start and
    // each family branch fully initializes the variant it writes.
    unsafe {
        let mut storage: libc::sockaddr_storage = std::mem::zeroed();
        match addr {
            SocketAddr::V4(v4) => {
                let sin = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from(*v4.ip()).to_be(),
                    },
                    sin_zero: [0; 8],
                };
                std::ptr::write((&mut storage as *mut libc::sockaddr_storage).cast(), sin);
                (
                    libc::AF_INET,
                    storage,
                    size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
            SocketAddr::V6(v6) => {
                let sin6 = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: 0,
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    },
                    sin6_scope_id: 0,
                };
                std::ptr::write((&mut storage as *mut libc::sockaddr_storage).cast(), sin6);
                (
                    libc::AF_INET6,
                    storage,
                    size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    }
}

/// A transport that replays bytes consumed past the transparent-ingress
/// prefix before reading from the socket: the guest's TLS ClientHello can
/// arrive in the same segment as the trusted prefix line, and dropping it
/// would hang the handshake.
struct PrefixedStream {
    /// Bytes read past the prefix line, replayed first.
    leftover: std::io::Cursor<Vec<u8>>,
    /// The real socket.
    stream: TcpStream,
}

impl Read for PrefixedStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let replayed = self.leftover.read(buf)?;
        if replayed > 0 {
            return Ok(replayed);
        }
        self.stream.read(buf)
    }
}

impl Write for PrefixedStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Read the Sentry's trusted ingress prefix (`AVISOR-DST <host> <port>\n`)
/// on a transparent-mode connection and select the route from *our* config.
///
/// The prefix is trustworthy because the guest cannot open a raw connection
/// to this listener at all — the Sentry's egress policy refuses it with
/// `EPERM` — so every accepted connection arrived through the Sentry's
/// mapping path, which writes the prefix from its own name↔address table
/// (never from guest bytes). Returns the route plus any bytes read past the
/// line (the start of the TLS ClientHello), or `None` after answering
/// nothing — a pre-TLS peer gets a close, not a plaintext error.
fn read_dst_prefix<'a>(
    stream: &mut TcpStream,
    context: &'a Context,
) -> io::Result<Option<(&'a RouteContext, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(64);
    let mut chunk = [0u8; 512];
    let line_end = loop {
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            break pos;
        }
        // The prefix line is a few dozen bytes; anything longer is not a
        // Sentry prefix, so stop rather than buffer a guest flood.
        if buf.len() > 512 {
            log!("transparent ingress: oversized prefix, closing");
            return Ok(None);
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(None); // peer went away before the prefix
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let parsed = std::str::from_utf8(&buf[..line_end])
        .ok()
        .map(str::trim_end)
        .and_then(|line| line.strip_prefix("AVISOR-DST "))
        .and_then(|rest| rest.rsplit_once(' '))
        .and_then(|(host, port)| Some((host, port.parse::<u16>().ok()?)));
    let Some((host, port)) = parsed else {
        log!("transparent ingress: malformed prefix, closing");
        return Ok(None);
    };
    let Some(route) = context.route_for(host, port) else {
        log!("AVISOR-DST {host}:{port} -> close (no route)");
        return Ok(None);
    };
    log!("AVISOR-DST {host}:{port} -> route admitted");
    Ok(Some((route, buf[line_end + 1..].to_vec())))
}

/// The full per-connection flow; errors close both sides.
fn admit_connect<'a>(
    stream: &mut TcpStream,
    context: &'a Context,
) -> io::Result<Option<&'a RouteContext>> {
    let mut plain_reader = BufReader::new(stream.try_clone()?);
    let connect = match RequestHead::read(&mut plain_reader)? {
        Some(head) => head,
        None => return Ok(None), // peer went away before asking anything
    };
    if !connect.method.eq_ignore_ascii_case("CONNECT") {
        write_plain_response(stream, 405, "Method Not Allowed", "CONNECT only")?;
        return Ok(None);
    }
    let Some((host, port)) = http::parse_authority(&connect.target) else {
        write_plain_response(stream, 400, "Bad Request", "bad CONNECT authority")?;
        return Ok(None);
    };
    let Some(route) = context.route_for(&host, port) else {
        log!("CONNECT {host}:{port} -> 403 (no route)");
        write_plain_response(stream, 403, "Forbidden", "no such route")?;
        return Ok(None);
    };
    log!("CONNECT {host}:{port} -> tunnel established");
    stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    stream.flush()?;
    Ok(Some(route))
}

fn handle_connection(mut stream: TcpStream, context: &Context, transparent: bool) -> io::Result<()> {
    let started = Instant::now();
    stream.set_read_timeout(Some(IDLE_TIMEOUT))?;
    stream.set_write_timeout(Some(IDLE_TIMEOUT))?;
    stream.set_nodelay(true).ok();
    // Route selection: explicit mode asks the client (CONNECT authority,
    // checked against the route table); transparent mode reads the Sentry's
    // trusted prefix. Both end at the same per-route flow below.
    let (route, leftover) = if transparent {
        match read_dst_prefix(&mut stream, context)? {
            Some((route, leftover)) => (route, leftover),
            None => return Ok(()),
        }
    } else {
        let Some(route) = admit_connect(&mut stream, context)? else {
            return Ok(());
        };
        (route, Vec::new())
    };

    // Phase 2: TLS termination with the tunnel host's certificate. The
    // resolver refuses a mismatched SNI, so a completed handshake means the
    // TLS name agrees with the tunnel authority — in transparent mode this
    // is what forces the guest's SNI to match the Sentry-assigned route.
    let tls_config = context
        .authority
        .server_config_for(&route.route.host)
        .map_err(io::Error::other)?;
    let server_conn = rustls::ServerConnection::new(tls_config)
        .map_err(io::Error::other)?;
    let transport = PrefixedStream {
        leftover: std::io::Cursor::new(leftover),
        stream,
    };
    let tls_stream = rustls::StreamOwned::new(server_conn, transport);
    let mut client = BufReader::new(tls_stream);

    // Phase 3: one validated, injected request at a time until close.
    //
    // A scripted route gets its Lua VM here: one per connection, so
    // keep-alive requests share script globals and nothing crosses
    // connections. VM creation re-executes the (startup-validated) script;
    // a failure now is environmental (memory) and fails the connection.
    let mut vm = match &route.inspector {
        Inspector::Script(def) => {
            Some(script::Vm::new(def).map_err(io::Error::other)?)
        }
        Inspector::Token(_) => None,
    };
    let mut upstream: Option<BufReader<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>> =
        None;
    loop {
        if started.elapsed() > MAX_LIFETIME {
            log!("connection exceeded lifetime cap; closing");
            return Ok(());
        }
        let mut request = match RequestHead::read(&mut client)? {
            Some(head) => head,
            None => return Ok(()), // clean keep-alive close
        };

        // The Host header must agree with the tunnel authority on every
        // request, including reused connections (no cross-host smuggling).
        let hosts = http::header_values(&request.headers, "host");
        let authority_ok = hosts.len() == 1
            && http::host_header_matches(hosts[0], &route.route.host, route.route.port);
        if !authority_ok {
            log!("{} {} -> 421 (Host disagrees with tunnel)", request.method, request.target);
            write_tunnel_response(client.get_mut(), 421, "Misdirected Request", None)?;
            return Ok(());
        }
        if !request.target.starts_with(&route.route.path_prefix) {
            log!("{} {} -> 403 (path outside route)", request.method, request.target);
            write_tunnel_response(client.get_mut(), 403, "Forbidden", None)?;
            return Ok(());
        }
        // The route's policy engine: declarative injection or the Lua hook.
        // Both run after the gateway's own admission checks and before the
        // framing parse, and both fail closed (no upstream request).
        match &route.inspector {
            Inspector::Token(credential) => {
                if let Err(reject) = inject::apply(&route.route, &mut request, credential) {
                    log!(
                        "{} {} -> 403 ({reject:?})",
                        request.method,
                        request.target
                    );
                    write_tunnel_response(client.get_mut(), 403, "Forbidden", None)?;
                    return Ok(());
                }
            }
            Inspector::Script(_) => {
                let vm = vm.as_mut().expect("script route has a VM");
                match vm.on_request(&route.route.host, &mut request) {
                    Decision::Allow => {
                        log!("{} {} -> script allow", request.method, request.target);
                    }
                    Decision::Deny { status, body } => {
                        log!("{} {} -> {} (script deny)", request.method, request.target, status);
                        write_tunnel_response(
                            client.get_mut(),
                            status,
                            reason_for(status),
                            body.as_deref(),
                        )?;
                        return Ok(());
                    }
                }
            }
        }

        // Dial the upstream on first use (one connection per tunnel,
        // reused across keep-alive requests).
        if upstream.is_none() {
            match dial_upstream(route) {
                Ok(stream) => upstream = Some(BufReader::new(stream)),
                Err(error) => {
                    log!("upstream dial failed: {error}");
                    write_tunnel_response(client.get_mut(), 502, "Bad Gateway", None)?;
                    return Ok(());
                }
            }
        }
        let upstream = upstream.as_mut().unwrap();

        // Forward the rewritten request head, then its body by framing.
        let request_close = http::header_has_token(&request.headers, "connection", "close");
        let framing = request.framing()?;
        let upstream_writer = upstream.get_mut();
        upstream_writer.write_all(&request.to_bytes())?;
        match framing {
            BodyFraming::None => {}
            BodyFraming::Length(n) => http::copy_exact(&mut client, upstream_writer, n)?,
            BodyFraming::Chunked => http::copy_chunked(&mut client, upstream_writer)?,
            BodyFraming::CloseDelimited => unreachable!("requests are never close-delimited"),
        }
        upstream_writer.flush()?;

        // Relay the response head, then its body by framing.
        let response = match ResponseHead::read(upstream)? {
            Some(head) => head,
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "upstream closed before responding",
                ));
            }
        };
        let response_close = http::header_has_token(&response.headers, "connection", "close");
        let framing = response.framing()?;
        log!(
            "{} {} -> {} {}",
            request.method,
            request.target,
            response.status,
            response.reason
        );
        let client_writer = client.get_mut();
        client_writer.write_all(&response.to_bytes())?;
        let mut close_after = request_close || response_close;
        match framing {
            BodyFraming::None => {}
            BodyFraming::Length(n) => http::copy_exact(upstream, client_writer, n)?,
            BodyFraming::Chunked => http::copy_chunked(upstream, client_writer)?,
            BodyFraming::CloseDelimited => {
                http::copy_until_eof(upstream, client_writer)?;
                close_after = true;
            }
        }
        client_writer.flush()?;
        if close_after {
            return Ok(());
        }
    }
}

/// Dial and TLS-handshake the route's configured upstream.
///
/// The dial target comes from the route (never from the CONNECT target), and
/// every resolved address must satisfy the route's `allow_addr` deployment
/// policy before any connection is attempted.
fn dial_upstream(
    route: &RouteContext,
) -> io::Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>> {
    let addrs: Vec<SocketAddr> = route
        .route
        .upstream
        .to_socket_addrs()
        .map_err(|e| io::Error::other(format!("resolve: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(io::Error::other("upstream resolved to nothing"));
    }
    if !route.route.allow_addr.is_empty() {
        for addr in &addrs {
            let permitted = route
                .route
                .allow_addr
                .iter()
                .any(|net| net.contains(addr.ip()));
            if !permitted {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("upstream address {addr} outside allow_addr policy"),
                ));
            }
        }
    }
    let mut last_error = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, UPSTREAM_CONNECT_TIMEOUT) {
            Ok(stream) => {
                stream.set_read_timeout(Some(IDLE_TIMEOUT))?;
                stream.set_write_timeout(Some(IDLE_TIMEOUT))?;
                stream.set_nodelay(true).ok();
                let name = ServerName::try_from(route.route.upstream_name.clone())
                    .map_err(|e| io::Error::other(format!("server name: {e}")))?;
                let conn = rustls::ClientConnection::new(Arc::clone(&route.tls_client), name)
                    .map_err(io::Error::other)?;
                log!("upstream {} connected (TLS name {})", addr, route.route.upstream_name);
                return Ok(rustls::StreamOwned::new(conn, stream));
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| io::Error::other("connect failed")))
}
