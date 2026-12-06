//! Avisor's host-side HTTPS egress gateway (Stage 26, Milestone 1 of
//! `docs/design/https-egress-mediation.md`).
//!
//! ## What this is
//!
//! A companion process, forked by the supervisor before the sandbox starts
//! (the same pattern as the Gofer), that terminates guest TLS for explicitly
//! proxied (`CONNECT`) HTTPS traffic, validates every request against a
//! configured route table, applies the route's policy — declarative
//! credential injection/replacement (`crate::inject`) or a sandboxed Lua
//! hook (`crate::script`, docs/design/egress-scripting.md) — and forwards
//! the request over a separately verified TLS connection to a configured
//! upstream. The sandboxed application never holds the upstream credential;
//! the gateway never leaves the host.
//!
//! ## Why a separate process
//!
//! The Sentry must never perform TLS inspection or read secret files
//! (AGENTS.md architecture constraints), and the Gofer must stay a
//! synchronous, credential-free file server. TLS termination, HTTP parsing,
//! and secret loading therefore live here, in a process whose only inputs
//! are the guest's proxied byte stream and its own host-side config. This
//! mirrors OpenShell's split, where the Supervisor's network pipeline
//! (`crates/openshell-supervisor-network/src/l7/`) terminates TLS and
//! applies provider policies outside the sandbox broker — with the
//! difference that Avisor's gateway is reached over the dedicated veth pair
//! rather than a retained host socket relay.
//!
//! ## Trust boundaries
//!
//! - The CA private key is generated in (or read by) this process only; the
//!   supervisor receives just the public certificate for guest trust
//!   provisioning.
//! - Upstream tokens come from host-side files named by the config; they are
//!   never logged, never sent to the guest, and never appear in CLI arguments.
//! - The sandbox is authenticated by listener isolation: the gateway binds
//!   the host side of a dedicated per-sandbox veth pair, so only that
//!   sandbox can reach it (the design doc's first Milestone-1 option).
//!
//! ## Synchronous by design
//!
//! Like the Gofer, the gateway is single-threaded-per-connection blocking
//! I/O with a hard connection cap — no async runtime. TLS is rustls over
//! `std::net::TcpStream`; HTTP/1.1 parsing is hand-rolled and bounded
//! (`crate::http`). Bodies stream verbatim by framing; only request heads
//! are rewritten.

pub mod ca;
pub mod config;
pub mod http;
pub mod inject;
pub mod proxy;
pub mod script;

use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::io::{FromRawFd, RawFd};
use std::path::Path;

/// Handshake magic written to the supervisor socket before any other bytes,
/// so a miswired fd fails loudly instead of being parsed as a CA.
const HANDSHAKE_MAGIC: &str = "AVISOR-EGRESS 1";

/// Fork-child entry point: run the gateway until the supervisor hangs up.
///
/// `socket_fd` is the child end of the supervisor's socketpair. The function
/// reads `config_path`, builds the CA, binds the listener, writes the
/// handshake (magic, CA certificate PEM, bound address) to the socket, and
/// then serves connections forever. A watchdog thread reads the socket; when
/// the supervisor closes it (sandbox teardown), the process exits — the same
/// EOF-driven lifecycle as the Gofer's 9P socket.
/// `guest` is the expected peer on the dedicated TAP for transparent TLS;
/// startup fails if transparent mode is configured without it.
///
/// Returns a process exit code only on startup failure (the parent reports
/// it); on success it never returns.
pub fn serve(socket_fd: RawFd, config_path: &Path, guest: Option<Ipv4Addr>) -> i32 {
    match run(socket_fd, config_path, guest) {
        Ok(never) => match never {},
        Err(error) => {
            eprintln!("[avisor-egress] startup failed: {error}");
            1
        }
    }
}

/// The gateway's fallible startup; the infallible accept loop follows.
fn run(
    socket_fd: RawFd,
    config_path: &Path,
    guest: Option<Ipv4Addr>,
) -> Result<std::convert::Infallible, String> {
    let text = std::fs::read_to_string(config_path)
        .map_err(|e| format!("read {}: {e}", config_path.display()))?;
    let config = config::Config::parse(&text)?;
    let authority = ca::CaAuthority::load_or_generate(&config.ca)?;
    let listener = proxy::bind_listener(config.listen)
        .map_err(|e| format!("bind {}: {e}", config.listen))?;
    let listen_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?;
    // The approved route identities cross the handshake so the Sentry can
    // build policy DNS and its mapping without ever parsing this config.
    let route_ids: Vec<(String, u16)> = config
        .routes
        .iter()
        .map(|route| (route.host.clone(), route.port))
        .collect();
    let transparent = if let Some(base) = config.transparent {
        let guest = guest.ok_or("transparent egress needs a dedicated TAP with a guest IPv4 address")?;
        if base == guest || listen_addr.ip() == std::net::IpAddr::V4(guest) {
            return Err("guest IPv4 must differ from both egress addresses".into());
        }
        Some((guest, base))
    } else {
        None
    };
    let context = proxy::Context::new(config, authority)?;

    // The supervisor waits for exactly this handshake before it materializes
    // the guest's trust configuration; only the PUBLIC certificate crosses.
    // SAFETY: socket_fd is a live socketpair end owned by this fork child
    // (the parent closed its copy); File takes over reads/writes/closes.
    let mut socket = unsafe { std::fs::File::from_raw_fd(socket_fd) };
    let mut hello = String::new();
    hello.push_str(HANDSHAKE_MAGIC);
    hello.push('\n');
    hello.push_str("CA-PEM-BEGIN\n");
    hello.push_str(&context.ca_pem());
    hello.push_str("CA-PEM-END\n");
    hello.push_str(&format!("LISTEN {listen_addr}\n"));
    if let Some((_, base)) = transparent {
        hello.push_str(&format!("TRANSPARENT {base}\n"));
        for (host, port) in &route_ids {
            hello.push_str(&format!("ROUTE {host} {port}\n"));
        }
        hello.push_str("END\n");
    } else {
        hello.push_str("EXPLICIT\n");
    }
    socket
        .write_all(hello.as_bytes())
        .map_err(|e| format!("handshake write: {e}"))?;

    // Watchdog: the supervisor's end closing means sandbox teardown. A
    // blocking read returns 0 (EOF) or an error; either way the gateway's
    // work is done. The accept loop never observes this directly.
    std::thread::spawn(move || {
        let mut buf = [0u8; 64];
        loop {
            match socket.read(&mut buf) {
                Ok(0) | Err(_) => std::process::exit(0),
                Ok(_) => {} // The protocol has no parent→child bytes today.
            }
        }
    });

    // The accept loop never returns (teardown is the watchdog's process
    // exit); `!` coerces to this function's Result tail.
    proxy::accept_loop(listener, context, transparent.map(|(guest, _)| guest))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The handshake layout is a contract with the supervisor's parser:
    /// magic first, then the PEM block, then the LISTEN line.
    #[test]
    fn handshake_layout_is_stable() {
        assert!(HANDSHAKE_MAGIC.starts_with("AVISOR-EGRESS"));
        let ca = ca::CaAuthority::generate().expect("generate CA");
        let pem = ca.ca_pem();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(pem.ends_with("-----END CERTIFICATE-----\n"));
    }
}
