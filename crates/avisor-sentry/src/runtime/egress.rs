//! Spawning and supervising the egress gateway companion process (Stage 26).
//!
//! The gateway is forked before the sandbox exists — the same pattern as the
//! Gofer (`spawn_gofer`): a socketpair, a fork, and the child serving
//! `avisor_egress::serve` until the supervisor hangs up. The fork happens
//! while the CLI process is still single-threaded (before the tokio runtime
//! is built in `Sandbox::run_inner`), so the child may freely spawn its own
//! connection threads.
//!
//! The handshake exists because container preparation needs the CA's public
//! certificate *before* the mount plan is built: the gateway generates (or
//! loads) the CA, binds its listener, and only then reports
//! `CA-PEM-BEGIN…CA-PEM-END`, `LISTEN addr`, and the ingress mode. The private
//! key never crosses. Teardown is EOF-driven like the Gofer's: dropping the
//! handle closes the supervisor's end, the gateway's watchdog sees EOF and
//! exits, and the Drop impl reaps the child (SIGKILL as the backstop).

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::io::RawFd;
use std::path::Path;
use std::time::{Duration, Instant};

/// How long the parent waits for the gateway's handshake before giving up.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long Drop waits for a graceful exit before SIGKILL.
const REAP_TIMEOUT: Duration = Duration::from_secs(3);

/// A running gateway: its pid, the supervisor's socket end, and the two
/// facts the container environment needs (public CA, listen address).
pub struct EgressHandle {
    pid: libc::pid_t,
    socket: RawFd,
    /// The gateway CA's public certificate, PEM encoded.
    pub ca_pem: Vec<u8>,
    /// The address the gateway listens on (the guest's only egress target).
    pub listen: SocketAddr,
    /// Transparent-mode metadata; absent for CONNECT mode.
    pub transparent: Option<TransparentInfo>,
}

/// Transparent-mode facts from the gateway handshake: the pool base policy
/// DNS allocates synthetic addresses from, and every approved route
/// identity (`host`, `port`) it may answer for (design doc: Milestone 3).
#[derive(Clone, Debug)]
pub struct TransparentInfo {
    /// First synthetic address of the per-sandbox pool.
    pub pool_base: Ipv4Addr,
    /// Approved route identities, in config order.
    pub routes: Vec<(String, u16)>,
}

/// Public gateway startup metadata: CA, bound address, and optional DNS mapping.
type Handshake = (Vec<u8>, SocketAddr, Option<TransparentInfo>);

/// Fork the gateway and wait for its handshake.
/// `tap_guest` is the isolated TAP's guest IPv4 address when available;
/// transparent mode requires it and explicit proxy mode does not use it.
///
/// # Errors
/// Socketpair/fork failure, the gateway exiting before or during the
/// handshake (bad config, bind failure), or a handshake timeout.
pub fn spawn(config_path: &Path, tap_guest: Option<Ipv4Addr>) -> io::Result<EgressHandle> {
    let mut sv = [0; 2];
    // SAFETY: `sv` is a valid two-element array for socketpair to fill.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (parent_end, child_end) = (sv[0], sv[1]);

    // SAFETY: single-threaded fork; the child only closes fds, runs the
    // gateway (spawning its own threads afterwards), and _exits.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(parent_end);
            libc::close(child_end);
        }
        return Err(err);
    }
    if pid == 0 {
        // ------------------------------ gateway -----------------------------
        // SAFETY: valid inherited fd.
        unsafe {
            libc::close(parent_end);
        }
        let code = avisor_egress::serve(child_end, config_path, tap_guest);
        // SAFETY: terminate without running the parent's inherited libc
        // cleanup handlers.
        unsafe {
            libc::_exit(code);
        }
    }
    // SAFETY: parent closes its copy of the gateway's end.
    unsafe {
        libc::close(child_end);
    }

    match read_handshake(parent_end) {
        Ok((ca_pem, listen, transparent)) => Ok(EgressHandle {
            pid,
            socket: parent_end,
            ca_pem,
            listen,
            transparent,
        }),
        Err(error) => {
            // The gateway failed to start (or spoke nonsense): reap it so no
            // zombie or stray listener outlives the error.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
            let mut status = 0;
            unsafe {
                libc::waitpid(pid, &mut status, 0);
                libc::close(parent_end);
            }
            Err(error)
        }
    }
}

/// Read the gateway handshake, including its final ingress-mode line.
fn read_handshake(socket: RawFd) -> io::Result<Handshake> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(parsed) = parse_handshake(&buf)? {
            return Ok(parsed);
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "egress handshake timeout"))?;
        let mut pfd = libc::pollfd {
            fd: socket,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pfd points to one valid pollfd for the call's duration.
        let ready = unsafe { libc::poll(&mut pfd, 1, remaining.as_millis() as i32) };
        if ready < 0 {
            return Err(io::Error::last_os_error());
        }
        if ready == 0 {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "egress handshake timeout"));
        }
        // SAFETY: chunk is valid for `chunk.len()` bytes; the fd is ours.
        let n = unsafe { libc::read(socket, chunk.as_mut_ptr().cast(), chunk.len()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "egress gateway exited before the handshake",
            ));
        }
        buf.extend_from_slice(&chunk[..n as usize]);
    if buf.len() > 64 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "egress handshake too large",
            ));
        }
    }
}

/// Try to parse a complete handshake from `buf`; `Ok(None)` = need more data.
fn parse_handshake(buf: &[u8]) -> io::Result<Option<Handshake>> {
    let text = match std::str::from_utf8(buf) {
        Ok(text) => text,
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "egress handshake is not UTF-8",
            ));
        }
    };
    let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidData, msg.to_string());
    // A stream read can split any line, including the address and mode.
    let mut lines = text.split_inclusive('\n').take_while(|line| line.ends_with('\n'));
    match lines.next() {
        Some("AVISOR-EGRESS 1\n") => {}
        Some(_) => return Err(invalid("bad egress handshake magic")),
        None => return Ok(None),
    }
    match lines.next() {
        Some("CA-PEM-BEGIN\n") => {}
        Some(_) => return Err(invalid("egress handshake missing CA-PEM-BEGIN")),
        None => return Ok(None),
    }
    let mut pem = String::new();
    let listen = loop {
        match lines.next() {
            Some("CA-PEM-END\n") => match lines.next() {
                Some(line) if line.starts_with("LISTEN ") && line.ends_with('\n') => {
                    let addr = line
                        .trim_end_matches('\n')
                        .trim_start_matches("LISTEN ")
                        .parse::<SocketAddr>()
                        .map_err(|_| invalid("bad LISTEN address"))?;
                    break addr;
                }
                Some(_) => return Err(invalid("egress handshake missing LISTEN")),
                None => return Ok(None),
            },
            Some(line) if line.starts_with("-----") || line.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=') => {
                pem.push_str(line);
            }
            Some(_) => return Err(invalid("unexpected egress handshake line")),
            None => return Ok(None),
        }
    };
    let transparent = match lines.next() {
        Some("EXPLICIT\n") => None,
        Some(line) => {
            let base = line
                .strip_prefix("TRANSPARENT ")
                .map(|value| value.trim_end_matches('\n'))
                .ok_or_else(|| invalid("bad egress ingress mode"))?
                .parse::<Ipv4Addr>()
                .map_err(|_| invalid("bad pool base address"))?;
            // One ROUTE line per approved identity, then END: the list is
            // length-prefixed by its terminator so a partial stream read
            // (Ok(None) below) can never be mistaken for a complete list.
            let mut routes = Vec::new();
            loop {
                match lines.next() {
                    Some("END\n") => break,
                    Some(route) => {
                        let (host, port) = route
                            .strip_prefix("ROUTE ")
                            .and_then(|value| value.trim_end_matches('\n').rsplit_once(' '))
                            .filter(|(host, _)| {
                                !host.is_empty() && !host.contains(char::is_whitespace)
                            })
                            .ok_or_else(|| invalid("bad egress ROUTE line"))?;
                        let port = port
                            .parse::<u16>()
                            .map_err(|_| invalid("bad egress ROUTE port"))?;
                        routes.push((host.to_string(), port));
                    }
                    None => return Ok(None),
                }
            }
            if routes.is_empty() {
                return Err(invalid("transparent egress without routes"));
            }
            Some(TransparentInfo {
                pool_base: base,
                routes,
            })
        }
        None => return Ok(None),
    };
    Ok(Some((pem.into_bytes(), listen, transparent)))
}

impl Drop for EgressHandle {
    fn drop(&mut self) {
        // Closing our end makes the gateway's watchdog exit the process.
        // SAFETY: the fd is owned by this handle and not used after close.
        unsafe {
            libc::close(self.socket);
        }
        let deadline = Instant::now() + REAP_TIMEOUT;
        loop {
            let mut status = 0;
            // SAFETY: reaping our own fork child.
            let done = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
            if done == self.pid {
                return;
            }
            if Instant::now() >= deadline {
                // SAFETY: the child is ours; SIGKILL then a blocking reap.
                unsafe {
                    libc::kill(self.pid, libc::SIGKILL);
                    libc::waitpid(self.pid, &mut status, 0);
                }
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
