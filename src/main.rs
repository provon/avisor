//! `avisor` command-line interface.
//!
//! Subcommands:
//!
//! * `run <binary> [args…]` — load a static or dynamically linked x86_64 ELF
//!   into a sandboxed child and supervise every syscall it makes. The process
//!   exit code is the sandbox's exit code.
//! * `create --id NAME <binary> [args…]` — start a persistent per-container
//!   shim that owns the Sentry after this CLI exits.
//! * `exec NAME <binary> [args…]` — create another process in that Sentry
//!   using the invoking session's stdio descriptors.
//! * `list` / `delete NAME` — inspect and stop managed shims.
//!
//! The CLI itself is a thin shell: all mechanism lives in
//! `avisor-sentry`, all ABI vocabulary in `avisor-abi`.

use std::io;
use std::io::Read;
use std::os::fd::FromRawFd;
use std::os::fd::RawFd;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitCode;

use avisor_sentry::supervisor;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("run") => run_command(&args[1..]),
        Some("create") => create_command(&args[1..]),
        Some("exec") => exec_command(&args[1..]),
        Some("list") => list_command(&args[1..]),
        Some("delete") => delete_command(&args[1..]),
        _ => {
            print_usage();
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("avisor: error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    eprintln!(
        "avisor — a user-space kernel built for AI agents (gVisor's ideas, in Rust)\n\
         \n\
         USAGE:\n\
         \x20   avisor run [FLAGS] <binary> [args...]   run an x86_64 binary in a container\n\
         \x20   avisor create --id NAME [FLAGS] <binary> [args...]\n\
         \x20   avisor exec NAME <binary> [args...]     enter a running managed container\n\
         \x20   avisor list                             list running managed containers\n\
         \x20   avisor delete NAME                      stop a managed container\n\
         \n\
         CONTAINER FLAGS:\n\
         \x20   --root DIR          container rootfs (default /); the binary path\n\
         \x20                       resolves INSIDE it (container semantics)\n\
         \x20   --hostname NAME     UTS hostname (default avisor; sethostname works)\n\
         \x20   --domainname NAME   UTS domainname (default empty)\n\
         \x20   --env K=V           set/override an environment variable (repeatable)\n\
         \x20   --env-clear         start from an empty env (a default PATH is seeded)\n\
         \x20   --workdir DIR       initial working directory (created when missing)\n\
         \x20   --user UID[:GID]    initial virtual user (default 0:0 — rootless root;\n\
         \x20                       the host side always stays unprivileged)\n\
         \x20   --read-only         read-only root: mutations fail with EROFS\n\
         \x20   --tmpfs PATH        mount an empty tmpfs at PATH (repeatable)\n\
         \x20   --mask PATH         mask a path: dir -> empty ro tmpfs, file -> /dev/null\n\
         \x20                       (repeatable, runc MaskedPaths semantics)\n\
         \n\
         RUNTIME FLAGS:\n\
         \x20   --net I=C[,GW]      bridge IFACE; sandbox address CIDR\n\
         \x20                       (IPv4: mv1=10.0.0.2/30,10.0.0.1;\n\
         \x20                       IPv6: mv1=fd00::2/64,fd00::1;\n\
         \x20                       requires CAP_NET_RAW, or tap:IFACE=... for a\n\
         \x20                       sudo-less persistent tap)\n\
         \x20   --trace-log FILE    write Sentry+Gofer trace lines to FILE\n\
         \x20                       instead of stderr (implies tracing on)\n\
         \x20   --egress FILE       run the HTTPS egress gateway with FILE's\n\
         \x20                       routes; the guest trusts its CA (system\n\
         \x20                       bundle) and gets https_proxy seeded, so no\n\
         \x20                       --env is needed; only the gateway is reachable\n\
         \n\
         ENVIRONMENT:\n\
         \x20   RUST_LOG=trace      log every intercepted syscall to stderr"
    );
}

/// Parse `--net [tap:]IFACE=CIDR[,GW]` into a NetConfig. IPv6 addresses use
/// their ordinary colon notation because `/` and `,` delimit the fields.
/// The `tap:` prefix
/// selects the sudo-less TUN/TAP backend (a persistent tap owned by the
/// current user, created once by root); the default is AF_PACKET, which
/// needs CAP_NET_RAW.
fn parse_net(spec: &str) -> Result<avisor_netstack::NetConfig, String> {
    let (backend, spec) = match spec.strip_prefix("tap:") {
        Some(rest) => (avisor_netstack::Backend::Tap, rest),
        None => (avisor_netstack::Backend::Packet, spec),
    };
    let (iface, rest) = spec
        .split_once('=')
        .ok_or_else(|| format!("--net expects [tap:]IFACE=CIDR[,GW], got {spec:?}"))?;
    let (cidr, gw) = match rest.split_once(',') {
        Some((c, g)) => (c, Some(g)),
        None => (rest, None),
    };
    let (ip, prefix) = cidr
        .rsplit_once('/')
        .ok_or_else(|| format!("--net CIDR needs a prefix length, got {cidr:?}"))?;
    let ip: std::net::IpAddr = ip.parse().map_err(|_| format!("bad IP {ip:?}"))?;
    let gateway = match gw {
        Some(value) => Some(
            value
                .parse::<std::net::IpAddr>()
                .map_err(|_| format!("bad gateway {value:?}"))?,
        ),
        None => None,
    };
    if gateway.is_some_and(|value| value.is_ipv4() != ip.is_ipv4()) {
        return Err("sandbox address and gateway must use the same IP family".to_string());
    }
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| format!("bad prefix {prefix:?}"))?;
    let maximum = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > maximum {
        return Err(format!("prefix {prefix} exceeds {maximum} for {ip}"));
    }
    Ok(avisor_netstack::NetConfig {
        backend,
        iface: iface.to_string(),
        addresses: vec![avisor_netstack::NetAddress {
            ip,
            prefix,
            gateway,
        }],
    })
}

/// `avisor run [flags] <binary> [args...]`: build the container spec from
/// the flags, prepare it, spawn the sandbox, supervise it to completion,
/// and propagate its exit status.
fn run_command(args: &[String]) -> io::Result<ExitCode> {
    let parsed = parse_container_args(args)?;
    run_prepared(parsed)
}

struct ParsedContainer {
    spec: avisor_sentry::container::ContainerSpec,
    trace_log: Option<std::path::PathBuf>,
}

fn parse_container_args(args: &[String]) -> io::Result<ParsedContainer> {
    // Accept an optional `--` separator: `avisor run -- /bin/hello a b`.
    let mut args = if args.first().map(String::as_str) == Some("--") {
        &args[1..]
    } else {
        args
    };

    // Parse the optional flags (order-independent, before the binary) into
    // the Stage 16 container spec.
    let mut spec = avisor_sentry::container::ContainerSpec {
        rootfs: std::path::PathBuf::from("/"),
        ..Default::default()
    };
    let mut trace_log = None;
    // A tiny helper for the flag loop: every value-taking flag needs its
    // value present, else usage + exit 2.
    macro_rules! value {
        ($args:expr) => {
            match $args.get(1) {
                Some(v) => v,
                None => {
                    print_usage();
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "missing flag value",
                    ));
                }
            }
        };
    }
    loop {
        match args.first().map(String::as_str) {
            Some("--root") => {
                spec.rootfs = std::path::PathBuf::from(value!(args));
                args = &args[2..];
            }
            Some("--hostname") => {
                spec.hostname = Some(value!(args).clone());
                args = &args[2..];
            }
            Some("--domainname") => {
                spec.domainname = Some(value!(args).clone());
                args = &args[2..];
            }
            Some("--env") => {
                spec.env.push(value!(args).clone());
                args = &args[2..];
            }
            Some("--env-clear") => {
                spec.env_clear = true;
                args = &args[1..];
            }
            Some("--workdir") => {
                spec.cwd = value!(args).clone();
                args = &args[2..];
            }
            Some("--user") => {
                spec.user = Some(value!(args).clone());
                args = &args[2..];
            }
            Some("--read-only") => {
                spec.read_only = true;
                args = &args[1..];
            }
            Some("--tmpfs") => {
                spec.tmpfs.push(value!(args).clone());
                args = &args[2..];
            }
            Some("--mask") => {
                spec.masked.push(value!(args).clone());
                args = &args[2..];
            }
            Some("--trace-log") => {
                trace_log = Some(std::path::PathBuf::from(value!(args)));
                args = &args[2..];
            }
            Some("--egress") => {
                spec.egress = Some(std::path::PathBuf::from(value!(args)));
                args = &args[2..];
            }
            Some("--net") => {
                match parse_net(value!(args)) {
                    Ok(cfg) => {
                        if let Some(existing) = spec.net.as_mut() {
                            if existing.backend != cfg.backend || existing.iface != cfg.iface {
                                let message = format!(
                                    "all --net values must use the same backend and interface; \
                                     got {:?}:{} and {:?}:{}",
                                    existing.backend,
                                    existing.iface,
                                    cfg.backend,
                                    cfg.iface
                                );
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    message,
                                ));
                            }
                            for address in cfg.addresses {
                                if existing
                                    .addresses
                                    .iter()
                                    .any(|current| current.ip.is_ipv4() == address.ip.is_ipv4())
                                {
                                    let message = format!(
                                        "--net configures more than one {} address",
                                        if address.ip.is_ipv4() { "IPv4" } else { "IPv6" }
                                    );
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidInput,
                                        message,
                                    ));
                                }
                                existing.addresses.push(address);
                            }
                        } else {
                            spec.net = Some(cfg);
                        }
                    }
                    Err(msg) => {
                        eprintln!("avisor: {msg}");
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, msg));
                    }
                }
                args = &args[2..];
            }
            _ => break,
        }
    }
    let Some(program) = args.first() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing container program",
        ));
    };
    spec.program = program.clone();
    spec.argv = args.to_vec();

    Ok(ParsedContainer { spec, trace_log })
}

fn run_prepared(parsed: ParsedContainer) -> io::Result<ExitCode> {
    // Install the trace file before spawning: `spawn` forks the Gofer, which
    // inherits the installed handle and logs there too.
    if let Some(path) = &parsed.trace_log {
        avisor_sentry::set_trace_file(path)?;
    }

    // Stage 26: with `--egress`, fork the gateway companion first — the
    // container's trust configuration (the CA bind file) and the guest's
    // egress allow-list both come from its handshake, so it must exist
    // before `prepare` materializes the environment. The handle is held
    // until the sandbox exits; dropping it closes the control socket and
    // the gateway exits (Gofer-style teardown).
    let mut spec = parsed.spec;
    let _egress = match &spec.egress {
        Some(config) => {
            let tap_guest = spec.net.as_ref().and_then(|net| {
                if net.backend != avisor_netstack::Backend::Tap {
                    return None;
                }
                net.addresses.iter().find_map(|address| match address.ip {
                    std::net::IpAddr::V4(ip) => Some(ip),
                    std::net::IpAddr::V6(_) => None,
                })
            });
            let handle = avisor_sentry::egress_spawn::spawn(config, tap_guest)?;
            spec.trust_ca = Some((
                "/etc/ssl/certs/avisor-egress-ca.pem".to_string(),
                std::sync::Arc::new(handle.ca_pem.clone()),
            ));
            spec.egress_allow = Some((handle.listen.ip(), handle.listen.port()));
            spec.egress_transparent = handle.transparent.clone();
            // Seed the proxy variables so clients that honor them need no
            // manual `--env`: the gateway address is only known after the
            // handshake. A user-supplied value always wins.
            if handle.transparent.is_none() {
                let proxy_url = format!("http://{}", handle.listen);
                for key in ["https_proxy", "HTTPS_PROXY"] {
                    if !spec.env.iter().any(|kv| kv.starts_with(&format!("{key}="))) {
                        spec.env.push(format!("{key}={proxy_url}"));
                    }
                }
            }
            Some(handle)
        }
        None => None,
    };

    // Stage 16: validate and materialize the container environment before
    // any process exists (kiri-init's prepare discipline).
    let prepared = avisor_sentry::container::prepare(spec)?;

    supervisor::install_shutdown_handlers()?;
    let sandbox = supervisor::spawn(prepared)?;
    let status = sandbox.run()?;
    Ok(exit_code_of(&status))
}

fn create_command(args: &[String]) -> io::Result<ExitCode> {
    let Some(id_index) = args.iter().position(|arg| arg == "--id") else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "create requires --id NAME",
        ));
    };
    let id = args
        .get(id_index + 1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--id requires NAME"))?
        .clone();
    let mut container_args = args.to_vec();
    container_args.drain(id_index..=id_index + 1);
    let parsed = parse_container_args(&container_args)?;
    let socket_path = avisor_sentry::lifecycle::socket_path(&id)?;

    if let Ok(fd) = avisor_sentry::lifecycle::connect(&socket_path) {
        // SAFETY: the successful probe fd is owned.
        unsafe { libc::close(fd) };
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("container {id:?} is already running"),
        ));
    }
    if socket_path.exists() {
        std::fs::remove_file(&socket_path)?;
    }

    let mut ready = [0; 2];
    // SAFETY: ready is a valid pipe output buffer.
    if unsafe { libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: create forks before this process has started any threads.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(io::Error::last_os_error());
    }
    if child == 0 {
        // SAFETY: child owns these inherited pipe endpoints and detaches from
        // the invoking terminal before starting its worker threads.
        unsafe {
            libc::close(ready[0]);
            if libc::setsid() < 0 {
                libc::_exit(127);
            }
            let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
            if devnull >= 0 {
                libc::dup2(devnull, 0);
                libc::dup2(devnull, 1);
                libc::dup2(devnull, 2);
                if devnull > 2 {
                    libc::close(devnull);
                }
            }
        }
        let _ = run_shim(parsed, &socket_path, ready[1]);
        let _ = std::fs::remove_file(&socket_path);
        // SAFETY: do not run parent cleanup handlers in the fork child.
        unsafe { libc::_exit(0) };
    }
    // SAFETY: parent closes its writer and owns the reader as a File.
    unsafe { libc::close(ready[1]) };
    let mut file = unsafe { std::fs::File::from_raw_fd(ready[0]) };
    let mut status = [0u8; 1];
    file.read_exact(&mut status).map_err(|error| {
        io::Error::new(
            error.kind(),
            "managed container exited before reporting startup status",
        )
    })?;
    match status[0] {
        0 => {}
        1 => {
            let mut length = [0u8; 4];
            file.read_exact(&mut length)?;
            let mut message = vec![0u8; u32::from_le_bytes(length) as usize];
            file.read_exact(&mut message)?;
            let message = String::from_utf8_lossy(&message);
            return Err(io::Error::other(format!(
                "managed container failed to start: {message}"
            )));
        }
        value => {
            return Err(io::Error::other(
                format!("managed container reported invalid startup status {value}"),
            ));
        }
    }
    println!("{id}");
    Ok(ExitCode::SUCCESS)
}

fn run_shim(
    parsed: ParsedContainer,
    socket_path: &std::path::Path,
    ready_fd: i32,
) -> io::Result<()> {
    let startup = (|| {
        if let Some(path) = &parsed.trace_log {
            avisor_sentry::set_trace_file(path)?;
        }
        let listener = avisor_sentry::lifecycle::listen(socket_path)?;
        let prepared = avisor_sentry::container::prepare(parsed.spec)?;
        supervisor::install_shutdown_handlers()?;
        let sandbox = supervisor::spawn_managed(prepared)?;
        Ok::<_, io::Error>((listener, sandbox))
    })();
    let (listener, sandbox) = match startup {
        Ok(started) => started,
        Err(error) => {
            let message = error.to_string();
            let length = u32::try_from(message.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes();
            let mut frame = Vec::with_capacity(5 + message.len());
            frame.push(1);
            frame.extend_from_slice(&length);
            frame.extend_from_slice(message.as_bytes());
            write_pipe_frame(ready_fd, &frame);
            // SAFETY: the startup writer belongs to this detached shim.
            unsafe { libc::close(ready_fd) };
            return Err(error);
        }
    };
    // SAFETY: one-byte readiness notification; ignore EPIPE if the creator
    // was interrupted.
    unsafe {
        let ready = [0u8; 1];
        libc::write(ready_fd, ready.as_ptr().cast(), 1);
        libc::close(ready_fd);
    }
    let _ = sandbox.run_managed(listener)?;
    // SAFETY: listener is owned by this shim.
    unsafe { libc::close(listener) };
    Ok(())
}

fn write_pipe_frame(fd: RawFd, frame: &[u8]) {
    let mut written = 0;
    while written < frame.len() {
        // SAFETY: `frame` remains live and `fd` is the shim's readiness pipe.
        let count = unsafe {
            libc::write(
                fd,
                frame[written..].as_ptr().cast(),
                frame.len() - written,
            )
        };
        if count <= 0 {
            break;
        }
        written += count as usize;
    }
}

fn exec_command(args: &[String]) -> io::Result<ExitCode> {
    let (terminal, args) = if args.first().map(String::as_str) == Some("-t")
        || args.first().map(String::as_str) == Some("--tty")
    {
        (true, &args[1..])
    } else {
        (false, args)
    };
    let Some(id) = args.first() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "exec requires NAME"));
    };
    let Some(program) = args.get(1) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "exec requires a program",
        ));
    };
    let socket_path = avisor_sentry::lifecycle::socket_path(id)?;
    let fd = avisor_sentry::lifecycle::connect(&socket_path)?;
    let request = avisor_sentry::lifecycle::encode_exec(program, &args[1..])?;
    let mut terminal_session = terminal.then(TerminalSession::open).transpose()?;
    let descriptors = terminal_session
        .as_ref()
        .map_or([0, 1, 2], |session| [session.slave, session.slave, session.slave]);
    avisor_sentry::lifecycle::send_packet(fd, &request, &descriptors)?;
    if let Some(session) = terminal_session.as_mut() {
        session.close_slave();
    }
    let (started, descriptors) = avisor_sentry::lifecycle::recv_packet(fd, false)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "shim disconnected"))?;
    close_descriptors(descriptors);
    let value = packet_i32(&started)?;
    if value < 0 {
        return Err(io::Error::from_raw_os_error(-value));
    }
    let status = if let Some(session) = terminal_session.as_mut() {
        session.relay_until_status(fd)?
    } else {
        let (status, descriptors) = avisor_sentry::lifecycle::recv_packet(fd, false)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "shim disconnected"))?;
        close_descriptors(descriptors);
        status
    };
    // SAFETY: connected control fd is owned.
    unsafe { libc::close(fd) };
    Ok(exit_code_of(&std::process::ExitStatus::from_raw(packet_i32(&status)?)))
}

struct TerminalSession {
    master: RawFd,
    slave: RawFd,
    saved: libc::termios,
}

impl TerminalSession {
    fn open() -> io::Result<Self> {
        let mut saved = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: tcgetattr initializes saved on success.
        if unsafe { libc::tcgetattr(0, saved.as_mut_ptr()) } != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "exec -t requires a terminal on stdin",
            ));
        }
        // SAFETY: successful tcgetattr initialized the structure.
        let saved = unsafe { saved.assume_init() };
        let mut window: libc::winsize = unsafe { std::mem::zeroed() };
        // SAFETY: best-effort query of the invoking terminal's dimensions.
        unsafe {
            libc::ioctl(0, libc::TIOCGWINSZ, &mut window);
        }
        let mut master = -1;
        let mut slave = -1;
        let mut slave_termios = saved;
        // The caller terminal may already be raw or have ECHO disabled, for
        // example when Avisor is launched by another terminal multiplexer.
        // Those outer relay settings are not appropriate defaults for a new
        // controlling terminal. Linux terminal emulators give a newly
        // attached interactive shell canonical input and kernel echo, so make
        // those line-discipline guarantees explicit while preserving the
        // caller's control characters and less common preferences.
        slave_termios.c_lflag |=
            libc::ISIG | libc::ICANON | libc::ECHO | libc::ECHOE | libc::ECHOK | libc::IEXTEN;
        slave_termios.c_iflag |= libc::ICRNL;
        slave_termios.c_oflag |= libc::OPOST | libc::ONLCR;
        // SAFETY: openpty fills both descriptor outputs and copies the
        // supplied interactive terminal attributes and window size into the
        // slave. The caller's exact snapshot remains in `saved` for Drop.
        if unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                &slave_termios,
                &window,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut raw = saved;
        // SAFETY: cfmakeraw mutates only the local termios; tcsetattr applies
        // it to the invoking terminal until Drop restores saved.
        unsafe {
            libc::cfmakeraw(&mut raw);
            if libc::tcsetattr(0, libc::TCSANOW, &raw) != 0 {
                libc::close(master);
                libc::close(slave);
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self {
            master,
            slave,
            saved,
        })
    }

    fn close_slave(&mut self) {
        if self.slave >= 0 {
            // SAFETY: owned PTY slave; SCM_RIGHTS already duplicated it.
            unsafe { libc::close(self.slave) };
            self.slave = -1;
        }
    }

    fn relay_until_status(&mut self, control: RawFd) -> io::Result<Vec<u8>> {
        loop {
            let mut pollfds = [
                libc::pollfd {
                    fd: 0,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.master,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: control,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: pollfds is a live three-element array.
            if unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as _, -1) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    self.copy_window();
                    continue;
                }
                return Err(error);
            }
            if pollfds[0].revents & libc::POLLIN != 0 {
                relay_once(0, self.master)?;
            }
            if pollfds[1].revents & libc::POLLIN != 0 {
                relay_once(self.master, 1)?;
            }
            if pollfds[2].revents & libc::POLLIN != 0 {
                let (packet, descriptors) = avisor_sentry::lifecycle::recv_packet(control, false)?
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::UnexpectedEof, "shim disconnected")
                    })?;
                close_descriptors(descriptors);
                return Ok(packet);
            }
        }
    }

    fn copy_window(&self) {
        let mut window: libc::winsize = unsafe { std::mem::zeroed() };
        // SAFETY: both ioctl calls use valid terminal descriptors and one
        // initialized winsize buffer; failures are best-effort.
        unsafe {
            if libc::ioctl(0, libc::TIOCGWINSZ, &mut window) == 0 {
                libc::ioctl(self.master, libc::TIOCSWINSZ, &window);
            }
        }
    }
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        // SAFETY: restore the exact invoking-terminal snapshot and close the
        // PTY descriptors still owned by this client.
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.saved);
            if self.master >= 0 {
                libc::close(self.master);
            }
            if self.slave >= 0 {
                libc::close(self.slave);
            }
        }
    }
}

fn relay_once(source: RawFd, destination: RawFd) -> io::Result<()> {
    let mut buffer = [0u8; 16 * 1024];
    // SAFETY: buffer is valid for reads; source is one of stdin/PTY master.
    let count = unsafe { libc::read(source, buffer.as_mut_ptr().cast(), buffer.len()) };
    if count < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            return Ok(());
        }
        return Err(error);
    }
    let mut written = 0;
    while written < count as usize {
        // SAFETY: unwritten slice is valid; destination is stdout/PTY master.
        let result = unsafe {
            libc::write(
                destination,
                buffer[written..count as usize].as_ptr().cast(),
                count as usize - written,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        written += result as usize;
    }
    Ok(())
}

fn list_command(args: &[String]) -> io::Result<ExitCode> {
    if !args.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "list takes no arguments"));
    }
    let directory = avisor_sentry::lifecycle::runtime_dir();
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Ok(ExitCode::SUCCESS);
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(id) = name.strip_suffix(".sock") else {
            continue;
        };
        if let Ok(fd) = avisor_sentry::lifecycle::connect(&path) {
            let request =
                avisor_sentry::lifecycle::encode_operation(avisor_sentry::lifecycle::OP_PING);
            if avisor_sentry::lifecycle::send_packet(fd, &request, &[]).is_ok()
                && avisor_sentry::lifecycle::recv_packet(fd, false)?.is_some()
            {
                println!("{id}");
            }
            // SAFETY: connected fd is owned.
            unsafe { libc::close(fd) };
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn delete_command(args: &[String]) -> io::Result<ExitCode> {
    if args.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "delete requires exactly one NAME",
        ));
    }
    let path = avisor_sentry::lifecycle::socket_path(&args[0])?;
    let fd = avisor_sentry::lifecycle::connect(&path)?;
    let request =
        avisor_sentry::lifecycle::encode_operation(avisor_sentry::lifecycle::OP_DELETE);
    avisor_sentry::lifecycle::send_packet(fd, &request, &[])?;
    let _ = avisor_sentry::lifecycle::recv_packet(fd, false)?;
    // SAFETY: connected fd is owned.
    unsafe { libc::close(fd) };
    Ok(ExitCode::SUCCESS)
}

fn packet_i32(packet: &[u8]) -> io::Result<i32> {
    packet
        .try_into()
        .map(i32::from_le_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad shim response"))
}

fn close_descriptors(descriptors: Vec<i32>) {
    for fd in descriptors {
        // SAFETY: recv_packet transfers ownership to the caller.
        unsafe { libc::close(fd) };
    }
}

/// Translate the sandbox's exit status into our own exit code, following
/// shell conventions: its code if it exited, 128 + signal if a signal
/// killed it (e.g. a segfaulting sandbox yields 139, as a shell would).
fn exit_code_of(status: &std::process::ExitStatus) -> ExitCode {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = status.code() {
        ExitCode::from(code as u8)
    } else if let Some(sig) = status.signal() {
        ExitCode::from((128 + sig) as u8)
    } else {
        // Stopped/continued states cannot occur: we never wait with WUNTRACED.
        ExitCode::FAILURE
    }
}
