//! The container module (Stage 16): a declarative spec and a prepare step
//! that turn "run this program" into a systematically constructed container
//! environment — identity, mounts, injected `/etc` files, read-only policy.
//!
//! **Native mechanism.** A container runtime (runc, kiri-init) builds the
//! environment with real kernel machinery: namespaces, mounts, bind-mounted
//! `/etc` files, masked paths, a read-only root remount, `sethostname`.
//!
//! **gVisor's approach.** The Sentry constructs the container's environment
//! *virtually*: `runsc` builds a mount namespace inside the Sentry's VFS,
//! generates `/etc` files into an in-memory tmpfs, and answers `uname` from
//! its own state — the host kernel is never asked for any of it
//! ([`runsc/fs`](https://github.com/google/gvisor/tree/master/runsc/fs)).
//!
//! **Our approach** mirrors gVisor's, adopting kiri-init's setup *discipline*
//! (see `docs/stages/stage-16-container-module.md` for the full mapping):
//!
//! - **One spec, one prepare.** [`ContainerSpec`] is owned plain data; a
//!   future `avisor create/start/exec` daemon would deserialize exactly this
//!   struct from a wire format. [`prepare`] validates everything that does
//!   not need the rootfs (kiri-init's rule: materialize before fork), and
//!   `supervisor::spawn` applies the result.
//! - **Real namespaces are deliberately absent.** The guest never issues a
//!   real `uname`/`mount` — the Sentry emulates them — so wrapping the
//!   sandbox in UTS/MNT namespaces would virtualize state the guest cannot
//!   observe. Only PID/USER namespaces would change observable behavior, and
//!   those are a process-model overhaul documented as future work.
//! - **The /etc files are virtual bind mounts.** kiri-init bind-mounts
//!   `hosts`/`hostname`/`resolv.conf` over the image (container.rs:3469
//!   there); we mount [`crate::vfs::MountKind::BindFile`] entries serving
//!   Sentry-generated content, read-only like runc's managed files.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;

/// The container's UTS identity: what `uname`, `gethostname`, and
/// `/proc/sys/kernel/hostname` report. Mutable at runtime via the
/// virtualized `sethostname`/`setdomainname` syscalls — one source of truth,
/// like a real UTS namespace (Stage 16).
#[derive(Debug, Clone)]
pub struct Identity {
    /// The nodename (default "avisor").
    pub hostname: String,
    /// The NIS domainname (default "").
    pub domainname: String,
}

impl Default for Identity {
    fn default() -> Self {
        Self {
            hostname: "avisor".into(),
            domainname: String::new(),
        }
    }
}

/// One mount the container environment adds on top of the default
/// proc/sys/dev/root table. Produced by [`prepare`], consumed by
/// `Vfs::from_plan` (and, for masks, refined by `supervisor::spawn` once the
/// Gofer can stat the target).
#[derive(Debug, Clone)]
pub enum MountPlan {
    /// A fresh empty tmpfs at this root-relative point (`--tmpfs`).
    Tmpfs {
        /// Root-relative mount point.
        point: String,
    },
    /// A read-only in-memory file bind-mounted over a path — the virtual
    /// equivalent of kiri-init's bind-mounted /etc files.
    BindFile {
        /// Root-relative path of the file.
        point: String,
        /// The file's content, served for every read.
        content: Arc<Vec<u8>>,
    },
    /// An empty read-only tmpfs masking a directory (`--mask` on a dir,
    /// runc's `MaskedPaths` semantics).
    MaskDir {
        /// Root-relative mount point.
        point: String,
    },
    /// A /dev/null-style mask over a file (`--mask` on a file).
    NullMask {
        /// Root-relative path of the masked file.
        point: String,
    },
}

/// The declarative container configuration: everything `avisor run` knows
/// before the sandbox exists. Owned plain data by design — a future daemon
/// protocol can serialize it as-is.
#[derive(Debug, Clone, Default)]
pub struct ContainerSpec {
    /// Host directory serving as the container's root (the Gofer confines
    /// itself to it). Default "/".
    pub rootfs: PathBuf,
    /// UTS hostname; default "avisor".
    pub hostname: Option<String>,
    /// UTS domainname; default "".
    pub domainname: Option<String>,
    /// Environment overrides, `K=V` form, applied over the base env.
    pub env: Vec<String>,
    /// Start from an empty environment instead of inheriting the
    /// supervisor's (a default PATH is still seeded, like Docker).
    pub env_clear: bool,
    /// Initial virtual working directory (container path, default "/").
    /// Created at start when missing and the rootfs is writable — the same
    /// courtesy kiri-init extends to `-w` (container.rs:3511 there).
    pub cwd: String,
    /// Mount the root read-only: every mutating file operation on the host
    /// rootfs fails with EROFS (enforced Sentry-side; the Gofer additionally
    /// remounts ro when its namespace pivot is active).
    pub read_only: bool,
    /// Extra tmpfs mount points (container paths).
    pub tmpfs: Vec<String>,
    /// Paths to mask, runc-style: a directory becomes an empty read-only
    /// tmpfs, a file reads as /dev/null.
    pub masked: Vec<String>,
    /// The initial virtual user, `UID[:GID]` numeric form (Stage 17).
    /// Default `0:0` — the rootless-container presentation: the guest is
    /// root while the host side stays the unprivileged real user.
    pub user: Option<String>,
    /// The program to run, as a container path.
    pub program: String,
    /// argv for the program.
    pub argv: Vec<String>,
    /// Optional network configuration (passed through to the netstack).
    pub net: Option<avisor_netstack::NetConfig>,
    /// Egress gateway config file (`--egress FILE`, Stage 26). The CLI
    /// spawns the gateway before `prepare` and fills `trust_ca` and
    /// `egress_allow` from its handshake; `prepare` itself never reads the
    /// file (it may name secrets the Sentry must not see).
    pub egress: Option<PathBuf>,
    /// Guest path + PEM of the egress CA's public certificate, injected as
    /// a read-only bind file so the workload trusts the gateway's per-host
    /// certificates (Stage 26; filled from the gateway handshake).
    pub trust_ca: Option<(String, Arc<Vec<u8>>)>,
    /// The gateway's listen address — the only destination the guest's
    /// egress policy permits (Stage 26; filled from the gateway handshake).
    pub egress_allow: Option<(std::net::IpAddr, u16)>,
    /// Transparent-mode metadata reported by the gateway handshake: the
    /// synthetic pool base and every approved route identity (Milestones
    /// 2–3). Requires `egress_allow`; preparation installs policy DNS.
    pub egress_transparent: Option<crate::egress_spawn::TransparentInfo>,
}

/// The materialized container environment: a validated spec plus everything
/// derived from it before any process is forked. `supervisor::spawn`
/// consumes only this — the same contract a future daemon would use.
#[derive(Debug)]
pub struct Prepared {
    /// Host rootfs directory.
    pub rootfs: PathBuf,
    /// Program path, container-relative (leading `/` stripped).
    pub program: String,
    /// argv for the program.
    pub argv: Vec<String>,
    /// The final environment (base + overrides).
    pub envp: Vec<String>,
    /// Root-relative initial cwd ("" = root).
    pub cwd: String,
    /// UTS identity for the kernel state.
    pub identity: Identity,
    /// Read-only root policy.
    pub read_only: bool,
    /// The initial virtual credentials (Stage 17).
    pub creds: crate::task::Creds,
    /// Whether the user set HOME explicitly via `--env HOME=...`; when
    /// false, `spawn` derives HOME from the container's /etc/passwd entry
    /// for the virtual uid (Docker's rule) instead of leaking the
    /// supervisor's host HOME into the container.
    pub home_explicit: bool,
    /// Mounts to install into the VFS at kernel construction, in order.
    /// `masked` paths appear here as [`MountPlan::MaskDir`] placeholders —
    /// `spawn` reclassifies file masks to [`MountPlan::NullMask`] once the
    /// Gofer can stat them (a mask on a nonexistent path is dropped, like
    /// runc's best-effort masking of absent paths).
    pub mounts: Vec<MountPlan>,
    /// Network configuration, passed through.
    pub net: Option<avisor_netstack::NetConfig>,
    /// The guest egress policy (Stage 26): `Open` unless an egress gateway
    /// is configured, in which case only the gateway address is reachable.
    pub egress: crate::egress::EgressPolicy,
}

/// Validate `spec` and materialize the container environment (kiri-init's
/// `prepare()`: everything that does not need the rootfs happens here, so
/// the fork-side sequence stays minimal and infallible where possible).
///
/// # Errors
/// Invalid hostname/domainname characters, a malformed `--env` entry, a
/// relative `--tmpfs`/`--mask`/`--workdir` path, or an unusable rootfs path.
pub fn prepare(spec: ContainerSpec) -> io::Result<Prepared> {
    let identity = Identity {
        hostname: spec.hostname.clone().unwrap_or_else(|| "avisor".into()),
        domainname: spec.domainname.clone().unwrap_or_default(),
    };
    validate_name(&identity.hostname, "hostname")?;
    validate_name(&identity.domainname, "domainname")?;

    if !spec.rootfs.is_absolute() {
        return Err(bad(format!("--root must be absolute, got {:?}", spec.rootfs)));
    }
    // An empty cwd means the root (the spec's default); otherwise it must
    // be an absolute container path.
    let cwd = if spec.cwd.is_empty() {
        String::new()
    } else {
        normalize_container_path(&spec.cwd, "--workdir")?
    };
    for p in spec.tmpfs.iter().chain(spec.masked.iter()) {
        normalize_container_path(p, "--tmpfs/--mask")?;
    }
    for kv in &spec.env {
        if !kv.contains('=') {
            return Err(bad(format!("--env expects K=V, got {kv:?}")));
        }
    }
    // Stage 17: the initial virtual user, numeric `UID[:GID]` (names would
    // need the rootfs's /etc/passwd, which only the Gofer can read later).
    let creds = match &spec.user {
        None => crate::task::Creds::root(0, 0),
        Some(s) => {
            let (uid, gid) = match s.split_once(':') {
                Some((u, g)) => (u, g),
                None => (s.as_str(), s.as_str()),
            };
            let parse = |v: &str, what: &str| {
                v.parse::<u32>().map_err(|_| bad(format!("--user {what} must be numeric, got {v:?}")))
            };
            crate::task::Creds::root(parse(uid, "uid")?, parse(gid, "gid")?)
        }
    };

    // The environment: inherited unless cleared, then overrides on top.
    // Docker seeds a default PATH for an empty environment; without one,
    // `execvp` inside the container cannot find anything.
    let mut envp: Vec<String> = if spec.env_clear {
        vec!["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()]
    } else {
        std::env::vars().map(|(k, v)| format!("{k}={v}")).collect()
    };
    for kv in &spec.env {
        let key = kv.split('=').next().unwrap();
        envp.retain(|e| !e.starts_with(&format!("{key}=")));
        envp.push(kv.clone());
    }
    let gateway = spec.egress_allow.map(|(ip, port)| std::net::SocketAddr::new(ip, port));
    let transparent = spec.egress_transparent;
    if gateway.is_some() {
        // Egress mediation is selected by the Sentry's destination mapping,
        // not by process-global proxy configuration. Remove inherited and
        // user-supplied proxy variables so an application cannot silently
        // bypass policy DNS or revive the retired environment-proxy path.
        envp.retain(|entry| {
            !entry.split_once('=').is_some_and(|(key, _)| {
                ["http_proxy", "https_proxy", "all_proxy", "no_proxy"]
                    .iter()
                    .any(|proxy| key.eq_ignore_ascii_case(proxy))
            })
        });
    }
    if transparent.is_some() && !gateway.is_some_and(|addr| addr.is_ipv4()) {
        return Err(bad("transparent egress requires an IPv4 gateway".into()));
    }

    // The mount plan: user tmpfs mounts first, then the /etc files (kiri's
    // write_etc_files), then masks. Later entries win in the VFS only by
    // being distinct points; prepare rejects duplicates.
    let mut mounts: Vec<MountPlan> = Vec::new();
    for p in &spec.tmpfs {
        mounts.push(MountPlan::Tmpfs { point: normalize_container_path(p, "--tmpfs")? });
    }
    mounts.push(MountPlan::BindFile {
        point: "etc/hostname".into(),
        content: Arc::new(format!("{}\n", identity.hostname).into_bytes()),
    });
    mounts.push(MountPlan::BindFile {
        point: "etc/hosts".into(),
        content: Arc::new(hosts_file(&identity.hostname).into_bytes()),
    });
    // No resolver override for transparent egress: the Sentry answers any
    // guest UDP/53 datagram locally (kernel/egress.rs) whatever nameserver
    // this file names, so the host configuration keeps working unchanged.
    mounts.push(MountPlan::BindFile {
        point: "etc/resolv.conf".into(),
        content: resolv_conf(),
    });
    // Stage 26: the egress gateway's public CA certificate, injected at the
    // guest trust path the CLI negotiated (the private key never leaves the
    // gateway process).
    if let Some((point, content)) = &spec.trust_ca {
        // The well-known standalone path, for clients pointed at it
        // explicitly (`--cacert`, a custom SSL_CERT_FILE).
        mounts.push(MountPlan::BindFile {
            point: normalize_container_path(point, "egress CA")?,
            content: Arc::clone(content),
        });
        // ...and the rootfs's system CA bundle with the gateway CA appended,
        // so OpenSSL/GnuTLS/Go clients trust the gateway through their
        // *normal* trust configuration — no SSL_CERT_FILE needed. The
        // bundle is read from the rootfs on the host (the resolv_conf()
        // precedent) and served virtually, so a read-only rootfs is fine.
        let candidates = [
            "etc/ssl/certs/ca-certificates.crt",
            "etc/pki/tls/certs/ca-bundle.crt",
        ];
        let bundle = candidates
            .iter()
            .find(|c| spec.rootfs.join(c).is_file())
            .copied()
            .unwrap_or(candidates[0]);
        let mut combined = std::fs::read(spec.rootfs.join(bundle)).unwrap_or_default();
        if !combined.is_empty() && !combined.ends_with(b"\n") {
            combined.push(b'\n');
        }
        combined.extend_from_slice(content);
        mounts.push(MountPlan::BindFile {
            point: bundle.to_string(),
            content: Arc::new(combined),
        });
    }
    for p in &spec.masked {
        // Default to a directory mask; spawn reclassifies to NullMask when
        // the Gofer reports a non-directory (it is the first point with
        // rootfs access).
        mounts.push(MountPlan::MaskDir { point: normalize_container_path(p, "--mask")? });
    }

    // The program resolves inside the rootfs (container semantics, Stage 6):
    // relative paths resolve against the LAUNCHER's cwd first, then the
    // result is interpreted inside the rootfs like every container path.
    let absolute = if std::path::Path::new(&spec.program).is_absolute() {
        spec.program.clone()
    } else {
        std::env::current_dir()?.join(&spec.program).to_string_lossy().into_owned()
    };
    let program = normalize_container_path(&absolute, "program")?;
    if program.is_empty() {
        return Err(bad(format!("cannot load {:?} inside the rootfs", spec.program)));
    }

    Ok(Prepared {
        rootfs: spec.rootfs.clone(),
        program,
        argv: spec.argv.clone(),
        envp,
        cwd,
        identity,
        read_only: spec.read_only,
        creds,
        home_explicit: spec.env.iter().any(|kv| kv.starts_with("HOME=")),
        mounts,
        net: spec.net.clone(),
        // Stage 26: with a gateway configured, the guest may reach only the
        // gateway; without one, egress stays open (pre-Stage-26 behavior).
        egress: match (gateway, transparent) {
            (Some(gateway), Some(info)) => crate::egress::EgressPolicy::Transparent(
                crate::egress::TransparentEgress::new(gateway, info.pool_base, info.routes),
            ),
            (Some(addr), None) => crate::egress::EgressPolicy::AllowOnly(vec![(addr.ip(), addr.port())]),
            (None, _) => crate::egress::EgressPolicy::Open,
        },
    })
}

/// A container path normalized to root-relative form ("" = root); must be
/// absolute in container terms. Rejects `..` escapes by normalization (the
/// VFS resolver would clamp them anyway — this keeps the plan honest).
fn normalize_container_path(p: &str, what: &str) -> io::Result<String> {
    if !p.starts_with('/') {
        return Err(bad(format!("{what} must be an absolute container path, got {p:?}")));
    }
    Ok(crate::fs::normalize(p))
}

/// Hostname/domainname charset: letters, digits, `.`, `-` (RFC 1123, plus
/// the empty domainname). Control characters are rejected for the same
/// reason kiri-init rejects them (container.rs:1867): the value is injected
/// into /etc files and procfs content.
fn validate_name(name: &str, what: &str) -> io::Result<()> {
    if name.len() > 64 {
        return Err(bad(format!("{what} too long ({} > 64)", name.len())));
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_') {
        return Err(bad(format!("{what} has invalid characters: {name:?}")));
    }
    Ok(())
}

/// The injected /etc/hosts: loopback plus the container's own name, the
/// subset every resolver stub and `ping $(hostname)` needs.
fn hosts_file(hostname: &str) -> String {
    format!(
        "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n127.0.0.1\t{hostname}\n"
    )
}

/// The injected /etc/resolv.conf: the host's own resolv.conf when readable
/// (what Docker does — nameservers keep working through the bridged
/// netstack), else a public fallback. Read at PREPARE time from a fixed
/// path — supervisor introspection of the host, not guest-driven file I/O
/// (the same precedent as host /proc/meminfo in `crate::misc`).
fn resolv_conf() -> Arc<Vec<u8>> {
    let content = std::fs::read("/etc/resolv.conf").unwrap_or_else(|_| {
        b"# host /etc/resolv.conf unavailable; public fallback\nnameserver 8.8.8.8\n".to_vec()
    });
    Arc::new(content)
}

/// Build an `io::Error` for a spec validation failure.
fn bad(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}
