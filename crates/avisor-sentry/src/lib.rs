//! Avisor's Sentry: the user-space kernel.
//!
//! The implementation mirrors the broad subsystem boundaries of gVisor's
//! [`pkg/sentry`](https://github.com/google/gvisor/tree/master/pkg/sentry):
//! runtime supervision, kernel/task state, filesystem virtualization, program
//! loading and memory, networking, and container construction. Avisor keeps
//! each module public at the crate root for API compatibility, while its source
//! files are grouped into matching directories so related code is easier to
//! discover and maintain.
//!
//! This facade intentionally differs from a nested Rust module tree. Paths such
//! as [`handlers::Kernel`], [`sock`], and [`supervisor`] predate the physical
//! grouping and are used by sibling crates and integration tests. Explicit
//! `#[path]` declarations preserve those stable paths without adding forwarding
//! modules or forcing unrelated import churn.

// Runtime and platform integration: process supervision, seccomp interception,
// deferred completion, and persistent-container control transport.
#[path = "runtime/egress.rs"]
pub mod egress_spawn;
#[path = "runtime/lifecycle.rs"]
pub mod lifecycle;
#[path = "runtime/managed.rs"]
pub mod managed;
#[path = "runtime/reactor.rs"]
pub mod reactor;
#[path = "runtime/seccomp.rs"]
pub mod seccomp;
#[path = "runtime/supervisor.rs"]
pub mod supervisor;

// Kernel model and syscall surface: dispatch, task/process identity, signals,
// time, ioctl routing, and compatibility handlers.
#[path = "kernel/egress.rs"]
pub mod egress;
#[path = "network/policy_dns.rs"]
mod policy_dns;
#[path = "kernel/handlers.rs"]
pub mod handlers;
#[path = "kernel/ioctl.rs"]
pub mod ioctl;
#[path = "kernel/misc.rs"]
pub mod misc;
#[path = "kernel/pidns.rs"]
pub mod pidns;
#[path = "kernel/process.rs"]
pub mod process;
#[path = "kernel/signal.rs"]
pub mod signal;
#[path = "kernel/task.rs"]
pub mod task;
#[path = "kernel/time.rs"]
pub mod time;

// Filesystem and descriptor virtualization: child-memory copies, VFS/path
// resolution, 9P transport, synthetic filesystems, and pollable descriptors.
#[path = "filesystem/child_mem.rs"]
pub mod child_mem;
#[path = "filesystem/dentry.rs"]
pub mod dentry;
#[path = "filesystem/fs.rs"]
pub mod fs;
#[path = "filesystem/fsops.rs"]
pub mod fsops;
#[path = "filesystem/p9client.rs"]
pub mod p9client;
#[path = "filesystem/pollables.rs"]
pub mod pollables;
#[path = "filesystem/procfs.rs"]
pub mod procfs;
#[path = "filesystem/shared.rs"]
pub mod shared;
#[path = "filesystem/tmpfs.rs"]
pub mod tmpfs;
#[path = "filesystem/vfs.rs"]
pub mod vfs;

// Program-image management: ELF loading, exec replacement, virtual memory,
// and the guest vDSO.
#[path = "loader/exec.rs"]
pub mod exec;
#[path = "loader/loader.rs"]
pub mod loader;
#[path = "loader/mem.rs"]
pub mod mem;
#[path = "loader/shebang.rs"]
pub(crate) mod shebang;
#[path = "loader/vdso.rs"]
pub mod vdso;

// Network syscall virtualization remains separate from filesystem transport:
// smoltcp owns protocol state, while the Gofer never proxies network traffic.
#[path = "network/sock.rs"]
pub mod sock;

// Declarative container construction is an orchestration boundary above the
// kernel, filesystem, loader, and network subsystems.
#[path = "container/container.rs"]
pub mod container;

/// Trace logging. Enabled when `RUST_LOG` contains `trace` or `debug`
/// (matching the README's `RUST_LOG=avisor=trace` invocation), or when a
/// trace file is installed with [`set_trace_file`] (the CLI's `--trace-log`).
/// Kept dependency-free on purpose: `OnceLock`s and `eprintln!`/`write_all`
/// are all a learning project needs, and the call sites stay visible.
#[macro_export]
macro_rules! trace {
    // No trailing semicolon: some call sites use `trace!` in expression
    // position (e.g. `.inspect_err(|err| trace!(...))`), and `trace_write`
    // returns `()`, which is what those closures must yield.
    ($($arg:tt)*) => {
        $crate::trace_write(format_args!($($arg)*))
    };
}

/// Optional file destination for trace lines, installed at startup via
/// `--trace-log`. A `Mutex` serializes the worker pool's concurrent writers;
/// the file is opened `O_APPEND` so the Gofer process (forked after
/// installation, writing through its own handle from `avisor-gofer`)
/// never overwrites Sentry lines — every write lands at the then-current end
/// of file, which the kernel guarantees is atomic with respect to the write.
static TRACE_FILE: std::sync::OnceLock<std::sync::Mutex<std::fs::File>> =
    std::sync::OnceLock::new();

/// Route trace output to `path` (created if missing, truncated if present).
///
/// Installing a file turns tracing ON regardless of `RUST_LOG`: lines that
/// would have gone to stderr go to the file instead, keeping the sandbox's
/// terminal output clean. Also installs the Gofer's log file — the Gofer is a
/// separate crate (and, at runtime, a separate process) and the CLI depends
/// only on the Sentry, so one flag captures both sides of the 9P protocol.
///
/// Must be called before `supervisor::spawn`: the Gofer process is forked
/// there and inherits the installed handle.
pub fn set_trace_file(path: &std::path::Path) -> std::io::Result<()> {
    // Truncate once up front so each run starts a fresh log, then hold an
    // append handle: O_APPEND (not O_TRUNC|O_APPEND on one handle, which
    // clippy rightly flags as confused) is what makes concurrent
    // Sentry/Gofer writes land at EOF.
    std::fs::File::create(path)?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    TRACE_FILE.set(std::sync::Mutex::new(file)).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "trace file already installed",
        )
    })?;
    avisor_gofer::set_log_file(path)
}

/// Emit one trace line: to the installed trace file if there is one,
/// otherwise to stderr when `RUST_LOG` enables tracing. Called by the
/// [`trace!`] macro; hidden because the exported macro must reach it from
/// downstream crates.
#[doc(hidden)]
pub fn trace_write(args: std::fmt::Arguments<'_>) {
    if let Some(sink) = TRACE_FILE.get() {
        use std::io::Write;
        // A poisoned mutex still holds the file; keep logging rather than
        // drop lines because another thread panicked mid-write.
        let mut guard = sink.lock().unwrap_or_else(|e| e.into_inner());
        // Format first, then one `write_all`: with O_APPEND a single small
        // write lands atomically at EOF, so concurrent lines never interleave.
        let line = format!("[avisor] {args}\n");
        let _ = guard.write_all(line.as_bytes());
    } else if trace_enabled() {
        eprintln!("[avisor] {args}");
    }
}

/// Evaluate once, cache forever: is stderr tracing on?
pub fn trace_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("RUST_LOG")
            .map(|v| v.contains("trace") || v.contains("debug"))
            .unwrap_or(false)
    })
}
