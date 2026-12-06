//! Spawning and supervising the sandbox: the Sentry's runtime half.
//!
//! [`spawn`] performs the Stage 3 launch sequence:
//!
//! ```text
//! parent (CLI/Sentry, unfiltered)         children
//! -------------------------------         ------------------------
//! mmap(shared page)
//! socketpair() ──┐
//! fork() ───────►│ GOFER: serve 9P, confined to --root (openat2)
//! read ELF, compute LoadPlan
//! fork() ───────►│ SANDBOX: close(sentry's gofer socket)
//!                │   loader::load(plan)      (segments, arenas, stack)
//!                │   install trap-all filter (EMPTY allow-list)
//!                │   write notify-fd number into the shared page
//! pidfd_getfd ──►│   (steal the notification fd remotely)
//! Kernel::new    │   close(notify fd)   → trapped, answered CONTINUE
//! tokio runtime  │   jump_to_entry()    (never returns)
//!   accept task ═╪══► one task owns the notify fd (AsyncFd)
//!   dispatch    ═╪══► one task per notification
//!   9P client   ═╪══► GOFER (all host file I/O)
//!   netstack    ═╪══► AF_PACKET (all host network I/O, Stage 3)
//! ```
//!
//! Design points:
//!
//! - **The filter allow-list is now EMPTY.** Stages 1–2 allowed `sendmsg` so
//!   the child could hand the notification fd to the parent over SCM_RIGHTS.
//!   Stage 3 removes even that: the child publishes the fd's *number* through
//!   a shared page, and the parent steals the fd with `pidfd_getfd(2)` —
//!   no syscall from the child required. Every syscall the sandbox makes is
//!   now mediated by the Sentry, which is what lets `sendmsg`/`recvmsg`
//!   themselves become virtualized socket calls.
//! - **Ordering is deadlock-free by construction.** The child's first
//!   post-filter syscall (`close(notify_fd)`) blocks inside the kernel until
//!   answered; the parent steals the fd *before* starting the runtime,
//!   so the fd is guaranteed alive when `pidfd_getfd` runs, and the queued
//!   close is answered CONTINUE once the accept loop runs.
//! - **The Gofer is a separate process** forked before the sandbox; the
//!   sandbox child closes its inherited copy of the 9P socket pre-filter.
//! - **One tokio multi-thread runtime services every syscall (Stage 21).**
//!   It replaces the Stage 1 worker pool (and its poll+RECV dequeue mutex),
//!   the pending-syscall reactor thread, and the netstack pump thread:
//!   a single accept-loop task owns the notification fd through
//!   `tokio::io::unix::AsyncFd` and spawns one task per notification, so
//!   dispatch concurrency comes from the runtime's work-stealing scheduler
//!   instead of a fixed set of blocking workers. The runtime is built in
//!   `Sandbox::run_inner` — after every `fork` in `spawn` — because a forked
//!   child cannot inherit live runtime worker threads. The main thread keeps
//!   the synchronous reaper loop (`waitpid`, lifecycle, terminal restore)
//!   and drives async shutdown through one `block_on`. The Gofer process
//!   stays synchronous and single-threaded.

use std::io;
use std::os::fd::FromRawFd;
use std::os::unix::io::RawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::ExitStatus;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

use avisor_abi::syscall::{
    SYS_CLONE, SYS_CLONE3, SYS_FORK, SYS_GETPGID, SYS_GETPGRP, SYS_GETSID, SYS_SETPGID, SYS_SETSID,
    SYS_VFORK, SYS_WAIT4, SYS_WAITID,
};

use crate::exec;
use crate::fs::FdTable;
use crate::handlers::Kernel;
use crate::loader;
use crate::p9client::P9Client;
use crate::seccomp::{self, FilterPolicy, NotifyFd, Response};
use crate::shebang::{self, Inspection};
use crate::task::{Process, Task};
use crate::trace;
use avisor_abi::elf;
use avisor_netstack::NetStack;

/// `pidfd_open(2)` / `pidfd_getfd(2)` (`asm/unistd_64.h`). Not wrapped by
/// libc's function API, so we call them by number.
const SYS_PIDFD_OPEN: i64 = 434;
const SYS_PIDFD_GETFD: i64 = 438;

static STOP_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn request_shutdown(signal: libc::c_int) {
    STOP_SIGNAL.store(signal, Ordering::Relaxed);
}

/// Have the CLI's run loop clean up on SIGTERM, SIGINT, or SIGHUP instead
/// of exiting before it can kill and reap its sandbox descendants.
pub fn install_shutdown_handlers() -> io::Result<()> {
    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        // SAFETY: the handler has C ABI and only performs a lock-free atomic store.
        if unsafe { libc::signal(signal, request_shutdown as *const () as libc::sighandler_t) }
            == libc::SIG_ERR
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// The shared page through which the child publishes its notification-fd
/// number: word 0 is the fd number (or -1 = not yet), word 1 is the ready
/// flag. `MAP_SHARED` anonymous memory is visible to both parent and child.
#[repr(C)]
struct HandoffPage {
    /// The notification fd's number in the child; -1 until written.
    notify_fd: AtomicI32,
    /// Set (release) once `notify_fd` is valid.
    ready: AtomicI32,
}

/// Syscalls whose host-side lifecycle effect must execute while PID-bearing
/// arguments and return values are translated by the narrow ptrace hook.
const PID_LIFECYCLE_SYSCALLS: &[i32] = &[
    SYS_CLONE,
    SYS_CLONE3,
    SYS_FORK,
    SYS_VFORK,
    SYS_WAIT4,
    SYS_WAITID,
    SYS_GETPGID,
    SYS_SETPGID,
    SYS_GETPGRP,
    SYS_SETSID,
    SYS_GETSID,
];

/// A running sandbox: the child pid, the notification fd, the kernel state
/// answering its syscalls, and the Gofer process serving its files.
pub struct Sandbox {
    /// PID of the sandboxed child.
    pub child_pid: libc::pid_t,
    notify: NotifyFd,
    kernel: Arc<Kernel>,
    /// PID of the Gofer process (shut down and reaped at the end of `run`).
    gofer_pid: libc::pid_t,
    /// Managed launch socket. Present only for daemon-owned sandboxes; the
    /// direct `avisor run` path never creates or retains this descriptor.
    managed_socket: Option<std::sync::Mutex<RawFd>>,
    /// Initial image request sent after the runtime starts in managed mode.
    managed_initial: Option<Vec<u8>>,
    /// Container-default environment inherited by managed exec processes.
    managed_envp: Vec<String>,
    /// Root-relative container-default working directory.
    managed_cwd: String,
}

/// Launch the Gofer process: fork, serve 9P confined to `root`, exit on EOF.
///
/// Returns (gofer pid, the Sentry's end of the 9P socket).
fn spawn_gofer(root: &Path, read_only: bool) -> io::Result<(libc::pid_t, RawFd)> {
    let mut sv = [0; 2];
    // SAFETY: `sv` is a valid two-element array for socketpair to fill.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (sentry_end, gofer_end) = (sv[0], sv[1]);

    // SAFETY: single-threaded fork; the gofer child only closes fds, serves
    // 9P (allocating freely — no other threads exist), and _exits.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(sentry_end);
            libc::close(gofer_end);
        }
        return Err(err);
    }
    if pid == 0 {
        // ------------------------------ gofer ------------------------------
        // SAFETY: valid inherited fd.
        unsafe {
            libc::close(sentry_end);
        }
        let code = match avisor_gofer::serve(gofer_end, root, read_only) {
            Ok(()) => 0, // clean EOF: the Sentry closed the connection
            Err(e) => {
                let msg = format!("avisor-gofer: {e}\n");
                // SAFETY: msg is valid for its length; stderr is inherited.
                unsafe {
                    libc::write(libc::STDERR_FILENO, msg.as_ptr().cast(), msg.len());
                }
                1
            }
        };
        // SAFETY: terminate without running the parent's inherited libc
        // cleanup handlers.
        unsafe {
            libc::_exit(code);
        }
    }
    // SAFETY: parent closes its copy of the gofer's end.
    unsafe {
        libc::close(gofer_end);
    }
    Ok((pid, sentry_end))
}

/// Read, parse, and launch the prepared container environment under the
/// trap-all filter (Stage 16: `spawn` consumes only a `Prepared`, the same
/// contract a future container daemon would use).
///
/// # Errors
/// ELF read/parse/layout failures, fork/filter/handoff/9P-handshake
/// failures, an unusable workdir. On failure the children are killed and
/// reaped before returning.
pub fn spawn(prepared: crate::container::Prepared) -> io::Result<Sandbox> {
    spawn_with_mode(prepared, false)
}

/// Start a daemon-owned sandbox that retains a hidden process launcher.
///
/// The returned [`Sandbox`] uses the same Sentry, Gofer, VFS, PID namespace,
/// and network stack as [`spawn`], but its initial process is created after
/// the runtime starts. Later [`Sandbox::managed_exec`] calls fork more
/// processes from that launcher into the same virtual kernel.
pub fn spawn_managed(prepared: crate::container::Prepared) -> io::Result<Sandbox> {
    spawn_with_mode(prepared, true)
}

fn spawn_with_mode(mut prepared: crate::container::Prepared, managed: bool) -> io::Result<Sandbox> {
    let root = prepared.rootfs.clone();
    // 1. The Gofer comes first: the container's file environment must exist
    //    before anything is loaded, because the program and its interpreter
    //    are read THROUGH it. Container semantics (like runsc): the binary
    //    path resolves inside --root, never on the host — an absolute
    //    symlink such as bin/sh -> /bin/busybox stays inside the rootfs, and
    //    the PT_INTERP interpreter is confined the same way.
    let (gofer_pid, gofer_sock) = spawn_gofer(&root, prepared.read_only)?;
    // On any failure past this point the Gofer must not outlive the error.
    let kill_gofer = |gofer_pid: libc::pid_t| {
        // SAFETY: kill/waitpid on our own child.
        unsafe {
            libc::kill(gofer_pid, libc::SIGKILL);
            let mut status = 0;
            libc::waitpid(gofer_pid, &mut status, 0);
        }
    };
    let mut client = match P9Client::connect(gofer_sock) {
        Ok(c) => c,
        Err(e) => {
            kill_gofer(gofer_pid);
            return Err(e);
        }
    };
    // Stage 16: the workdir must exist before the guest starts; create it
    // (mkdir -p style) when the root is writable — kiri-init's courtesy for
    // `-w` (container.rs:3511 there).
    if let Err(e) = ensure_workdir(&mut client, &prepared.cwd, prepared.read_only) {
        kill_gofer(gofer_pid);
        return Err(io::Error::new(
            e.kind(),
            format!(
                "workdir /{} inside root {}: {e}",
                prepared.cwd,
                root.display()
            ),
        ));
    }
    // Stage 16: classify mask targets now that the Gofer can stat them: a
    // file mask becomes the /dev/null kind; a mask on a nonexistent path is
    // dropped (runc's best-effort behavior for absent paths).
    let mut mounts = Vec::with_capacity(prepared.mounts.len());
    for m in prepared.mounts.drain(..) {
        match m {
            crate::container::MountPlan::MaskDir { point } => {
                match client.getattr_path_blocking(&point, false) {
                    Ok(stat) => {
                        let is_dir = stat
                            .get(24..28)
                            .map(|b| {
                                u32::from_le_bytes(b.try_into().unwrap()) & libc::S_IFMT
                                    == libc::S_IFDIR
                            })
                            .unwrap_or(false);
                        if is_dir {
                            mounts.push(crate::container::MountPlan::MaskDir { point });
                        } else {
                            mounts.push(crate::container::MountPlan::NullMask { point });
                        }
                    }
                    Err(_) => trace!("mask {point}: no such path in the rootfs; dropping"),
                }
            }
            other => mounts.push(other),
        }
    }
    prepared.mounts = mounts;

    // Stage 17: HOME comes from the container, not the host. Unless the
    // user passed --env HOME=..., look the virtual uid up in the rootfs's
    // /etc/passwd and use its home directory (Docker's rule; kiri-init's
    // "HOME from passwd"). Without this the inherited host HOME leaks in
    // and `cd ~` fails on a directory that only exists on the host.
    if !prepared.home_explicit {
        let home = container_home(&mut client, prepared.creds.ruid);
        prepared.envp.retain(|e| !e.starts_with("HOME="));
        prepared.envp.push(format!("HOME={home}"));
    }

    let program = prepared.program.clone();
    let mut launch_program = program.clone();
    let mut launch_argument_path = format!("/{}", crate::fs::normalize(&program));
    let mut launch_argv = prepared.argv.clone();
    const MAX_ELF: u64 = 256 * 1024 * 1024;
    let mut script_redirects = 0usize;
    let file_bytes = loop {
        let bytes = match client.read_whole_file_blocking(&launch_program, MAX_ELF) {
            Ok(bytes) => bytes,
            Err(error) => {
                kill_gofer(gofer_pid);
                return Err(io::Error::new(
                    error.kind(),
                    format!(
                        "cannot load {:?} for {:?} inside root {}: {error}",
                        launch_program,
                        program,
                        root.display()
                    ),
                ));
            }
        };
        match shebang::inspect(&bytes) {
            Ok(Inspection::Elf) => break bytes,
            Ok(Inspection::Script(directive)) => {
                if script_redirects == shebang::MAX_SCRIPT_RECURSION {
                    kill_gofer(gofer_pid);
                    return Err(io::Error::from_raw_os_error(libc::ELOOP));
                }
                launch_argv = shebang::rewrite_argv(&launch_argument_path, launch_argv, &directive);
                launch_program = if directive.interpreter.starts_with('/') {
                    crate::fs::normalize(&directive.interpreter)
                } else {
                    crate::fs::normalize(&format!("{}/{}", prepared.cwd, directive.interpreter))
                };
                launch_argument_path = directive.interpreter.clone();
                script_redirects += 1;
            }
            Err(error) => {
                kill_gofer(gofer_pid);
                return Err(io::Error::from_raw_os_error(error));
            }
        }
    };
    let image =
        elf::parse(&file_bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut plan = loader::plan(&image)?;
    if let Some(interpreter) = plan.interpreter_path.as_deref() {
        let relative = interpreter.strip_prefix('/').unwrap_or(interpreter);
        let bytes = match client.read_whole_file_blocking(relative, MAX_ELF) {
            Ok(b) => b,
            Err(e) => {
                kill_gofer(gofer_pid);
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "cannot load interpreter {interpreter:?} inside root {}: {e}",
                        root.display()
                    ),
                ));
            }
        };
        let interpreter_image = elf::parse(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        loader::attach_interpreter(&mut plan, &interpreter_image)?;
    }

    // 2. The netstack, if requested. Created before the sandbox fork, so the
    //    child must close its inherited copy of the AF_PACKET fd (a sandbox
    //    holding it could inject frames directly, bypassing the stack).
    let netstack = match &prepared.net {
        Some(cfg) => {
            let mut stack = NetStack::new(cfg)?;
            if matches!(prepared.egress, crate::egress::EgressPolicy::Transparent { .. }) {
                stack.enable_local_udp();
            }
            Some(stack)
        }
        None => None,
    };
    let net_fd = netstack.as_ref().map(|ns| ns.raw_fd());

    // 2. The shared exec/signal staging region: mapped BEFORE the sandbox
    //    fork so every task inherits it (MAP_SHARED — one region for the
    //    whole sandbox; see crate::exec).
    // SAFETY: fixed address chosen in an unoccupied hole; NOREPLACE fails
    // loudly on the (unexpected) collision.
    unsafe { exec::map_staging() }?;

    // 3. The shared handoff page (see HandoffPage). MAP_SHARED so the child's
    //    write is visible to us.
    // SAFETY: a fresh anonymous shared mapping of one page.
    let page = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            avisor_abi::PAGE_SIZE as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if page == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    let handoff = page as *mut HandoffPage;
    // SAFETY: the page is mapped read/write for its full size.
    unsafe {
        (*handoff).notify_fd.store(-1, Ordering::Relaxed);
        (*handoff).ready.store(0, Ordering::Relaxed);
    }

    let managed_pair = if managed {
        let mut pair = [0; 2];
        // SAFETY: pair is a valid two-element output array.
        if unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                pair.as_mut_ptr(),
            )
        } != 0
        {
            kill_gofer(gofer_pid);
            return Err(io::Error::last_os_error());
        }
        Some(pair)
    } else {
        None
    };

    // 3. Fork the sandbox. (The Gofer already runs — spawned in step 1 so
    //    the program could be read through it; the sandbox must never hold
    //    the 9P socket, so it closes its inherited copy pre-filter.)
    // SAFETY: single-threaded at this point; the child path uses only
    // async-signal-safe calls plus allocations made safe by the absence of
    // other threads, and ends in jump_to_entry or _exit.
    // SAFETY: getpid has no arguments or memory side effects.
    let supervisor_pid = unsafe { libc::getpid() };
    // SAFETY: same single-threaded fork contract as above.
    let child = unsafe { libc::fork() };
    if child < 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::munmap(page, avisor_abi::PAGE_SIZE as usize);
        }
        kill_gofer(gofer_pid);
        return Err(err);
    }

    if child == 0 {
        // ------------------------------ sandbox ------------------------------
        // SAFETY: only the child's own pgid, death signal, and dispositions
        // are changed. The parent check closes the death-before-prctl race.
        unsafe {
            if libc::setpgid(0, 0) != 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                || libc::getppid() != supervisor_pid
            {
                libc::_exit(127);
            }
            // Rust installs crash handlers in the supervisor. They cannot
            // reset their dispositions once rt_sigaction is virtualized.
            for signal in [
                libc::SIGSEGV,
                libc::SIGBUS,
                libc::SIGPIPE,
                libc::SIGTERM,
                libc::SIGINT,
                libc::SIGHUP,
            ] {
                if libc::signal(signal, libc::SIG_DFL) == libc::SIG_ERR {
                    libc::_exit(127);
                }
            }
            // The signal-kick disposition (Stage 17; see signal_kick_handler).
            if libc::signal(
                libc::SIGWINCH,
                signal_kick_handler as *const () as libc::sighandler_t,
            ) == libc::SIG_ERR
            {
                libc::_exit(127);
            }
        }
        // The Sentry owns guest PIDs, but the host kernel must still execute
        // clone/wait/process-group operations. Stop here so the parent can
        // install the narrow lifecycle ptrace hook before any guest code
        // runs. Ordinary syscall interception remains seccomp notification.
        if crate::pidns::trace_me_and_stop().is_err() {
            unsafe {
                libc::_exit(127);
            }
        }
        let err = if let Some(pair) = managed_pair {
            // SAFETY: the child owns this inherited endpoint and must drop
            // the supervisor endpoint before installing seccomp.
            unsafe {
                libc::close(pair[0]);
            }
            managed_child_main(gofer_sock, net_fd, handoff, pair[1])
        } else {
            // This branch never returns; every failure exits the process.
            child_main(
                gofer_sock,
                net_fd,
                handoff,
                &plan,
                &launch_argv,
                &prepared.envp,
            )
        };
        // child_main returns only on failure.
        let msg = format!("avisor-child: {err}\n");
        // SAFETY: msg is valid for its length; stderr is inherited.
        unsafe {
            libc::write(libc::STDERR_FILENO, msg.as_ptr().cast(), msg.len());
            libc::_exit(127);
        }
    }

    // ------------------------------ parent ------------------------------
    let managed_socket = managed_pair.map(|pair| {
        // SAFETY: the parent retains endpoint zero and closes the child end.
        unsafe {
            libc::close(pair[1]);
        }
        pair[0]
    });
    // Complete the child's PTRACE_TRACEME handshake before waiting for the
    // seccomp notification fd. At this point no Sentry Kernel is needed:
    // the child has not installed the filter, so no lifecycle event can fire.
    let mut trace_status = 0;
    if unsafe { libc::waitpid(child, &mut trace_status, libc::WUNTRACED) } != child
        || !libc::WIFSTOPPED(trace_status)
        || crate::pidns::start_initial_tracee(child).is_err()
    {
        unsafe {
            libc::kill(child, libc::SIGKILL);
            libc::waitpid(child, &mut trace_status, 0);
            libc::munmap(page, avisor_abi::PAGE_SIZE as usize);
        }
        kill_gofer(gofer_pid);
        return Err(io::Error::other(
            "failed to initialize PID lifecycle tracer",
        ));
    }

    // 5. Steal the notification fd. pidfd_open gives us a handle to the
    //    child; we spin (bounded) until the child publishes the fd number,
    //    then duplicate the fd out of the child with pidfd_getfd. The child
    //    cannot have closed it yet: its close(2) traps and blocks until we
    //    answer, which only happens once the runtime's accept loop runs.
    let result = (|| -> io::Result<(RawFd, i32)> {
        // SAFETY: pidfd_open on our live child; flags must be 0.
        let pidfd = unsafe { libc::syscall(SYS_PIDFD_OPEN, child, 0) };
        if pidfd < 0 {
            return Err(io::Error::last_os_error());
        }
        let pidfd = pidfd as RawFd;

        // Bounded spin: the child needs milliseconds to load + install. A
        // child that died mid-setup (its message is already on stderr)
        // fails the start immediately instead of after the full timeout —
        // kiri-init's "a failed start is not a 127 run" rule.
        let deadline = Instant::now() + Duration::from_secs(5);
        // SAFETY: the page is shared with the child and mapped for us.
        while unsafe { (*handoff).ready.load(Ordering::Acquire) } == 0 {
            let mut status = 0;
            // SAFETY: WNOHANG probe on our own child.
            if unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) } == child {
                unsafe {
                    libc::close(pidfd);
                }
                return Err(io::Error::other(format!(
                    "sandbox exited during setup ({:?})",
                    ExitStatus::from_raw(status)
                )));
            }
            if Instant::now() > deadline {
                unsafe {
                    libc::close(pidfd);
                }
                return Err(io::Error::other(
                    "child did not publish its notification fd",
                ));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        // SAFETY: ready flag observed with Acquire; the fd number write
        // happened-before it in the child.
        let notify_num = unsafe { (*handoff).notify_fd.load(Ordering::Relaxed) };

        // SAFETY: duplicate `notify_num` out of the child; flags must be 0.
        let stolen = unsafe { libc::syscall(SYS_PIDFD_GETFD, pidfd, notify_num, 0) };
        unsafe {
            libc::close(pidfd);
        }
        if stolen < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((stolen as RawFd, notify_num))
    })();

    // The shared page has done its job either way.
    unsafe {
        libc::munmap(page, avisor_abi::PAGE_SIZE as usize);
    }

    let (notify_raw, child_notify_num) = match result {
        Ok(v) => v,
        Err(e) => {
            // SAFETY: kill/waitpid on our own children.
            unsafe {
                libc::kill(child, libc::SIGKILL);
                let mut status = 0;
                libc::waitpid(child, &mut status, 0);
            }
            kill_gofer(gofer_pid);
            return Err(e);
        }
    };

    // 6. Wire up the kernel: the fd table starts with stdio plus the child's
    //    one real fd (its close must CONTINUE); file I/O goes to the Gofer.
    //    The init task wraps the process state; later tasks arrive via the
    //    fork-snapshot protocol (see crate::task).
    let notify = unsafe { NotifyFd::from_raw(notify_raw) };
    let mut fs = FdTable::new(&[child_notify_num]);
    // Stage 16: the container's initial working directory (validated or
    // created by ensure_workdir before the fork).
    fs.set_cwd(prepared.cwd.clone());
    let proc_ = Process::from_plan(
        &plan,
        fs,
        launch_program.clone(),
        launch_argv.clone(),
        prepared.creds.clone(),
    );
    let init_task = Arc::new(Task {
        real_tid: child,
        real_tgid: child,
        virtual_tid: if managed { 0 } else { 1 },
        virtual_tgid: if managed { 0 } else { 1 },
        virtual_parent_tgid: 0,
        proc_,
        trampoline_steps: std::sync::atomic::AtomicI64::new(0),
        comm: std::sync::Mutex::new(crate::task::default_comm()),
        keepcaps: AtomicBool::new(false),
        internal: AtomicBool::new(managed),
    });

    trace!(
        "sandbox spawned: child pid {}, gofer pid {}, entry {:#x}",
        child, gofer_pid, plan.entry
    );
    Ok(Sandbox {
        child_pid: child,
        notify,
        kernel: Arc::new(Kernel::new(init_task, client, netstack, &prepared)),
        gofer_pid,
        managed_socket: managed_socket.map(std::sync::Mutex::new),
        managed_initial: managed.then(|| {
            crate::managed::encode_request(&program, &prepared.argv, &prepared.envp, &prepared.cwd)
                .expect("prepared launch request fits managed protocol")
        }),
        managed_envp: prepared.envp.clone(),
        managed_cwd: prepared.cwd.clone(),
    })
}

/// Ensure the container's initial working directory exists (Stage 16):
/// stat it through the Gofer; when missing and the root is writable, create
/// it component by component (mkdir -p semantics, tolerating EEXIST from a
/// racing creator). On a read-only root a missing workdir is a start
/// failure, like runc.
fn ensure_workdir(client: &mut P9Client, cwd: &str, read_only: bool) -> io::Result<()> {
    if cwd.is_empty() {
        return Ok(()); // the root itself
    }
    let is_dir = |stat: &[u8]| {
        stat.get(24..28)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()) & libc::S_IFMT == libc::S_IFDIR)
            .unwrap_or(false)
    };
    match client.getattr_path_blocking(cwd, false) {
        Ok(stat) if is_dir(&stat) => return Ok(()),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a directory",
            ));
        }
        Err(_) => {}
    }
    if read_only {
        return Err(io::Error::from_raw_os_error(libc::ENOENT));
    }
    // mkdir -p: create each ancestor in turn; EEXIST is fine (a component
    // may exist as we descend).
    let mut cur = String::new();
    for comp in cwd.split('/') {
        cur = if cur.is_empty() {
            comp.to_string()
        } else {
            format!("{cur}/{comp}")
        };
        match client.mkdir_blocking(&cur, 0o755) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
            Err(e) => return Err(e),
        }
    }
    trace!("workdir /{cwd} created");
    Ok(())
}

/// The home directory for the virtual uid, from the container's
/// /etc/passwd (read through the Gofer — the Sentry never opens rootfs
/// files itself). Fallback "/" like Docker when there is no entry or no
/// passwd file (minimal rootfs).
fn container_home(client: &mut P9Client, uid: u32) -> String {
    let Ok(passwd) = client.read_whole_file_blocking("etc/passwd", 1024 * 1024) else {
        return "/".into();
    };
    for line in String::from_utf8_lossy(&passwd).lines() {
        // name:passwd:uid:gid:gecos:home:shell
        let mut fields = line.split(':');
        let (_name, _pw, f_uid) = (fields.next(), fields.next(), fields.next());
        if f_uid.and_then(|u| u.parse::<u32>().ok()) == Some(uid) {
            if let Some(home) = fields.nth(2)
                && !home.is_empty()
            {
                return home.to_string();
            }
            break;
        }
    }
    "/".into()
}

/// The real SIGWINCH disposition inside the sandbox: a "signal kick"
/// (Stage 17). Virtual signals pend until the target's next trapped
/// syscall — but a thread parked in a CONTINUE'd host wait (a futex, a
/// stdio read) makes no syscalls, so a handled signal (glibc's setxid
/// rendezvous is the canonical victim) would never fire. `deliver_to`
/// therefore sends a REAL SIGWINCH to the target: this no-op handler runs,
/// its `getpid` traps, and the answer path delivers the pending virtual
/// signal (`deliver_on_answer`). SIGWINCH is chosen because its default is
/// "ignore" and the guest's `rt_sigaction` is virtual — the real
/// disposition installed here can never be replaced by the guest.
extern "C" fn signal_kick_handler(_sig: libc::c_int) {
    // SAFETY: getpid takes no arguments; the trap-and-answer is the point.
    unsafe {
        libc::syscall(libc::SYS_getpid);
    }
}

/// The child's launch sequence; returns an error string only on failure
/// (success ends in `jump_to_entry`, which never returns).
fn child_main(
    gofer_sock: RawFd,
    net_fd: Option<RawFd>,
    handoff: *mut HandoffPage,
    plan: &loader::LoadPlan,
    argv: &[String],
    envp: &[String],
) -> String {
    // Close every fd above stdio while close(2) is still native — kiri-init's
    // first child step. The sandbox must never hold the Sentry's 9P socket
    // (it could talk to the Gofer directly) or the netstack's AF_PACKET fd
    // (it could inject frames, bypassing the stack); close_range makes the
    // hygiene total instead of enumerating today's known fds. The notify fd
    // does not exist yet, and the staging/handoff regions are mappings, not
    // fds, so nothing the child needs survives here.
    // SAFETY: closing fds 3.. only drops inherited descriptors.
    let closed = unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) };
    if closed != 0 {
        // Kernels before 5.9 lack close_range: fall back to closing the two
        // fds we know about.
        // SAFETY: valid fds inherited across fork.
        unsafe {
            libc::close(gofer_sock);
            if let Some(fd) = net_fd {
                libc::close(fd);
            }
        }
    }
    let _ = (gofer_sock, net_fd); // consumed by close_range on modern kernels

    // Load the program: segments, arenas, initial stack. Pre-filter, so
    // ordinary syscalls still work.
    // SAFETY: plan was computed from this very image; after this call the
    // process's old runtime state is dead (we only filter + jump next).
    let loaded = match unsafe { loader::load(plan, argv, envp) } {
        Ok(l) => l,
        Err(e) => return format!("loader failed: {e}"),
    };

    // Install the exec/signal trampoline as the kernel-level SIGUSR2 handler
    // BEFORE the filter: it survives fork/clone copies and our own
    // trampoline-execs, so every sandbox task carries it (see crate::exec).
    if let Err(e) = exec::install_trampoline() {
        return format!("trampoline install failed: {e}");
    }

    // Install the trap-all filter with an EMPTY allow-list: every syscall
    // from here on is mediated by the Sentry.
    let notify = match seccomp::install_filter(FilterPolicy::TrapAllExceptWithTrace {
        allow: &[],
        trace: PID_LIFECYCLE_SYSCALLS,
    }) {
        Ok(n) => n,
        Err(e) => return format!("filter install failed: {e}"),
    };

    // Publish the fd number through the shared page (no syscall needed —
    // shared memory is just memory). The parent steals the fd with
    // pidfd_getfd before our close below is answered.
    // SAFETY: the page is mapped shared read/write in this process too.
    unsafe {
        (*handoff).notify_fd.store(notify.raw(), Ordering::Relaxed);
        (*handoff).ready.store(1, Ordering::Release);
    }

    // Close our copy of the notification fd. This TRAPS and blocks until the
    // Sentry answers CONTINUE — by which time the parent has already stolen
    // its own copy, so the listener survives in the Sentry only. A sandbox
    // holding the listener could answer its own syscalls (stage-0 lesson).
    // SAFETY: the fd is owned by this process.
    unsafe {
        libc::close(notify.raw());
    }
    std::mem::forget(notify); // the fd is closed; do not let Drop close it again

    // Jump. Never returns.
    // SAFETY: the stack was built by loader::load; the filter is installed;
    // every fd the sandbox must not keep is closed.
    unsafe { loader::jump_to_entry(loaded.entry, loaded.stack_ptr) }
}

/// The hidden launcher's post-fork path for a managed container.
///
/// It installs the same filter and trampoline as a guest task, publishes the
/// notification listener, and then waits for launch packets. The launcher
/// itself never receives a virtual PID; each fork child enters
/// [`crate::managed::SYS_AVISOR_EXEC`] and becomes a normal guest task.
fn managed_child_main(
    gofer_sock: RawFd,
    net_fd: Option<RawFd>,
    handoff: *mut HandoffPage,
    control_fd: RawFd,
) -> String {
    // Preserve exactly one runtime descriptor at fd 3, then remove every
    // other inherited descriptor above stdio before filtering.
    // SAFETY: dup2/close_range operate only on inherited descriptors.
    unsafe {
        if control_fd != 3 && libc::dup2(control_fd, 3) < 0 {
            return format!("managed control dup failed: {}", io::Error::last_os_error());
        }
        if control_fd != 3 {
            libc::close(control_fd);
        }
        let closed = libc::syscall(libc::SYS_close_range, 4u32, u32::MAX, 0u32);
        if closed != 0 {
            libc::close(gofer_sock);
            if let Some(fd) = net_fd {
                libc::close(fd);
            }
        }
    }
    if let Err(error) = exec::install_trampoline() {
        return format!("trampoline install failed: {error}");
    }
    // The launcher is trusted runtime machinery, not guest code. Let its
    // packet transport and idle sleep execute directly so an idle managed
    // container does not generate a stream of private control syscalls.
    const MANAGED_ALLOW: &[i32] = &[
        libc::SYS_sendmsg as i32,
        libc::SYS_recvmsg as i32,
        libc::SYS_clock_nanosleep as i32,
        libc::SYS_dup2 as i32,
    ];
    let notify = match seccomp::install_filter(FilterPolicy::TrapAllExceptWithTrace {
        allow: MANAGED_ALLOW,
        trace: PID_LIFECYCLE_SYSCALLS,
    }) {
        Ok(notify) => notify,
        Err(error) => return format!("filter install failed: {error}"),
    };
    // SAFETY: shared handoff page initialized by the supervisor.
    unsafe {
        (*handoff).notify_fd.store(notify.raw(), Ordering::Relaxed);
        (*handoff).ready.store(1, Ordering::Release);
        // This close traps; the supervisor steals the listener first.
        libc::close(notify.raw());
    }
    std::mem::forget(notify);

    let mut completions: std::collections::BTreeMap<i32, RawFd> = std::collections::BTreeMap::new();
    loop {
        match crate::lifecycle::recv_packet(3, true) {
            Ok(Some((request, descriptors))) => {
                if request.is_empty() {
                    break;
                }
                if descriptors.len() != 4 {
                    for fd in descriptors {
                        // SAFETY: received SCM_RIGHTS descriptors are owned.
                        unsafe { libc::close(fd) };
                    }
                    continue;
                }
                // SAFETY: the launcher is single-threaded. The child performs
                // only raw descriptor calls and one trapped private syscall.
                let child = unsafe { libc::fork() };
                if child == 0 {
                    // SAFETY: received stdio is installed at the conventional
                    // numbers; runtime endpoints are closed before guest code.
                    unsafe {
                        for (target, source) in descriptors[..3].iter().enumerate() {
                            if libc::dup2(*source, target as i32) < 0 {
                                libc::_exit(126);
                            }
                        }
                        if libc::isatty(0) == 1 {
                            // A PTY exec receives a fresh slave from the CLI.
                            // Become its session leader and acquire it as the
                            // controlling terminal before guest code starts.
                            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                                libc::_exit(126);
                            }
                        } else if libc::setpgid(0, 0) != 0 {
                            libc::_exit(126);
                        }
                        for fd in &descriptors {
                            if *fd > 2 {
                                libc::close(*fd);
                            }
                        }
                        libc::close(3);
                        let result = libc::syscall(
                            crate::managed::SYS_AVISOR_EXEC as libc::c_long,
                            request.as_ptr(),
                            request.len(),
                        );
                        libc::_exit(if result < 0 { 126 } else { 127 });
                    }
                }
                for fd in &descriptors[..3] {
                    // SAFETY: parent no longer needs its received stdio copy.
                    unsafe { libc::close(*fd) };
                }
                let completion = descriptors[3];
                if child < 0 {
                    let status = -(io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EIO));
                    let _ = crate::lifecycle::send_packet(completion, &status.to_le_bytes(), &[]);
                    // SAFETY: owned received descriptor.
                    unsafe { libc::close(completion) };
                } else {
                    let _ = crate::lifecycle::send_packet(completion, &child.to_le_bytes(), &[]);
                    completions.insert(child, completion);
                }
            }
            Ok(None) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }

        loop {
            let mut status = 0;
            // SAFETY: nonblocking reap of launcher-owned exec children.
            let child = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if child <= 0 {
                break;
            }
            if let Some(completion) = completions.remove(&child) {
                let _ = crate::lifecycle::send_packet(completion, &status.to_le_bytes(), &[]);
                // SAFETY: final response consumed the owned descriptor.
                unsafe { libc::close(completion) };
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    "managed launcher control socket closed".to_string()
}

impl Sandbox {
    /// Run the Sentry's tokio runtime until the sandbox is fully reaped;
    /// returns the init task's exit status. Shuts the Gofer down (EOF on the
    /// 9P socket) and reaps it.
    ///
    /// Termination: the sandbox ends when the **init task has exited and the
    /// task table is empty** — fork children are reaped by their sandbox
    /// parents (real parent/child relations, CONTINUE'd wait4), and orphans
    /// reparent to us: we declare ourselves a subreaper so the kernel hands
    /// them to our reaper loop instead of init. A grace valve bounds the
    /// wait for misbehaving stragglers (detached grandchildren): after the
    /// init task exits we allow a few seconds, then SIGKILL what remains —
    /// the CLI process exits right after `run` returns, which would kill
    /// stuck dispatch tasks anyway (one may be parked in a blocking read of
    /// a pipe whose writer died silently).
    pub fn run(&self) -> io::Result<ExitStatus> {
        self.run_inner(None)
    }

    /// Run a managed sandbox and accept cross-session exec requests.
    ///
    /// Each client packet is an encoded managed exec request with three
    /// `SCM_RIGHTS` stdio descriptors. The shim forwards those plus the
    /// client socket itself to the hidden launcher, which writes the real PID
    /// followed by the exact wait status back to that client.
    pub fn run_managed(&self, listener: RawFd) -> io::Result<ExitStatus> {
        self.run_inner(Some(listener))
    }

    fn run_inner(&self, listener: Option<RawFd>) -> io::Result<ExitStatus> {
        // SAFETY: prctl on our own process, no memory effects.
        unsafe {
            libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
        }
        // The guest may CONTINUE terminal ioctls to our stdio (see
        // crate::ioctl). When stdin is a real tty, save its termios now and
        // restore after the run, so an interactive guest that leaves the
        // terminal in raw mode does not break the user's shell. The fatal-
        // signal path cannot restore (async-signal safety) — documented in
        // the ioctl module and the Stage 5 design notes.
        let saved_termios = if listener.is_none() {
            let mut t = std::mem::MaybeUninit::<libc::termios>::uninit();
            // SAFETY: tcgetattr fails (no tty) without touching `t`.
            if unsafe { libc::tcgetattr(0, t.as_mut_ptr()) } == 0 {
                // SAFETY: success means the kernel initialized `t`.
                Some(unsafe { t.assume_init() })
            } else {
                None
            }
        } else {
            None
        };
        // Job control handoff: put the sandbox's process group in the
        // terminal's foreground. The sandbox init called setpgid(0, 0) at
        // spawn (its pgid == child_pid, same session as us). Without this,
        // an interactive shell sees itself in the background and stops
        // itself with SIGTTIN (busybox ash setjobctl), and there is no
        // outer job-control shell to SIGCONT it — a deadlock. As a bonus,
        // Ctrl-C now reaches the sandbox's foreground job directly instead
        // of triggering our die handler. SIGTTOU is ignored so the restore
        // below (issued from the background) is not stopped.
        let saved_fg_pgrp = if saved_termios.is_some() {
            // SAFETY: sigaction with SIG_IGN; no memory effects.
            unsafe {
                let mut act: libc::sigaction = std::mem::zeroed();
                act.sa_sigaction = libc::SIG_IGN;
                libc::sigaction(libc::SIGTTOU, &act, std::ptr::null_mut());
            }
            // SAFETY: tcgetpgrp on our own terminal.
            let fg = unsafe { libc::tcgetpgrp(0) };
            if fg > 0 {
                // SAFETY: child_pid is a live process group in our session.
                let rc = unsafe { libc::tcsetpgrp(0, self.child_pid) };
                trace!(
                    "fg handoff: tcgetpgrp={fg} tcsetpgrp({}) -> rc={rc}",
                    self.child_pid
                );
                Some(fg)
            } else {
                trace!("fg handoff skipped: tcgetpgrp={fg}");
                None
            }
        } else {
            None
        };
        // Die with our boots on: when a wrapper (e.g. `timeout`, CI) kills
        // us, the sandbox children would otherwise leak — a filtered task
        // blocked in a notification stays blocked forever once the
        // listener is gone (and holds the fixed staging address, breaking
        // the next spawn). Kill the sandbox and the Gofer on the way out.
        DIE_CHILD.store(self.child_pid, Ordering::SeqCst);
        DIE_GOFER.store(self.gofer_pid, Ordering::SeqCst);
        install_die_handler();
        // Stage 21: ONE tokio multi-thread runtime replaces the worker pool,
        // the reactor thread, and the pump thread. It is built here — never
        // earlier — because every fork (Gofer, sandbox) happens in
        // `spawn`/`spawn_gofer` before `run`: a runtime's worker threads
        // would not survive into a forked child. Worker count mirrors the
        // old pool sizing: Stage 14 parks readiness/signal waits in the
        // reactor, so two executor threads cover ordinary concurrent
        // dispatch and the cap keeps starvation tests strict.
        let worker_threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 8);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .enable_all()
            .build()?;
        let handle = runtime.handle().clone();
        // The shutdown signal comes in two shapes: the AtomicBool stays for
        // the synchronous reaper loop on this thread, and the Notify wakes
        // the async tasks (accept/pump/drainer) instantly instead of at
        // their next timer tick.
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(tokio::sync::Notify::new());

        // Switch the Gofer connection to async I/O now that a reactor
        // exists (UnixStream::from_std needs the runtime context; the
        // pre-fork container setup used the blocking wire — see p9client).
        runtime.block_on(async { self.kernel.gofer.lock().await.enable_async() })?;

        // The pending-syscall reactor (Stage 14) is now one task on the
        // runtime; its handle keeps synchronous sends for the reaper loop.
        let reactor =
            crate::reactor::Reactor::start(self.notify.raw(), Arc::clone(&self.kernel), &handle);
        let reactor_handle = reactor.handle();

        // The accept loop: ONE task owns a dup of the notification fd
        // through AsyncFd and spawns one dispatch task per notification
        // into a JoinSet. See `accept_loop` for the readiness invariant
        // that makes this correct without a dequeue mutex.
        let accept_fd = self.notify.dup()?;
        let accept_task = handle.spawn(accept_loop(
            accept_fd,
            self.notify.raw(),
            Arc::clone(&self.kernel),
            reactor_handle.clone(),
            Arc::clone(&shutdown),
            Arc::clone(&shutdown_notify),
        ));

        // The netstack pump (Stage 17): smoltcp is poll-driven — nothing
        // ingests frames unless the guest makes socket calls, so an inbound
        // ARP/SYN would sit unanswered while a server sleeps in epoll_wait
        // (a redis container never saw its first connection attempt). The
        // pump drives the stack on packet-fd readability plus a 10ms timer
        // tick (retransmits, delayed ACKs); parked socket waits in the
        // reactor observe the progress on their next re-check.
        let pump_task = match self
            .kernel
            .net
            .lock()
            .unwrap()
            .as_ref()
            .map(|ns| ns.raw_fd())
        {
            Some(packet_raw) => {
                // The AsyncFd owns a dup so it is 'static; the NetStack keeps
                // the original (the guest can never hold either — see spawn).
                // SAFETY: fcntl duplicates the live AF_PACKET fd; the OwnedFd
                // closes the copy when the task ends.
                let packet_dup = unsafe { libc::fcntl(packet_raw, libc::F_DUPFD_CLOEXEC, 0) };
                if packet_dup < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: packet_dup is a valid, owned descriptor.
                let packet_owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(packet_dup) };
                Some(handle.spawn(netstack_pump(
                    packet_owned,
                    Arc::clone(&self.kernel),
                    Arc::clone(&shutdown),
                    Arc::clone(&shutdown_notify),
                )))
            }
            None => None,
        };

        // The clunk drainer: OpenFile::drop can only queue fids (Drop may
        // run on any thread, including ones with no runtime context), so a
        // dedicated task performs the actual Tclunks against the Gofer.
        let clunk_rx = self
            .kernel
            .clunk_rx
            .lock()
            .unwrap()
            .take()
            .expect("clunk receiver is taken exactly once, in run_inner");
        let drainer_task = handle.spawn(clunk_drainer(
            clunk_rx,
            Arc::clone(&self.kernel),
            Arc::clone(&shutdown),
            Arc::clone(&shutdown_notify),
        ));

        let mut initial_completion = None;
        if let (Some(request), Some(socket)) = (&self.managed_initial, &self.managed_socket) {
            let mut pair = [0; 2];
            // SAFETY: pair is a valid socketpair output buffer.
            if unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    pair.as_mut_ptr(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            let launcher = *socket.lock().unwrap();
            crate::lifecycle::send_packet(launcher, request, &[0, 1, 2, pair[1]])?;
            // SAFETY: SCM_RIGHTS duplicated pair[1] into the launcher.
            unsafe { libc::close(pair[1]) };
            initial_completion = Some(pair[0]);
        }

        // The main thread reaps: WNOHANG sweeps until the init task is gone
        // and every known sandbox task has been reaped out of the table.
        let mut init_status: Option<ExitStatus> = None;
        let mut init_exit_at: Option<Instant> = None;
        let mut managed_init_started = false;
        let mut last_table_note = Instant::now();
        let mut shutdown_at = None;
        let mut lifecycle_tracer = crate::pidns::LifecycleTracer::new(Arc::clone(&self.kernel));
        loop {
            if let Some(listener) = listener {
                while let Some(client) = crate::lifecycle::accept(listener)? {
                    let mut received_descriptors = Vec::new();
                    match crate::lifecycle::recv_packet(client, false) {
                        Ok(Some((packet, descriptors)))
                            if crate::lifecycle::operation(&packet).ok()
                                == Some(crate::lifecycle::OP_PING)
                                && descriptors.is_empty() =>
                        {
                            let _ = crate::lifecycle::send_packet(client, b"ok", &[]);
                        }
                        Ok(Some((packet, descriptors)))
                            if crate::lifecycle::operation(&packet).ok()
                                == Some(crate::lifecycle::OP_DELETE)
                                && descriptors.is_empty() =>
                        {
                            let _ = crate::lifecycle::send_packet(client, b"ok", &[]);
                            self.kill_sandbox();
                            shutdown_at = Some(Instant::now());
                        }
                        Ok(Some((packet, descriptors)))
                            if crate::lifecycle::operation(&packet).ok()
                                == Some(crate::lifecycle::OP_EXEC)
                                && descriptors.len() == 3 =>
                        {
                            received_descriptors = descriptors;
                            match crate::lifecycle::decode_exec(&packet) {
                                Ok(exec_request) => {
                                    let mut envp = self.managed_envp.clone();
                                    // Interactive programs expect a terminal
                                    // type and shells expect a visible prompt.
                                    // `create` commonly runs detached without
                                    // either variable, so inherit sensible
                                    // runtime defaults only for a PTY-backed
                                    // exec and only when the user environment
                                    // did not already define them.
                                    // SAFETY: descriptor zero is the owned
                                    // SCM_RIGHTS duplicate received above.
                                    if unsafe { libc::isatty(received_descriptors[0]) } == 1 {
                                        if !envp.iter().any(|value| value.starts_with("TERM=")) {
                                            envp.push("TERM=xterm-256color".to_string());
                                        }
                                        if !envp.iter().any(|value| value.starts_with("PS1=")) {
                                            envp.push("PS1=# ".to_string());
                                        }
                                    }
                                    let request = crate::managed::encode_request(
                                        &exec_request.program,
                                        &exec_request.argv,
                                        &envp,
                                        &self.managed_cwd,
                                    )?;
                                    if let Some(socket) = &self.managed_socket {
                                        let launcher = *socket.lock().unwrap();
                                        let mut forwarded = received_descriptors.clone();
                                        forwarded.push(client);
                                        if let Err(error) = crate::lifecycle::send_packet(
                                            launcher, &request, &forwarded,
                                        ) {
                                            let errno = -error.raw_os_error().unwrap_or(libc::EIO);
                                            let _ = crate::lifecycle::send_packet(
                                                client,
                                                &errno.to_le_bytes(),
                                                &[],
                                            );
                                        }
                                    }
                                }
                                Err(_) => {
                                    let errno = -libc::EINVAL;
                                    let _ = crate::lifecycle::send_packet(
                                        client,
                                        &errno.to_le_bytes(),
                                        &[],
                                    );
                                }
                            }
                        }
                        Ok(Some((_, descriptors))) => {
                            received_descriptors = descriptors;
                            let errno = -libc::EINVAL;
                            let _ =
                                crate::lifecycle::send_packet(client, &errno.to_le_bytes(), &[]);
                        }
                        _ => {
                            let errno = -libc::EINVAL;
                            let _ =
                                crate::lifecycle::send_packet(client, &errno.to_le_bytes(), &[]);
                        }
                    }
                    for fd in received_descriptors {
                        // SAFETY: SCM_RIGHTS gave the shim owned duplicates;
                        // forwarding created another duplicate in launcher.
                        unsafe { libc::close(fd) };
                    }
                    // SAFETY: launcher received its own SCM_RIGHTS copy.
                    unsafe { libc::close(client) };
                }
            }

            if let Some(completion) = initial_completion
                && let Some((packet, descriptors)) =
                    crate::lifecycle::recv_packet(completion, true)?
            {
                for fd in descriptors {
                    // SAFETY: no descriptors are valid in status frames.
                    unsafe { libc::close(fd) };
                }
                if packet.len() == 4 {
                    let value = i32::from_le_bytes(packet.try_into().expect("four bytes"));
                    if !managed_init_started && value > 0 {
                        managed_init_started = true;
                        trace!("managed init started as real pid {value}");
                    } else if managed_init_started && init_status.is_none() {
                        init_status = Some(ExitStatus::from_raw(value));
                        init_exit_at = Some(Instant::now());
                        self.kill_sandbox();
                        shutdown_at = Some(Instant::now());
                        // SAFETY: no more frames follow the exact wait
                        // status for the managed initial process.
                        unsafe { libc::close(completion) };
                        initial_completion = None;
                    } else if value < 0 && init_status.is_none() {
                        init_status = Some(ExitStatus::from_raw(127 << 8));
                        init_exit_at = Some(Instant::now());
                        unsafe { libc::close(completion) };
                        initial_completion = None;
                    }
                }
            }
            // Consume every ptrace stop and reap every child that has
            // actually exited (our direct children plus reparented sandbox
            // orphans). __WALL is required because clone-created threads
            // and traced descendants are otherwise invisible to waitpid.
            loop {
                let mut status = 0;
                // SAFETY: `status` is valid; __WALL asks for traced tasks
                // and clone children, and WNOHANG returns 0 when none wait.
                let r = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG | libc::__WALL) };
                if r <= 0 {
                    break;
                }
                if lifecycle_tracer.handle_stop(r, status)? {
                    continue;
                }
                if lifecycle_tracer.release_exited_tracee(r) {
                    trace!("released exited tracee {r} to its sandbox parent");
                    self.kernel.tasks.lock().unwrap().remove(r);
                    reactor_handle.cancel_task(r);
                    exec::reap_staging(r);
                    continue;
                }
                let st = ExitStatus::from_raw(status);
                trace!("reaped pid {r}: {st:?}");
                if r == self.child_pid && init_status.is_none() {
                    init_status = Some(st);
                    init_exit_at = Some(Instant::now());
                }
                self.kernel.tasks.lock().unwrap().remove(r);
                reactor_handle.cancel_task(r);
                exec::reap_staging(r);
            }

            // Sweep tasks that died by signal and were reaped by their
            // SANDBOX parent (e.g. a shell's wait4 after SIGCHLD): we never
            // see those exits — no exit_group notification, no waitpid of
            // our own — so their table entries would leak until the grace
            // hard-stop. A reaped tid fails kill(tid, 0) with ESRCH (a
            // zombie not yet reaped still answers, a live one always does).
            let dead: Vec<i32> = {
                let table = self.kernel.tasks.lock().unwrap();
                table
                    .tids()
                    .into_iter()
                    // SAFETY: signal 0 is an existence probe on our own
                    // descendants; no state changes.
                    .filter(|tid| unsafe { libc::kill(*tid, 0) } != 0)
                    .collect()
            };
            if !dead.is_empty() {
                let mut table = self.kernel.tasks.lock().unwrap();
                for tid in dead {
                    trace!("task {tid} reaped by its sandbox parent; dropping");
                    table.remove(tid);
                    reactor_handle.cancel_task(tid);
                    exec::reap_staging(tid);
                }
            }

            let stop_signal = STOP_SIGNAL.load(Ordering::Relaxed);
            if stop_signal != 0 && shutdown_at.is_none() {
                self.kill_sandbox();
                shutdown_at = Some(Instant::now());
            }
            let table_empty = self.kernel.tasks.lock().unwrap().is_empty();
            // After cancellation, also wait for unregistered group members
            // to disappear; they may have died before their first syscall.
            // SAFETY: signal zero checks existence of the private child group.
            let group_gone =
                shutdown_at.is_none() || unsafe { libc::kill(-self.child_pid, 0) } != 0;
            if init_status.is_some() && group_gone && (table_empty || shutdown_at.is_some()) {
                break;
            }
            if shutdown_at.is_some_and(|start| start.elapsed() > Duration::from_secs(2)) {
                break;
            }
            if init_status.is_some() {
                let grace = init_exit_at.unwrap().elapsed();
                // Note stubborn stragglers once a second.
                if last_table_note.elapsed() > Duration::from_secs(1) {
                    last_table_note = Instant::now();
                    let left: Vec<i32> = self.kernel.tasks.lock().unwrap().tids();
                    trace!("init exited {grace:.1?} ago; waiting on {left:?}");
                }
                if grace > Duration::from_secs(5) {
                    self.kill_sandbox();
                }
                if grace > Duration::from_secs(8) {
                    trace!("grace hard-stop with tasks still listed");
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        // Shutdown: flag the synchronous world, wake the async tasks, then
        // drive the whole async teardown with one block_on. Order matters:
        // 1. the accept loop stops dequeuing and returns its JoinSet;
        // 2. in-flight dispatches get a 2s grace to answer — after that they
        //    are aborted, which matches the pre-tokio rule that process exit
        //    takes genuinely stuck workers (a dispatch parked in a blocking
        //    host read would otherwise hold the runtime open forever);
        // 3. the reactor, pump, and drainer stop (all before the Gofer
        //    socket closes, so none of them can be mid-9P-transaction);
        // 4. the Gofer sees EOF and exits.
        shutdown.store(true, Ordering::Relaxed);
        shutdown_notify.notify_waiters();
        runtime.block_on(async {
            // (1) The accept task returns its JoinSet once it stops
            // accepting; it notices the Notify within one select iteration.
            let mut join_set = match accept_task.await {
                Ok(join_set) => join_set,
                Err(error) => {
                    trace!("accept task failed: {error}");
                    return;
                }
            };
            // (2) Drain in-flight dispatches with the same 2s grace the
            // worker pool had, then abort what remains. Tasks are never
            // aborted before this point, so a notification is always
            // answered exactly once (or the guest is already dead).
            let drain = async { while join_set.join_next().await.is_some() {} };
            if tokio::time::timeout(Duration::from_secs(2), drain)
                .await
                .is_err()
            {
                trace!("dispatch grace expired; aborting stuck tasks");
                join_set.abort_all();
                while join_set.join_next().await.is_some() {}
            }
            // (3) Reactor, pump, drainer.
            reactor.shutdown().await;
            if let Some(pump_task) = pump_task {
                // The pump notices the shutdown within one 10ms tick; the
                // timeout is a backstop, after which we stop waiting (the
                // task cannot hold anything the shutdown needs).
                let mut pump_task = pump_task;
                if tokio::time::timeout(Duration::from_secs(2), &mut pump_task)
                    .await
                    .is_err()
                {
                    pump_task.abort();
                }
            }
            let mut drainer_task = drainer_task;
            if tokio::time::timeout(Duration::from_secs(2), &mut drainer_task)
                .await
                .is_err()
            {
                drainer_task.abort();
            }
            // (4) EOF for the Gofer.
            self.kernel.close_gofer().await;
        });
        // Every task was joined or aborted above; shutdown_timeout bounds the
        // wait for any stray blocking-pool closure (a stuck host read) that
        // cannot be aborted — process exit takes those, as before.
        runtime.shutdown_timeout(Duration::from_secs(2));

        // Shut the Gofer down: closing the 9P socket gives it EOF, and it
        // exits; we reap it so no zombie outlives the sandbox.
        let mut gstatus = 0;
        // SAFETY: blocking reap of our own gofer child.
        unsafe {
            libc::waitpid(self.gofer_pid, &mut gstatus, 0);
        }
        // Give the user their terminal back (interactive runs only; see the
        // save at the top of `run`). Foreground group first: tcsetattr from
        // a background process would raise SIGTTOU.
        if let Some(fg) = saved_fg_pgrp {
            // SAFETY: best-effort restore of the terminal's foreground group.
            unsafe { libc::tcsetpgrp(0, fg) };
        }
        if let Some(t) = saved_termios {
            // SAFETY: `t` is the termios snapshot we took; TCSANOW restores
            // it immediately.
            unsafe { libc::tcsetattr(0, libc::TCSANOW, &t) };
        }
        let stop_signal = STOP_SIGNAL.load(Ordering::Relaxed);
        Ok(if stop_signal != 0 {
            ExitStatus::from_raw(stop_signal)
        } else {
            init_status.unwrap_or_else(|| ExitStatus::from_raw(0))
        })
    }

    fn kill_sandbox(&self) {
        // SAFETY: the initial child created this private process group before
        // installing seccomp. The group also covers not-yet-registered forks.
        unsafe { libc::kill(-self.child_pid, libc::SIGKILL) };
        for tid in self.kernel.tasks.lock().unwrap().tids() {
            // SAFETY: these are tracked sandbox tasks, including those that
            // moved out of the initial process group.
            unsafe { libc::kill(tid, libc::SIGKILL) };
        }
    }
}

/// The Stage 21 accept loop: the single owner of the seccomp notification
/// queue, replacing the worker pool and its poll+RECV dequeue mutex.
///
/// ## Why this pattern is correct
///
/// `SECCOMP_IOCTL_NOTIF_RECV` cannot be made reliably non-blocking
/// (`seccomp.rs`'s module docs: it blocked despite `O_NONBLOCK` on a 5.15
/// kernel), so the loop never calls RECV speculatively. Instead:
///
/// 1. `async_fd.readable().await` resolves when the kernel reports the
///    notification fd readable — i.e. at least one notification is queued.
/// 2. This task is the **only** consumer of the queue, so "readable" implies
///    "the queue is non-empty for us": exactly one
///    [`seccomp::recv_notification`] then cannot block.
/// 3. `guard.clear_ready()` runs unconditionally after the recv attempt.
///    AsyncFd readiness is a oneshot: re-arming on a still-readable fd fires
///    again immediately, so a backed-up queue drains one notification per
///    loop iteration while an empty queue pends in step 1.
///
/// The `AsyncFd` owns a `dup` of the notify fd (see `NotifyFd::dup`) so it
/// is `'static`; dispatch and answer paths keep using the original
/// `notify_raw`, whose liveness is guaranteed by the shutdown sequence:
/// `run_inner` drains this task and its JoinSet before the `Sandbox` (owner
/// of the `NotifyFd`) can be dropped.
///
/// Each notification spawns one task into a [`tokio::task::JoinSet`] that
/// runs `kernel.dispatch` and mirrors the pre-tokio worker logic exactly:
/// `awaiting_answer` insert/remove pairing, Immediate → answer, Pending →
/// reactor registration with an `EINTR` answer if the reactor is gone. The
/// loop reaps finished JoinSet entries as it goes so their metadata cannot
/// accumulate; on shutdown it returns the JoinSet for `run_inner` to drain.
async fn accept_loop(
    accept_fd: NotifyFd,
    notify_raw: RawFd,
    kernel: Arc<Kernel>,
    reactor: crate::reactor::ReactorHandle,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<tokio::sync::Notify>,
) -> tokio::task::JoinSet<()> {
    trace!("accept loop started");
    // The fd must be non-blocking for tokio's reactor contract; the RECV
    // ioctl's blocking behavior is independent of O_NONBLOCK (see
    // seccomp.rs), and the readable-guard invariant below is what actually
    // keeps RECV from ever blocking.
    // SAFETY: fcntl on a live fd we own; only status flags are toggled.
    let flags = unsafe { libc::fcntl(accept_fd.raw(), libc::F_GETFL) };
    if flags >= 0 {
        // SAFETY: as above.
        unsafe { libc::fcntl(accept_fd.raw(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
    }
    // SAFETY: the AsyncFd owns the dup for its whole lifetime; nothing else
    // performs I/O on it (RECV goes to the original fd after readiness).
    let async_fd = match unsafe { tokio::io::unix::AsyncFd::register(accept_fd) } {
        Ok(fd) => fd,
        Err(error) => {
            trace!("accept loop: AsyncFd registration failed ({error})");
            return tokio::task::JoinSet::new();
        }
    };
    let mut join_set = tokio::task::JoinSet::new();
    // Shutdown wakeup that cannot be lost: the Notified future is enabled
    // (registered) before the loop starts, so a notify_waiters between
    // iterations still wakes the next select. The AtomicBool check covers
    // the window before enable and keeps the sync/async signals in sync.
    let shutdown_signal = shutdown_notify.notified();
    tokio::pin!(shutdown_signal);
    shutdown_signal.as_mut().enable();
    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        // A three-way race, polled in priority order: shutdown first, then
        // reaping finished dispatch tasks (so their metadata cannot
        // accumulate — `pending()` when there is nothing to reap), then the
        // notification fd itself. `select3` is this crate's plain-poll
        // `tokio::select!` (tokio's `macros` feature is deliberately off —
        // see reactor.rs); the losing futures are dropped, which is safe
        // for all three (see `select2`'s contract).
        let reap = async {
            if join_set.is_empty() {
                std::future::pending::<()>().await;
            } else {
                let _ = join_set.join_next().await;
            }
        };
        let ready = async_fd.readable();
        match crate::reactor::select3(shutdown_signal.as_mut(), reap, ready).await {
            crate::reactor::Either3::First(_) => break,
            crate::reactor::Either3::Second(_) => {}
            crate::reactor::Either3::Third(ready) => {
                let mut guard = match ready {
                    Ok(guard) => guard,
                    Err(error) => {
                        trace!("accept loop: readiness error ({error}); stopping");
                        break;
                    }
                };
                // The wakeup is edge-triggered (tokio's AsyncFd); confirm
                // with a level-triggered, zero-timeout poll(2) that a
                // notification really is queued before the RECV. RECV blocks
                // uninterruptibly on an empty queue (seccomp.rs's O_NONBLOCK
                // note), and an edge without a queued notification — observed
                // in practice with a ptrace-traced child holding an
                // unanswered notification — must never reach it: a blocked
                // RECV pins this executor worker and wedges the whole accept
                // loop (and with it, dispatch). This is exactly the pre-tokio
                // worker's poll-then-RECV discipline, with AsyncFd as the
                // wakeup instead of a 100ms poll timeout.
                if !poll_readable(notify_raw, 0).unwrap_or(false) {
                    guard.clear_ready();
                    continue;
                }
                // Single consumer + confirmed non-empty queue ⇒ this RECV
                // returns immediately (see the function docs).
                match seccomp::recv_notification(notify_raw) {
                    Ok(notif) => {
                        let kernel = Arc::clone(&kernel);
                        let reactor = reactor.clone();
                        join_set.spawn(async move {
                            // Stage 17: mark the task as awaiting its answer.
                            // The signal layer must not kick it with a real
                            // SIGWINCH — this answer path (or the reactor,
                            // once the notification is transferred) delivers
                            // pending signals already, and a real signal
                            // during a seccomp wait breaks the guest syscall
                            // with a spurious EINTR.
                            kernel
                                .awaiting_answer
                                .lock()
                                .unwrap()
                                .insert(notif.pid as i32);
                            match kernel.dispatch(&notif).await {
                                crate::reactor::DispatchResult::Immediate(response) => {
                                    kernel.wake_reactor();
                                    answer(notify_raw, notif.id, response);
                                    kernel
                                        .awaiting_answer
                                        .lock()
                                        .unwrap()
                                        .remove(&(notif.pid as i32));
                                }
                                crate::reactor::DispatchResult::Pending(pending) => {
                                    if reactor.register(notif.id, pending).is_err() {
                                        answer(
                                            notify_raw,
                                            notif.id,
                                            Response::ReturnErrno(avisor_abi::errno::EINTR),
                                        );
                                        kernel
                                            .awaiting_answer
                                            .lock()
                                            .unwrap()
                                            .remove(&(notif.pid as i32));
                                    }
                                    kernel.wake_reactor();
                                    // On successful registration the reactor
                                    // owns the answer and removes the mark
                                    // when it responds.
                                }
                            }
                        });
                    }
                    Err(error) => {
                        // EINTR is retried inside recv_notification; anything
                        // left (EBADF at teardown) means the listener is
                        // going away — stop accepting, like a dead worker.
                        trace!("accept loop: recv failed ({error}); stopping");
                        guard.clear_ready();
                        break;
                    }
                }
                // Unconditional re-arm: a still-readable fd fires again
                // immediately (draining a backlog one per iteration); an
                // empty queue pends until the next notification.
                guard.clear_ready();
            }
        }
    }
    trace!("accept loop stopped");
    join_set
}

/// The netstack pump as a tokio task (was a dedicated OS thread). Drives
/// smoltcp on packet-fd readability plus the 10ms retransmit/ACK tick,
/// exactly like the thread did; the wait happens strictly OUTSIDE the
/// netstack lock so guest socket operations are never blocked behind the
/// pump (the same discipline the thread version documented).
async fn netstack_pump(
    packet_fd: std::os::fd::OwnedFd,
    kernel: Arc<Kernel>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<tokio::sync::Notify>,
) {
    use std::os::fd::AsRawFd;
    let packet_raw = packet_fd.as_raw_fd();
    // SAFETY: fcntl on a live fd owned by this task; only status flags are
    // toggled (tokio's reactor contract wants O_NONBLOCK).
    let flags = unsafe { libc::fcntl(packet_raw, libc::F_GETFL) };
    if flags >= 0 {
        // SAFETY: as above.
        unsafe { libc::fcntl(packet_raw, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    }
    // SAFETY: the AsyncFd owns the packet-fd dup for its whole lifetime;
    // the NetStack's own descriptor is never touched through this task.
    let packet_fd = match unsafe { tokio::io::unix::AsyncFd::register(packet_fd) } {
        Ok(fd) => fd,
        Err(error) => {
            trace!("netstack pump: AsyncFd registration failed ({error})");
            return;
        }
    };
    let mut tick = tokio::time::interval(Duration::from_millis(10));
    let shutdown_signal = shutdown_notify.notified();
    tokio::pin!(shutdown_signal);
    shutdown_signal.as_mut().enable();
    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        match crate::reactor::select3(shutdown_signal.as_mut(), tick.tick(), packet_fd.readable())
            .await
        {
            crate::reactor::Either3::First(_) => break,
            crate::reactor::Either3::Second(_) => poll_netstack(&kernel),
            crate::reactor::Either3::Third(ready) => {
                match ready {
                    Ok(mut guard) => guard.clear_ready(),
                    Err(error) => {
                        trace!("netstack pump: readiness error ({error}); stopping");
                        break;
                    }
                }
                poll_netstack(&kernel);
            }
        }
    }
}

/// One pump iteration: ingest/transmit whatever the stack has ready. CPU
/// bound and fast, so it runs inline on the executor; the lock is never held
/// across a wait (see `netstack_pump`).
fn poll_netstack(kernel: &Kernel) {
    let mut guard = kernel.net.lock().unwrap();
    let progressed = guard
        .as_mut()
        .is_some_and(|ns| ns.poll_once_with_progress());
    drop(guard);
    if progressed {
        kernel.wake_reactor();
    }
}

/// The clunk drainer (Stage 21): receives fids queued by `OpenFile::drop`
/// and issues the real `Tclunk` against the Gofer. Drop may fire on any
/// thread — a dispatch task, the reactor task, the main reaper thread —
/// and cannot lock the async gofer mutex, so the queue decouples the two.
async fn clunk_drainer(
    mut clunk_rx: tokio::sync::mpsc::UnboundedReceiver<u32>,
    kernel: Arc<Kernel>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<tokio::sync::Notify>,
) {
    let shutdown_signal = shutdown_notify.notified();
    tokio::pin!(shutdown_signal);
    shutdown_signal.as_mut().enable();
    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        match crate::reactor::select2(shutdown_signal.as_mut(), clunk_rx.recv()).await {
            crate::reactor::Either2::First(_) => break,
            crate::reactor::Either2::Second(fid) => {
                let Some(fid) = fid else { break };
                let mut gofer = kernel.gofer.lock().await;
                // Mirror the pre-tokio Drop's liveness check: once the
                // connection is closed (shutdown), fids die with it.
                if gofer.is_open() {
                    let _ = gofer.clunk(fid).await;
                }
            }
        }
    }
}

/// Send a response, tolerating the child having died in the meantime (see
/// the stage-0 document for the ID_VALID/ENOENT race).
fn answer(notify_raw: RawFd, id: u64, response: Response) {
    if !seccomp::notification_id_valid(notify_raw, id) {
        return;
    }
    if let Err(e) = seccomp::respond(notify_raw, id, response)
        && e.raw_os_error() != Some(libc::ENOENT)
    {
        trace!("respond failed: {e}");
    }
}

/// Wait up to `timeout_ms` for `fd` to become readable.
fn poll_readable(fd: RawFd, timeout_ms: i32) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` is a valid one-element pollfd array for the call.
    let ret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ret > 0 && pfd.revents & libc::POLLIN != 0)
}

/// Pids for the fatal-signal handler (signal handlers can't capture
/// state, so they live in statics).
static DIE_CHILD: AtomicI32 = AtomicI32::new(0);
static DIE_GOFER: AtomicI32 = AtomicI32::new(0);

/// SIGTERM/SIGINT handler: take the whole sandbox down with us, then exit.
///
/// The sandboxed tree lives in its OWN process group — the sandbox init
/// calls `setpgid(0, 0)` at spawn — whose pgid is the init pid we recorded
/// in [`DIE_CHILD`]. Killing that group reaches fork grandchildren too;
/// a lone descendant would otherwise outlive the notification listener
/// and spin on instant `ENOSYS` syscall failures forever. The Gofer is
/// killed directly (deliberately NOT via our own process group: a
/// self-SIGKILL would race `_exit` and turn 128+sig into 137).
///
/// Async-signal-safe: only kill/_exit on fixed values from the statics.
extern "C" fn die_handler(sig: i32) {
    // The sandbox group: init pid == its pgid (setpgid(0, 0) at spawn).
    let child = DIE_CHILD.swap(0, Ordering::SeqCst);
    if child > 0 {
        // SAFETY: kill on our own descendant's group.
        unsafe { libc::kill(-child, libc::SIGKILL) };
        // SAFETY: kill on our own descendant.
        unsafe { libc::kill(child, libc::SIGKILL) };
    }
    let gofer = DIE_GOFER.swap(0, Ordering::SeqCst);
    if gofer > 0 {
        // SAFETY: kill on our own child.
        unsafe { libc::kill(gofer, libc::SIGKILL) };
    }
    // SAFETY: _exit has no memory effects.
    unsafe { libc::_exit(128 + sig) }
}

/// Install [`die_handler`] for SIGTERM and SIGINT (once per process).
fn install_die_handler() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // SAFETY: sigaction with a plain function pointer; the handler only
        // touches atomics and kill/_exit.
        // SAFETY: sigaction with a plain function pointer; the handler only
        // touches atomics and kill/_exit. Zeroed sigset_t is a valid empty
        // mask. Cast through the fn-item's pointer type to keep the
        // address-of-code explicit.
        let die = die_handler as extern "C" fn(i32) as usize;
        // SAFETY: as above.
        unsafe {
            libc::sigaction(
                libc::SIGTERM,
                &libc::sigaction {
                    sa_sigaction: die,
                    sa_mask: std::mem::zeroed(),
                    sa_flags: 0,
                    sa_restorer: None,
                },
                std::ptr::null_mut(),
            );
            libc::sigaction(
                libc::SIGINT,
                &libc::sigaction {
                    sa_sigaction: die,
                    sa_mask: std::mem::zeroed(),
                    sa_flags: 0,
                    sa_restorer: None,
                },
                std::ptr::null_mut(),
            );
        }
    });
}
