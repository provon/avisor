//! The syscall dispatch table and the core handlers, re-plumbed for
//! multi-process sandboxes in Stage 4.
//!
//! This is the seed of gVisor's
//! [`pkg/sentry/syscalls/linux`](https://github.com/google/gvisor/tree/master/pkg/sentry/syscalls/linux):
//! one explicit `match` from syscall number to handler. Per `AGENTS.md` the
//! table stays an exhaustive, macro-free `match` — every intercepted syscall
//! is one arm, and the default arm is `ENOSYS` plus a trace line, which is
//! also our discovery mechanism for what to implement next.
//!
//! ## The three response strategies
//!
//! 1. **Virtualize** — the Sentry performs the semantics itself: memory
//!    syscalls against the toy allocator, the file family against the
//!    virtual fd table + Gofer, and (Stage 4) processes/signals/pollables
//!    against the task model. The host kernel never sees the call.
//! 2. **CONTINUE** — thread-local effects (`arch_prctl`, `exit_group`),
//!    address-space effects the supervisor cannot perform remotely
//!    (Stage 4's real `clone`/`execve`-mappings), and pure-passthrough
//!    queries (`wait4`, ids) execute for real in the child.
//! 3. **Refuse** — everything else gets `ENOSYS`, loudly and traceably.
//!
//! ## Locking discipline
//!
//! The per-process mutexes are `mem` (toy allocator), `files` (fd table +
//! cwd), `signals` (sigtables); the kernel-wide ones are `gofer` (9P client)
//! and `net` (netstack). Handlers that need both `files` and `gofer` always
//! take them in that order (`files` → `gofer`), never the reverse, so the
//! pool cannot deadlock. With multi-process sandboxes several syscalls are
//! genuinely outstanding at once — the discipline is load-bearing now.
//!
//! Stage 21 (tokio runtime) adds two refinements:
//!
//! - `gofer` is a `tokio::sync::Mutex`: it is the one lock designed to be
//!   held across `.await`s (every 9P round trip awaits inside it), and it
//!   serializes positioned-I/O cursor updates. Every other mutex stays a
//!   `std::sync::Mutex` and its guard must be dropped before any `.await`
//!   (a std guard is not `Send`, and holding one across a yield point can
//!   deadlock the executor) — the compiler enforces this.
//! - `OpenFile::offset` is a **leaf** lock ordered *after* `gofer`: cursor
//!   read/advance sequences run inside the gofer critical section, so two
//!   tasks sharing one open description cannot interleave a positioned read
//!   with its offset update (the same atomicity the blocking pool got from
//!   holding the offset guard across the 9P call).

use std::io;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use avisor_abi::errno;
use avisor_abi::poll::O_CLOEXEC;
use avisor_abi::syscall::*;
use avisor_netstack::NetStack;

use crate::child_mem;
use crate::exec;
use crate::fs::FdEntry;
use crate::fsops;
use crate::ioctl;
use crate::misc;
use crate::p9client::P9Client;
use crate::pollables;
use crate::process;
use crate::procfs;
use crate::reactor::DispatchResult;
use crate::seccomp::{Notification, Response};
use crate::signal;
use crate::task::{Task, TaskTable};
use crate::time;
use crate::trace;

/// `close_range(2)` flag that marks descriptors close-on-exec.
const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;
/// `close_range(2)` flag requesting a private descriptor table.
const CLOSE_RANGE_UNSHARE: u32 = 1 << 1;

/// Decoded x86_64 `mmap(2)` arguments.
///
/// Keeping the six-argument syscall ABI together makes the distinction
/// between anonymous and file-backed mapping paths explicit.
#[derive(Clone, Copy)]
struct MmapRequest {
    address: u64,
    length: u64,
    protection: u32,
    flags: u32,
    fd: i32,
    offset: u64,
}

/// The Stage 4 kernel: everything needed to answer one notification for any
/// task of the sandbox.
///
/// Per-task/per-process state lives in [`TaskTable`] (see `crate::task`);
/// this struct holds only what is shared across the whole sandbox: the
/// Gofer connection (all host file I/O), the netstack, and the task registry.
pub struct Kernel {
    /// All live tasks (keyed by real tid) plus fork snapshots.
    pub(crate) tasks: Mutex<TaskTable>,
    /// The Gofer connection (all host file I/O goes through it). A
    /// `tokio::sync::Mutex` since Stage 21: it is held across 9P `.await`s
    /// by design, and its serialization is what makes cursor read/advance
    /// sequences on shared open descriptions atomic (see the module docs).
    pub(crate) gofer: std::sync::Arc<tokio::sync::Mutex<P9Client>>,
    /// Fid-clunk queue (Stage 21): `OpenFile::drop` cannot lock the async
    /// gofer mutex, so it sends the fid here; the supervisor's drainer task
    /// receives and issues the `Tclunk`. Unbounded: sends must never block
    /// (they can fire from Drop on any thread).
    pub(crate) clunk_tx: tokio::sync::mpsc::UnboundedSender<u32>,
    /// The receiving half, taken once by `Sandbox::run_inner` to spawn the
    /// drainer task. A std Mutex because it is only ever touched from
    /// synchronous setup code.
    pub(crate) clunk_rx: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<u32>>>,
    /// The network stack, if the sandbox was started with `--net`.
    pub(crate) net: Mutex<Option<NetStack>>,
    /// The sandbox's virtual clocks, anchored at spawn (Stage 5).
    pub(crate) clocks: crate::time::Clocks,
    /// The sandbox's PRNG, seeded once from the host at spawn (Stage 5).
    pub(crate) rng: Mutex<crate::time::Rng>,
    /// The mount table and path resolver (Stage 8). RwLock: path resolution
    /// reads; mount/umount write.
    pub(crate) vfs: std::sync::RwLock<crate::vfs::Vfs>,
    /// The dentry cache (Stage 9): resolver symlink checks, TTL + write
    /// invalidation.
    pub(crate) dentry: crate::dentry::DentryCache,
    /// The shared arena allocator and page cache (Stage 11).
    pub(crate) shared: Mutex<crate::shared::SharedState>,
    /// Pathname and abstract Unix-domain socket bindings (Stage 15).
    pub(crate) unix_sockets: Mutex<crate::sock::UnixSocketNamespace>,
    /// The container's UTS identity (Stage 16): the one source of truth
    /// behind `uname`, `sethostname`/`setdomainname`, and the
    /// /proc/sys/kernel and /sys/kernel hostname files.
    pub(crate) identity: std::sync::RwLock<crate::container::Identity>,
    /// Tids with an in-flight trapped syscall — being dispatched by a
    /// worker or parked in the reactor (Stage 17). Their next ANSWER path
    /// delivers pending signals already, so the signal layer must not send
    /// the real-SIGWINCH kick: a real signal landing during a seccomp wait
    /// makes the guest syscall fail with a spurious EINTR and corrupts
    /// staged deliveries (the sig_hand and sigsuspend tests caught both).
    pub(crate) awaiting_answer: Mutex<std::collections::BTreeSet<i32>>,
    /// Stage 25 readiness generation shared by syscall dispatch, signals,
    /// timers, the netstack pump, and the pending-syscall reactor.
    pub(crate) reactor_wake: crate::reactor::ReactorWake,
    /// Default-deny guest egress (Stage 26): `Open` unless the container
    /// runs with an egress gateway, in which case only the gateway's
    /// address is reachable. Checked on `connect(2)` and datagram sends.
    pub(crate) egress: crate::egress::EgressPolicy,
}

impl Kernel {
    /// Build the kernel state around the init task, a connected Gofer
    /// client, an optional netstack, and the prepared container environment
    /// (Stage 16: identity + mount plan + read-only policy).
    pub fn new(
        init: std::sync::Arc<Task>,
        gofer: P9Client,
        net: Option<NetStack>,
        prepared: &crate::container::Prepared,
    ) -> Self {
        let mut tasks = TaskTable::default();
        tasks.register_init(init);
        let (clunk_tx, clunk_rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            tasks: Mutex::new(tasks),
            gofer: std::sync::Arc::new(tokio::sync::Mutex::new(gofer)),
            clunk_tx,
            clunk_rx: Mutex::new(Some(clunk_rx)),
            net: Mutex::new(net),
            clocks: crate::time::Clocks::snapshot(),
            rng: Mutex::new(crate::time::Rng::seeded_from_host()),
            vfs: std::sync::RwLock::new(crate::vfs::Vfs::from_plan(
                &prepared.mounts,
                prepared.read_only,
            )),
            dentry: crate::dentry::DentryCache::default(),
            shared: Mutex::new(crate::shared::SharedState::new()),
            unix_sockets: Mutex::new(crate::sock::UnixSocketNamespace::default()),
            identity: std::sync::RwLock::new(prepared.identity.clone()),
            awaiting_answer: Mutex::new(std::collections::BTreeSet::new()),
            reactor_wake: crate::reactor::ReactorWake::new(),
            egress: prepared.egress.clone(),
        }
    }

    /// Publish that a syscall or host event may have changed readiness.
    ///
    /// Dispatch calls this after every handler returns. This is deliberately
    /// broader than one waiter list: Stage 25 removes periodic scans first,
    /// while retaining a simple, auditable single-reactor ownership model.
    pub(crate) fn wake_reactor(&self) {
        self.reactor_wake.publish();
    }

    /// Return the nearest timerfd, interval-timer, or POSIX-timer expiry.
    ///
    /// Poll-family continuations can watch timerfds indirectly, so the
    /// reactor computes this sandbox-wide rather than trying to decode each
    /// continuation's fd set.
    pub(crate) fn next_timer_delay(&self) -> Option<std::time::Duration> {
        let tasks = self.tasks.lock().unwrap().all_tasks();
        let mut seen = std::collections::BTreeSet::new();
        let mut nearest = None;
        for task in tasks {
            let process_key = std::sync::Arc::as_ptr(&task.proc_) as usize;
            if !seen.insert(process_key) {
                continue;
            }
            {
                let signals = task.proc_.signals.lock().unwrap();
                if let Some(deadline) = signals.real_timer_deadline_ns {
                    let remaining = (deadline - self.clocks.uptime_ns()).max(0);
                    let nanos = remaining.min(u64::MAX as i128) as u64;
                    nearest = Some(nearest.map_or(
                        std::time::Duration::from_nanos(nanos),
                        |current: std::time::Duration| {
                            current.min(std::time::Duration::from_nanos(nanos))
                        },
                    ));
                }
                for timer in signals.posix_timers.values() {
                    let Some(deadline) = timer.deadline_ns else {
                        continue;
                    };
                    let now = match self.clocks.read(
                        timer.clock_id,
                        task.real_tgid,
                        task.real_tid,
                    ) {
                        Ok(value) => value.sec as i128 * 1_000_000_000 + value.nsec as i128,
                        Err(_) => continue,
                    };
                    let remaining = (deadline - now).max(0);
                    let nanos = remaining.min(u64::MAX as i128) as u64;
                    nearest = Some(nearest.map_or(
                        std::time::Duration::from_nanos(nanos),
                        |current| current.min(std::time::Duration::from_nanos(nanos)),
                    ));
                }
            }
            let files = task.proc_.files.lock().unwrap();
            for entry in files.table_values() {
                if let crate::fs::FdEntry::TimerFd(timer) = entry {
                    let mut timer = timer.lock().unwrap();
                    // A due timer must be advanced before choosing the next
                    // one-shot sleep. Otherwise an expired timerfd unrelated
                    // to the current continuation would contribute a zero
                    // delay forever and recreate a busy polling loop.
                    timer.fire_due();
                    if let Some(delay) = timer.next_delay() {
                        nearest = Some(nearest.map_or(delay, |current| current.min(delay)));
                    }
                }
            }
        }
        nearest
    }

    /// Close the Gofer connection (sandbox shutdown: the Gofer sees EOF and
    /// exits, and the supervisor reaps it). Async since Stage 21 — called
    /// from the shutdown `block_on` after every dispatch task has drained,
    /// so no task can be mid-transaction on the mutex.
    pub async fn close_gofer(&self) {
        self.gofer.lock().await.close().await;
    }

    /// Route one trapped syscall to its handler.
    ///
    /// Returns an immediate response for ordinary handlers, or transfers a
    /// typed wait state to the pending-syscall reactor. The caller must send
    /// immediate responses itself and must transfer pending responses without
    /// also answering their notification IDs. This `match` is the syscall
    /// table; keep it explicit and exhaustive per `AGENTS.md`.
    ///
    /// Async since Stage 21: handlers that do 9P I/O, stage exec/signal
    /// payloads, or wait on pollable fds `.await` inside; the dispatch future
    /// runs as one tokio task per notification.
    pub async fn dispatch(&self, notif: &Notification) -> DispatchResult {
        let a = &notif.data.args;
        let nr = notif.data.nr;
        let tid = notif.pid as i32;
        let t = self.tasks.lock().unwrap().get_or_instantiate(tid);
        trace!(
            "syscall {} (nr={}) args=[{:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x}] from pid {}",
            syscall_name(nr),
            nr,
            a[0],
            a[1],
            a[2],
            a[3],
            a[4],
            a[5],
            tid
        );

        if nr == crate::managed::SYS_AVISOR_EXEC {
            return DispatchResult::Immediate(
                crate::managed::dispatch(self, &t, nr, a[0], a[1]).await,
            );
        }

        // A managed container's hidden launcher uses real host socket,
        // descriptor, fork, and wait operations. It is runtime machinery,
        // not a guest process; only its private calls above enter emulation.
        // Clone/wait still take the filter's ptrace route before this table.
        if t.internal.load(Ordering::Acquire) {
            return DispatchResult::Immediate(Response::Continue);
        }

        // Exec-in-flight: while the in-process trampoline maps the new image,
        // its mmap-family calls must REALLY execute (CONTINUE), not receive
        // arena addresses. The staged plan decrements the counter to zero
        // exactly when the trampoline is done (see crate::exec).
        if t.trampoline_steps
            .load(std::sync::atomic::Ordering::Relaxed)
            > 0
            && matches!(nr, SYS_MMAP | SYS_MPROTECT | SYS_MUNMAP | SYS_MREMAP)
        {
            let left = t
                .trampoline_steps
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed)
                - 1;
            trace!(
                "exec trampoline syscall {} -> CONTINUE ({left} left)",
                syscall_name(nr)
            );
            return DispatchResult::Immediate(Response::Continue);
        }

        // A pending signal must not replace the real frame restore or exit.
        if nr == SYS_RT_SIGRETURN {
            // The frame restore itself is always CONTINUEd, but a masked
            // wait's deferred mask restore lands exactly here (the kernel
            // applies uc_sigmask at sigreturn — Stage 24).
            signal::restore_mask_at_sigreturn(&t);
            return DispatchResult::Immediate(Response::Continue);
        }

        // Stage 12: a sleep retains the seccomp notification in the reactor
        // rather than retaining this worker's call stack. Validation errors
        // are still immediate and pass through the ordinary signal-delivery
        // wrapper. nanosleep(req, rem) is clock_nanosleep(CLOCK_REALTIME,
        // 0, req, rem) — the kernel implements it exactly that way.
        if nr == SYS_NANOSLEEP {
            return match time::sys_clock_nanosleep(
                self,
                std::sync::Arc::clone(&t),
                0, // CLOCK_REALTIME
                0, // no TIMER_ABSTIME
                a[0],
                a[1],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_CLOCK_NANOSLEEP {
            return match time::sys_clock_nanosleep(
                self,
                std::sync::Arc::clone(&t),
                a[0],
                a[1],
                a[2],
                a[3],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        // Stage 14: readiness waits take one immediate snapshot, then retain
        // only their continuation state in the reactor. The guest task stays
        // blocked on its seccomp notification while the syscall worker is
        // free to dispatch unrelated work.
        if matches!(nr, SYS_POLL | SYS_PPOLL) {
            let result = if nr == SYS_POLL {
                self.sys_poll(std::sync::Arc::clone(&t), a[0], a[1], a[2] as i32)
            } else {
                // ppoll: a[3] = sigmask, a[4] = sigsetsize (Stage 24).
                let sigmask = signal::SigmaskArg {
                    ptr: a[3],
                    size: a[4],
                };
                self.sys_ppoll(std::sync::Arc::clone(&t), a[0], a[1], a[2], sigmask)
            };
            return match result {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if matches!(nr, SYS_EPOLL_WAIT | SYS_EPOLL_PWAIT | SYS_EPOLL_PWAIT2) {
            let result = match nr {
                SYS_EPOLL_WAIT => pollables::sys_epoll_wait(
                    self,
                    std::sync::Arc::clone(&t),
                    a[0],
                    a[1],
                    a[2],
                    a[3] as i32,
                ),
                SYS_EPOLL_PWAIT => pollables::sys_epoll_pwait(
                    self,
                    std::sync::Arc::clone(&t),
                    a[0],
                    a[1],
                    a[2],
                    a[3] as i32,
                    signal::SigmaskArg {
                        ptr: a[4],
                        size: a[5],
                    },
                ),
                // epoll_pwait2: a[3] is a relative timespec pointer.
                _ => pollables::sys_epoll_pwait2(
                    self,
                    std::sync::Arc::clone(&t),
                    a[0],
                    a[1],
                    a[2],
                    a[3],
                    signal::SigmaskArg {
                        ptr: a[4],
                        size: a[5],
                    },
                ),
            };
            return match result {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if matches!(nr, SYS_SELECT | SYS_PSELECT6) {
            let sets = crate::sock::SelectSets {
                readfds: a[1],
                writefds: a[2],
                exceptfds: a[3],
            };
            return match self.sys_select(
                std::sync::Arc::clone(&t),
                a[0],
                sets,
                a[4],
                nr == SYS_PSELECT6,
                a[5],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if matches!(nr, SYS_ACCEPT | SYS_ACCEPT4) {
            let flags = if nr == SYS_ACCEPT4 { a[3] as i32 } else { 0 };
            return match self.sys_accept(std::sync::Arc::clone(&t), a[0], a[1], a[2], flags) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_CONNECT {
            return match self
                .sys_connect(std::sync::Arc::clone(&t), a[0], a[1], a[2])
                .await
            {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_RECVFROM {
            if matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::UnixDatagram(_))
            ) {
                if a[3] != 0 || (a[4] != 0 && a[5] == 0) {
                    return DispatchResult::Immediate(
                        signal::deliver_on_answer(&t, Response::ReturnErrno(errno::EOPNOTSUPP))
                            .await,
                    );
                }
                let source_output = (a[4] != 0).then_some((a[4], a[5]));
                return match pollables::unix_datagram_recvfrom(
                    std::sync::Arc::clone(&t),
                    a[0] as u32 as i32,
                    a[1],
                    a[2],
                    source_output,
                ) {
                    Ok(response) => {
                        DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                    }
                    Err(pending) => DispatchResult::Pending(pending),
                };
            }
            if matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::UnixStream(_))
            ) {
                if a[3] != 0 {
                    return DispatchResult::Immediate(
                        signal::deliver_on_answer(&t, Response::ReturnErrno(errno::EOPNOTSUPP))
                            .await,
                    );
                }
                return match pollables::unix_stream_read(
                    std::sync::Arc::clone(&t),
                    a[0] as u32 as i32,
                    a[1],
                    a[2],
                ) {
                    Ok(response) => {
                        DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                    }
                    Err(pending) => DispatchResult::Pending(pending),
                };
            }
            return match self.sys_recvfrom(
                std::sync::Arc::clone(&t),
                a[0],
                a[1],
                a[2],
                a[3],
                a[4],
                a[5],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_RECVMSG {
            return match self.sys_recvmsg(std::sync::Arc::clone(&t), a[0], a[1], a[2]) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_READ
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::Socket(_))
            )
        {
            return match self.sys_recvfrom(std::sync::Arc::clone(&t), a[0], a[1], a[2], 0, 0, 0) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_READ
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::UnixDatagram(_))
            )
        {
            return match pollables::unix_datagram_read(
                std::sync::Arc::clone(&t),
                a[0] as u32 as i32,
                a[1],
                a[2],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_READ
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::PipeRead { .. })
            )
        {
            return match pollables::pipe_read(
                std::sync::Arc::clone(&t),
                a[0] as u32 as i32,
                a[1],
                a[2],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_READ
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::UnixStream(_))
            )
        {
            return match pollables::unix_stream_read(
                std::sync::Arc::clone(&t),
                a[0] as u32 as i32,
                a[1],
                a[2],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_READ
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::EventFd(_)) | Some(FdEntry::TimerFd(_)) | Some(FdEntry::SignalFd(_))
            )
        {
            return match pollables::pollable_read(
                std::sync::Arc::clone(&t),
                a[0] as u32 as i32,
                a[1],
                a[2],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_SENDTO {
            if matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::UnixDatagram(_))
            ) {
                let data = match child_mem::read(t.mem_pid(), a[1], a[2]) {
                    Ok(data) => data,
                    Err(error) => {
                        return DispatchResult::Immediate(
                            signal::deliver_on_answer(&t, Response::ReturnErrno(errno_of(&error)))
                                .await,
                        );
                    }
                };
                return match self
                    .unix_datagram_sendto(
                        std::sync::Arc::clone(&t),
                        a[0] as u32 as i32,
                        data,
                        a[3],
                        a[4],
                        a[5],
                    )
                    .await
                {
                    Ok(response) => {
                        DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                    }
                    Err(pending) => DispatchResult::Pending(pending),
                };
            }
            if matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::UnixStream(_))
            ) {
                if a[3] & !(libc::MSG_NOSIGNAL as u64) != 0 || a[4] != 0 || a[5] != 0 {
                    return DispatchResult::Immediate(
                        signal::deliver_on_answer(&t, Response::ReturnErrno(errno::EOPNOTSUPP))
                            .await,
                    );
                }
                let data = match child_mem::read(t.mem_pid(), a[1], a[2]) {
                    Ok(data) => data,
                    Err(error) => {
                        return DispatchResult::Immediate(
                            signal::deliver_on_answer(&t, Response::ReturnErrno(errno_of(&error)))
                                .await,
                        );
                    }
                };
                return match pollables::unix_stream_send(
                    std::sync::Arc::clone(&t),
                    a[0] as u32 as i32,
                    data,
                    a[3] & libc::MSG_NOSIGNAL as u64 != 0,
                ) {
                    Ok(response) => {
                        DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                    }
                    Err(pending) => DispatchResult::Pending(pending),
                };
            }
            return match self.sys_sendto(
                std::sync::Arc::clone(&t),
                a[0],
                a[1],
                a[2],
                a[3],
                a[4],
                a[5],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_SENDMSG {
            return match self
                .sys_sendmsg(std::sync::Arc::clone(&t), a[0], a[1], a[2])
                .await
            {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_SENDMMSG {
            let response = self
                .sys_sendmmsg(std::sync::Arc::clone(&t), a[0], a[1], a[2], a[3])
                .await;
            return DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await);
        }
        if nr == SYS_WRITE
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::Socket(_))
            )
        {
            return match self.sys_sendto(std::sync::Arc::clone(&t), a[0], a[1], a[2], 0, 0, 0) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_WRITE
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::UnixDatagram(_))
            )
        {
            let data = match child_mem::read(t.mem_pid(), a[1], a[2]) {
                Ok(data) => data,
                Err(error) => {
                    return DispatchResult::Immediate(
                        signal::deliver_on_answer(&t, Response::ReturnErrno(errno_of(&error)))
                            .await,
                    );
                }
            };
            return match pollables::unix_datagram_write(
                std::sync::Arc::clone(&t),
                a[0] as u32 as i32,
                data,
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_WRITE
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::PipeWrite { .. })
            )
        {
            let data = match child_mem::read(t.mem_pid(), a[1], a[2]) {
                Ok(data) => data,
                Err(error) => {
                    return DispatchResult::Immediate(
                        signal::deliver_on_answer(&t, Response::ReturnErrno(errno_of(&error)))
                            .await,
                    );
                }
            };
            return match pollables::pipe_write(std::sync::Arc::clone(&t), a[0] as u32 as i32, data)
            {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_WRITE
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::UnixStream(_))
            )
        {
            let data = match child_mem::read(t.mem_pid(), a[1], a[2]) {
                Ok(data) => data,
                Err(error) => {
                    return DispatchResult::Immediate(
                        signal::deliver_on_answer(&t, Response::ReturnErrno(errno_of(&error)))
                            .await,
                    );
                }
            };
            return match pollables::unix_stream_write(
                std::sync::Arc::clone(&t),
                a[0] as u32 as i32,
                data,
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_WRITE
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::EventFd(_))
            )
        {
            let data = match child_mem::read(t.mem_pid(), a[1], a[2]) {
                Ok(data) => data,
                Err(error) => {
                    return DispatchResult::Immediate(
                        signal::deliver_on_answer(&t, Response::ReturnErrno(errno_of(&error)))
                            .await,
                    );
                }
            };
            return match pollables::eventfd_write(
                std::sync::Arc::clone(&t),
                a[0] as u32 as i32,
                &data,
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_READV
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::PipeRead { .. })
            )
        {
            return match pollables::pipe_readv(
                std::sync::Arc::clone(&t),
                a[0] as u32 as i32,
                a[1],
                a[2],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_READV
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::UnixDatagram(_))
            )
        {
            return match pollables::unix_datagram_readv(
                std::sync::Arc::clone(&t),
                a[0] as u32 as i32,
                a[1],
                a[2],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_READV
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::UnixStream(_))
            )
        {
            return match pollables::unix_stream_readv(
                std::sync::Arc::clone(&t),
                a[0] as u32 as i32,
                a[1],
                a[2],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_READV
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::EventFd(_)) | Some(FdEntry::TimerFd(_)) | Some(FdEntry::SignalFd(_))
            )
        {
            return match pollables::pollable_readv(
                std::sync::Arc::clone(&t),
                a[0] as u32 as i32,
                a[1],
                a[2],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_WRITEV
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::PipeWrite { .. })
            )
        {
            return match pollables::pipe_writev(
                std::sync::Arc::clone(&t),
                a[0] as u32 as i32,
                a[1],
                a[2],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_WRITEV
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::UnixDatagram(_))
            )
        {
            return match pollables::unix_datagram_writev(
                std::sync::Arc::clone(&t),
                a[0] as u32 as i32,
                a[1],
                a[2],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_WRITEV
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::UnixStream(_))
            )
        {
            return match pollables::unix_stream_writev(
                std::sync::Arc::clone(&t),
                a[0] as u32 as i32,
                a[1],
                a[2],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_WRITEV
            && matches!(
                t.proc_.files.lock().unwrap().get(a[0] as u32 as i32),
                Some(FdEntry::EventFd(_))
            )
        {
            return match pollables::eventfd_writev(
                std::sync::Arc::clone(&t),
                a[0] as u32 as i32,
                a[1],
                a[2],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_RT_SIGSUSPEND {
            return match signal::sys_rt_sigsuspend(self, std::sync::Arc::clone(&t), a[0], a[1])
                .await
            {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        if nr == SYS_RT_SIGTIMEDWAIT {
            return match signal::sys_rt_sigtimedwait(
                std::sync::Arc::clone(&t),
                a[0],
                a[1],
                a[2],
                a[3],
            ) {
                Ok(response) => {
                    DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
                }
                Err(pending) => DispatchResult::Pending(pending),
            };
        }
        let response = match nr {
            // -- Virtualized: I/O -------------------------------------------
            SYS_READ => self.sys_read(&t, a[0], a[1], a[2]).await,
            SYS_WRITE => self.sys_write(&t, a[0], a[1], a[2]).await,
            SYS_WRITEV => self.sys_writev(&t, a[0], a[1], a[2]).await,
            SYS_CLOSE => self.sys_close(&t, a[0]),
            SYS_CLOSE_RANGE => self.sys_close_range(&t, a[0], a[1], a[2]),
            SYS_LSEEK => self.sys_lseek(&t, a[0], a[1], a[2]).await,
            SYS_FSTAT => self.sys_fstat(&t, a[0], a[1]).await,
            SYS_STAT => {
                self.sys_newfstatat(&t, avisor_abi::AT_FDCWD as u64, a[0], a[1], 0)
                    .await
            }
            SYS_LSTAT => {
                self.sys_newfstatat(&t, avisor_abi::AT_FDCWD as u64, a[0], a[1], 0x100)
                    .await
            }
            SYS_NEWFSTATAT => self.sys_newfstatat(&t, a[0], a[1], a[2], a[3]).await,
            SYS_STATFS => self.sys_statfs(&t, a[0], a[1]).await,
            SYS_FSTATFS => self.sys_fstatfs(&t, a[0], a[1]).await,

            // -- Virtualized: the file system (Stage 2) ----------------------
            SYS_OPEN => {
                self.sys_openat(&t, avisor_abi::AT_FDCWD as u64, a[0], a[1], a[2])
                    .await
            }
            SYS_CREAT => {
                self.sys_openat(
                    &t,
                    avisor_abi::AT_FDCWD as u64,
                    a[0],
                    (libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC) as u64,
                    a[1],
                )
                .await
            }
            SYS_OPENAT => self.sys_openat(&t, a[0], a[1], a[2], a[3]).await,
            SYS_GETDENTS64 => self.sys_getdents64(&t, a[0], a[1], a[2]).await,
            SYS_READLINK => {
                self.sys_readlinkat(&t, avisor_abi::AT_FDCWD as u64, a[0], a[1], a[2])
                    .await
            }
            SYS_READLINKAT => self.sys_readlinkat(&t, a[0], a[1], a[2], a[3]).await,
            SYS_ACCESS => {
                self.sys_faccessat(&t, avisor_abi::AT_FDCWD as u64, a[0], a[1])
                    .await
            }
            SYS_FACCESSAT => self.sys_faccessat(&t, a[0], a[1], a[2]).await,
            SYS_FACCESSAT2 => self.sys_faccessat(&t, a[0], a[1], a[2]).await, // flags ignored (documented)
            SYS_MKDIRAT => self.sys_mkdirat(&t, a[0], a[1], a[2]).await,
            SYS_UNLINKAT => self.sys_unlinkat(&t, a[0], a[1], a[2]).await,

            // -- Virtualized: mutating file ops (Stage 5, crate::fsops) ------
            SYS_CHMOD => {
                fsops::sys_fchmodat(self, &t, avisor_abi::AT_FDCWD as u64, a[0], a[1], 0).await
            }
            SYS_FCHMODAT => fsops::sys_fchmodat(self, &t, a[0], a[1], a[2], a[3] as u32).await,
            SYS_FCHMODAT2 => fsops::sys_fchmodat(self, &t, a[0], a[1], a[2], a[3] as u32).await,
            SYS_FCHMOD => fsops::sys_fchmod(self, &t, a[0], a[1]).await,
            SYS_CHOWN => {
                fsops::sys_fchownat(self, &t, avisor_abi::AT_FDCWD as u64, a[0], a[1], a[2], 0)
                    .await
            }
            SYS_LCHOWN => {
                fsops::sys_fchownat(
                    self,
                    &t,
                    avisor_abi::AT_FDCWD as u64,
                    a[0],
                    a[1],
                    a[2],
                    0x100, // AT_SYMLINK_NOFOLLOW
                )
                .await
            }
            SYS_FCHOWN => fsops::sys_fchown(self, &t, a[0], a[1], a[2]).await,
            SYS_FCHOWNAT => {
                fsops::sys_fchownat(self, &t, a[0], a[1], a[2], a[3], a[4] as u32).await
            }
            SYS_TRUNCATE => fsops::sys_truncate(self, &t, a[0], a[1]).await,
            SYS_FTRUNCATE => fsops::sys_ftruncate(self, &t, a[0], a[1]).await,
            SYS_UTIMES => fsops::sys_utimes(self, &t, a[0], a[1]).await,
            SYS_UTIMENSAT => fsops::sys_utimensat(self, &t, a[0], a[1], a[2], a[3]).await,
            SYS_RENAME => {
                fsops::sys_renameat2(
                    self,
                    &t,
                    avisor_abi::AT_FDCWD as u64,
                    a[0],
                    avisor_abi::AT_FDCWD as u64,
                    a[1],
                    0,
                )
                .await
            }
            SYS_RENAMEAT => fsops::sys_renameat2(self, &t, a[0], a[1], a[2], a[3], 0).await,
            SYS_RENAMEAT2 => fsops::sys_renameat2(self, &t, a[0], a[1], a[2], a[3], a[4]).await,
            SYS_SYMLINK => {
                fsops::sys_symlinkat(self, &t, a[0], avisor_abi::AT_FDCWD as u64, a[1]).await
            }
            SYS_SYMLINKAT => fsops::sys_symlinkat(self, &t, a[0], a[1], a[2]).await,
            SYS_LINK => {
                fsops::sys_linkat(
                    self,
                    &t,
                    avisor_abi::AT_FDCWD as u64,
                    a[0],
                    avisor_abi::AT_FDCWD as u64,
                    a[1],
                    0,
                )
                .await
            }
            SYS_LINKAT => fsops::sys_linkat(self, &t, a[0], a[1], a[2], a[3], a[4]).await,
            SYS_FSYNC => fsops::sys_fsync(self, &t, a[0], false).await,
            SYS_FDATASYNC => fsops::sys_fsync(self, &t, a[0], true).await,
            SYS_SYNCFS => fsops::sys_syncfs(self).await,
            SYS_STATX => fsops::sys_statx(self, &t, a[0], a[1], a[2], a[3], a[4]).await,
            SYS_GETXATTR | SYS_LGETXATTR | SYS_FGETXATTR | SYS_LISTXATTR | SYS_LLISTXATTR
            | SYS_FLISTXATTR => fsops::sys_xattr_unsupported(),

            // -- Stage 5: vectored/positioned I/O, select, memfd, mremap ----
            SYS_READV => self.sys_readv(&t, a[0], a[1], a[2]).await,
            SYS_PREAD64 => self.sys_pread64(&t, a[0], a[1], a[2], a[3]).await,
            SYS_PWRITE64 => self.sys_pwrite64(&t, a[0], a[1], a[2], a[3]).await,
            SYS_MEMFD_CREATE => pollables::sys_memfd_create(self, &t, a[0], a[1] as i32),
            SYS_MREMAP => self.sys_mremap(&t, a[0], a[1], a[2], a[3], a[4]).await,

            // -- Stage 5: process introspection & policy (crate::misc) ------
            SYS_UNAME => misc::sys_uname(self, &t, a[0]),
            SYS_SETHOSTNAME => misc::sys_sethostname(self, &t, a[0], a[1], false),
            SYS_SETDOMAINNAME => misc::sys_sethostname(self, &t, a[0], a[1], true),
            SYS_SYSINFO => misc::sys_sysinfo(self, &t, a[0]),
            SYS_PRLIMIT64 => misc::sys_prlimit64(self, &t, a[0], a[1], a[2], a[3]),
            SYS_GETRLIMIT => misc::sys_getrlimit(&t, a[0], a[1]),
            SYS_SETRLIMIT => misc::sys_setrlimit(&t, a[0], a[1]),
            SYS_PRCTL => misc::sys_prctl(&t, a[0], a[1]),
            SYS_SCHED_GETAFFINITY => misc::sys_sched_getaffinity(&t, a[0], a[1], a[2]),
            SYS_SCHED_SETAFFINITY => misc::sys_sched_setaffinity(&t, a[0], a[1], a[2]),
            SYS_SCHED_GETPARAM => misc::sys_sched_getparam(&t, a[0], a[1]),
            SYS_SCHED_SETPARAM => misc::sys_sched_setparam(&t, a[0], a[1]),
            SYS_SCHED_GETSCHEDULER => misc::sys_sched_getscheduler(),
            SYS_SCHED_SETSCHEDULER => misc::sys_sched_setscheduler(),
            SYS_CAPGET => misc::sys_capget(&t, a[0], a[1]),
            SYS_CAPSET => misc::sys_capset(&t, a[0], a[1]),
            SYS_GETCPU => misc::sys_getcpu(&t, a[0], a[1]),
            SYS_GETPRIORITY => misc::sys_getpriority(),
            SYS_SETPRIORITY => misc::sys_setpriority(a[2]),
            SYS_SETUID => misc::sys_setuid(&t, a[0]),
            SYS_SETGID => misc::sys_setgid(&t, a[0]),
            SYS_SETREUID => misc::sys_setreuid(&t, a[0], a[1]),
            SYS_SETREGID => misc::sys_setregid(&t, a[0], a[1]),
            SYS_SETRESUID => misc::sys_setresuid(&t, a[0], a[1], a[2]),
            SYS_SETRESGID => misc::sys_setresgid(&t, a[0], a[1], a[2]),
            SYS_GETRESUID => misc::sys_getresid(&t, a[0], a[1], a[2], false),
            SYS_GETRESGID => misc::sys_getresid(&t, a[0], a[1], a[2], true),
            SYS_SETFSUID => misc::sys_setfsuid(&t, a[0]),
            SYS_SETFSGID => misc::sys_setfsgid(&t, a[0]),
            SYS_GETUID => misc::sys_getid(&t, misc::IdWhich::Ruid),
            SYS_GETEUID => misc::sys_getid(&t, misc::IdWhich::Euid),
            SYS_GETGID => misc::sys_getid(&t, misc::IdWhich::Rgid),
            SYS_GETEGID => misc::sys_getid(&t, misc::IdWhich::Egid),
            SYS_GETGROUPS => misc::sys_getgroups(&t, a[0], a[1]),
            SYS_SETGROUPS => misc::sys_setgroups(&t, a[0], a[1]),
            // Legacy path forms busybox's static applets still use.
            SYS_MKDIR => {
                self.sys_mkdirat(&t, avisor_abi::AT_FDCWD as u64, a[0], a[1])
                    .await
            }
            SYS_RMDIR => {
                self.sys_unlinkat(&t, avisor_abi::AT_FDCWD as u64, a[0], 0x200)
                    .await
            }
            SYS_UNLINK => {
                self.sys_unlinkat(&t, avisor_abi::AT_FDCWD as u64, a[0], 0)
                    .await
            }

            // -- Virtualized: sockets (Stage 3, implemented in crate::sock) --
            SYS_SOCKET => self.sys_socket(&t, a[0], a[1], a[2]),
            SYS_SOCKETPAIR => self.sys_socketpair(&t, a[0], a[1], a[2], a[3]),
            SYS_BIND => self.sys_bind(&t, a[0], a[1], a[2]).await,
            SYS_LISTEN => self.sys_listen(&t, a[0], a[1]),
            SYS_SHUTDOWN => self.sys_shutdown(&t, a[0], a[1]),
            SYS_GETSOCKNAME => self.sys_getsockname(&t, a[0], a[1], a[2], false),
            SYS_GETPEERNAME => self.sys_getsockname(&t, a[0], a[1], a[2], true),
            SYS_SETSOCKOPT => self.sys_setsockopt(&t, a[0], a[1], a[2], a[3], a[4]),
            SYS_GETSOCKOPT => self.sys_getsockopt(&t, a[0], a[1], a[2], a[3], a[4]),

            // -- Virtualized: memory (Stage 1) -------------------------------
            SYS_BRK => self.sys_brk(&t, a[0]),
            SYS_MMAP => {
                self.sys_mmap(
                    &t,
                    MmapRequest {
                        address: a[0],
                        length: a[1],
                        protection: a[2] as u32,
                        flags: a[3] as u32,
                        fd: a[4] as u32 as i32,
                        offset: a[5],
                    },
                )
                .await
            }
            SYS_MUNMAP => self.sys_munmap(&t, a[0], a[1]).await,
            SYS_MPROTECT => self.sys_mprotect(&t, a[0], a[1], a[2]),
            // Sandbox tasks are real host tasks, and their futex words live
            // in their real shared address space. Continuing preserves the
            // kernel's atomic wait/wake, timeout, PI, and robust-list
            // semantics without exposing any host file or capability.
            SYS_FUTEX => Response::Continue,

            // -- Virtualized: processes (Stage 4, crate::process) ------------
            SYS_CLONE => process::sys_clone(self, &t, a[0] as i32),
            // raw fork()/vfork() take no arguments: the kernel applies its
            // own semantics (SIGCHLD fork; VFORK|VM vfork) on CONTINUE.
            SYS_FORK => process::sys_clone(self, &t, 0),
            SYS_VFORK => {
                process::sys_clone(self, &t, crate::task::CLONE_VFORK | crate::task::CLONE_VM)
            }
            SYS_EXECVE => exec::sys_execve(self, &t, a[0], a[1], a[2]).await,
            SYS_KILL => signal::sys_kill(self, &t, a[0] as i32, a[1] as i32),
            SYS_TKILL => signal::sys_tkill(self, &t, a[0] as i32, a[1] as i32),
            SYS_TGKILL => signal::sys_tgkill(self, &t, a[0] as i32, a[1] as i32, a[2] as i32),

            // -- Virtualized: signals (Stage 4, crate::signal) ---------------
            SYS_RT_SIGACTION => signal::sys_rt_sigaction(self, &t, a[0], a[1], a[2], a[3]),
            SYS_RT_SIGPROCMASK => signal::sys_rt_sigprocmask(self, &t, a[0], a[1], a[2], a[3]),
            SYS_RT_SIGPENDING => signal::sys_rt_sigpending(self, &t, a[0], a[1]),
            SYS_RT_SIGTIMEDWAIT => {
                unreachable!("rt_sigtimedwait dispatched before synchronous match")
            }
            SYS_SIGALTSTACK => signal::sys_sigaltstack(self, &t, a[0], a[1]),
            SYS_RT_SIGSUSPEND => {
                unreachable!("rt_sigsuspend dispatched before synchronous match")
            }

            // -- Virtualized: the pollable fd family (Stage 4, pollables) ----
            SYS_PIPE => pollables::sys_pipe(self, &t, a[0], 0),
            SYS_PIPE2 => pollables::sys_pipe(self, &t, a[0], a[1] as i32),
            SYS_DUP => pollables::sys_dup(self, &t, a[0], None, false),
            SYS_DUP2 => pollables::sys_dup(self, &t, a[0], Some(a[1]), false),
            SYS_DUP3 => {
                let flags = a[2] as u32;
                if flags & !O_CLOEXEC != 0 || a[0] as u32 == a[1] as u32 {
                    Response::ReturnErrno(errno::EINVAL)
                } else {
                    pollables::sys_dup(self, &t, a[0], Some(a[1]), flags & O_CLOEXEC != 0)
                }
            }
            SYS_FCNTL => pollables::sys_fcntl(self, &t, a[0], a[1] as i32, a[2]),
            SYS_EVENTFD2 => pollables::sys_eventfd2(self, &t, a[0], a[1] as i32),
            SYS_TIMERFD_CREATE => pollables::sys_timerfd_create(self, &t, a[0] as i32, a[1] as i32),
            SYS_TIMERFD_SETTIME => {
                pollables::sys_timerfd_settime(self, &t, a[0], a[1] as i32, a[2], a[3])
            }
            SYS_TIMERFD_GETTIME => pollables::sys_timerfd_gettime(self, &t, a[0], a[1]),
            SYS_SIGNALFD4 => pollables::sys_signalfd4(&t, a[0], a[1], a[2], a[3] as i32),
            SYS_EPOLL_CREATE1 => pollables::sys_epoll_create1(self, &t, a[0] as i32),
            SYS_EPOLL_CREATE => {
                // Legacy epoll_create(size): size must be positive (man 2),
                // then it is ignored — same instance as epoll_create1(0).
                if (a[0] as i32) <= 0 {
                    Response::ReturnErrno(errno::EINVAL)
                } else {
                    pollables::sys_epoll_create1(self, &t, 0)
                }
            }
            SYS_EPOLL_CTL => pollables::sys_epoll_ctl(self, &t, a[0], a[1] as i32, a[2], a[3]),
            // -- Virtualized: cwd and misc process state ---------------------
            SYS_CHDIR => pollables::sys_chdir(self, &t, a[0]).await,
            SYS_FCHDIR => pollables::sys_fchdir(self, &t, a[0]).await,
            SYS_GETCWD => pollables::sys_getcwd(self, &t, a[0], a[1]),
            SYS_UMASK => pollables::sys_umask(&t, a[0]),
            SYS_IOCTL => ioctl::sys_ioctl(self, &t, a[0], a[1], a[2]).await,

            // -- Virtualized: time and randomness (Stage 5, crate::time) -----
            SYS_CLOCK_GETTIME => time::sys_clock_gettime(self, &t, a[0], a[1]),
            SYS_CLOCK_GETRES => time::sys_clock_getres(&t, a[0], a[1]),
            SYS_GETITIMER => time::sys_getitimer(self, &t, a[0], a[1]),
            SYS_SETITIMER => time::sys_setitimer(self, &t, a[0], a[1], a[2]),
            SYS_TIMER_CREATE => time::sys_timer_create(self, &t, a[0], a[1], a[2]),
            SYS_TIMER_SETTIME => {
                time::sys_timer_settime(self, &t, a[0], a[1], a[2], a[3])
            }
            SYS_TIMER_GETTIME => time::sys_timer_gettime(self, &t, a[0], a[1]),
            SYS_TIMER_GETOVERRUN => time::sys_timer_getoverrun(&t, a[0]),
            SYS_TIMER_DELETE => time::sys_timer_delete(self, &t, a[0]),
            SYS_TIME => time::sys_time(self, &t, a[0]),
            SYS_GETTIMEOFDAY => time::sys_gettimeofday(self, &t, a[0], a[1]),
            SYS_GETRANDOM => time::sys_getrandom(self, &t, a[0], a[1], a[2]),
            SYS_GETPID => Response::ReturnValue(i64::from(t.virtual_tgid)),
            SYS_GETTID => Response::ReturnValue(i64::from(t.virtual_tid)),
            SYS_GETPPID => Response::ReturnValue(i64::from(t.virtual_parent_tgid)),

            // -- CONTINUE: must execute in the sandboxed thread --------------
            SYS_ARCH_PRCTL | SYS_SET_TID_ADDRESS | SYS_SET_ROBUST_LIST | SYS_RSEQ => {
                Response::Continue
            }

            // -- CONTINUE: process lifecycle the kernel must own -------------
            SYS_EXIT => {
                self.tasks.lock().unwrap().remove(tid);
                return DispatchResult::Immediate(Response::Continue);
            }
            SYS_EXIT_GROUP => {
                // Stage 11: write back and release the process's page-cache
                // extents before the tasks go away.
                crate::shared::release_all(self, &t).await;
                self.tasks.lock().unwrap().remove_tgid(t.real_tgid);
                return DispatchResult::Immediate(Response::Continue);
            }
            // wait4/waitid: the sandbox parent/child relations are REAL (fork
            // is a real kernel fork), so the kernel reaps correctly and the
            // exit status needs no translation. Pure CONTINUE.
            SYS_WAIT4 | SYS_WAITID => Response::Continue,
            // Process groups/sessions: real (CONTINUE). Namespaces pids are
            // not virtualized in this learning sandbox.
            SYS_GETPGID | SYS_SETPGID | SYS_GETPGRP | SYS_SETSID | SYS_GETSID => Response::Continue,

            // clone3 is routed through SECCOMP_RET_TRACE. Reaching the
            // notification dispatcher means the lifecycle filter was not
            // installed, so fail closed rather than creating an untracked
            // host child without a Sentry process snapshot.
            SYS_CLONE3 => {
                trace!("clone3 reached notification dispatcher unexpectedly -> ENOSYS");
                Response::ReturnErrno(errno::ENOSYS)
            }

            // -- CONTINUE: transparent pass-through for now ------------------
            SYS_SCHED_YIELD | SYS_TIMES | SYS_GETRUSAGE => Response::Continue,

            // -- Stage 5 stubs and by-design refusals -------------------------
            // Advisory locking is stubbed like the fcntl locks (documented):
            // the call succeeds and nothing is locked.
            SYS_FLOCK => {
                trace!("flock -> no-op success (documented stub)");
                Response::ReturnValue(0)
            }
            // Memory/file advice: no-ops. msync writes back shared-arena
            // extents (Stage 11); madvise/fadvise are hints we ignore.
            SYS_MSYNC => crate::shared::msync(self, &t, a[0], a[1]).await,
            SYS_MADVISE | SYS_FADVISE64 => Response::ReturnValue(0),
            // mount/umount2: Stage 8 virtualizes tmpfs (Sentry-side); other
            // filesystem types are ENODEV. Built-in mounts never unmount.
            SYS_MOUNT => fsops::sys_mount(self, &t, a[0], a[1], a[2], a[3], a[4]).await,
            SYS_UMOUNT2 => fsops::sys_umount2(self, &t, a[0], a[1]).await,
            // Namespaces are the one thing a user-space kernel cannot fake:
            // ENOSYS by design (clone3's namespace flags are refused the
            // same way).
            SYS_UNSHARE | SYS_SETNS => {
                trace!("namespace syscall nr={} -> ENOSYS by design", notif.data.nr);
                Response::ReturnErrno(errno::ENOSYS)
            }

            // -- Everything else: refuse loudly ------------------------------
            other => {
                trace!("UNHANDLED syscall nr={other} -> ENOSYS");
                Response::ReturnErrno(errno::ENOSYS)
            }
        };

        // Stage 4 signal delivery: if the task has a deliverable pending
        // signal, the answer is wrapped — the staged frame plus the reserved
        // SIGUSR2 run on the return-to-userspace path instead (see signal.rs).
        DispatchResult::Immediate(signal::deliver_on_answer(&t, response).await)
    }

    // -----------------------------------------------------------------------
    // fd helpers
    // -----------------------------------------------------------------------

    /// Read a path argument out of the child and resolve it against `dirfd`.
    /// Returns the root-relative path or an errno.
    async fn resolve_path(&self, t: &Task, dirfd: u64, path_ptr: u64) -> Result<String, i32> {
        self.resolve_path_ex(t, dirfd, path_ptr, true).await
    }

    /// [`Kernel::resolve_path`] with an explicit follow-final flag: `false`
    /// leaves a final symlink intact (`lstat`, `readlink`, `unlink`,
    /// `rename`, `symlink`, `link`, and the `AT_SYMLINK_NOFOLLOW` forms).
    ///
    /// Holds the VFS read lock across the resolver's Gofer awaits — safe
    /// because the Gofer never touches the VFS, and identical to the
    /// pre-tokio blocking behavior (a mount/umount writer simply waits out
    /// the in-flight resolution).
    pub(crate) async fn resolve_path_ex(
        &self,
        t: &Task,
        dirfd: u64,
        path_ptr: u64,
        follow_final: bool,
    ) -> Result<String, i32> {
        let path = child_mem::read_cstr(t.mem_pid(), path_ptr, 4096).map_err(|e| errno_of(&e))?;
        // The dirfd is a C int: decode at 32-bit width (see sys_mmap's note).
        let dirfd = dirfd as u32 as i32;
        let base = {
            let fs = t.proc_.files.lock().unwrap();
            if path.starts_with('/') {
                String::new()
            } else if dirfd == avisor_abi::AT_FDCWD {
                fs.cwd().to_string()
            } else {
                match fs.get(dirfd) {
                    Some(FdEntry::Dir { path, .. }) => path.clone(),
                    Some(_) => return Err(errno::ENOTDIR),
                    None => return Err(errno::EBADF),
                }
            }
        };
        // Stage 8: component-wise VFS resolution (symlinks expand in place,
        // `..` applies to the resolved directory, ELOOP after 40 hops).
        // The mount table is cloned out of the RwLock so the read guard —
        // std guards are not `Send` — is released before the resolver's
        // Gofer awaits. The table only changes on mount/umount, and a
        // change mid-walk is no more racy than the pre-tokio code, which
        // also resolved against one lock snapshot.
        let vfs = self.vfs.read().unwrap().clone();
        let resolved = vfs.resolve(self, t, &base, &path, follow_final).await?;
        Ok(vfs.full_path(&resolved))
    }

    /// [`Kernel::resolve_path`] with public visibility for the sibling
    /// handler modules (`crate::pollables`, `crate::process`, ...).
    pub(crate) async fn resolve_path_pub(
        &self,
        t: &Task,
        dirfd: u64,
        path_ptr: u64,
    ) -> Result<String, i32> {
        self.resolve_path(t, dirfd, path_ptr).await
    }

    /// The synthetic mount kind and mount-relative path of a resolved path,
    /// or None when it lives in the Gofer-backed host mount.
    pub(crate) fn synth_of(&self, resolved: &str) -> Option<(crate::fs::SynthKind, String)> {
        let vfs = self.vfs.read().unwrap();
        let (mi, rel) = vfs.locate(resolved);
        let kind = match vfs.kind(mi) {
            crate::vfs::MountKind::Proc => crate::fs::SynthKind::Proc,
            crate::vfs::MountKind::Sys => crate::fs::SynthKind::Sys,
            crate::vfs::MountKind::Dev => crate::fs::SynthKind::Dev,
            crate::vfs::MountKind::Host
            | crate::vfs::MountKind::Tmpfs(_)
            | crate::vfs::MountKind::BindFile(_)
            | crate::vfs::MountKind::NullMask => return None,
        };
        Some((kind, rel))
    }

    /// The tmpfs instance and mount-relative path of a resolved path, or
    /// None when it lives elsewhere.
    pub(crate) fn tmpfs_of(
        &self,
        resolved: &str,
    ) -> Option<(std::sync::Arc<crate::tmpfs::Tmpfs>, String)> {
        let vfs = self.vfs.read().unwrap();
        let (mi, rel) = vfs.locate(resolved);
        match vfs.kind(mi) {
            crate::vfs::MountKind::Tmpfs(fs) => Some((fs.clone(), rel)),
            _ => None,
        }
    }

    /// Stage 16: the special single-file mounts of the container plan.
    /// `Some(Ok(content))` is a read-only bind file; `Some(Err(()))` is a
    /// /dev/null mask; None means an ordinary mount owns the path.
    pub(crate) fn special_file_of(
        &self,
        resolved: &str,
    ) -> Option<Result<std::sync::Arc<Vec<u8>>, ()>> {
        let vfs = self.vfs.read().unwrap();
        let (mi, rel) = vfs.locate(resolved);
        if !rel.is_empty() {
            return None; // inside a special mount, but not the file itself
        }
        match vfs.kind(mi) {
            crate::vfs::MountKind::BindFile(content) => Some(Ok(content.clone())),
            crate::vfs::MountKind::NullMask => Some(Err(())),
            _ => None,
        }
    }

    /// Stage 16 read-only policy: `Err(EROFS)` when `resolved` lives on a
    /// read-only mount. Every mutating file operation calls this before
    /// touching the Gofer or a tmpfs — the virtual equivalent of the
    /// kernel's `mnt_want_write` check.
    pub(crate) fn ensure_writable(&self, resolved: &str) -> Result<(), i32> {
        if self.vfs.read().unwrap().readonly_at(resolved) {
            trace!("{resolved}: read-only mount -> EROFS");
            return Err(errno::EROFS);
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // I/O handlers
    // -----------------------------------------------------------------------

    /// `read(fd, buf, count)` — `man 2 read`.
    ///
    /// Stdio fds read from the supervisor's identically-numbered fd (the
    /// Stage 1 identity rule); Gofer files do a positioned `Tread` and
    /// advance the virtual offset; Stage 4 pollables (pipes, eventfd,
    /// timerfd, signalfd, /proc files) are served by `crate::pollables`.
    async fn sys_read(&self, t: &Task, fd: u64, buf: u64, count: u64) -> Response {
        let fd = fd as u32 as i32;
        // What to do once the fd-table guard is released. No std guard may
        // cross an `.await` (it is not Send), so the locked section below
        // only classifies the fd and clones what the I/O phase needs.
        enum ReadOp {
            /// Answer immediately (errors, EOF-style cases, CONTINUE).
            Done(Response),
            /// A dup of a stdio/tty fd: the supervisor reads the host fd.
            HostRead(i32),
            /// A positioned Gofer read on an open description.
            GoferRead(std::sync::Arc<crate::p9client::OpenFile>),
            /// A Stage 4 pollable or virtual device (crate::pollables).
            Pollable,
            /// A tmpfs file (in-Sentry content).
            Tmpfs(
                std::sync::Arc<crate::tmpfs::TmpfsNode>,
                std::sync::Arc<std::sync::Mutex<u64>>,
            ),
        }
        let op = {
            let mut fs = t.proc_.files.lock().unwrap();
            match fs.get_mut(fd) {
                Some(FdEntry::Stdio { host_fd }) | Some(FdEntry::Tty { host_fd }) => {
                    let host_fd = *host_fd;
                    if host_fd == fd {
                        // Identity holds: the guest's fd IS this host fd, so the
                        // kernel can execute the read directly. This matters for
                        // terminals: after the foreground handoff the SUPERVISOR
                        // is a background process and its tty reads would fail
                        // (SIGTTIN/EIO), while the guest is in the foreground
                        // and reads fine — with correct SIGTTIN semantics if a
                        // backgrounded guest job reads the tty.
                        ReadOp::Done(Response::Continue)
                    } else {
                        // A dup of a stdio fd: the virtual number has no real
                        // counterpart, so the supervisor reads on the guest's behalf.
                        ReadOp::HostRead(host_fd)
                    }
                }
                Some(FdEntry::File { file, .. }) => ReadOp::GoferRead(std::sync::Arc::clone(file)),
                Some(FdEntry::Dir { .. }) => ReadOp::Done(Response::ReturnErrno(errno::EISDIR)),
                Some(FdEntry::Socket(_)) => {
                    // Socket reads take the immediate-or-pending path before
                    // reaching this ordinary synchronous dispatcher.
                    unreachable!("socket read dispatched before sys_read")
                }
                Some(FdEntry::UnixStream(_)) => {
                    unreachable!("Unix stream read dispatched before sys_read")
                }
                // Stage 4 pollables and the Stage 5 virtual devices.
                Some(FdEntry::PipeRead { .. })
                | Some(FdEntry::EventFd(_))
                | Some(FdEntry::TimerFd(_))
                | Some(FdEntry::SignalFd(_))
                | Some(FdEntry::MemFile(_))
                | Some(FdEntry::NullDev { .. }) => ReadOp::Pollable,
                Some(FdEntry::TmpfsFile { node, desc, .. }) => {
                    ReadOp::Tmpfs(node.clone(), desc.clone())
                }
                _ => ReadOp::Done(Response::ReturnErrno(errno::EBADF)),
            }
        };
        match op {
            ReadOp::Done(response) => response,
            ReadOp::HostRead(host_fd) => {
                let mut data = vec![0u8; count.min(16 * 1024 * 1024) as usize];
                // A read on a host terminal/pipe can block without bound, so
                // it must not pin a tokio executor worker: offload it to the
                // blocking pool and await the result.
                let (data, n) = match tokio::task::spawn_blocking(move || {
                    // SAFETY: `data` is valid for its length; host_fd is a
                    // live descriptor owned by the supervisor (the fd-table
                    // entry keeps it open).
                    let n = unsafe { libc::read(host_fd, data.as_mut_ptr().cast(), data.len()) };
                    (data, n)
                })
                .await
                {
                    Ok(v) => v,
                    Err(_) => return Response::ReturnErrno(errno::EIO),
                };
                if n < 0 {
                    return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
                }
                let mut data = data;
                data.truncate(n as usize);
                match child_mem::write(t.mem_pid(), buf, &data) {
                    Ok(()) => Response::ReturnValue(n as i64),
                    Err(e) => Response::ReturnErrno(errno_of(&e)),
                }
            }
            ReadOp::GoferRead(file) => {
                // The gofer mutex is the outer serializer for the whole
                // cursor read/advance sequence (see the module's locking
                // docs); the offset leaf lock is only ever held between
                // awaits, never across one.
                let mut gofer = self.gofer.lock().await;
                let offset = *file.offset.lock().unwrap();
                let data = match gofer
                    .read(file.fid, offset, count.min(u32::MAX as u64) as u32)
                    .await
                {
                    Ok(d) => d,
                    Err(e) => return Response::ReturnErrno(errno_of(&e)),
                };
                *file.offset.lock().unwrap() += data.len() as u64;
                match child_mem::write(t.mem_pid(), buf, &data) {
                    Ok(()) => Response::ReturnValue(data.len() as i64),
                    Err(e) => Response::ReturnErrno(errno_of(&e)),
                }
            }
            ReadOp::Pollable => pollables::read_fd(self, t, fd, buf, count).await,
            ReadOp::Tmpfs(node, desc) => crate::tmpfs::read(t, &node, &desc, buf, count),
        }
    }

    /// `write(fd, buf, count)` — `man 2 write`.
    async fn sys_write(&self, t: &Task, fd: u64, buf: u64, count: u64) -> Response {
        let fd = fd as u32 as i32;
        let data = match child_mem::read(t.mem_pid(), buf, count) {
            Ok(d) => d,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        // Classify under the lock, act after it (no std guard across await).
        enum WriteOp {
            Done(Response),
            HostWrite(i32),
            GoferWrite(std::sync::Arc<crate::p9client::OpenFile>),
            Pollable,
            Tmpfs(
                std::sync::Arc<crate::tmpfs::TmpfsNode>,
                std::sync::Arc<std::sync::Mutex<u64>>,
            ),
        }
        let op = {
            let mut fs = t.proc_.files.lock().unwrap();
            match fs.get_mut(fd) {
                Some(FdEntry::Stdio { host_fd }) | Some(FdEntry::Tty { host_fd }) => {
                    let host_fd = *host_fd;
                    if host_fd == fd {
                        // Identity holds: let the kernel write directly (see
                        // sys_read for why the supervisor must not do tty I/O
                        // from the background).
                        WriteOp::Done(Response::Continue)
                    } else {
                        WriteOp::HostWrite(host_fd)
                    }
                }
                Some(FdEntry::File { file, .. }) => {
                    WriteOp::GoferWrite(std::sync::Arc::clone(file))
                }
                Some(FdEntry::Socket(_)) => {
                    // Socket writes take the immediate-or-pending path before
                    // reaching this ordinary synchronous dispatcher.
                    unreachable!("socket write dispatched before sys_write")
                }
                Some(FdEntry::UnixStream(_)) => {
                    unreachable!("Unix stream write dispatched before sys_write")
                }
                Some(FdEntry::PipeWrite { .. })
                | Some(FdEntry::EventFd(_))
                | Some(FdEntry::MemFile(_))
                | Some(FdEntry::NullDev { .. }) => WriteOp::Pollable,
                Some(FdEntry::TmpfsFile { node, desc, .. }) => {
                    WriteOp::Tmpfs(node.clone(), desc.clone())
                }
                _ => WriteOp::Done(Response::ReturnErrno(errno::EBADF)),
            }
        };
        match op {
            WriteOp::Done(response) => response,
            WriteOp::HostWrite(host_fd) => {
                // A write to a host terminal/pipe can block without bound:
                // offload to the blocking pool so no executor worker pins.
                let n = match tokio::task::spawn_blocking(move || {
                    // SAFETY: `data` is valid for its length; the supervisor
                    // performs the I/O on the sandbox's behalf on a live fd.
                    unsafe { libc::write(host_fd, data.as_ptr().cast(), data.len()) }
                })
                .await
                {
                    Ok(n) => n,
                    Err(_) => return Response::ReturnErrno(errno::EIO),
                };
                if n < 0 {
                    return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
                }
                trace!("write(fd={fd}) -> {n}");
                Response::ReturnValue(n as i64)
            }
            WriteOp::GoferWrite(file) => {
                // Same cursor discipline as sys_read: gofer lock outside,
                // offset leaf lock between awaits.
                let mut gofer = self.gofer.lock().await;
                let offset = *file.offset.lock().unwrap();
                match gofer.write(file.fid, offset, &data).await {
                    Ok(n) => {
                        *file.offset.lock().unwrap() += n as u64;
                        Response::ReturnValue(n as i64)
                    }
                    Err(e) => Response::ReturnErrno(errno_of(&e)),
                }
            }
            WriteOp::Pollable => pollables::write_fd(self, t, fd, &data).await,
            WriteOp::Tmpfs(node, desc) => crate::tmpfs::write(t, &node, &desc, &data),
        }
    }

    /// `writev(fd, iovec, iovcnt)` — `man 2 writev`. Gathers the child's
    /// buffers, then behaves like `write` (stdio identity or Gofer `Twrite`).
    async fn sys_writev(&self, t: &Task, fd: u64, iov_ptr: u64, iovcnt: u64) -> Response {
        if iovcnt == 0 || iovcnt > 1024 {
            return Response::ReturnErrno(errno::EINVAL);
        }
        // Each struct iovec is { void *iov_base; size_t iov_len; } = 16 bytes.
        let raw = match child_mem::read(t.mem_pid(), iov_ptr, iovcnt * 16) {
            Ok(d) => d,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let mut gathered = Vec::new();
        for i in 0..iovcnt as usize {
            let base = u64::from_le_bytes(raw[i * 16..i * 16 + 8].try_into().unwrap());
            let len = u64::from_le_bytes(raw[i * 16 + 8..i * 16 + 16].try_into().unwrap());
            match child_mem::read(t.mem_pid(), base, len) {
                Ok(d) => gathered.extend_from_slice(&d),
                Err(e) => return Response::ReturnErrno(errno_of(&e)),
            }
        }
        // Reuse the write path on the gathered bytes.
        let fd32 = fd as u32 as i32;
        enum WritevOp {
            Done(Response),
            HostWrite(i32),
            GoferWrite(std::sync::Arc<crate::p9client::OpenFile>),
            Pollable,
        }
        let op = {
            let mut fs = t.proc_.files.lock().unwrap();
            match fs.get_mut(fd32) {
                Some(FdEntry::Stdio { host_fd }) | Some(FdEntry::Tty { host_fd }) => {
                    let host_fd = *host_fd;
                    if host_fd == fd32 {
                        // Preserve the scalar write identity rule: managed exec
                        // stdio exists in the guest process, while the detached
                        // Sentry's identically numbered descriptors point at
                        // /dev/null. Continuing lets Linux execute the original
                        // writev against the guest's PTY, including shell
                        // prompts emitted as vectored output.
                        WritevOp::Done(Response::Continue)
                    } else {
                        WritevOp::HostWrite(host_fd)
                    }
                }
                Some(FdEntry::File { file, .. }) => {
                    WritevOp::GoferWrite(std::sync::Arc::clone(file))
                }
                Some(FdEntry::PipeWrite { .. }) | Some(FdEntry::EventFd(_)) => WritevOp::Pollable,
                _ => WritevOp::Done(Response::ReturnErrno(errno::EBADF)),
            }
        };
        match op {
            WritevOp::Done(response) => response,
            WritevOp::HostWrite(host_fd) => {
                // Same unbounded-host-write rule as sys_write: blocking pool.
                let n = match tokio::task::spawn_blocking(move || {
                    // SAFETY: gathered is valid for its length; host_fd is a
                    // live supervisor-owned descriptor.
                    unsafe { libc::write(host_fd, gathered.as_ptr().cast(), gathered.len()) }
                })
                .await
                {
                    Ok(n) => n,
                    Err(_) => return Response::ReturnErrno(errno::EIO),
                };
                if n < 0 {
                    return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
                }
                trace!("writev(fd={fd32}) -> {n}");
                Response::ReturnValue(n as i64)
            }
            WritevOp::GoferWrite(file) => {
                let mut gofer = self.gofer.lock().await;
                let offset = *file.offset.lock().unwrap();
                match gofer.write(file.fid, offset, &gathered).await {
                    Ok(n) => {
                        *file.offset.lock().unwrap() += n as u64;
                        Response::ReturnValue(n as i64)
                    }
                    Err(e) => Response::ReturnErrno(errno_of(&e)),
                }
            }
            WritevOp::Pollable => pollables::write_fd(self, t, fd32, &gathered).await,
        }
    }

    /// `readv(fd, iov, iovcnt)` — `man 2 readv`. Each iovec is read through
    /// the same machinery as a single `read` (Gofer positioned read for
    /// files, `pollables::read_fd` for the rest); the kernel's short-read
    /// stop rule applies — the first iovec that comes back short (or any
    /// error after progress) ends the call.
    async fn sys_readv(&self, t: &Task, fd: u64, iov_ptr: u64, iovcnt: u64) -> Response {
        let fd = fd as u32 as i32;
        if iovcnt == 0 || iovcnt > 1024 {
            return Response::ReturnErrno(errno::EINVAL);
        }
        let raw = match child_mem::read(t.mem_pid(), iov_ptr, iovcnt * 16) {
            Ok(d) => d,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let mut total = 0i64;
        for i in 0..iovcnt as usize {
            let base = u64::from_le_bytes(raw[i * 16..i * 16 + 8].try_into().unwrap());
            let len = u64::from_le_bytes(raw[i * 16 + 8..i * 16 + 16].try_into().unwrap());
            if len == 0 {
                continue;
            }
            let resp = self.read_one(t, fd, base, len).await;
            match resp {
                Response::ReturnValue(n) => {
                    total += n;
                    if (n as u64) < len {
                        break; // short read: stop like the kernel does
                    }
                }
                err => {
                    if total == 0 {
                        return err;
                    }
                    break; // error after progress: report what we have
                }
            }
        }
        Response::ReturnValue(total)
    }

    /// One iovec's worth of read: the Gofer positioned read for files,
    /// `pollables::read_fd` for every other fd kind.
    async fn read_one(&self, t: &Task, fd: i32, buf: u64, len: u64) -> Response {
        let file = {
            let fs = t.proc_.files.lock().unwrap();
            match fs.get(fd) {
                Some(FdEntry::File { file, .. }) => Some(std::sync::Arc::clone(file)),
                _ => None,
            }
        };
        let Some(file) = file else {
            return pollables::read_fd(self, t, fd, buf, len).await;
        };
        let mut gofer = self.gofer.lock().await;
        let offset = *file.offset.lock().unwrap();
        let data = match gofer
            .read(file.fid, offset, len.min(u32::MAX as u64) as u32)
            .await
        {
            Ok(d) => d,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        *file.offset.lock().unwrap() += data.len() as u64;
        match child_mem::write(t.mem_pid(), buf, &data) {
            Ok(()) => Response::ReturnValue(data.len() as i64),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `pread64(fd, buf, count, pos)` — positioned read; the 9P protocol is
    /// positioned natively, so this is `read` without the cursor.
    async fn sys_pread64(&self, t: &Task, fd: u64, buf: u64, count: u64, pos: u64) -> Response {
        let fd = fd as u32 as i32;
        let file = {
            let fs = t.proc_.files.lock().unwrap();
            match fs.get(fd) {
                Some(FdEntry::File { file, .. }) => std::sync::Arc::clone(file),
                Some(FdEntry::Dir { .. }) => return Response::ReturnErrno(errno::EISDIR),
                Some(_) => return Response::ReturnErrno(errno::ESPIPE),
                None => return Response::ReturnErrno(errno::EBADF),
            }
        };
        let data = match self
            .gofer
            .lock()
            .await
            .read(file.fid, pos, count.min(u32::MAX as u64) as u32)
            .await
        {
            Ok(d) => d,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        match child_mem::write(t.mem_pid(), buf, &data) {
            Ok(()) => Response::ReturnValue(data.len() as i64),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `pwrite64(fd, buf, count, pos)` — positioned write (9P `Twrite`).
    async fn sys_pwrite64(&self, t: &Task, fd: u64, buf: u64, count: u64, pos: u64) -> Response {
        let fd = fd as u32 as i32;
        let data = match child_mem::read(t.mem_pid(), buf, count.min(16 * 1024 * 1024)) {
            Ok(d) => d,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let file = {
            let fs = t.proc_.files.lock().unwrap();
            match fs.get(fd) {
                Some(FdEntry::File { file, .. }) => std::sync::Arc::clone(file),
                Some(FdEntry::Dir { .. }) => return Response::ReturnErrno(errno::EISDIR),
                Some(_) => return Response::ReturnErrno(errno::ESPIPE),
                None => return Response::ReturnErrno(errno::EBADF),
            }
        };
        match self.gofer.lock().await.write(file.fid, pos, &data).await {
            Ok(n) => Response::ReturnValue(n as i64),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `mremap(old, old_len, new_len, flags[, new_addr])` — `man 2 mremap`.
    ///
    /// Arena mappings only (the toy mm owns nothing else): shrink frees the
    /// tail in place, growth first rematerializes an adjacent free range, and
    /// `MREMAP_MAYMOVE` falls back to a new arena range when the tail is
    /// occupied. A trusted child-side trampoline performs either real host
    /// operation so page contents and protections remain kernel-managed.
    /// `MREMAP_FIXED` is refused (toy scope).
    async fn sys_mremap(
        &self,
        t: &Task,
        old: u64,
        old_len: u64,
        new_len: u64,
        flags: u64,
        _new_addr: u64,
    ) -> Response {
        const MREMAP_MAYMOVE: u64 = 1;
        if flags & !MREMAP_MAYMOVE != 0 || !old.is_multiple_of(4096) {
            return Response::ReturnErrno(errno::EINVAL);
        }
        let old_len = avisor_abi::page_ceil(old_len);
        let new_len = avisor_abi::page_ceil(new_len);
        if old_len == 0 || new_len == 0 {
            return Response::ReturnErrno(errno::EINVAL);
        }
        let old_range = crate::mem::Range {
            start: old,
            len: old_len,
        };
        /// Where the resized mapping must land after the allocator decision.
        enum Placement {
            /// Shrink in place; the tail was already returned to the arena.
            Shrink { keep: u64 },
            /// Grow in place into the reserved adjacent tail.
            InPlace { tail: crate::mem::Range },
            /// Relocate: the source was freed and `start` was reserved.
            Move { start: u64 },
        }

        let placement = {
            let mut mem = t.proc_.mem.lock().unwrap();
            if !mem.mmap_arena.contains(&old_range) || !mem.mmap_arena.is_allocated(&old_range) {
                return Response::ReturnErrno(errno::EINVAL);
            }
            if new_len <= old_len {
                if new_len < old_len {
                    mem.mmap_arena.free(crate::mem::Range {
                        start: old + new_len,
                        len: old_len - new_len,
                    });
                }
                Placement::Shrink { keep: new_len }
            } else {
                let tail = crate::mem::Range {
                    start: old_range.end(),
                    len: new_len - old_len,
                };
                if mem.mmap_arena.alloc_at(tail) {
                    // The loader reserves the entire arena with one anonymous
                    // mapping, so allocator-free pages are not host VMA holes.
                    // The trampoline unmaps this exact tail before asking the
                    // host kernel to grow the source VMA in place. Preserving
                    // the address is both Linux's preferred result and
                    // important for allocators that retain interior pointers
                    // while growing a cache mapping (APT's liblzma path is one
                    // example).
                    Placement::InPlace { tail }
                } else {
                    if flags & MREMAP_MAYMOVE == 0 {
                        return Response::ReturnErrno(errno::ENOMEM);
                    }
                    // The adjacent range is genuinely occupied in the virtual
                    // mm, so MAYMOVE permits a fixed relocation selected by
                    // the Sentry allocator.
                    let Some(new_start) = mem.mmap_arena.alloc(new_len) else {
                        return Response::ReturnErrno(errno::ENOMEM);
                    };
                    mem.mmap_arena.free(old_range);
                    Placement::Move { start: new_start }
                }
            }
        };

        match placement {
            Placement::Shrink { keep } => {
                if keep < old_len {
                    // The shrink returned the tail to the allocator; drop the
                    // corresponding VMA records too.
                    t.proc_.mem.lock().unwrap().unmap(crate::mem::Range {
                        start: old + keep,
                        len: old_len - keep,
                    });
                }
                Response::ReturnValue(old as i64)
            }
            Placement::InPlace { tail } => {
                let response = crate::exec::stage_mremap(t, old, old_len, old, new_len).await;
                if response.is_staged() {
                    // Growing in place extends the same VMA: the new tail
                    // inherits the source mapping's protection and backing.
                    let source = {
                        let mem = t.proc_.mem.lock().unwrap();
                        mem.lookup(old).map(|m| (m.prot, m.backing.clone()))
                    };
                    if let Some((prot, backing)) = source {
                        t.proc_.mem.lock().unwrap().map(tail, prot, backing);
                    }
                } else {
                    // Staging failed before the target executed mremap, so
                    // the reserved tail goes back to the allocator.
                    t.proc_.mem.lock().unwrap().mmap_arena.free(tail);
                }
                response
            }
            Placement::Move { start } => {
                let response = crate::exec::stage_mremap(t, old, old_len, start, new_len).await;
                if response.is_staged() {
                    let source = {
                        let mem = t.proc_.mem.lock().unwrap();
                        mem.lookup(old).map(|m| (m.prot, m.backing.clone()))
                    };
                    let mut mem = t.proc_.mem.lock().unwrap();
                    mem.unmap(old_range);
                    if let Some((prot, backing)) = source {
                        mem.map(
                            crate::mem::Range { start, len: new_len },
                            prot,
                            backing,
                        );
                    }
                } else {
                    // Relocation reserved the full destination and released
                    // the source; undo both on a staging failure.
                    let mut mem = t.proc_.mem.lock().unwrap();
                    mem.mmap_arena.free(crate::mem::Range {
                        start,
                        len: new_len,
                    });
                    debug_assert!(mem.mmap_arena.alloc_at(old_range));
                }
                response
            }
        }
    }

    /// `close(fd)` — `man 2 close`.
    ///
    /// Gofer-backed fds release their description; pollables leave the table
    /// (their `Arc` state dies with the last reference); the child's real
    /// pre-jump fds (`RealFd`) get CONTINUE so the close *really* happens in
    /// the child. Pipe ends mark the shared queue closed so the peer sees
    /// EOF/EPIPE.
    fn sys_close(&self, t: &Task, fd: u64) -> Response {
        let fd = fd as u32 as i32;
        let mut fs = t.proc_.files.lock().unwrap();
        // Deregister from epoll sets first (see FdTable::remove_from_epoll_sets):
        // closing a fd must not leave it registered in any epoll instance.
        fs.remove_from_epoll_sets(fd);
        match fs.remove_slot(fd) {
            Some(slot) => match slot.entry {
                FdEntry::Stdio { .. } => Response::ReturnValue(0),
                FdEntry::Tty { host_fd } => {
                    // Really close the host /dev/tty — but only when no other
                    // slot (a dup) still refers to it.
                    let still_open = fs
                        .table_values()
                        .any(|e| matches!(e, FdEntry::Tty { host_fd: h } if *h == host_fd));
                    if !still_open {
                        // SAFETY: we own host_fd; close it exactly once, when
                        // the last virtual reference goes away.
                        unsafe { libc::close(host_fd) };
                    }
                    Response::ReturnValue(0)
                }
                FdEntry::Socket(entry) => {
                    // Tear down the smoltcp socket: FIN for connected TCP, then
                    // drop it from the socket set.
                    drop(fs);
                    self.sock_destroy(entry);
                    Response::ReturnValue(0)
                }
                FdEntry::RealFd { .. } => Response::Continue,
                // Pipe endpoints and Gofer descriptions close on last drop.
                _ => Response::ReturnValue(0),
            },
            None => Response::ReturnErrno(errno::EBADF),
        }
    }

    /// `close_range(first, last, flags)` — `man 2 close_range`.
    ///
    /// Empty portions of the range are ignored, and `last = UINT_MAX` is
    /// handled by walking only populated virtual slots. `CLOSE_RANGE_CLOEXEC`
    /// marks slots instead of closing them. `CLOSE_RANGE_UNSHARE` returns
    /// `EINVAL`: Avisor's Stage 4 process model shares an entire [`FdTable`]
    /// with `CLONE_FILES`, so it cannot yet split only that resource.
    fn sys_close_range(&self, t: &Task, first: u64, last: u64, flags: u64) -> Response {
        let first = first as u32;
        let last = last as u32;
        let flags = flags as u32;
        if first > last || flags & !(CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_UNSHARE) != 0 {
            return Response::ReturnErrno(errno::EINVAL);
        }
        if flags & CLOSE_RANGE_UNSHARE != 0 {
            return Response::ReturnErrno(errno::EINVAL);
        }

        let descriptors = {
            let mut files = t.proc_.files.lock().unwrap();
            let descriptors = files.descriptors_in_range(first, last);
            if flags & CLOSE_RANGE_CLOEXEC != 0 {
                for fd in descriptors {
                    // The descriptor came from this table and therefore
                    // cannot disappear while the process-level lock is held.
                    files.slot_mut(fd).expect("range descriptor").cloexec = true;
                }
                return Response::ReturnValue(0);
            }
            descriptors
        };

        for fd in descriptors {
            // Reuse close(2)'s cleanup for epoll membership, sockets, TTYs,
            // pipes, and Gofer descriptions. A pre-jump RealFd is removed
            // from the guest table but its host backing remains until task
            // exit: continuing one host close_range would also close Avisor
            // trampoline descriptors that are intentionally not guest-visible.
            let _ = self.sys_close(t, fd as u64);
        }
        Response::ReturnValue(0)
    }

    /// `lseek(fd, offset, whence)` — `man 2 lseek`.
    ///
    /// Pure fd-table bookkeeping: 9P reads are positioned, so no Gofer
    /// round-trip is needed except for `SEEK_END` (file size via `Tgetattr`).
    async fn sys_lseek(&self, t: &Task, fd: u64, offset: u64, whence: u64) -> Response {
        let fd = fd as u32 as i32;
        let offset = offset as i64;
        // SEEK_END needs the file size from the Gofer; every other arm is
        // pure table work. Classify first, then act (no guard across await).
        enum LseekOp {
            Done(Response),
            End(std::sync::Arc<crate::p9client::OpenFile>),
        }
        let op = {
            let mut fs = t.proc_.files.lock().unwrap();
            match fs.get_mut(fd) {
                Some(FdEntry::File { file, .. }) => match whence as i32 {
                    libc::SEEK_SET | libc::SEEK_CUR => {
                        let mut cur = file.offset.lock().unwrap();
                        let base = if whence as i32 == libc::SEEK_SET {
                            0i64
                        } else {
                            *cur as i64
                        };
                        let new = base.saturating_add(offset);
                        if new < 0 {
                            return Response::ReturnErrno(errno::EINVAL);
                        }
                        *cur = new as u64;
                        LseekOp::Done(Response::ReturnValue(new))
                    }
                    libc::SEEK_END => LseekOp::End(std::sync::Arc::clone(file)),
                    _ => LseekOp::Done(Response::ReturnErrno(errno::EINVAL)),
                },
                Some(FdEntry::Dir { file, .. }) => {
                    // lseek(dir, 0, SEEK_SET) is rewinddir(3).
                    if offset == 0 && whence as i32 == libc::SEEK_SET {
                        *file.offset.lock().unwrap() = 0;
                        LseekOp::Done(Response::ReturnValue(0))
                    } else {
                        LseekOp::Done(Response::ReturnErrno(errno::ESPIPE))
                    }
                }
                Some(FdEntry::MemFile(state)) => {
                    let state = state.clone();
                    let mut st = state.lock().unwrap();
                    let size = st.content.len() as i64;
                    let base = match whence as i32 {
                        libc::SEEK_SET => 0,
                        libc::SEEK_CUR => st.offset as i64,
                        libc::SEEK_END => size,
                        _ => return Response::ReturnErrno(errno::EINVAL),
                    };
                    let new = base.saturating_add(offset);
                    if new < 0 {
                        return Response::ReturnErrno(errno::EINVAL);
                    }
                    st.offset = new as u64;
                    LseekOp::Done(Response::ReturnValue(new))
                }
                Some(FdEntry::TmpfsFile { node, desc, .. }) => {
                    let (node, desc) = (node.clone(), desc.clone());
                    drop(fs);
                    let crate::tmpfs::TmpfsKind::File(content) = &node.kind else {
                        return Response::ReturnErrno(errno::ESPIPE);
                    };
                    let size = content.lock().unwrap().len() as i64;
                    let mut offset_guard = desc.lock().unwrap();
                    let base = match whence as i32 {
                        libc::SEEK_SET => 0,
                        libc::SEEK_CUR => *offset_guard as i64,
                        libc::SEEK_END => size,
                        _ => return Response::ReturnErrno(errno::EINVAL),
                    };
                    let new = base.saturating_add(offset);
                    if new < 0 {
                        return Response::ReturnErrno(errno::EINVAL);
                    }
                    *offset_guard = new as u64;
                    return Response::ReturnValue(new);
                }
                Some(FdEntry::Stdio { .. })
                | Some(FdEntry::Tty { .. })
                | Some(FdEntry::PipeRead { .. })
                | Some(FdEntry::PipeWrite { .. })
                | Some(FdEntry::EventFd(_))
                | Some(FdEntry::TimerFd(_))
                | Some(FdEntry::SignalFd(_))
                | Some(FdEntry::EpollFd(_))
                | Some(FdEntry::Socket(_))
                | Some(FdEntry::UnixStream(_))
                | Some(FdEntry::UnixDatagram(_)) => {
                    LseekOp::Done(Response::ReturnErrno(errno::ESPIPE))
                }
                _ => LseekOp::Done(Response::ReturnErrno(errno::EBADF)),
            }
        };
        match op {
            LseekOp::Done(response) => response,
            LseekOp::End(file) => {
                let stat = match self.gofer.lock().await.getattr_fid(file.fid).await {
                    Ok(s) => s,
                    Err(e) => return Response::ReturnErrno(errno_of(&e)),
                };
                // st_size lives at byte 48 of x86_64 struct stat.
                let base = i64::from_le_bytes(stat[48..56].try_into().unwrap());
                let new = base.saturating_add(offset);
                if new < 0 {
                    return Response::ReturnErrno(errno::EINVAL);
                }
                *file.offset.lock().unwrap() = new as u64;
                Response::ReturnValue(new)
            }
        }
    }

    /// `fstat(fd, struct stat *)` — `man 2 fstat`.
    async fn sys_fstat(&self, t: &Task, fd: u64, statbuf: u64) -> Response {
        let fd = fd as u32 as i32;
        enum FstatOp {
            Bytes(Vec<u8>),
            GoferFid(u32),
        }
        let op = {
            let fs = t.proc_.files.lock().unwrap();
            match fs.get(fd) {
                Some(FdEntry::Stdio { host_fd }) | Some(FdEntry::Tty { host_fd }) => {
                    let host_fd = *host_fd;
                    drop(fs);
                    // SAFETY: zeroed stat is a valid out-buffer.
                    let mut st: libc::stat = unsafe { std::mem::zeroed() };
                    // SAFETY: fd is one of our own stdio/terminal fds.
                    if unsafe { libc::fstat(host_fd, &mut st) } != 0 {
                        return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
                    }
                    // SAFETY: reading the 144 bytes of a valid struct stat.
                    let bytes = unsafe {
                        std::slice::from_raw_parts(
                            &st as *const libc::stat as *const u8,
                            size_of::<libc::stat>(),
                        )
                    }
                    .to_vec();
                    FstatOp::Bytes(bytes)
                }
                Some(FdEntry::File { file, .. }) | Some(FdEntry::Dir { file, .. }) => {
                    FstatOp::GoferFid(file.fid)
                }
                Some(FdEntry::Socket(_))
                | Some(FdEntry::UnixStream(_))
                | Some(FdEntry::UnixDatagram(_))
                | Some(FdEntry::UnixSocket(_)) => {
                    // Sockets have no Gofer stat; synthesize a minimal
                    // S_IFSOCK struct stat (glibc only checks the type).
                    FstatOp::Bytes(fake_stat(libc::S_IFSOCK, 0))
                }
                Some(FdEntry::PipeRead { .. }) | Some(FdEntry::PipeWrite { .. }) => {
                    FstatOp::Bytes(fake_stat(libc::S_IFIFO, 0))
                }
                Some(FdEntry::MemFile(state)) => {
                    let size = state.lock().unwrap().content.len() as u64;
                    FstatOp::Bytes(fake_stat(libc::S_IFREG, size))
                }
                Some(FdEntry::TmpfsFile { node, .. }) | Some(FdEntry::TmpfsDir { node, .. }) => {
                    FstatOp::Bytes(crate::tmpfs::stat_of(node))
                }
                Some(FdEntry::SynthDir { .. }) => FstatOp::Bytes(fake_stat(libc::S_IFDIR, 0)),
                Some(FdEntry::EventFd(_))
                | Some(FdEntry::TimerFd(_))
                | Some(FdEntry::SignalFd(_))
                | Some(FdEntry::EpollFd(_)) => {
                    // Linux reports anon-inode fds as FIFOs.
                    FstatOp::Bytes(fake_stat(libc::S_IFIFO, 0))
                }
                _ => return Response::ReturnErrno(errno::EBADF),
            }
        };
        let stat_bytes = match op {
            FstatOp::Bytes(bytes) => bytes,
            FstatOp::GoferFid(fid) => match self.gofer.lock().await.getattr_fid(fid).await {
                Ok(s) => s,
                Err(e) => return Response::ReturnErrno(errno_of(&e)),
            },
        };
        match child_mem::write(t.mem_pid(), statbuf, &stat_bytes) {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `newfstatat(dirfd, path, statbuf, flags)` — `man 2 stat`.
    ///
    /// `AT_EMPTY_PATH` + empty path is `fstat`; otherwise the path resolves
    /// virtually and the Gofer stats it (`AT_SYMLINK_NOFOLLOW` honored).
    /// Stage 4: paths under /proc and /sys are Sentry-synthesized.
    async fn sys_newfstatat(
        &self,
        t: &Task,
        dirfd: u64,
        path: u64,
        statbuf: u64,
        flags: u64,
    ) -> Response {
        let flags = flags as u32;
        let path_str = match child_mem::read_cstr(t.mem_pid(), path, 4096) {
            Ok(s) => s,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        if flags & avisor_abi::AT_EMPTY_PATH != 0 && path_str.is_empty() {
            return self.sys_fstat(t, dirfd, statbuf).await;
        }
        let nofollow = flags & avisor_abi::AT_SYMLINK_NOFOLLOW != 0;
        let resolved = match self.resolve_path_ex(t, dirfd, path, !nofollow).await {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };
        if let Some((kind, rel)) = self.synth_of(&resolved) {
            return procfs::stat_path(self, t, kind, &rel, statbuf);
        }
        if self.unix_sockets.lock().unwrap().contains_path(&resolved) {
            return match child_mem::write(t.mem_pid(), statbuf, &fake_stat(libc::S_IFSOCK, 0)) {
                Ok(()) => Response::ReturnValue(0),
                Err(error) => Response::ReturnErrno(errno_of(&error)),
            };
        }
        if let Some(special) = self.special_file_of(&resolved) {
            // Stage 16: injected /etc files stat as read-only regular
            // files; masked paths stat like /dev/null (char 1:3 semantics —
            // the rdev itself is not modeled, matching the /dev synth).
            let bytes = match special {
                Ok(content) => fake_stat(libc::S_IFREG | 0o444, content.len() as u64),
                Err(()) => fake_stat(libc::S_IFCHR | 0o666, 0),
            };
            return match child_mem::write(t.mem_pid(), statbuf, &bytes) {
                Ok(()) => Response::ReturnValue(0),
                Err(error) => Response::ReturnErrno(errno_of(&error)),
            };
        }
        if let Some((fs, rel)) = self.tmpfs_of(&resolved) {
            return match fs.lookup(&rel) {
                Ok(Some(node)) => {
                    match child_mem::write(t.mem_pid(), statbuf, &crate::tmpfs::stat_of(&node)) {
                        Ok(()) => Response::ReturnValue(0),
                        Err(e) => Response::ReturnErrno(errno_of(&e)),
                    }
                }
                Ok(None) => Response::ReturnErrno(errno::ENOENT),
                Err(e) => Response::ReturnErrno(e),
            };
        }
        let stat_bytes = match self
            .gofer
            .lock()
            .await
            .getattr_path(&resolved, nofollow)
            .await
        {
            Ok(s) => s,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        match child_mem::write(t.mem_pid(), statbuf, &stat_bytes) {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `statfs(path, struct statfs *)` — `man 2 statfs`.
    ///
    /// The Sentry resolves `path` in the virtual mount namespace and asks
    /// the Gofer to query the containing host filesystem through a confined
    /// `O_PATH` handle. Synthetic and tmpfs mounts currently report the
    /// container root filesystem's capacity: their in-memory implementations
    /// do not yet enforce independent block quotas, so inventing free-space
    /// counters would be less useful than exposing the backing capacity.
    async fn sys_statfs(&self, t: &Task, path: u64, statbuf: u64) -> Response {
        let resolved = match self
            .resolve_path(t, avisor_abi::AT_FDCWD as u64, path)
            .await
        {
            Ok(path) => path,
            Err(error) => return Response::ReturnErrno(error),
        };
        let query_path = if self.synth_of(&resolved).is_some()
            || self.tmpfs_of(&resolved).is_some()
            || self.special_file_of(&resolved).is_some()
        {
            "."
        } else {
            &resolved
        };
        let bytes = match self.gofer.lock().await.statfs_path(query_path).await {
            Ok(bytes) => bytes,
            Err(error) => return Response::ReturnErrno(errno_of(&error)),
        };
        write_statfs(t, statbuf, &bytes)
    }

    /// `fstatfs(fd, struct statfs *)` — `man 2 fstatfs`.
    ///
    /// Gofer files are queried by fid. Identity-preserved inherited fds use
    /// seccomp `CONTINUE`; duplicated terminals are queried through their
    /// supervisor-owned host fd. Sentry-only descriptors report the root
    /// filesystem capacity, matching [`Kernel::sys_statfs`]'s documented
    /// no-independent-quota model for synthetic filesystems.
    async fn sys_fstatfs(&self, t: &Task, fd: u64, statbuf: u64) -> Response {
        enum FstatfsTarget {
            GoferFid(u32),
            Root,
            HostFd(i32),
            Continue,
        }

        let fd = fd as u32 as i32;
        let target = {
            let files = t.proc_.files.lock().unwrap();
            match files.get(fd) {
                Some(FdEntry::File { file, .. }) | Some(FdEntry::Dir { file, .. }) => {
                    FstatfsTarget::GoferFid(file.fid)
                }
                Some(FdEntry::RealFd { .. }) => FstatfsTarget::Continue,
                Some(FdEntry::Stdio { host_fd }) if *host_fd == fd => FstatfsTarget::Continue,
                Some(FdEntry::Stdio { host_fd }) | Some(FdEntry::Tty { host_fd }) => {
                    FstatfsTarget::HostFd(*host_fd)
                }
                Some(_) => FstatfsTarget::Root,
                None => return Response::ReturnErrno(errno::EBADF),
            }
        };

        let bytes = match target {
            FstatfsTarget::Continue => return Response::Continue,
            FstatfsTarget::GoferFid(fid) => match self.gofer.lock().await.statfs_fid(fid).await {
                Ok(bytes) => bytes,
                Err(error) => return Response::ReturnErrno(errno_of(&error)),
            },
            FstatfsTarget::Root => match self.gofer.lock().await.statfs_path(".").await {
                Ok(bytes) => bytes,
                Err(error) => return Response::ReturnErrno(errno_of(&error)),
            },
            FstatfsTarget::HostFd(host_fd) => {
                // SAFETY: zero is a valid initial representation for the
                // kernel's output-only `struct statfs` buffer.
                let mut statfs = unsafe { std::mem::zeroed::<libc::statfs>() };
                // SAFETY: `host_fd` is retained by the supervisor for this
                // virtual terminal/stdio entry, and `statfs` is writable.
                if unsafe { libc::fstatfs(host_fd, &mut statfs) } != 0 {
                    return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
                }
                // SAFETY: fstatfs initialized the complete structure and it
                // remains alive for the duration of this byte copy.
                unsafe {
                    std::slice::from_raw_parts(
                        &statfs as *const libc::statfs as *const u8,
                        size_of::<libc::statfs>(),
                    )
                }
                .to_vec()
            }
        };
        write_statfs(t, statbuf, &bytes)
    }

    // -----------------------------------------------------------------------
    // File-system handlers (Stage 2, Stage 4 additions)
    // -----------------------------------------------------------------------

    /// `openat(dirfd, path, flags, mode)` — `man 2 openat`.
    ///
    /// The Sentry resolves the virtual path; paths under /proc and /sys are
    /// Sentry-synthesized (Stage 4); otherwise the Gofer opens the path
    /// confined (`RESOLVE_IN_ROOT`) and the result is installed in the fd
    /// table as a `File` or `Dir` entry (per the returned qid's type).
    /// `O_CLOEXEC` is descriptor-local. The access mode plus mutable
    /// `O_NONBLOCK`/`O_APPEND` status flags belong to the open description:
    /// they are recorded in the fd slot so `fcntl(F_GETFL)` can reproduce
    /// the flags even though the sandbox never owns the Gofer's host fd.
    async fn sys_openat(&self, t: &Task, dirfd: u64, path: u64, flags: u64, mode: u64) -> Response {
        let flags = flags as u32;
        let resolved = match self.resolve_path(t, dirfd, path).await {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };

        // Descriptor-level flags never reach the Gofer/host open.
        let cloexec = flags & O_CLOEXEC != 0;
        let status = flags
            & (libc::O_ACCMODE as u32 | avisor_abi::poll::O_NONBLOCK | avisor_abi::poll::O_APPEND);
        let gofer_flags =
            flags & !(O_CLOEXEC | avisor_abi::poll::O_NONBLOCK | avisor_abi::poll::O_APPEND);

        if let Some((kind, rel)) = self.synth_of(&resolved) {
            return self.open_synth(t, kind, &rel, flags, gofer_flags);
        }
        // Stage 16: injected /etc files (read-only) and /dev/null masks.
        if let Some(special) = self.special_file_of(&resolved) {
            return self.open_special_file(t, &resolved, special, flags);
        }
        // Stage 16: write intent on a read-only mount fails before any
        // backing store is touched (the kernel's mnt_want_write analog).
        // Synth mounts returned above: proc/sys police their own writes
        // (EACCES) and /dev must stay writable.
        let accmode = flags & (libc::O_ACCMODE as u32);
        let write_intent = accmode != libc::O_RDONLY as u32
            || flags & (libc::O_CREAT as u32 | libc::O_TRUNC as u32 | libc::O_APPEND as u32) != 0;
        if write_intent && let Err(e) = self.ensure_writable(&resolved) {
            return Response::ReturnErrno(e);
        }
        if let Some((fs, rel)) = self.tmpfs_of(&resolved) {
            return crate::tmpfs::open(self, t, fs, &rel, flags, statbuf_of(mode));
        }

        // The umask applies to created files (O_CREAT/O_TMPFILE).
        let mode = if gofer_flags & (libc::O_CREAT as u32) != 0 {
            let um = *t.proc_.umask.lock().unwrap();
            statbuf_of(mode) & !um
        } else {
            0
        };
        let (fid, qid) = match self
            .gofer
            .lock()
            .await
            .lopen(&resolved, gofer_flags, mode)
            .await
        {
            Ok(fq) => fq,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        if gofer_flags & (libc::O_CREAT as u32) != 0 {
            // A create may have changed the namespace: drop cached entries.
            self.dentry.invalidate(&resolved);
        }
        let file = crate::p9client::OpenFile::new(fid, &self.clunk_tx);
        let entry = if qid.qtype == 0x80 {
            FdEntry::Dir {
                file,
                path: resolved.clone(),
            }
        } else {
            FdEntry::File {
                file,
                path: resolved.clone(),
            }
        };
        let fd = t
            .proc_
            .files
            .lock()
            .unwrap()
            .install_flags(entry, cloexec, status);
        trace!("openat({resolved:?}, flags={flags:#x}) -> fd {fd} (fid {fid})");
        Response::ReturnValue(i64::from(fd))
    }

    /// Open a path that landed in a synthetic mount (Stage 8): directories
    /// become enumerable `SynthDir`s; /proc and /sys files are generated
    /// `MemFile`s; /dev nodes are the virtual devices.
    fn open_synth(
        &self,
        t: &Task,
        kind: crate::fs::SynthKind,
        rel: &str,
        flags: u32,
        gofer_flags: u32,
    ) -> Response {
        let cloexec = flags & O_CLOEXEC != 0;
        let status = flags
            & (libc::O_ACCMODE as u32 | avisor_abi::poll::O_NONBLOCK | avisor_abi::poll::O_APPEND);
        if procfs::is_dir(kind, rel) {
            let fd = t.proc_.files.lock().unwrap().install_flags(
                FdEntry::SynthDir {
                    kind,
                    rel: rel.to_string(),
                    offset: std::sync::Arc::new(std::sync::Mutex::new(0)),
                },
                cloexec,
                status,
            );
            trace!("openat({kind:?}/{rel}) -> fd {fd} (synthetic dir)");
            return Response::ReturnValue(i64::from(fd));
        }
        match kind {
            crate::fs::SynthKind::Proc | crate::fs::SynthKind::Sys => {
                procfs::open_path(self, t, kind, rel, flags, 0)
            }
            crate::fs::SynthKind::Dev => match rel {
                // /dev/null and /dev/zero: virtual devices, no host node.
                "null" | "zero" => {
                    let entry = FdEntry::NullDev {
                        zero: rel == "zero",
                    };
                    let fd = t
                        .proc_
                        .files
                        .lock()
                        .unwrap()
                        .install_flags(entry, cloexec, status);
                    trace!("openat(/dev/{rel}) -> fd {fd} (virtual device)");
                    Response::ReturnValue(i64::from(fd))
                }
                // /dev/tty: the session's controlling terminal, opened on
                // the host by the supervisor (see FdEntry::Tty). Managed exec
                // processes instead duplicate their retained PTY slave,
                // because the detached Sentry has no controlling terminal.
                // ENXIO when neither source exists, like a native session.
                "tty" => {
                    let host_flags =
                        (gofer_flags & (libc::O_ACCMODE as u32)) | libc::O_NOCTTY as u32;
                    let retained = t.proc_.controlling_tty.lock().unwrap().clone();
                    let host_fd = if let Some(terminal) = retained {
                        use std::os::fd::AsRawFd;
                        // SAFETY: fcntl duplicates the live retained PTY
                        // descriptor; FdEntry::Tty owns the returned copy.
                        unsafe {
                            libc::fcntl(terminal.host_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0)
                        }
                    } else {
                        // SAFETY: foreground `run` keeps the supervisor in
                        // the invoking terminal session; the returned fd is
                        // owned by the new fd-table entry.
                        unsafe { libc::open(c"/dev/tty".as_ptr(), host_flags as i32) }
                    };
                    if host_fd < 0 {
                        return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
                    }
                    let fd = t.proc_.files.lock().unwrap().install_flags(
                        FdEntry::Tty { host_fd },
                        cloexec,
                        status,
                    );
                    trace!("openat(/dev/tty) -> fd {fd} (host fd {host_fd})");
                    Response::ReturnValue(i64::from(fd))
                }
                _ => Response::ReturnErrno(errno::ENOENT),
            },
        }
    }

    /// Open a Stage 16 special single-file mount: an injected /etc file
    /// (read-only in-memory content, like runc's managed binds) or a masked
    /// path (the /dev/null device, whose writes vanish — that is exactly
    /// what binding /dev/null over a file does natively).
    fn open_special_file(
        &self,
        t: &Task,
        resolved: &str,
        special: Result<std::sync::Arc<Vec<u8>>, ()>,
        flags: u32,
    ) -> Response {
        let cloexec = flags & O_CLOEXEC != 0;
        let status = flags
            & (libc::O_ACCMODE as u32 | avisor_abi::poll::O_NONBLOCK | avisor_abi::poll::O_APPEND);
        let accmode = flags & (libc::O_ACCMODE as u32);
        let entry = match special {
            Ok(content) => {
                if accmode != libc::O_RDONLY as u32 || flags & (libc::O_TRUNC as u32) != 0 {
                    return Response::ReturnErrno(errno::EROFS);
                }
                FdEntry::MemFile(std::sync::Arc::new(std::sync::Mutex::new(
                    crate::fs::MemFileState {
                        content: (*content).clone(),
                        offset: 0,
                        writable: false,
                    },
                )))
            }
            Err(()) => FdEntry::NullDev { zero: false },
        };
        let fd = t
            .proc_
            .files
            .lock()
            .unwrap()
            .install_flags(entry, cloexec, status);
        trace!("openat({resolved}) -> fd {fd} (container special file)");
        Response::ReturnValue(i64::from(fd))
    }

    /// `getdents64(fd, dirp, count)` — `man 2 getdents64`.
    ///
    /// The Gofer returns raw host `linux_dirent64` records (already the
    /// child's ABI); the Sentry tracks the resume cookie (`d_off` of the
    /// last record) per fd and copies the batch into the child. Synthetic
    /// directories (Stage 8) generate their records in-Sentry.
    async fn sys_getdents64(&self, t: &Task, fd: u64, buf: u64, count: u64) -> Response {
        let fd = fd as u32 as i32;
        let file = {
            let fs = t.proc_.files.lock().unwrap();
            if let Some(FdEntry::SynthDir { kind, rel, offset }) = fs.get(fd) {
                let (kind, rel, offset) = (*kind, rel.clone(), offset.clone());
                drop(fs);
                let entries = match procfs::dir_entries(self, t, kind, &rel) {
                    Ok(e) => e,
                    Err(e) => return Response::ReturnErrno(e),
                };
                let mut cookie = offset.lock().unwrap();
                let data = procfs::dirent_records(&entries, &mut cookie, count as usize);
                drop(cookie);
                if data.is_empty() {
                    return Response::ReturnValue(0); // end of directory
                }
                return match child_mem::write(t.mem_pid(), buf, &data) {
                    Ok(()) => Response::ReturnValue(data.len() as i64),
                    Err(e) => Response::ReturnErrno(errno_of(&e)),
                };
            }
            if let Some(FdEntry::TmpfsDir { node, desc, .. }) = fs.get(fd) {
                let (node, desc) = (node.clone(), desc.clone());
                drop(fs);
                let entries = match crate::tmpfs::readdir_node(&node) {
                    Ok(e) => e,
                    Err(e) => return Response::ReturnErrno(e),
                };
                let mut cookie = desc.lock().unwrap();
                let data = procfs::dirent_records(&entries, &mut cookie, count as usize);
                drop(cookie);
                if data.is_empty() {
                    return Response::ReturnValue(0);
                }
                return match child_mem::write(t.mem_pid(), buf, &data) {
                    Ok(()) => Response::ReturnValue(data.len() as i64),
                    Err(e) => Response::ReturnErrno(errno_of(&e)),
                };
            }
            match fs.get(fd) {
                Some(FdEntry::Dir { file, .. }) => std::sync::Arc::clone(file),
                Some(_) => return Response::ReturnErrno(errno::ENOTDIR),
                None => return Response::ReturnErrno(errno::EBADF),
            }
        };
        // Same cursor discipline as sys_read: the gofer lock serializes the
        // cookie read / readdir / cookie update sequence; the offset leaf
        // lock is only held between awaits.
        let mut gofer = self.gofer.lock().await;
        let cookie = *file.offset.lock().unwrap();
        let data = match gofer
            .readdir(file.fid, cookie, count.min(65536) as u32)
            .await
        {
            Ok(d) => d,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        if data.is_empty() {
            return Response::ReturnValue(0); // end of directory
        }
        // Walk the records to find the last d_off (resume cookie). Record
        // layout: d_ino u64 @0, d_off i64 @8, d_reclen u16 @16, d_type u8 @18.
        let mut pos = 0usize;
        let mut last_off = cookie as i64;
        while pos + 19 <= data.len() {
            let reclen = u16::from_le_bytes([data[pos + 16], data[pos + 17]]) as usize;
            if reclen < 19 || pos + reclen > data.len() {
                break; // malformed tail; stop walking
            }
            last_off = i64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap());
            pos += reclen;
        }
        *file.offset.lock().unwrap() = last_off as u64;
        match child_mem::write(t.mem_pid(), buf, &data) {
            Ok(()) => Response::ReturnValue(data.len() as i64),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `readlinkat(dirfd, path, buf, bufsiz)` — `man 2 readlinkat`.
    async fn sys_readlinkat(
        &self,
        t: &Task,
        dirfd: u64,
        path: u64,
        buf: u64,
        bufsiz: u64,
    ) -> Response {
        // No final follow: the caller wants the link itself.
        let resolved = match self.resolve_path_ex(t, dirfd, path, false).await {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };
        if let Some((kind, rel)) = self.synth_of(&resolved) {
            return procfs::readlink_path(self, t, kind, &rel, buf, bufsiz);
        }
        if let Some((fs, rel)) = self.tmpfs_of(&resolved) {
            let target = match fs.lookup(&rel) {
                Ok(Some(node)) => match &node.kind {
                    crate::tmpfs::TmpfsKind::Symlink(target) => target.clone(),
                    _ => return Response::ReturnErrno(errno::EINVAL),
                },
                Ok(None) => return Response::ReturnErrno(errno::ENOENT),
                Err(e) => return Response::ReturnErrno(e),
            };
            let n = target.len().min(bufsiz as usize);
            return match child_mem::write(t.mem_pid(), buf, &target.as_bytes()[..n]) {
                Ok(()) => Response::ReturnValue(n as i64),
                Err(e) => Response::ReturnErrno(errno_of(&e)),
            };
        }
        // Stage 16: injected /etc files and masks are not symlinks — answer
        // before the Gofer can leak the underlying rootfs file's nature.
        if self.special_file_of(&resolved).is_some() {
            return Response::ReturnErrno(errno::EINVAL);
        }
        let target = match self.gofer.lock().await.readlink(&resolved).await {
            Ok(t) => t,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        // readlink does NOT NUL-terminate; it truncates to bufsiz.
        let bytes = target.as_bytes();
        let n = bytes.len().min(bufsiz as usize);
        match child_mem::write(t.mem_pid(), buf, &bytes[..n]) {
            Ok(()) => Response::ReturnValue(n as i64),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `faccessat(dirfd, path, mode)` — `man 2 faccessat`.
    async fn sys_faccessat(&self, t: &Task, dirfd: u64, path: u64, mode: u64) -> Response {
        let resolved = match self.resolve_path(t, dirfd, path).await {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };
        // Stage 16: injected /etc files (r--, so W_OK fails) and masks
        // (the /dev/null device: everything goes) answer from the plan —
        // the rootfs file beneath may not even exist.
        if let Some(special) = self.special_file_of(&resolved) {
            let w_ok = mode & libc::W_OK as u64 != 0;
            return match special {
                Ok(_) if w_ok => Response::ReturnErrno(errno::EACCES),
                _ => Response::ReturnValue(0),
            };
        }
        match self.gofer.lock().await.access(&resolved, mode as u32).await {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `mkdirat(dirfd, path, mode)` — `man 2 mkdirat`.
    async fn sys_mkdirat(&self, t: &Task, dirfd: u64, path: u64, mode: u64) -> Response {
        let resolved = match self.resolve_path(t, dirfd, path).await {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };
        // The root always exists: `mkdir -p` walks down from `/` expecting
        // EEXIST for it (busybox relies on this).
        if resolved.is_empty() {
            return Response::ReturnErrno(errno::EEXIST);
        }
        // Stage 16: EROFS before any backing store is touched. (Divergence:
        // native returns ENOENT for a missing target on a ro mount; we
        // report the mount policy first — see the Stage 16 doc.)
        if let Err(e) = self.ensure_writable(&resolved) {
            return Response::ReturnErrno(e);
        }
        let mode = statbuf_of(mode) & !*t.proc_.umask.lock().unwrap();
        if let Some((fs, rel)) = self.tmpfs_of(&resolved) {
            return match fs.mkdir(&rel, mode) {
                Ok(()) => Response::ReturnValue(0),
                Err(e) => Response::ReturnErrno(e),
            };
        }
        match self.gofer.lock().await.mkdir(&resolved, mode).await {
            Ok(()) => {
                self.dentry.invalidate(&resolved);
                Response::ReturnValue(0)
            }
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `unlinkat(dirfd, path, flags)` — `man 2 unlinkat` (also `rmdir` via
    /// `AT_REMOVEDIR`).
    async fn sys_unlinkat(&self, t: &Task, dirfd: u64, path: u64, flags: u64) -> Response {
        // No final follow: unlink removes the link, not its target.
        let resolved = match self.resolve_path_ex(t, dirfd, path, false).await {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };
        if flags & 0x200 == 0 && self.unix_sockets.lock().unwrap().unlink_path(&resolved) {
            self.dentry.invalidate(&resolved);
            return Response::ReturnValue(0);
        }
        // Stage 16: unlink/rmdir on a read-only mount is EROFS.
        if let Err(e) = self.ensure_writable(&resolved) {
            return Response::ReturnErrno(e);
        }
        if let Some((fs, rel)) = self.tmpfs_of(&resolved) {
            return match fs.unlink(&rel, flags & 0x200 != 0) {
                Ok(()) => Response::ReturnValue(0),
                Err(e) => Response::ReturnErrno(e),
            };
        }
        match self
            .gofer
            .lock()
            .await
            .unlinkat(&resolved, flags as u32)
            .await
        {
            Ok(()) => {
                self.dentry.invalidate(&resolved);
                Response::ReturnValue(0)
            }
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    // -----------------------------------------------------------------------
    // Memory handlers (Stage 1, unchanged)
    // -----------------------------------------------------------------------

    /// `brk(addr)` — `man 2 brk`. Fully virtualized by the tracker: the
    /// kernel contract is "return the new break, or the current break on
    /// failure — never an errno". Memory is usable because the brk arena was
    /// pre-mapped by the loader.
    fn sys_brk(&self, t: &Task, addr: u64) -> Response {
        let mut mem = t.proc_.mem.lock().unwrap();
        let old = mem.brk.current();
        let new = mem.brk.candidate(addr);
        if new > old {
            // Linux unmaps every page above the break, so growing the heap
            // hands the program freshly zeroed pages. Our brk arena is mapped
            // once at load; without this a shrink followed by a re-grow would
            // expose the previous contents. A fixed static source keeps the
            // zero-fill allocation-free on malloc's growth path.
            static ZEROS: [u8; 8192] = [0; 8192];
            let mut cursor = old;
            while cursor < new {
                let len = (new - cursor).min(ZEROS.len() as u64);
                if crate::child_mem::write(t.mem_pid(), cursor, &ZEROS[..len as usize]).is_err() {
                    // `brk(2)` has no errno to report: leave the break
                    // unchanged and return it, as the kernel does on failure.
                    return Response::ReturnValue(old as i64);
                }
                cursor += len;
            }
        }
        let new = mem.brk.set(new);
        // Keep the VMA table's heap entry at `[base, current)`.
        mem.sync_brk();
        trace!("brk({addr:#x}) -> {new:#x}");
        Response::ReturnValue(new as i64)
    }

    /// `mmap(addr, len, prot, flags, fd, offset)` — `man 2 mmap`.
    ///
    /// Anonymous mappings are allocated from the pre-mapped arena. Stage 6
    /// file mappings snapshot Gofer bytes into pages materialized by the
    /// child-side trusted trampoline; no host file descriptor enters the
    /// sandbox. Writable `MAP_SHARED` is refused because snapshots cannot
    /// propagate dirty pages back to the Gofer.
    async fn sys_mmap(&self, t: &Task, request: MmapRequest) -> Response {
        let MmapRequest {
            address: addr,
            length: len,
            protection: prot,
            flags,
            fd,
            offset: _,
        } = request;
        if len == 0 {
            return Response::ReturnErrno(errno::EINVAL);
        }
        let anonymous = flags & avisor_abi::MAP_ANONYMOUS != 0;
        if !anonymous || fd != -1 {
            return self.sys_file_mmap(t, request).await;
        }
        // Stage 11: MAP_SHARED anonymous mappings live in the shared arena —
        // one physical object every sandbox process sees (the Stage 1
        // private arena would COW them across fork, which is wrong for
        // MAP_SHARED).
        if flags & avisor_abi::MAP_SHARED != 0 {
            return crate::shared::mmap_shared_anon(self, t, avisor_abi::page_ceil(len), prot)
                .await;
        }
        let length = avisor_abi::page_ceil(len);
        if flags & avisor_abi::MAP_FIXED != 0 {
            // Linux requires a page-aligned MAP_FIXED address; the host
            // trampoline would otherwise fail invisibly after we recorded a
            // mapping that does not exist.
            if !addr.is_multiple_of(avisor_abi::PAGE_SIZE) {
                return Response::ReturnErrno(errno::EINVAL);
            }
            let range = crate::mem::Range { start: addr, len: length };
            // Scoped so the guard provably dies before the staging `.await`
            // (the generator liveness analysis treats a branch-local `drop`
            // as "maybe used later" when the variable has later uses).
            {
                let mut mem = t.proc_.mem.lock().unwrap();
                if !mem.mmap_arena.contains(&range) {
                    trace!("mmap MAP_FIXED({addr:#x}, {len:#x}) outside arena -> ENOMEM");
                    return Response::ReturnErrno(errno::ENOMEM);
                }
                if !mem.mmap_arena.is_allocated(&range) && !mem.mmap_arena.alloc_at(range) {
                    return Response::ReturnErrno(errno::ENOMEM);
                }
            }
            // MAP_FIXED anonymous mappings replace old contents with zero
            // pages. ld.so uses this for the BSS tail of a shared object.
            trace!("mmap anonymous MAP_FIXED({addr:#x}, {len:#x}) -> staged zero mapping");
            let response = crate::exec::stage_file_mmap(t, addr, length, prot, &[]).await;
            if response.is_staged() {
                // `map` has MAP_FIXED semantics: it splits away whatever the
                // replaced range covered before recording the new VMA.
                t.proc_.mem.lock().unwrap().map(
                    crate::mem::Range { start: addr, len: length },
                    prot,
                    crate::mem::Backing::Anonymous,
                );
            }
            return response;
        }
        let allocated = {
            let mut mem = t.proc_.mem.lock().unwrap();
            mem.mmap_arena.alloc(len)
        };
        match allocated {
            Some(base) => {
                // A virtual munmap leaves the arena's host VMA in place, so
                // a reused range may still contain old bytes or read-only
                // protections from a file mapping. Linux MAP_ANONYMOUS must
                // return fresh zero pages with exactly `prot`; rematerialize
                // the range through the child trampoline on every allocation.
                trace!("mmap anonymous(len={len:#x}, prot={prot:#x}) -> staged {base:#x}");
                let response = crate::exec::stage_file_mmap(t, base, length, prot, &[]).await;
                if response.is_staged() {
                    t.proc_.mem.lock().unwrap().map(
                        crate::mem::Range { start: base, len: length },
                        prot,
                        crate::mem::Backing::Anonymous,
                    );
                }
                response
            }
            None => {
                trace!("mmap(len={len:#x}): arena exhausted -> ENOMEM");
                Response::ReturnErrno(errno::ENOMEM)
            }
        }
    }

    /// Materialize a Gofer-backed file mapping through the reserved-signal
    /// trampoline. This mirrors Linux `mmap(2)` address/offset validation,
    /// but implements file contents as a point-in-time snapshot.
    async fn sys_file_mmap(&self, t: &Task, request: MmapRequest) -> Response {
        let MmapRequest {
            address: addr,
            length: len,
            protection: prot,
            flags,
            fd,
            offset,
        } = request;
        if !offset.is_multiple_of(avisor_abi::PAGE_SIZE) {
            return Response::ReturnErrno(errno::EINVAL);
        }
        let private = flags & avisor_abi::MAP_PRIVATE != 0;
        let shared = flags & avisor_abi::MAP_SHARED != 0;
        if private == shared {
            return Response::ReturnErrno(errno::EINVAL);
        }
        let file = {
            let files = t.proc_.files.lock().unwrap();
            match files.get(fd) {
                Some(FdEntry::File { file, path }) => (std::sync::Arc::clone(file), path.clone()),
                Some(FdEntry::Dir { .. }) => return Response::ReturnErrno(errno::EACCES),
                Some(_) => return Response::ReturnErrno(errno::ENODEV),
                None => return Response::ReturnErrno(errno::EBADF),
            }
        };
        let (file, path) = file;

        let mapped_len = avisor_abi::page_ceil(len);
        // Stage 11: MAP_SHARED file mappings go through the page cache —
        // coherent across processes via the shared arena, with write-back.
        // (Linux requires the fd to be open for write for a writable shared
        // mapping; the write-back path re-opens O_WRONLY and drops dirty
        // pages if the file is gone, so the check is best-effort — documented.)
        if shared {
            return crate::shared::mmap_shared_file(
                self, t, file.fid, &path, offset, mapped_len, prot,
            )
            .await;
        }
        if mapped_len > crate::exec::STAGING_LEN - crate::exec::DATA_OFF {
            return Response::ReturnErrno(errno::ENOMEM);
        }
        let fixed = flags & avisor_abi::MAP_FIXED != 0;
        let mapped_address = {
            let mut memory = t.proc_.mem.lock().unwrap();
            if fixed {
                if !addr.is_multiple_of(avisor_abi::PAGE_SIZE) {
                    return Response::ReturnErrno(errno::EINVAL);
                }
                let range = crate::mem::Range {
                    start: addr,
                    len: mapped_len,
                };
                if !memory.mmap_arena.contains(&range) {
                    return Response::ReturnErrno(errno::ENOMEM);
                }
                // ld.so overlays segment mappings onto a previously reserved
                // file span. If the range was free, claim it; if it was
                // already allocated, MAP_FIXED intentionally replaces it.
                if !memory.mmap_arena.is_allocated(&range) && !memory.mmap_arena.alloc_at(range) {
                    return Response::ReturnErrno(errno::ENOMEM);
                }
                addr
            } else {
                match memory.mmap_arena.alloc(mapped_len) {
                    Some(address) => address,
                    None => return Response::ReturnErrno(errno::ENOMEM),
                }
            }
        };
        let mut data = Vec::with_capacity(len as usize);
        let mut cursor = 0u64;
        while cursor < len {
            let count = (len - cursor).min(1024 * 1024) as u32;
            match self
                .gofer
                .lock()
                .await
                .read(file.fid, offset + cursor, count)
                .await
            {
                Ok(chunk) => {
                    let chunk_len = chunk.len() as u64;
                    data.extend_from_slice(&chunk);
                    cursor += chunk_len;
                    // 9P's negotiated message size may make a successful
                    // Tread shorter than `count`; only an empty reply is EOF.
                    if chunk_len == 0 {
                        break;
                    }
                }
                Err(error) => {
                    t.proc_
                        .mem
                        .lock()
                        .unwrap()
                        .mmap_arena
                        .free(crate::mem::Range {
                            start: mapped_address,
                            len: mapped_len,
                        });
                    return Response::ReturnErrno(errno_of(&error));
                }
            }
        }

        let response = crate::exec::stage_file_mmap(t, mapped_address, mapped_len, prot, &data).await;
        if response.is_staged() {
            // A private file mapping is a point-in-time snapshot of Gofer
            // bytes, not a live page-cache attachment (Stage 6): record the
            // source extent so a checkpoint can re-read or dump it.
            t.proc_.mem.lock().unwrap().map(
                crate::mem::Range { start: mapped_address, len: mapped_len },
                prot,
                crate::mem::Backing::File {
                    path,
                    offset,
                    shared: false,
                },
            );
        }
        response
    }

    /// `munmap(addr, len)` — `man 2 munmap`. Arena ranges are virtual frees;
    /// non-arena ranges CONTINUE; partial overlaps are malformed.
    async fn sys_munmap(&self, t: &Task, addr: u64, len: u64) -> Response {
        if len == 0 || addr != avisor_abi::page_floor(addr) {
            return Response::ReturnErrno(errno::EINVAL);
        }
        // Linux rounds a non-page-aligned length up before removing VMAs.
        // Keep the allocator operation on that same normalized interval:
        // callers such as ldconfig pass the exact file size back to munmap,
        // while mmap reserved a page-rounded shared-cache extent.
        let Some(rounded_input) = len.checked_add(avisor_abi::PAGE_SIZE - 1) else {
            return Response::ReturnErrno(errno::EINVAL);
        };
        let mapped_len = avisor_abi::page_floor(rounded_input);
        if addr.checked_add(mapped_len).is_none() {
            return Response::ReturnErrno(errno::EINVAL);
        }
        // Stage 11: shared-arena ranges go to the shared allocator / page
        // cache (write-back + refcount).
        if crate::shared::contains(addr, mapped_len) {
            return crate::shared::munmap(self, t, addr, mapped_len).await;
        }
        let range = crate::mem::Range {
            start: addr,
            len: mapped_len,
        };
        let mut mem = t.proc_.mem.lock().unwrap();
        if mem.mmap_arena.contains(&range) {
            // Drop the VMA records first: `munmap` succeeds even on a hole,
            // and a stale record must not survive into a later reuse of the
            // range.
            mem.unmap(range);
            if mem.mmap_arena.is_allocated(&range) {
                mem.mmap_arena.free(range);
            }
            trace!("munmap({addr:#x}, {len:#x}) -> virtual free ({mapped_len:#x} rounded)");
            return Response::ReturnValue(0);
        }
        let brk_arena = mem.brk.arena();
        if brk_arena.overlaps(&range) || mem.mmap_arena.bounds().overlaps(&range) {
            trace!("munmap({addr:#x}, {len:#x}) partially overlaps an arena -> EINVAL");
            return Response::ReturnErrno(errno::EINVAL);
        }
        drop(mem);
        Response::Continue
    }

    /// `mprotect(addr, len, prot)` — `man 2 mprotect`.
    ///
    /// The mapping belongs to the real sandbox process, so CONTINUE lets the
    /// host kernel enforce alignment, mapped-range, and architecture-specific
    /// permission rules. Executable anonymous pages are allowed: V8 and other
    /// JIT runtimes reserve writable code ranges and later add `PROT_EXEC`.
    ///
    /// The Sentry records the new protection in its VMA table. The record is
    /// necessarily optimistic (the host applies the change asynchronously
    /// after CONTINUE); it exists so a checkpoint can describe the mapping.
    fn sys_mprotect(&self, t: &Task, addr: u64, len: u64, prot: u64) -> Response {
        if len != 0 {
            t.proc_
                .mem
                .lock()
                .unwrap()
                .protect(crate::mem::Range { start: addr, len }, prot as u32);
        }
        Response::Continue
    }
}

/// Build a minimal zeroed `struct stat` with the given mode/type and size —
/// the Sentry's synthesized fds (sockets, pollables, /proc files) have no
/// Gofer stat, and glibc mostly checks `st_mode`/`st_size`.
pub(crate) fn fake_stat(mode: u32, size: u64) -> Vec<u8> {
    // SAFETY: zeroed stat is a valid value to fill fields of.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    st.st_mode = mode as libc::mode_t;
    st.st_size = size as i64;
    // SAFETY: reading the bytes of a valid struct stat.
    unsafe {
        std::slice::from_raw_parts(
            &st as *const libc::stat as *const u8,
            size_of::<libc::stat>(),
        )
    }
    .to_vec()
}

/// The mode argument is a C `int` in all *at syscalls: decode at 32-bit
/// width so zero-extended garbage from the child cannot set high bits.
fn statbuf_of(mode: u64) -> u32 {
    mode as u32
}

/// Validate and copy one Gofer-provided native `struct statfs`.
///
/// A short or oversized payload indicates a protocol/ABI mismatch and maps
/// to `EIO`; child-memory faults retain the errno reported by `process_vm_writev`.
fn write_statfs(t: &Task, statbuf: u64, bytes: &[u8]) -> Response {
    if bytes.len() != size_of::<libc::statfs>() {
        return Response::ReturnErrno(errno::EIO);
    }
    match child_mem::write(t.mem_pid(), statbuf, bytes) {
        Ok(()) => Response::ReturnValue(0),
        Err(error) => Response::ReturnErrno(errno_of(&error)),
    }
}

/// Extract a positive errno from an io::Error, defaulting to EINVAL.
pub(crate) fn errno_of(e: &io::Error) -> i32 {
    e.raw_os_error().unwrap_or(errno::EINVAL)
}

/// Human-readable name for trace lines; unknown numbers print as `sys_N`.
fn syscall_name(nr: i32) -> String {
    let name = match nr {
        SYS_READ => "read",
        SYS_WRITE => "write",
        SYS_CLOSE => "close",
        SYS_CLOSE_RANGE => "close_range",
        SYS_LSEEK => "lseek",
        SYS_FSTAT => "fstat",
        SYS_STAT => "stat",
        SYS_LSTAT => "lstat",
        SYS_STATFS => "statfs",
        SYS_FSTATFS => "fstatfs",
        SYS_MMAP => "mmap",
        SYS_MPROTECT => "mprotect",
        SYS_MUNMAP => "munmap",
        SYS_BRK => "brk",
        SYS_IOCTL => "ioctl",
        SYS_WRITEV => "writev",
        SYS_ACCESS => "access",
        SYS_GETPID => "getpid",
        SYS_SOCKET => "socket",
        SYS_SOCKETPAIR => "socketpair",
        SYS_CONNECT => "connect",
        SYS_ACCEPT => "accept",
        SYS_SENDTO => "sendto",
        SYS_RECVFROM => "recvfrom",
        SYS_SENDMSG => "sendmsg",
        SYS_SENDMMSG => "sendmmsg",
        SYS_RECVMSG => "recvmsg",
        SYS_SHUTDOWN => "shutdown",
        SYS_BIND => "bind",
        SYS_LISTEN => "listen",
        SYS_GETSOCKNAME => "getsockname",
        SYS_GETPEERNAME => "getpeername",
        SYS_SETSOCKOPT => "setsockopt",
        SYS_GETSOCKOPT => "getsockopt",
        SYS_POLL => "poll",
        SYS_PPOLL => "ppoll",
        SYS_EXIT => "exit",
        SYS_UNAME => "uname",
        SYS_SETHOSTNAME => "sethostname",
        SYS_SETDOMAINNAME => "setdomainname",
        SYS_READLINK => "readlink",
        SYS_GETUID => "getuid",
        SYS_GETGID => "getgid",
        SYS_GETEUID => "geteuid",
        SYS_GETEGID => "getegid",
        SYS_GETPPID => "getppid",
        SYS_ARCH_PRCTL => "arch_prctl",
        SYS_GETTID => "gettid",
        SYS_GETDENTS64 => "getdents64",
        SYS_EXIT_GROUP => "exit_group",
        SYS_OPEN => "open",
        SYS_CREAT => "creat",
        SYS_OPENAT => "openat",
        SYS_MKDIRAT => "mkdirat",
        SYS_NEWFSTATAT => "newfstatat",
        SYS_UNLINKAT => "unlinkat",
        SYS_READLINKAT => "readlinkat",
        SYS_FACCESSAT => "faccessat",
        SYS_SET_TID_ADDRESS => "set_tid_address",
        SYS_SET_ROBUST_LIST => "set_robust_list",
        SYS_RSEQ => "rseq",
        SYS_GETRANDOM => "getrandom",
        SYS_CLOCK_GETTIME => "clock_gettime",
        SYS_CLOCK_GETRES => "clock_getres",
        SYS_GETITIMER => "getitimer",
        SYS_SETITIMER => "setitimer",
        SYS_TIMER_CREATE => "timer_create",
        SYS_TIMER_SETTIME => "timer_settime",
        SYS_TIMER_GETTIME => "timer_gettime",
        SYS_TIMER_GETOVERRUN => "timer_getoverrun",
        SYS_TIMER_DELETE => "timer_delete",
        SYS_TIME => "time",
        SYS_GETTIMEOFDAY => "gettimeofday",
        SYS_NANOSLEEP => "nanosleep",
        SYS_CLOCK_NANOSLEEP => "clock_nanosleep",
        SYS_PRLIMIT64 => "prlimit64",
        SYS_FACCESSAT2 => "faccessat2",
        SYS_CLONE => "clone",
        SYS_FORK => "fork",
        SYS_VFORK => "vfork",
        SYS_EXECVE => "execve",
        SYS_WAIT4 => "wait4",
        SYS_WAITID => "waitid",
        SYS_KILL => "kill",
        SYS_TKILL => "tkill",
        SYS_TGKILL => "tgkill",
        SYS_RT_SIGACTION => "rt_sigaction",
        SYS_RT_SIGPROCMASK => "rt_sigprocmask",
        SYS_RT_SIGPENDING => "rt_sigpending",
        SYS_RT_SIGTIMEDWAIT => "rt_sigtimedwait",
        SYS_RT_SIGRETURN => "rt_sigreturn",
        SYS_RT_SIGSUSPEND => "rt_sigsuspend",
        SYS_SIGALTSTACK => "sigaltstack",
        SYS_PIPE => "pipe",
        SYS_PIPE2 => "pipe2",
        SYS_DUP => "dup",
        SYS_DUP2 => "dup2",
        SYS_DUP3 => "dup3",
        SYS_FCNTL => "fcntl",
        SYS_CHDIR => "chdir",
        SYS_FCHDIR => "fchdir",
        SYS_GETCWD => "getcwd",
        SYS_UMASK => "umask",
        SYS_EVENTFD2 => "eventfd2",
        SYS_TIMERFD_CREATE => "timerfd_create",
        SYS_TIMERFD_SETTIME => "timerfd_settime",
        SYS_TIMERFD_GETTIME => "timerfd_gettime",
        SYS_SIGNALFD4 => "signalfd4",
        SYS_EPOLL_CREATE1 => "epoll_create1",
        SYS_EPOLL_CREATE => "epoll_create",
        SYS_EPOLL_CTL => "epoll_ctl",
        SYS_EPOLL_WAIT => "epoll_wait",
        SYS_EPOLL_PWAIT => "epoll_pwait",
        SYS_EPOLL_PWAIT2 => "epoll_pwait2",
        SYS_ACCEPT4 => "accept4",
        SYS_CLONE3 => "clone3",
        SYS_FSYNC => "fsync",
        SYS_FDATASYNC => "fdatasync",
        SYS_TRUNCATE => "truncate",
        SYS_UTIMES => "utimes",
        SYS_UTIMENSAT => "utimensat",
        SYS_FTRUNCATE => "ftruncate",
        SYS_RENAME => "rename",
        SYS_SYMLINK => "symlink",
        SYS_CHMOD => "chmod",
        SYS_FCHMOD => "fchmod",
        SYS_CHOWN => "chown",
        SYS_FCHOWN => "fchown",
        SYS_LCHOWN => "lchown",
        SYS_GETXATTR => "getxattr",
        SYS_LGETXATTR => "lgetxattr",
        SYS_FGETXATTR => "fgetxattr",
        SYS_LISTXATTR => "listxattr",
        SYS_LLISTXATTR => "llistxattr",
        SYS_FLISTXATTR => "flistxattr",
        SYS_FCHOWNAT => "fchownat",
        SYS_RENAMEAT => "renameat",
        SYS_SYMLINKAT => "symlinkat",
        SYS_FCHMODAT => "fchmodat",
        SYS_RENAMEAT2 => "renameat2",
        SYS_STATX => "statx",
        SYS_FCHMODAT2 => "fchmodat2",
        SYS_SYNCFS => "syncfs",
        SYS_READV => "readv",
        SYS_PREAD64 => "pread64",
        SYS_PWRITE64 => "pwrite64",
        SYS_SELECT => "select",
        SYS_PSELECT6 => "pselect6",
        SYS_MREMAP => "mremap",
        SYS_MSYNC => "msync",
        SYS_MADVISE => "madvise",
        SYS_FADVISE64 => "fadvise64",
        SYS_FLOCK => "flock",
        SYS_MKDIR => "mkdir",
        SYS_RMDIR => "rmdir",
        SYS_LINK => "link",
        SYS_UNLINK => "unlink",
        SYS_LINKAT => "linkat",
        SYS_SETUID => "setuid",
        SYS_SETGID => "setgid",
        SYS_SETREUID => "setreuid",
        SYS_SETREGID => "setregid",
        SYS_SETRESUID => "setresuid",
        SYS_SETRESGID => "setresgid",
        SYS_GETRESUID => "getresuid",
        SYS_GETRESGID => "getresgid",
        SYS_SETFSUID => "setfsuid",
        SYS_SETFSGID => "setfsgid",
        SYS_GETGROUPS => "getgroups",
        SYS_SETGROUPS => "setgroups",
        SYS_SYSINFO => "sysinfo",
        SYS_GETRLIMIT => "getrlimit",
        SYS_SETRLIMIT => "setrlimit",
        SYS_PRCTL => "prctl",
        SYS_SCHED_SETPARAM => "sched_setparam",
        SYS_SCHED_GETPARAM => "sched_getparam",
        SYS_SCHED_SETSCHEDULER => "sched_setscheduler",
        SYS_SCHED_GETSCHEDULER => "sched_getscheduler",
        SYS_CAPGET => "capget",
        SYS_CAPSET => "capset",
        SYS_GETPRIORITY => "getpriority",
        SYS_SETPRIORITY => "setpriority",
        SYS_SCHED_SETAFFINITY => "sched_setaffinity",
        SYS_SCHED_GETAFFINITY => "sched_getaffinity",
        SYS_GETCPU => "getcpu",
        SYS_MEMFD_CREATE => "memfd_create",
        SYS_MOUNT => "mount",
        SYS_UMOUNT2 => "umount2",
        SYS_UNSHARE => "unshare",
        SYS_SETNS => "setns",
        SYS_SCHED_YIELD => "sched_yield",
        SYS_TIMES => "times",
        SYS_GETRUSAGE => "getrusage",
        SYS_GETPGID => "getpgid",
        SYS_SETPGID => "setpgid",
        SYS_GETPGRP => "getpgrp",
        SYS_SETSID => "setsid",
        SYS_GETSID => "getsid",
        _ => return format!("sys_{nr}"),
    };
    name.to_string()
}
