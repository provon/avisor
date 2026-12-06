//! The `ioctl(2)` framework (Stage 5): per-fd-kind dispatch.
//!
//! **Native mechanism.** `ioctl` is the Unix junk drawer: every fd kind
//! answers its own request set — terminals take `TCGETS`/`TCSETS`/`TIOCGWINSZ`/
//! `TIOCGPGRP` (termios, window size, job control), pipes answer `FIONREAD`
//! with their buffered byte count and take `FIONBIO`, sockets take
//! `FIONBIO`/`FIOASYNC` and `FIONREAD`, regular files answer `FIONREAD` with
//! `size - position`. An
//! unknown request on any fd fails `ENOTTY`; a request valid for another fd
//! kind usually fails `ENOTTY` too (`man 2 ioctl` documents no generic
//! behavior — it is whatever `f_op->unlocked_ioctl` does).
//!
//! **gVisor's approach.** The Sentry implements a full terminal in user
//! space (`pkg/sentry/fsimpl/devpts`, `pkg/sentry/fs/tty.go`): guest termios
//! and window size live in the Sentry, ioctls never reach a host tty, and a
//! pty pair is two endpoints of Sentry state. Pass-through to a host
//! terminal would leak host state into the sandbox and let the guest mutate
//! the Sentry's own console.
//!
//! **Our approach.** We do not build a devpts (a later stage could). Instead
//! the dispatch mirrors the kernel's per-kind table, and stdio entries —
//! which Stage 1 defined as "the supervisor's identically-numbered fds" —
//! CONTINUE the *known terminal group* plus `FIONBIO` so the real host fd
//! answers when it is a terminal or pipe. Arbitrary ioctls are never
//! forwarded: only the enumerated terminal set, so the guest cannot probe
//! or mutate the host fd with requests we did not vet. Divergences from
//! gVisor, recorded in `docs/design/stage-5-boundaries.md`: guest termios
//! changes mutate the CLI's terminal when stdio is a tty (no devpts to
//! isolate them; the supervisor restores the termios around interactive
//! runs), and terminal state is host-wide rather than per-session.

use avisor_abi::errno;

use crate::child_mem;
use crate::fs::FdEntry;
use crate::handlers::{Kernel, errno_of};
use crate::seccomp::Response;
use crate::task::Task;
use crate::trace;

// -- Terminal ioctls (asm-generic/ioctls.h numbers, valid on x86_64). --------
/// Get termios.
const TCGETS: u64 = 0x5401;
/// Set termios (also TCSADRAIN/TCSAFLUSH: no input queue of our own to drain,
/// and the real terminal handles draining when stdio is a tty).
const TCSETS: u64 = 0x5402;
const TCSETSW: u64 = 0x5403;
const TCSETSF: u64 = 0x5404;
/// Exclusive-mode latch.
const TIOCEXCL: u64 = 0x540C;
const TIOCNXCL: u64 = 0x540D;
/// Foreground process group (job control).
const TIOCGPGRP: u64 = 0x540F;
const TIOCSPGRP: u64 = 0x5410;
/// Window size.
const TIOCGWINSZ: u64 = 0x5413;
const TIOCSWINSZ: u64 = 0x5414;
/// Controlling session id.
const TIOCGSID: u64 = 0x5429;

// -- Generic fd ioctls (asm-generic). ----------------------------------------
/// Readable byte count. `TIOCINQ` is the same number.
const FIONREAD: u64 = 0x541B;
/// Set/clear nonblocking on the open description (arg: `int *`).
const FIONBIO: u64 = 0x5421;
/// Async I/O notification — accepted as a no-op (we never send SIGIO).
const FIOASYNC: u64 = 0x5452;

/// Number of control characters in Linux's x86-64 `TCGETS` wire structure.
///
/// This is deliberately not `libc::NCCS`: glibc exposes 32 entries in its
/// userspace `struct termios`, while the kernel ioctl ABI contains 19.
const KERNEL_NCCS: usize = 19;
/// Size of the x86-64 kernel `struct termios` consumed by `TCGETS`/`TCSETS`.
const KERNEL_TERMIOS_SIZE: usize = 4 * 4 + 1 + KERNEL_NCCS;

/// The terminal requests that stdio/real fds may CONTINUE to the host. The
/// guest cannot execute any other ioctl against a host fd: everything
/// outside this list is answered `ENOTTY` without touching the kernel.
const TERMINAL_CONTINUE: [u64; 12] = [
    TCGETS, TCSETS, TCSETSW, TCSETSF, TIOCEXCL, TIOCNXCL, TIOCGPGRP, TIOCSPGRP, TIOCGWINSZ,
    TIOCSWINSZ, TIOCGSID, FIONREAD,
];

/// Terminal requests whose payload contains a process or session ID.
///
/// These requests must never `CONTINUE` on an identity fd after Stage 19:
/// the host terminal stores real IDs, while the guest ABI exposes virtual
/// IDs. The Sentry performs the host ioctl and translates the payload.
const TERMINAL_PID_REQUESTS: [u64; 3] = [TIOCGPGRP, TIOCSPGRP, TIOCGSID];

/// `ioctl(fd, request, arg)` — route by fd kind.
///
/// # Errors
/// `EBADF` (unknown fd), `EFAULT` (unreadable `FIONBIO` arg or unwritable
/// output buffer), `ENOTTY` (request the fd kind does not take), `EINVAL`
/// (malformed argument); terminal requests on stdio CONTINUE and so take
/// their errors from the real kernel.
pub async fn sys_ioctl(k: &Kernel, t: &Task, fd: u64, request: u64, arg: u64) -> Response {
    let fd = fd as u32 as i32;
    // The fd-table guard is scoped to this snapshot: std guards are not
    // `Send`, and the regular-file FIONREAD path below must `.await` on the
    // Gofer. Acting on a cloned slot is what the pre-tokio arms already did
    // (they dropped the guard before every side effect); arms that mutate
    // the table re-lock it themselves.
    let slot = {
        let files = t.proc_.files.lock().unwrap();
        let Some(slot) = files.slot(fd) else {
            return Response::ReturnErrno(errno::EBADF);
        };
        slot.clone()
    };
    if matches!(
        slot.entry,
        FdEntry::UnixStream(_) | FdEntry::UnixDatagram(_) | FdEntry::UnixSocket(_)
    ) {
        if request == FIONBIO {
            let nonblocking = match read_i32(t, arg) {
                Ok(value) => value != 0,
                Err(error) => return Response::ReturnErrno(error),
            };
            let mut files = t.proc_.files.lock().unwrap();
            let Some(slot) = files.slot_mut(fd) else {
                return Response::ReturnErrno(errno::EBADF);
            };
            const O_NONBLOCK: u32 = 0o4000;
            if nonblocking {
                slot.status |= O_NONBLOCK;
            } else {
                slot.status &= !O_NONBLOCK;
            }
            trace!("ioctl FIONBIO Unix socket fd={fd} nonblock={nonblocking}");
            return Response::ReturnValue(0);
        }
        if request == FIOASYNC {
            return Response::ReturnValue(0);
        }
        if request == FIONREAD {
            let pending = match &slot.entry {
                FdEntry::UnixStream(endpoint) => endpoint.incoming.lock().unwrap().buf.len() as i32,
                FdEntry::UnixDatagram(endpoint) => endpoint
                    .incoming
                    .lock()
                    .unwrap()
                    .packets
                    .front()
                    .map_or(0, |packet| packet.data.len() as i32),
                // A listener has no connected receive queue. Linux returns
                // zero until accept creates a connected open description.
                FdEntry::UnixSocket(_) => 0,
                _ => unreachable!("Unix socket kind checked above"),
            };
            return write_i32(t, arg, pending);
        }
        return Response::ReturnErrno(errno::ENOTTY);
    }
    // Regular files: FIONREAD reports size − position, like the kernel's
    // generic path; no other request exists for files. Hoisted out of the
    // match below so the Gofer await happens with no table guard held.
    if let FdEntry::File { file, .. } = &slot.entry {
        if request != FIONREAD {
            return Response::ReturnErrno(errno::ENOTTY);
        }
        let file = std::sync::Arc::clone(file);
        let stat = match k.gofer.lock().await.getattr_fid(file.fid).await {
            Ok(s) => s,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        // x86_64 struct stat: st_size (i64) at byte offset 48.
        let size = stat
            .get(48..56)
            .and_then(|b| b.try_into().ok())
            .map(i64::from_le_bytes)
            .unwrap_or(0);
        let pos = *file.offset.lock().unwrap() as i64;
        let pending = (size - pos).max(0) as i32;
        return write_i32(t, arg, pending);
    }
    match &slot.entry {
        // Pre-jump real fds are identically numbered by definition: the
        // vetted terminal set and generic nonblocking toggle execute for
        // real on the identity descriptor.
        FdEntry::RealFd { .. } => {
            if TERMINAL_PID_REQUESTS.contains(&request) {
                return tty_ioctl_via_host(k, t, fd, request, arg);
            }
            if TERMINAL_CONTINUE.contains(&request) || request == FIONBIO {
                trace!("ioctl fd={fd} req={request:#x} -> CONTINUE (identity fd)");
                Response::Continue
            } else {
                Response::ReturnErrno(errno::ENOTTY)
            }
        }
        // Stdio: CONTINUE only while the identity rule holds (fd ==
        // host_fd). A dup of a stdio fd breaks the identity — CONTINUE
        // would execute on a nonexistent real descriptor — so the
        // supervisor performs the ioctl on the stored host fd instead,
        // exactly like FdEntry::Tty.
        FdEntry::Stdio { host_fd } => {
            let host_fd = *host_fd;
            if host_fd == fd {
                if TERMINAL_PID_REQUESTS.contains(&request) {
                    return tty_ioctl_via_host(k, t, host_fd, request, arg);
                }
                if TERMINAL_CONTINUE.contains(&request) || request == FIONBIO {
                    trace!("ioctl fd={fd} req={request:#x} -> CONTINUE (identity fd)");
                    return Response::Continue;
                }
                return Response::ReturnErrno(errno::ENOTTY);
            }
            tty_ioctl_via_host(k, t, host_fd, request, arg)
        }
        // /dev/tty: the virtual fd number is not the host fd, so CONTINUE
        // would hit the wrong descriptor — the supervisor performs the
        // terminal ioctl on the host /dev/tty and copies the result.
        FdEntry::Tty { host_fd } => {
            let host_fd = *host_fd;
            tty_ioctl_via_host(k, t, host_fd, request, arg)
        }
        // Regular files were handled before this match (the Gofer await
        // cannot hold the table guard).
        FdEntry::File { .. } => unreachable!("regular-file FIONREAD handled above"),
        // A pipe's buffered byte count and nonblocking state are visible
        // through either end, matching Linux's generic pipe ioctls.
        FdEntry::PipeRead { inner } | FdEntry::PipeWrite { inner } => {
            if request == FIONREAD {
                let pending = inner.queue.lock().unwrap().buf.len() as i32;
                return write_i32(t, arg, pending);
            }
            if request != FIONBIO {
                return Response::ReturnErrno(errno::ENOTTY);
            }
            let nonblocking = match read_i32(t, arg) {
                Ok(value) => value != 0,
                Err(error) => return Response::ReturnErrno(error),
            };
            let mut files = t.proc_.files.lock().unwrap();
            let slot = files.slot_mut(fd).expect("pipe slot present");
            const O_NONBLOCK: u32 = 0o4000;
            if nonblocking {
                slot.status |= O_NONBLOCK;
            } else {
                slot.status &= !O_NONBLOCK;
            }
            trace!("ioctl FIONBIO pipe fd={fd} nonblock={nonblocking}");
            Response::ReturnValue(0)
        }
        FdEntry::Socket(entry) => socket_ioctl(k, t, fd, request, arg, entry),
        // Sentry-synthesized in-memory files (/proc stubs, memfd, Stage 16
        // bind files) behave like regular files for FIONREAD: bytes from
        // the cursor to the end (the kernel's generic_file fionread).
        FdEntry::MemFile(state) => {
            if request != FIONREAD {
                return Response::ReturnErrno(errno::ENOTTY);
            }
            let st = state.lock().unwrap();
            let pending = (st.content.len() as i64 - st.offset as i64).max(0) as i32;
            drop(st);
            write_i32(t, arg, pending)
        }
        // Directories and the Sentry-synthesized fd kinds answer no ioctls.
        _ => Response::ReturnErrno(errno::ENOTTY),
    }
}

/// Socket ioctls: `FIONBIO` mirrors the flag into the slot status (and the
/// socket entry, which carries its own copy — see `sys_fcntl`), `FIOASYNC`
/// is a documented no-op, `FIONREAD` reports the TCP receive queue or the
/// size of the next UDP datagram.
fn socket_ioctl(
    k: &Kernel,
    t: &Task,
    fd: i32,
    request: u64,
    arg: u64,
    entry: &crate::fs::SocketEntry,
) -> Response {
    match request {
        FIONBIO => {
            let arg = match read_i32(t, arg) {
                Ok(v) => v,
                Err(e) => return Response::ReturnErrno(e),
            };
            let mut files = t.proc_.files.lock().unwrap();
            let slot = files.slot_mut(fd).expect("socket slot present");
            // FIONBIO semantics: arg != 0 sets O_NONBLOCK, 0 clears it.
            const O_NONBLOCK: u32 = 0o4000;
            if arg != 0 {
                slot.status |= O_NONBLOCK;
            } else {
                slot.status &= !O_NONBLOCK;
            }
            if let FdEntry::Socket(sock) = &mut slot.entry {
                sock.nonblocking = arg != 0;
            }
            trace!("ioctl FIONBIO fd={fd} nonblock={}", arg != 0);
            Response::ReturnValue(0)
        }
        FIOASYNC => Response::ReturnValue(0),
        FIONREAD if matches!(entry.kind, crate::fs::SockKind::Tcp | crate::fs::SockKind::Udp) => {
            let mut net = k.net.lock().unwrap();
            let Some(ns) = net.as_mut() else {
                return Response::ReturnErrno(errno::EBADF);
            };
            let pending = if entry.kind == crate::fs::SockKind::Udp {
                ns.udp_recv_queue(entry.handle)
            } else {
                ns.tcp_recv_queue(entry.handle)
            } as i32;
            write_i32(t, arg, pending)
        }
        _ => Response::ReturnErrno(errno::ENOTTY),
    }
}

/// Write one i32 result into the child's ioctl output buffer.
fn write_i32(t: &Task, ptr: u64, value: i32) -> Response {
    if ptr == 0 {
        return Response::ReturnErrno(errno::EFAULT);
    }
    match child_mem::write(t.mem_pid(), ptr, &value.to_le_bytes()) {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// Read one i32 ioctl argument (a `int *`) from the child.
fn read_i32(t: &Task, ptr: u64) -> Result<i32, i32> {
    if ptr == 0 {
        return Err(errno::EFAULT);
    }
    let raw = child_mem::read(t.mem_pid(), ptr, 4).map_err(|e| errno_of(&e))?;
    Ok(i32::from_le_bytes(raw.try_into().unwrap()))
}

/// Encode glibc's host-side `struct termios` as Linux's 36-byte x86-64
/// `TCGETS` structure.
///
/// The syscall ABI is four little-endian `tcflag_t` values, one line byte,
/// and 19 control-character bytes. It does not contain glibc's additional
/// 13 control-character slots or its input/output speed fields. Copying a
/// Rust `libc::termios` directly would therefore overwrite 24 bytes beyond
/// the guest-provided kernel buffer.
fn encode_kernel_termios(term: &libc::termios) -> [u8; KERNEL_TERMIOS_SIZE] {
    let mut raw = [0u8; KERNEL_TERMIOS_SIZE];
    raw[0..4].copy_from_slice(&term.c_iflag.to_le_bytes());
    raw[4..8].copy_from_slice(&term.c_oflag.to_le_bytes());
    raw[8..12].copy_from_slice(&term.c_cflag.to_le_bytes());
    raw[12..16].copy_from_slice(&term.c_lflag.to_le_bytes());
    raw[16] = term.c_line;
    raw[17..].copy_from_slice(&term.c_cc[..KERNEL_NCCS]);
    raw
}

/// Merge one Linux x86-64 kernel `struct termios` into a host libc termios.
///
/// Starting from `tcgetattr(3)` preserves host-only control-character slots
/// and the speed fields that the 36-byte `TCSETS` ABI does not carry.
fn apply_kernel_termios(raw: &[u8], term: &mut libc::termios) {
    let flag = |offset: usize| {
        u32::from_le_bytes(
            raw[offset..offset + 4]
                .try_into()
                .expect("kernel termios flag"),
        )
    };
    term.c_iflag = flag(0);
    term.c_oflag = flag(4);
    term.c_cflag = flag(8);
    term.c_lflag = flag(12);
    term.c_line = raw[16];
    term.c_cc[..KERNEL_NCCS].copy_from_slice(&raw[17..]);
}

/// Perform one terminal ioctl on the host `/dev/tty` fd on the guest's
/// behalf (`FdEntry::Tty`). The data structures cross the boundary through
/// child memory; the requests are exactly the [`TERMINAL_CONTINUE`] set —
/// anything else is `ENOTTY` without touching the host terminal.
///
/// PID-bearing job-control requests translate between the Stage 19 virtual
/// PID namespace and the real process groups/sessions stored by the host tty.
/// The terminal still performs real job control and keyboard signal routing;
/// only the identifiers crossing the guest ABI are virtualized.
fn tty_ioctl_via_host(k: &Kernel, t: &Task, host_fd: i32, request: u64, arg: u64) -> Response {
    match request {
        TCGETS => {
            // SAFETY: zeroed termios is a valid out-buffer; tcgetattr fills it.
            let mut term: libc::termios = unsafe { std::mem::zeroed() };
            if unsafe { libc::tcgetattr(host_fd, &mut term) } != 0 {
                return Response::ReturnErrno(errno_of(&std::io::Error::last_os_error()));
            }
            let wire = encode_kernel_termios(&term);
            match child_mem::write(t.mem_pid(), arg, &wire) {
                Ok(()) => Response::ReturnValue(0),
                Err(e) => Response::ReturnErrno(errno_of(&e)),
            }
        }
        TCSETS | TCSETSW | TCSETSF => {
            let raw = match child_mem::read(t.mem_pid(), arg, KERNEL_TERMIOS_SIZE as u64) {
                Ok(b) => b,
                Err(e) => return Response::ReturnErrno(errno_of(&e)),
            };
            // SAFETY: zeroed termios is a valid out-buffer; tcgetattr fills it.
            let mut term: libc::termios = unsafe { std::mem::zeroed() };
            if unsafe { libc::tcgetattr(host_fd, &mut term) } != 0 {
                return Response::ReturnErrno(errno_of(&std::io::Error::last_os_error()));
            }
            apply_kernel_termios(&raw, &mut term);
            let action = match request {
                TCSETS => libc::TCSANOW,
                TCSETSW => libc::TCSADRAIN,
                _ => libc::TCSAFLUSH,
            };
            if unsafe { libc::tcsetattr(host_fd, action, &term) } != 0 {
                return Response::ReturnErrno(errno_of(&std::io::Error::last_os_error()));
            }
            Response::ReturnValue(0)
        }
        TIOCGWINSZ => {
            // SAFETY: zeroed winsize is a valid out-buffer.
            let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
            if unsafe { libc::ioctl(host_fd, TIOCGWINSZ as _, &mut ws) } != 0 {
                return Response::ReturnErrno(errno_of(&std::io::Error::last_os_error()));
            }
            // SAFETY: reading the bytes of a valid winsize.
            let bytes =
                unsafe { std::slice::from_raw_parts(&ws as *const libc::winsize as *const u8, 8) };
            match child_mem::write(t.mem_pid(), arg, bytes) {
                Ok(()) => Response::ReturnValue(0),
                Err(e) => Response::ReturnErrno(errno_of(&e)),
            }
        }
        TIOCSWINSZ => {
            let raw = match child_mem::read(t.mem_pid(), arg, 8) {
                Ok(b) => b,
                Err(e) => return Response::ReturnErrno(errno_of(&e)),
            };
            // SAFETY: the buffer holds exactly one winsize from the child.
            let ws: libc::winsize = unsafe { std::ptr::read(raw.as_ptr().cast()) };
            if unsafe { libc::ioctl(host_fd, TIOCSWINSZ as _, &ws) } != 0 {
                return Response::ReturnErrno(errno_of(&std::io::Error::last_os_error()));
            }
            Response::ReturnValue(0)
        }
        TIOCGPGRP => {
            if let Some(terminal) = t.proc_.controlling_tty.lock().unwrap().clone() {
                return write_i32(t, arg, *terminal.foreground_pgid.lock().unwrap());
            }
            // SAFETY: tcgetpgrp on a live terminal fd.
            let real_pgid = unsafe { libc::tcgetpgrp(host_fd) };
            if real_pgid < 0 {
                return Response::ReturnErrno(errno_of(&std::io::Error::last_os_error()));
            }
            let virtual_pgid = k
                .tasks
                .lock()
                .unwrap()
                .virtual_process_id(real_pgid)
                .ok_or(errno::ESRCH);
            match virtual_pgid {
                Ok(pgid) => write_i32(t, arg, pgid),
                Err(error) => Response::ReturnErrno(error),
            }
        }
        TIOCSPGRP => {
            let virtual_pgid = match read_i32(t, arg) {
                Ok(v) => v,
                Err(e) => return Response::ReturnErrno(e),
            };
            if let Some(terminal) = t.proc_.controlling_tty.lock().unwrap().clone() {
                if k.tasks
                    .lock()
                    .unwrap()
                    .real_process_id(virtual_pgid)
                    .is_none()
                {
                    return Response::ReturnErrno(errno::ESRCH);
                }
                *terminal.foreground_pgid.lock().unwrap() = virtual_pgid;
                return Response::ReturnValue(0);
            }
            let real_pgid = match k.tasks.lock().unwrap().real_process_id(virtual_pgid) {
                Some(pgid) => pgid,
                None => return Response::ReturnErrno(errno::ESRCH),
            };
            // SAFETY: tcsetpgrp on a live terminal fd with the translated
            // real process-group leader.
            if unsafe { libc::tcsetpgrp(host_fd, real_pgid) } != 0 {
                return Response::ReturnErrno(errno_of(&std::io::Error::last_os_error()));
            }
            Response::ReturnValue(0)
        }
        TIOCGSID => {
            if let Some(terminal) = t.proc_.controlling_tty.lock().unwrap().clone() {
                return write_i32(t, arg, terminal.session_id);
            }
            let mut sid: libc::pid_t = 0;
            if unsafe { libc::ioctl(host_fd, TIOCGSID as _, &mut sid) } != 0 {
                return Response::ReturnErrno(errno_of(&std::io::Error::last_os_error()));
            }
            // The CLI may be the real session leader, so `sid` need not be
            // a sandbox PID. Resolve it through any tracked process in that
            // host session; the oldest virtual process is namespace init
            // and therefore the virtual session leader.
            let virtual_sid = k
                .tasks
                .lock()
                .unwrap()
                .all_tasks()
                .into_iter()
                .filter(|task| {
                    // SAFETY: getsid reads process metadata for a tracked
                    // descendant and has no pointer arguments.
                    (unsafe { libc::getsid(task.real_tgid) }) == sid
                })
                .map(|task| task.virtual_tgid)
                .min()
                .ok_or(errno::ESRCH);
            match virtual_sid {
                Ok(sid) => write_i32(t, arg, sid),
                Err(error) => Response::ReturnErrno(error),
            }
        }
        TIOCEXCL | TIOCNXCL => {
            if unsafe { libc::ioctl(host_fd, request as _) } != 0 {
                return Response::ReturnErrno(errno_of(&std::io::Error::last_os_error()));
            }
            Response::ReturnValue(0)
        }
        FIONREAD => {
            let mut n: i32 = 0;
            if unsafe { libc::ioctl(host_fd, FIONREAD as _, &mut n) } != 0 {
                return Response::ReturnErrno(errno_of(&std::io::Error::last_os_error()));
            }
            write_i32(t, arg, n)
        }
        _ => Response::ReturnErrno(errno::ENOTTY),
    }
}
