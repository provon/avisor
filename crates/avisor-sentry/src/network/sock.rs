//! Socket syscall handlers and `poll`/`ppoll` — Stage 3's second `impl
//! Kernel` block (the fields live in `crate::handlers`).
//!
//! The mapping from Linux socket calls to the netstack mirrors what gVisor's
//! `pkg/sentry/socket` does: the syscall layer owns *fd semantics* (states,
//! non-blocking flags, `SO_ERROR`), while the stack below owns *protocol
//! semantics* (handshakes, retransmission, buffers). Each handler therefore
//! has two halves: validate/translate at the fd layer, then drive the
//! netstack. Stage 14 moves blocking accept, connect, receive, and send waits
//! into the pending-syscall reactor so TCP handshakes and socket buffer
//! pressure no longer occupy syscall workers.
//!
//! Documented simplifications:
//! - `listen(backlog)` ignores the backlog: smoltcp queues one pending
//!   connection per listening socket.
//! - `setsockopt` accepts everything as a no-op (programs set options
//!   optimistically); `getsockopt` implements `SO_ERROR` and `SO_TYPE` and
//!   refuses the rest with `ENOPROTOOPT`.
//! - `sendmsg`/`recvmsg` support iovecs and addresses but no ancillary data
//!   (`EOPNOTSUPP` when `msg_controllen != 0`).
//! - `poll` on regular files reports immediately ready, per POSIX.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use avisor_abi::errno;
use avisor_abi::socket::{
    self, AF_INET, AF_INET6, AF_UNIX, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, SOCK_DGRAM,
    SOCK_STREAM, SOCK_TYPE_MASK, SockAddrInet,
};
use avisor_netstack::{NetStack, TcpRecv};

use crate::child_mem;
use crate::fs::{
    FdEntry, FdSlot, PendingUnixConnection, SockKind, SockState, SocketEntry, UnixAddress,
    UnixAncillary, UnixCredentials, UnixDatagramEndpoint, UnixSocketState, UnixStreamEndpoint,
};
use crate::handlers::Kernel;
use crate::pollables::{PendingPoll, fd_readiness, signalfd_mask_ready};
use crate::reactor::PendingSyscall;
use crate::signal::WaitMaskSwap;
use crate::task::Task;
use crate::seccomp::Response;
use crate::trace;

/// `SOCK_NONBLOCK` (`asm-generic/socket.h`): may ride in socket()'s type arg.
const SOCK_NONBLOCK: i32 = 0o4000;
/// `MSG_DONTWAIT` (`linux/socket.h`).
const MSG_DONTWAIT: i32 = 0x40;
/// `SOCK_NONBLOCK`, as it rides in `accept4`'s flags argument.
const SOCK_NONBLOCK_C: i32 = 0o4000;
/// `SOCK_CLOEXEC`, likewise.
const SOCK_CLOEXEC_C: i32 = 0o2000000;
/// Raw network-protocol socket (`asm-generic/socket_type.h`).
const SOCK_RAW: i32 = 3;
/// The only flags accepted by Linux `accept4(2)`.
const ACCEPT4_ALLOWED_FLAGS: i32 = SOCK_NONBLOCK_C | SOCK_CLOEXEC_C;
/// Default cap for one blocking connect (Linux would retry for ~2 minutes;
/// a sandbox tool should fail faster).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Maximum payload copied out of guest memory for one send operation.
///
/// This matches `child_mem::read`'s defensive allocation cap. Rejecting a
/// larger request is preferable to silently sending a truncated payload,
/// which would falsely report a valid TCP partial write and would violate
/// UDP datagram atomicity.
const MAX_SEND_COPY: u64 = 16 * 1024 * 1024;
/// Linux x86-64 `sockaddr_un.sun_path` capacity.
const UNIX_PATH_MAX: usize = 108;
/// `SCM_RIGHTS` from `asm-generic/socket.h`.
const SCM_RIGHTS: i32 = 1;
/// `SCM_CREDENTIALS` from `asm-generic/socket.h`.
const SCM_CREDENTIALS: i32 = 2;
/// `SO_PASSCRED` from `asm-generic/socket.h`.
const SO_PASSCRED: i32 = 16;
/// `MSG_CMSG_CLOEXEC` from `linux/socket.h`.
const MSG_CMSG_CLOEXEC: i32 = 0x4000_0000;
/// IPv4 ICMP protocol number (`linux/in.h`).
const IPPROTO_ICMP: u64 = 1;
/// TCP protocol number (`linux/in.h`).
const IPPROTO_TCP: u64 = 6;
/// UDP protocol number (`linux/in.h`).
const IPPROTO_UDP: u64 = 17;
/// Length of an IPv4 header without options (`man 7 raw`).
const IPV4_HEADER_LEN: usize = 20;

/// One address entry in Avisor's Sentry-resident Unix socket namespace.
#[derive(Debug)]
struct UnixBinding {
    /// The bound stream or datagram open description.
    target: UnixBindingTarget,
    /// Pathname entries persist after socket close until `unlink(2)`.
    pathname: bool,
}

/// Weak namespace target that does not extend a bound socket's lifetime.
#[derive(Debug)]
enum UnixBindingTarget {
    /// A stream listener or pre-connect stream socket.
    Stream(Weak<Mutex<UnixSocketState>>),
    /// A datagram endpoint with an independently owned receive queue.
    Datagram(Weak<UnixDatagramEndpoint>),
}

/// Sandbox-wide pathname and abstract Unix-domain socket namespace.
///
/// Linux keeps pathname entries in the VFS and abstract entries in the
/// network namespace. Avisor retains one explicit registry because it
/// has one sandbox mount/network namespace. Path operations consult this
/// registry before the Gofer, so the Gofer never creates or operates a host
/// Unix socket.
#[derive(Debug, Default)]
pub struct UnixSocketNamespace {
    bindings: BTreeMap<UnixAddress, UnixBinding>,
}

impl UnixSocketNamespace {
    /// Bind `address` to `socket`.
    ///
    /// Stale abstract names are reclaimed automatically. Stale pathname
    /// names remain occupied until `unlink(2)`, matching Linux socket inode
    /// lifetime.
    fn bind_stream(
        &mut self,
        address: UnixAddress,
        socket: &Arc<Mutex<UnixSocketState>>,
    ) -> Result<(), i32> {
        if let Some(existing) = self.bindings.get(&address) {
            if existing.pathname || existing.is_live() {
                return Err(errno::EADDRINUSE);
            }
            self.bindings.remove(&address);
        }
        self.bindings.insert(
            address.clone(),
            UnixBinding {
                target: UnixBindingTarget::Stream(Arc::downgrade(socket)),
                pathname: matches!(address, UnixAddress::Path(_)),
            },
        );
        Ok(())
    }

    /// Resolve one address to its bound open description.
    fn lookup_stream(&mut self, address: &UnixAddress) -> Result<Arc<Mutex<UnixSocketState>>, i32> {
        let Some(binding) = self.bindings.get(address) else {
            return Err(errno::ENOENT);
        };
        if let UnixBindingTarget::Stream(socket) = &binding.target {
            if let Some(socket) = socket.upgrade() {
                return Ok(socket);
            }
        } else {
            return Err(libc::EPROTOTYPE);
        }
        if binding.pathname {
            return Err(errno::ECONNREFUSED);
        }
        self.bindings.remove(address);
        Err(errno::ENOENT)
    }

    /// Bind one pathname or abstract name to a datagram endpoint.
    fn bind_datagram(
        &mut self,
        address: UnixAddress,
        endpoint: &Arc<UnixDatagramEndpoint>,
    ) -> Result<(), i32> {
        if let Some(existing) = self.bindings.get(&address) {
            if existing.pathname || existing.is_live() {
                return Err(errno::EADDRINUSE);
            }
            self.bindings.remove(&address);
        }
        self.bindings.insert(
            address.clone(),
            UnixBinding {
                target: UnixBindingTarget::Datagram(Arc::downgrade(endpoint)),
                pathname: matches!(address, UnixAddress::Path(_)),
            },
        );
        Ok(())
    }

    /// Resolve one datagram destination without extending namespace lifetime.
    fn lookup_datagram(&mut self, address: &UnixAddress) -> Result<Arc<UnixDatagramEndpoint>, i32> {
        let Some(binding) = self.bindings.get(address) else {
            return Err(errno::ENOENT);
        };
        if let UnixBindingTarget::Datagram(endpoint) = &binding.target {
            if let Some(endpoint) = endpoint.upgrade() {
                return Ok(endpoint);
            }
        } else {
            return Err(libc::EPROTOTYPE);
        }
        if binding.pathname {
            return Err(errno::ECONNREFUSED);
        }
        self.bindings.remove(address);
        Err(errno::ENOENT)
    }

    /// Whether a pathname socket node currently exists.
    pub(crate) fn contains_path(&self, path: &str) -> bool {
        self.bindings
            .contains_key(&UnixAddress::Path(path.to_string()))
    }

    /// Remove a pathname socket node.
    pub(crate) fn unlink_path(&mut self, path: &str) -> bool {
        self.bindings
            .remove(&UnixAddress::Path(path.to_string()))
            .is_some()
    }
}

impl UnixBinding {
    /// Return whether the bound open description still exists.
    fn is_live(&self) -> bool {
        match &self.target {
            UnixBindingTarget::Stream(socket) => socket.upgrade().is_some(),
            UnixBindingTarget::Datagram(endpoint) => endpoint.upgrade().is_some(),
        }
    }
}

/// Deferred state for `select(2)` and `pselect6(2)`.
///
/// The guest fd sets are copied and translated into pollfds during initial
/// dispatch. The reactor retains the translation tags and output pointers so
/// completion can rebuild the three Linux fd-set bitmaps without retaining a
/// syscall worker stack. `pselect6` with a non-NULL sigmask carries its
/// temporary-mask guard (Stage 24); plain `select` carries `None`.
pub struct PendingSelect {
    task: std::sync::Arc<Task>,
    fds: Vec<socket::PollFd>,
    tags: Vec<(bool, bool)>,
    sets: SelectSets,
    nbytes: usize,
    deadline: Option<Instant>,
    // Boxed to keep the PendingSyscall enum small (clippy::result_large_err).
    mask_swap: Option<Box<WaitMaskSwap>>,
}

/// Deferred state for a blocking `accept(2)` or `accept4(2)`.
///
/// The listener and its smoltcp handle remain in the process fd table. The
/// continuation retains only the arguments needed to retry one nonblocking
/// accept snapshot and to write the optional peer address on completion.
pub struct PendingAccept {
    task: std::sync::Arc<Task>,
    fd: i32,
    addr: u64,
    addr_len: u64,
    flags: i32,
}

/// Deferred state for a blocking TCP `connect(2)`.
///
/// The initial syscall starts the smoltcp handshake exactly once. The
/// continuation retains the original fd and socket handle so every reactor
/// pass can reject a closed or replaced descriptor before touching netstack
/// state.
pub struct PendingConnect {
    task: std::sync::Arc<Task>,
    fd: i32,
    handle: avisor_netstack::SocketHandle,
    deadline: Instant,
}

/// Deferred state for a blocking socket receive operation.
///
/// The continuation owns a copied output plan rather than borrowing guest
/// metadata. `recvmsg(2)` iovecs are imported before suspension, while data
/// buffers and address outputs remain guest pointers written only when the
/// receive completes.
pub struct PendingRecv {
    task: std::sync::Arc<Task>,
    fd: i32,
    handle: avisor_netstack::SocketHandle,
    kind: SockKind,
    output: RecvOutput,
}

/// Immutable identity used to revalidate an Internet socket across retries.
#[derive(Clone, Copy)]
struct SocketIdentity {
    handle: avisor_netstack::SocketHandle,
    kind: SockKind,
    family: u16,
}

/// Deferred state for a blocking socket send operation.
///
/// Payload and destination metadata are copied before suspension because the
/// guest may mutate its buffers while seccomp keeps only the calling thread
/// blocked. Each retry revalidates the original fd and smoltcp handle.
pub struct PendingSend {
    task: std::sync::Arc<Task>,
    fd: i32,
    identity: SocketIdentity,
    data: Vec<u8>,
    destination: Option<SockAddrInet>,
}

impl PendingSend {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Check send-buffer space, fd invalidation, and signal interruption.
    ///
    /// Any positive TCP partial write or complete UDP datagram wins over a
    /// simultaneously pending signal. If no bytes can be queued, a
    /// deliverable signal returns `EINTR` without consuming payload.
    pub async fn poll(&self, kernel: &Kernel) -> Option<Response> {
        match kernel.send_snapshot(
            &self.task,
            self.fd,
            self.identity,
            &self.data,
            self.destination,
        ) {
            SendSnapshot::Complete(response) => Some(crate::signal::deliver_on_answer(
                &self.task,
                response,
            ).await),
            SendSnapshot::Pending if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(
                    &self.task,
                    Response::ReturnErrno(errno::EINTR),
                ).await,
            ),
            SendSnapshot::Pending => None,
        }
    }
}

/// Result of one nonblocking send-buffer enqueue attempt.
enum SendSnapshot {
    /// A partial/full send, error, or fd invalidation completed the syscall.
    Complete(Response),
    /// The validated socket remains live but currently has no send space.
    Pending,
}

impl PendingRecv {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Check data, EOF, fd invalidation, and virtual signal interruption.
    ///
    /// Data or EOF wins over a simultaneously pending signal, matching the
    /// other Stage 14 readiness continuations. A signal returns `EINTR`
    /// without consuming data when the receive queue is still empty.
    pub async fn poll(&self, kernel: &Kernel) -> Option<Response> {
        match kernel.recv_snapshot(
            &self.task,
            self.fd,
            self.handle,
            self.kind,
            &self.output,
        ) {
            RecvSnapshot::Complete(response) => Some(crate::signal::deliver_on_answer(
                &self.task,
                response,
            ).await),
            RecvSnapshot::Pending if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(
                    &self.task,
                    Response::ReturnErrno(errno::EINTR),
                ).await,
            ),
            RecvSnapshot::Pending => None,
        }
    }
}

/// Guest-memory output shape retained by a pending receive.
enum RecvOutput {
    /// One contiguous data buffer and optional `recvfrom` source output.
    Flat {
        buf: u64,
        len: usize,
        src: u64,
        src_len: u64,
    },
    /// A copied `recvmsg` scatter list and its original message header.
    Message {
        msg: u64,
        iovecs: Vec<(u64, usize)>,
        capacity: usize,
        name: u64,
        name_len: usize,
    },
}

impl RecvOutput {
    /// Maximum number of payload bytes this request can accept.
    fn capacity(&self) -> usize {
        match self {
            Self::Flat { len, .. } => *len,
            Self::Message { capacity, .. } => *capacity,
        }
    }
}

/// Result of one nonblocking receive snapshot.
enum RecvSnapshot {
    /// Data, EOF, an error, or fd invalidation completed the syscall.
    Complete(Response),
    /// The validated socket remains live but has no receive event.
    Pending,
}

impl PendingConnect {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Deadline used by the reactor's nearest-deadline timer.
    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Check handshake completion, virtual signals, and the Stage 3 timeout.
    ///
    /// A completed handshake or peer error wins over a simultaneously
    /// pending signal. Signals beat the timeout and leave the handshake in
    /// progress, matching Linux's interruptible blocking-connect model.
    pub async fn poll(&self, kernel: &Kernel) -> Option<Response> {
        match kernel.connect_snapshot(&self.task, self.fd, self.handle, false) {
            ConnectSnapshot::Complete(response) => Some(crate::signal::deliver_on_answer(
                &self.task,
                response,
            ).await),
            ConnectSnapshot::Pending if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(
                    &self.task,
                    Response::ReturnErrno(errno::EINTR),
                ).await,
            ),
            ConnectSnapshot::Pending if Instant::now() >= self.deadline => {
                match kernel.connect_snapshot(&self.task, self.fd, self.handle, true) {
                    ConnectSnapshot::Complete(response) => Some(
                        crate::signal::deliver_on_answer(&self.task, response).await,
                    ),
                    ConnectSnapshot::Pending => unreachable!("expired connect must complete"),
                }
            }
            ConnectSnapshot::Pending => None,
        }
    }
}

/// Result of one nonblocking connect-progress snapshot.
enum ConnectSnapshot {
    /// The handshake succeeded, failed, timed out, or its fd was invalidated.
    Complete(Response),
    /// The same socket is still completing its TCP handshake.
    Pending,
}

impl PendingAccept {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Check listener readiness, signal interruption, and fd invalidation.
    ///
    /// A completed handshake wins over a simultaneously pending signal, like
    /// the other Stage 14 readiness continuations. `None` leaves the seccomp
    /// notification parked without retaining a syscall worker.
    pub async fn poll(&self, kernel: &Kernel) -> Option<Response> {
        match kernel.accept_snapshot(
            &self.task,
            self.fd,
            self.addr,
            self.addr_len,
            self.flags,
        ) {
            AcceptSnapshot::Complete(response) => Some(crate::signal::deliver_on_answer(
                &self.task,
                response,
            ).await),
            AcceptSnapshot::WouldBlock if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(
                    &self.task,
                    Response::ReturnErrno(errno::EINTR),
                ).await,
            ),
            AcceptSnapshot::WouldBlock => None,
        }
    }
}

/// Result of one nonblocking accept attempt.
enum AcceptSnapshot {
    /// The syscall completed, including validation errors and successful fd
    /// installation.
    Complete(Response),
    /// The listener is valid but no handshake has completed yet.
    WouldBlock,
}

impl PendingSelect {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Deadline used by the reactor's nearest-deadline timer.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Host descriptors and event masks watched by this select continuation.
    pub(crate) fn host_waits(&self) -> Vec<(i32, u32)> {
        crate::pollables::host_waits_for_pollfds(&self.task, &self.fds)
    }

    /// Restore a swapped-in temporary wait mask before a non-signal
    /// completion (readiness, timeout, error); a no-op for plain `select`.
    fn restore_mask(&self) {
        if let Some(swap) = &self.mask_swap {
            swap.restore();
        }
    }

    /// Check select readiness, timeout, and signal interruption once.
    ///
    /// Readiness wins over a simultaneously pending signal. Timeout
    /// completion writes empty fd sets, matching Linux's destructive fd-set
    /// output contract.
    pub async fn poll(&self, kernel: &Kernel) -> Option<Response> {
        let mut fds = self.fds.clone();
        match kernel.poll_fds_snapshot(&self.task, &mut fds) {
            Err(response) => {
                self.restore_mask();
                Some(crate::signal::deliver_on_answer(&self.task, response).await)
            }
            Ok(ready) if ready > 0 => {
                self.restore_mask();
                Some(crate::signal::deliver_on_answer(
                    &self.task,
                    complete_select(&self.task, &fds, &self.tags, self.sets, self.nbytes),
                ).await)
            }
            // See PendingPoll::poll for the deferred-restore protocol.
            Ok(_) if crate::signal::deliverable_pending(&self.task) => match &self.mask_swap {
                Some(swap) => swap.interrupt().await,
                None => Some(
                    crate::signal::deliver_on_answer(&self.task, Response::ReturnErrno(errno::EINTR)).await,
                ),
            },
            Ok(_) if timeout_zero(&self.deadline) => {
                self.restore_mask();
                Some(crate::signal::deliver_on_answer(
                    &self.task,
                    complete_select(&self.task, &fds, &self.tags, self.sets, self.nbytes),
                ).await)
            }
            Ok(_) => None,
        }
    }
}

/// Fetch the socket entry for `fd` mutably, or return the errno to send.
macro_rules! socket_entry {
    ($fs:expr, $fd:expr) => {
        match $fs.get_mut($fd) {
            Some(FdEntry::Socket(s)) => s,
            Some(_) => return Response::ReturnErrno(errno::ENOTSOCK),
            None => return Response::ReturnErrno(errno::EBADF),
        }
    };
}

/// Run `f` with the netstack, or fail with EAFNOSUPPORT when the sandbox was
/// started without `--net` (there is no stack to own the socket).
macro_rules! with_net {
    ($self:expr, $f:expr) => {{
        let mut guard = $self.net.lock().unwrap();
        match guard.as_mut() {
            Some(ns) => $f(ns),
            None => {
                trace!("socket op without --net -> EAFNOSUPPORT");
                return Response::ReturnErrno(errno::EAFNOSUPPORT);
            }
        }
    }};
}

/// Copy one integer socket option and its native four-byte length to guest
/// memory.
///
/// Linux truncates the value to the caller-provided capacity but always
/// reports the option's full size through `optlen`.
fn write_socket_option(t: &Task, optval: u64, optlen: u64, value: i32) -> Response {
    let cap = match child_mem::read(t.mem_pid(), optlen, 4) {
        Ok(bytes) => u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize,
        Err(error) => return Response::ReturnErrno(errno_of(&error)),
    };
    let length = cap.min(4);
    if let Err(error) = child_mem::write(t.mem_pid(), optval, &value.to_le_bytes()[..length]) {
        return Response::ReturnErrno(errno_of(&error));
    }
    if let Err(error) = child_mem::write(t.mem_pid(), optlen, &4u32.to_le_bytes()) {
        return Response::ReturnErrno(errno_of(&error));
    }
    Response::ReturnValue(0)
}

/// Parse Unix `SCM_RIGHTS` and `SCM_CREDENTIALS` control records.
///
/// Descriptor numbers are resolved and cloned while the sender's fd table is
/// locked, so a later close cannot change what the queued message transfers.
fn read_unix_ancillary(
    task: &Task,
    control: u64,
    control_length: u64,
) -> Result<UnixAncillary, i32> {
    let credentials = {
        // Stage 17: credentials on the wire are the VIRTUAL ones — the same
        // values getpid/getuid/getgid report to the guest, so a receiver
        // comparing ucred against its own id space sees consistency.
        let c = task.proc_.creds.lock().unwrap();
        UnixCredentials {
            pid: task.virtual_tgid,
            uid: c.euid,
            gid: c.egid,
        }
    };
    if control_length == 0 {
        return Ok(UnixAncillary {
            rights: Vec::new(),
            credentials,
        });
    }
    let length = usize::try_from(control_length).map_err(|_| errno::EINVAL)?;
    if length > 64 * 1024 || control == 0 {
        return Err(errno::EINVAL);
    }
    let bytes =
        child_mem::read(task.mem_pid(), control, control_length).map_err(|error| errno_of(&error))?;
    let mut offset = 0usize;
    let mut rights = Vec::new();
    while offset < bytes.len() {
        if bytes.len() - offset < 16 {
            return Err(errno::EINVAL);
        }
        let header_length =
            usize::try_from(u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap()))
                .map_err(|_| errno::EINVAL)?;
        if header_length < 16 || header_length > bytes.len() - offset {
            return Err(errno::EINVAL);
        }
        let level = i32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap());
        let kind = i32::from_le_bytes(bytes[offset + 12..offset + 16].try_into().unwrap());
        if level != socket::SOL_SOCKET {
            return Err(errno::EINVAL);
        }
        let data = &bytes[offset + 16..offset + header_length];
        match kind {
            SCM_RIGHTS => {
                if data.is_empty() || data.len() % 4 != 0 {
                    return Err(errno::EINVAL);
                }
                let files = task.proc_.files.lock().unwrap();
                for chunk in data.chunks_exact(4) {
                    let fd = i32::from_le_bytes(chunk.try_into().unwrap());
                    let Some(slot) = files.slot(fd) else {
                        return Err(errno::EBADF);
                    };
                    rights.push(slot.clone());
                }
            }
            SCM_CREDENTIALS => {
                if data.len() != 12 {
                    return Err(errno::EINVAL);
                }
                let supplied = UnixCredentials {
                    pid: i32::from_le_bytes(data[0..4].try_into().unwrap()),
                    uid: u32::from_le_bytes(data[4..8].try_into().unwrap()),
                    gid: u32::from_le_bytes(data[8..12].try_into().unwrap()),
                };
                if supplied.pid != credentials.pid
                    || supplied.uid != credentials.uid
                    || supplied.gid != credentials.gid
                {
                    return Err(errno::EPERM);
                }
            }
            _ => return Err(errno::EINVAL),
        }
        offset = (offset + header_length + 7) & !7;
    }
    Ok(UnixAncillary {
        rights,
        credentials,
    })
}

/// Copy one Unix-domain address to a guest `sockaddr_un`.
///
/// `sun_path` already contains the native pathname terminator or abstract
/// leading NUL. Linux reports the full family-plus-name length even when the
/// caller's buffer truncates the copied bytes.
fn write_unix_address(t: &Task, addr: u64, len_ptr: u64, sun_path: &[u8]) -> Response {
    if addr == 0 {
        return Response::ReturnValue(0);
    }
    let capacity = match child_mem::read(t.mem_pid(), len_ptr, 4) {
        Ok(bytes) => u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize,
        Err(error) => return Response::ReturnErrno(errno_of(&error)),
    };
    let mut bytes = Vec::with_capacity(2 + sun_path.len());
    bytes.extend_from_slice(&AF_UNIX.to_le_bytes());
    bytes.extend_from_slice(sun_path);
    if let Err(error) = child_mem::write(t.mem_pid(), addr, &bytes[..capacity.min(bytes.len())]) {
        return Response::ReturnErrno(errno_of(&error));
    }
    if let Err(error) =
        child_mem::write(t.mem_pid(), len_ptr, &(bytes.len() as u32).to_le_bytes())
    {
        return Response::ReturnErrno(errno_of(&error));
    }
    Response::ReturnValue(0)
}

impl Kernel {
    /// Send one Unix datagram to a connected or explicit destination.
    ///
    /// The destination name is resolved once in the Sentry namespace before
    /// the operation can enter the pending-syscall reactor. Explicit
    /// destinations are accepted only on unconnected sockets in this stage.
    pub(crate) async fn unix_datagram_sendto(
        &self,
        task: Arc<Task>,
        fd: i32,
        data: Vec<u8>,
        flags: u64,
        address: u64,
        address_length: u64,
    ) -> Result<Response, PendingSyscall> {
        if flags != 0 {
            return Ok(Response::ReturnErrno(errno::EOPNOTSUPP));
        }
        if address == 0 {
            if address_length != 0 {
                return Ok(Response::ReturnErrno(errno::EINVAL));
            }
            return crate::pollables::unix_datagram_write(task, fd, data);
        }
        let (endpoint, nonblocking) = {
            let files = task.proc_.files.lock().unwrap();
            let endpoint = match files.get(fd) {
                Some(FdEntry::UnixDatagram(endpoint)) => Arc::clone(endpoint),
                Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
                None => return Ok(Response::ReturnErrno(errno::EBADF)),
            };
            if endpoint.peer.lock().unwrap().is_some() {
                return Ok(Response::ReturnErrno(errno::EISCONN));
            }
            let nonblocking = files
                .slot(fd)
                .is_some_and(|slot| slot.status & avisor_abi::poll::O_NONBLOCK != 0);
            (endpoint, nonblocking)
        };
        let destination = match self.read_unix_address(&task, address, address_length).await {
            Ok(destination) => destination,
            Err(error) => return Ok(Response::ReturnErrno(error)),
        };
        let target = match self
            .unix_sockets
            .lock()
            .unwrap()
            .lookup_datagram(&destination)
        {
            Ok(target) => Arc::clone(&target.incoming),
            Err(error) => return Ok(Response::ReturnErrno(error)),
        };
        crate::pollables::unix_datagram_write_to(
            task,
            fd,
            endpoint,
            target,
            data,
            nonblocking,
        )
    }

    /// `socket(domain, type, protocol)` — `man 2 socket`.
    ///
    /// Stage 15 adds Sentry-resident `AF_UNIX` stream and datagram sockets.
    /// Internet sockets remain owned by smoltcp. Unsupported type bits are
    /// rejected before allocating either resource.
    pub(crate) fn sys_socket(&self, t: &Task, domain: u64, ty: u64, protocol: u64) -> Response {
        let ty = ty as i32;
        if ty & !(SOCK_TYPE_MASK | SOCK_NONBLOCK | SOCK_CLOEXEC_C) != 0 {
            return Response::ReturnErrno(errno::EINVAL);
        }
        let socket_type = ty & SOCK_TYPE_MASK;
        if socket_type != SOCK_STREAM && socket_type != SOCK_DGRAM && socket_type != SOCK_RAW {
            return Response::ReturnErrno(errno::ESOCKTNOSUPPORT);
        }
        if domain as u32 as u16 == AF_UNIX {
            if socket_type == SOCK_RAW {
                return Response::ReturnErrno(errno::ESOCKTNOSUPPORT);
            }
            if protocol != 0 {
                return Response::ReturnErrno(libc::EPROTONOSUPPORT);
            }
            let status = libc::O_RDWR as u32
                | if ty & SOCK_NONBLOCK != 0 {
                    avisor_abi::poll::O_NONBLOCK
                } else {
                    0
                };
            let fd = t.proc_.files.lock().unwrap().install_slot(FdSlot {
                entry: if socket_type == SOCK_STREAM {
                    FdEntry::UnixSocket(UnixSocketState::fresh())
                } else {
                    FdEntry::UnixDatagram(UnixDatagramEndpoint::fresh())
                },
                cloexec: ty & SOCK_CLOEXEC_C != 0,
                status,
            });
            trace!("socket(AF_UNIX, type={socket_type}) -> fd {fd}");
            return Response::ReturnValue(i64::from(fd));
        }
        let family = domain as u32 as u16;
        if family != AF_INET && family != AF_INET6 {
            trace!("socket(domain={domain}) -> EAFNOSUPPORT");
            return Response::ReturnErrno(errno::EAFNOSUPPORT);
        }
        let nonblocking = ty & SOCK_NONBLOCK != 0;
        let family_supported: Result<bool, i32> = with_net!(self, |ns: &mut NetStack| {
            Ok(ns.supports_family(family == AF_INET6))
        });
        match family_supported {
            Ok(true) => {}
            Ok(false) | Err(_) => return Response::ReturnErrno(errno::EAFNOSUPPORT),
        }
        let kind = match (socket_type, protocol) {
            (SOCK_STREAM, 0 | IPPROTO_TCP) => SockKind::Tcp,
            (SOCK_DGRAM, IPPROTO_ICMP) if family == AF_INET => SockKind::Icmp,
            (SOCK_DGRAM, IPPROTO_ICMP) => {
                return Response::ReturnErrno(libc::EPROTONOSUPPORT);
            }
            (SOCK_RAW, IPPROTO_ICMP) if family == AF_INET => SockKind::RawIcmp,
            (SOCK_RAW, IPPROTO_ICMP) => {
                return Response::ReturnErrno(libc::EPROTONOSUPPORT);
            }
            (SOCK_DGRAM, 0 | IPPROTO_UDP) => SockKind::Udp,
            (SOCK_STREAM | SOCK_DGRAM | SOCK_RAW, _) => {
                return Response::ReturnErrno(libc::EPROTONOSUPPORT);
            }
            _ => return Response::ReturnErrno(errno::ESOCKTNOSUPPORT),
        };
        let handle = with_net!(self, |ns: &mut NetStack| {
            Ok(match kind {
                SockKind::Tcp => ns.tcp_open(),
                SockKind::Udp => ns.udp_open(),
                SockKind::Icmp | SockKind::RawIcmp => ns.icmp_open(),
            })
        });
        let handle = match handle {
            Ok(h) => h,
            Err(e) => return Response::ReturnErrno(e),
        };
        let fd = t.proc_.files.lock().unwrap().install(FdEntry::Socket(SocketEntry {
            handle,
            lifetime: Arc::new(()),
            kind,
            family,
            state: SockState::Fresh,
            peer: None,
            pending_error: 0,
            nonblocking,
        }));
        trace!("socket({kind:?}) -> fd {fd}");
        Response::ReturnValue(i64::from(fd))
    }

    /// Import and normalize one guest `sockaddr_un`.
    ///
    /// Pathname addresses are C strings resolved through Avisor's VFS and
    /// returned root-relative. Abstract addresses preserve the exact bytes
    /// after their leading NUL, including embedded and trailing NUL bytes.
    async fn read_unix_address(
        &self,
        t: &Task,
        addr: u64,
        len: u64,
    ) -> Result<UnixAddress, i32> {
        let length = usize::try_from(len).map_err(|_| errno::EINVAL)?;
        if !(3..=2 + UNIX_PATH_MAX).contains(&length) {
            return Err(errno::EINVAL);
        }
        let bytes = child_mem::read(t.mem_pid(), addr, len).map_err(|error| errno_of(&error))?;
        if u16::from_le_bytes(bytes[0..2].try_into().unwrap()) != AF_UNIX {
            return Err(errno::EAFNOSUPPORT);
        }
        let name = &bytes[2..];
        if name[0] == 0 {
            return Ok(UnixAddress::Abstract(name[1..].to_vec()));
        }
        let end = name.iter().position(|byte| *byte == 0).unwrap_or(name.len());
        if end == 0 {
            return Err(errno::EINVAL);
        }
        let path = std::str::from_utf8(&name[..end]).map_err(|_| errno::EINVAL)?;
        if !path.starts_with('/') {
            // Resolve relative pathname socket addresses from the virtual cwd
            // exactly as ordinary path syscalls do.
            let cwd = t.proc_.files.lock().unwrap().cwd().to_string();
            // Clone the mount table so the non-`Send` read guard is dropped
            // before the resolver's Gofer awaits (see resolve_path_ex).
            let vfs = self.vfs.read().unwrap().clone();
            let resolved = vfs.resolve(self, t, &cwd, path, true).await?;
            return Ok(UnixAddress::Path(vfs.full_path(&resolved)));
        }
        let vfs = self.vfs.read().unwrap().clone();
        let resolved = vfs.resolve(self, t, "", path, true).await?;
        Ok(UnixAddress::Path(vfs.full_path(&resolved)))
    }

    /// Validate the VFS location that will receive a pathname socket node.
    ///
    /// Linux `bind(2)` creates a socket inode in an existing directory and
    /// refuses to replace any existing object. Avisor keeps the socket
    /// node in its Sentry registry, but it must still consult the backing VFS
    /// for the same parent/target preconditions. This performs metadata-only
    /// Gofer requests; no host Unix socket is created.
    async fn validate_unix_bind_path(&self, path: &str) -> Result<(), i32> {
        if path.is_empty() {
            return Err(errno::EADDRINUSE);
        }
        if let Some((fs, rel)) = self.tmpfs_of(path) {
            if fs.lookup(&rel)?.is_some() {
                return Err(errno::EADDRINUSE);
            }
            let parent = rel.rsplit_once('/').map_or("", |(parent, _)| parent);
            let Some(parent_node) = fs.lookup(parent)? else {
                return Err(errno::ENOENT);
            };
            return if matches!(parent_node.kind, crate::tmpfs::TmpfsKind::Dir(_)) {
                Ok(())
            } else {
                Err(errno::ENOTDIR)
            };
        }
        if self.synth_of(path).is_some() {
            return Err(errno::EROFS);
        }

        match self.gofer.lock().await.getattr_path(path, true).await {
            Ok(_) => return Err(errno::EADDRINUSE),
            Err(error) if errno_of(&error) != errno::ENOENT => {
                return Err(errno_of(&error));
            }
            Err(_) => {}
        }
        let parent = path.rsplit_once('/').map_or("", |(parent, _)| parent);
        let stat = self
            .gofer
            .lock()
            .await
            .getattr_path(parent, false)
            .await
            .map_err(|error| errno_of(&error))?;
        let mode = stat
            .get(24..28)
            .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
            .unwrap_or(0);
        if mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(errno::ENOTDIR);
        }
        Ok(())
    }

    /// `socketpair(domain, type, protocol, sv)` — `man 2 socketpair`.
    ///
    /// Stage 15 implements connected unnamed `AF_UNIX` byte streams and
    /// packet-preserving datagram pairs. Both endpoint types live entirely in
    /// the Sentry, mirroring gVisor's Unix transport endpoints.
    /// `SOCK_NONBLOCK` is stored as an open-description status flag and
    /// `SOCK_CLOEXEC` as a descriptor flag on both returned fds.
    /// Sequenced-packet pairs remain unsupported.
    pub(crate) fn sys_socketpair(
        &self,
        t: &Task,
        domain: u64,
        ty: u64,
        protocol: u64,
        sv: u64,
    ) -> Response {
        if domain as u32 as u16 != AF_UNIX {
            return Response::ReturnErrno(errno::EAFNOSUPPORT);
        }
        let ty = ty as i32;
        if ty & !(SOCK_TYPE_MASK | SOCK_NONBLOCK | SOCK_CLOEXEC_C) != 0 {
            return Response::ReturnErrno(errno::EINVAL);
        }
        let kind = ty & SOCK_TYPE_MASK;
        if kind != SOCK_STREAM && kind != SOCK_DGRAM {
            return Response::ReturnErrno(errno::ESOCKTNOSUPPORT);
        }
        if protocol != 0 {
            return Response::ReturnErrno(libc::EPROTONOSUPPORT);
        }
        let (left, right) = if kind == SOCK_STREAM {
            let (left, right) = UnixStreamEndpoint::pair();
            (FdEntry::UnixStream(left), FdEntry::UnixStream(right))
        } else {
            let (left, right) = UnixDatagramEndpoint::pair();
            (
                FdEntry::UnixDatagram(left),
                FdEntry::UnixDatagram(right),
            )
        };
        let cloexec = ty & SOCK_CLOEXEC_C != 0;
        let status = if ty & SOCK_NONBLOCK != 0 {
            libc::O_RDWR as u32 | avisor_abi::poll::O_NONBLOCK
        } else {
            libc::O_RDWR as u32
        };
        let mut files = t.proc_.files.lock().unwrap();
        let left_fd = files.install_slot(FdSlot {
            entry: left,
            cloexec,
            status,
        });
        let right_fd = files.install_slot(FdSlot {
            entry: right,
            cloexec,
            status,
        });
        drop(files);
        let result = [left_fd.to_le_bytes(), right_fd.to_le_bytes()].concat();
        match child_mem::write(t.mem_pid(), sv, &result) {
            Ok(()) => Response::ReturnValue(0),
            Err(error) => {
                let mut files = t.proc_.files.lock().unwrap();
                files.remove_slot(left_fd);
                files.remove_slot(right_fd);
                Response::ReturnErrno(crate::handlers::errno_of(&error))
            }
        }
    }

    /// `bind(sockfd, addr, len)` — `man 2 bind`.
    pub(crate) async fn sys_bind(&self, t: &Task, fd: u64, addr: u64, len: u64) -> Response {
        let fd = fd as u32 as i32;
        let unix_socket = {
            let files = t.proc_.files.lock().unwrap();
            match files.get(fd) {
                Some(FdEntry::UnixSocket(socket)) => Some(Arc::clone(socket)),
                Some(FdEntry::UnixStream(_)) => {
                    return Response::ReturnErrno(errno::EINVAL);
                }
                Some(FdEntry::Socket(_) | FdEntry::UnixDatagram(_)) => None,
                Some(_) => return Response::ReturnErrno(errno::ENOTSOCK),
                None => return Response::ReturnErrno(errno::EBADF),
            }
        };
        if let Some(socket) = unix_socket {
            let address = match self.read_unix_address(t, addr, len).await {
                Ok(address) => address,
                Err(error) => return Response::ReturnErrno(error),
            };
            if let UnixAddress::Path(path) = &address
                && let Err(error) = self.validate_unix_bind_path(path).await
            {
                return Response::ReturnErrno(error);
            }
            {
                let state = socket.lock().unwrap();
                if state.address.is_some() {
                    return Response::ReturnErrno(errno::EINVAL);
                }
            }
            let mut namespace = self.unix_sockets.lock().unwrap();
            if let Err(error) = namespace.bind_stream(address.clone(), &socket) {
                return Response::ReturnErrno(error);
            }
            socket.lock().unwrap().address = Some(address);
            return Response::ReturnValue(0);
        }
        let unix_datagram = {
            let files = t.proc_.files.lock().unwrap();
            match files.get(fd) {
                Some(FdEntry::UnixDatagram(endpoint)) => Some(Arc::clone(endpoint)),
                Some(FdEntry::Socket(_)) => None,
                Some(_) => return Response::ReturnErrno(errno::ENOTSOCK),
                None => return Response::ReturnErrno(errno::EBADF),
            }
        };
        if let Some(endpoint) = unix_datagram {
            let address = match self.read_unix_address(t, addr, len).await {
                Ok(address) => address,
                Err(error) => return Response::ReturnErrno(error),
            };
            if endpoint.local_name.lock().unwrap().is_some() {
                return Response::ReturnErrno(errno::EINVAL);
            }
            if let UnixAddress::Path(path) = &address
                && let Err(error) = self.validate_unix_bind_path(path).await
            {
                return Response::ReturnErrno(error);
            }
            let mut namespace = self.unix_sockets.lock().unwrap();
            if let Err(error) = namespace.bind_datagram(address.clone(), &endpoint) {
                return Response::ReturnErrno(error);
            }
            *endpoint.local_name.lock().unwrap() = Some(address.sun_path_bytes());
            return Response::ReturnValue(0);
        }
        let family = match self.socket_family(t, fd) {
            Ok(family) => family,
            Err(error) => return Response::ReturnErrno(error),
        };
        let sa = match self.read_sockaddr(t, addr, len, family) {
            Ok(sa) => sa,
            Err(e) => return Response::ReturnErrno(e),
        };
        let mut fs = t.proc_.files.lock().unwrap();
        let entry = socket_entry!(fs, fd);
        if entry.state != SockState::Fresh {
            return Response::ReturnErrno(errno::EINVAL);
        }
        match entry.kind {
            SockKind::Tcp => {
                // TCP bind only records the port; smoltcp binds at listen().
                entry.state = SockState::Bound(sa.port);
                Response::ReturnValue(0)
            }
            SockKind::Udp => {
                let handle = entry.handle;
                let ipv6 = entry.family == AF_INET6;
                drop(fs);
                let r = with_net!(self, |ns: &mut NetStack| ns
                    .udp_bind(handle, sa.port, ipv6)
                    .map(|_| ()));
                if let Err(e) = r {
                    return Response::ReturnErrno(e);
                }
                let mut fs = t.proc_.files.lock().unwrap();
                if let Some(FdEntry::Socket(e)) = fs.get_mut(fd) {
                    e.state = SockState::Connected;
                }
                trace!("bind(udp, port={})", sa.port);
                Response::ReturnValue(0)
            }
            SockKind::Icmp => {
                if sa.port == 0 {
                    return Response::ReturnErrno(errno::EINVAL);
                }
                let handle = entry.handle;
                drop(fs);
                let result = with_net!(self, |ns: &mut NetStack| ns
                    .icmp_bind_ident(handle, sa.port));
                if let Err(error) = result {
                    return Response::ReturnErrno(error);
                }
                let mut files = t.proc_.files.lock().unwrap();
                if let Some(FdEntry::Socket(socket)) = files.get_mut(fd) {
                    socket.state = SockState::Bound(sa.port);
                }
                trace!("bind(icmp, ident={})", sa.port);
                Response::ReturnValue(0)
            }
            SockKind::RawIcmp => {
                // `man 7 raw`: bind selects a local IPv4 address; sin_port
                // is ignored because the protocol came from socket(2).
                // Avisor has one configured IPv4 address, so accepting the
                // wildcard or that address is sufficient to model the choice.
                let local = with_net!(self, |ns: &mut NetStack| ns.local_ip(false));
                let local = match local {
                    Ok(local) => local,
                    Err(error) => return Response::ReturnErrno(error),
                };
                if !sa.ip.is_unspecified() && sa.ip != local {
                    return Response::ReturnErrno(errno::EADDRNOTAVAIL);
                }
                entry.state = SockState::Bound(0);
                trace!("bind(raw icmp, address={})", sa.ip);
                Response::ReturnValue(0)
            }
        }
    }

    /// `listen(sockfd, backlog)` — `man 2 listen`. Backlog is ignored
    /// (smoltcp queues one pending connection; documented).
    pub(crate) fn sys_listen(&self, t: &Task, fd: u64, _backlog: u64) -> Response {
        let fd = fd as u32 as i32;
        let mut fs = t.proc_.files.lock().unwrap();
        let unix_socket = match fs.get(fd) {
            Some(FdEntry::UnixSocket(socket)) => Some(Arc::clone(socket)),
            _ => None,
        };
        if let Some(socket) = unix_socket {
            let mut state = socket.lock().unwrap();
            if state.address.is_none() {
                return Response::ReturnErrno(errno::EINVAL);
            }
            state.listening = true;
            // Linux clamps backlog and treats negative values as zero. Keep
            // at least one queue slot so a zero-backlog teaching listener is
            // still usable, matching the effective Linux minimum.
            state.backlog = (_backlog as u32 as i32).max(0) as usize + 1;
            return Response::ReturnValue(0);
        }
        let entry = socket_entry!(fs, fd);
        if entry.kind != SockKind::Tcp {
            return Response::ReturnErrno(errno::EOPNOTSUPP);
        }
        let port = match entry.state {
            SockState::Fresh => 0, // listen without bind: ephemeral
            SockState::Bound(p) => p,
            _ => return Response::ReturnErrno(errno::EINVAL),
        };
        let handle = entry.handle;
        let ipv6 = entry.family == AF_INET6;
        drop(fs);
        let r = with_net!(self, |ns: &mut NetStack| {
            if port == 0 {
                // Ephemeral: pick via the UDP-style allocator by binding a
                // throwaway... simpler: netstack listens on an ephemeral port
                // we choose here.
                let p = 49152 + (std::process::id() % 1000) as u16;
                ns.tcp_listen(handle, p, ipv6)
            } else {
                ns.tcp_listen(handle, port, ipv6)
            }
        });
        if let Err(e) = r {
            return Response::ReturnErrno(e);
        }
        let mut fs = t.proc_.files.lock().unwrap();
        if let Some(FdEntry::Socket(e)) = fs.get_mut(fd) {
            e.state = SockState::Listening;
        }
        trace!("listen(fd={fd}, port={port})");
        Response::ReturnValue(0)
    }

    /// `connect(sockfd, addr, len)` — `man 2 connect`.
    pub(crate) async fn sys_connect(
        &self,
        t: std::sync::Arc<Task>,
        fd: u64,
        addr: u64,
        len: u64,
    ) -> Result<Response, PendingSyscall> {
        let fd = fd as u32 as i32;
        let unix_socket = {
            let files = t.proc_.files.lock().unwrap();
            match files.get(fd) {
                Some(FdEntry::UnixSocket(socket)) => Some(Arc::clone(socket)),
                Some(FdEntry::UnixStream(_)) => {
                    return Ok(Response::ReturnErrno(errno::EISCONN));
                }
                Some(FdEntry::Socket(_) | FdEntry::UnixDatagram(_)) => None,
                Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
                None => return Ok(Response::ReturnErrno(errno::EBADF)),
            }
        };
        if let Some(client_socket) = unix_socket {
            let address = match self.read_unix_address(&t, addr, len).await {
                Ok(address) => address,
                Err(error) => return Ok(Response::ReturnErrno(error)),
            };
            let listener = match self
                .unix_sockets
                .lock()
                .unwrap()
                .lookup_stream(&address)
            {
                Ok(listener) => listener,
                Err(error) => return Ok(Response::ReturnErrno(error)),
            };
            if Arc::ptr_eq(&client_socket, &listener) {
                return Ok(Response::ReturnErrno(errno::EINVAL));
            }

            // Keep the established repository lock order: fd table before
            // descriptor state. This serializes descriptor replacement with
            // accept while avoiding a connect/accept lock inversion.
            let mut files = t.proc_.files.lock().unwrap();
            let Some(slot) = files.slot_mut(fd) else {
                return Ok(Response::ReturnErrno(errno::EBADF));
            };
            match &slot.entry {
                FdEntry::UnixSocket(current) if Arc::ptr_eq(current, &client_socket) => {}
                FdEntry::UnixStream(_) => return Ok(Response::ReturnErrno(errno::EISCONN)),
                FdEntry::UnixSocket(_) => return Ok(Response::ReturnErrno(errno::EINVAL)),
                _ => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
            }
            let mut listener_state = listener.lock().unwrap();
            if !listener_state.listening {
                return Ok(Response::ReturnErrno(errno::ECONNREFUSED));
            }
            if listener_state.pending.len() >= listener_state.backlog {
                return Ok(Response::ReturnErrno(errno::EAGAIN));
            }
            let client_name = client_socket
                .lock()
                .unwrap()
                .address
                .as_ref()
                .map(UnixAddress::sun_path_bytes)
                .unwrap_or_default();
            let server_name = address.sun_path_bytes();
            let (client_endpoint, server_endpoint) = UnixStreamEndpoint::pair_named(
                client_name,
                server_name,
                Some(Arc::clone(&client_socket)),
                None,
            );
            client_endpoint.set_passcred(client_socket.lock().unwrap().passcred);
            server_endpoint.set_passcred(listener_state.passcred);
            slot.entry = FdEntry::UnixStream(client_endpoint);
            listener_state.pending.push_back(PendingUnixConnection {
                endpoint: server_endpoint,
            });
            return Ok(Response::ReturnValue(0));
        }
        let unix_datagram = {
            let files = t.proc_.files.lock().unwrap();
            match files.get(fd) {
                Some(FdEntry::UnixDatagram(endpoint)) => Some(Arc::clone(endpoint)),
                Some(FdEntry::Socket(_)) => None,
                Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
                None => return Ok(Response::ReturnErrno(errno::EBADF)),
            }
        };
        if let Some(endpoint) = unix_datagram {
            let address = match self.read_unix_address(&t, addr, len).await {
                Ok(address) => address,
                Err(error) => return Ok(Response::ReturnErrno(error)),
            };
            let peer = match self
                .unix_sockets
                .lock()
                .unwrap()
                .lookup_datagram(&address)
            {
                Ok(peer) => peer,
                Err(error) => return Ok(Response::ReturnErrno(error)),
            };
            *endpoint.peer.lock().unwrap() = Some(Arc::downgrade(&peer.incoming));
            *endpoint.peer_name.lock().unwrap() = Some(address.sun_path_bytes());
            return Ok(Response::ReturnValue(0));
        }
        let family = match self.socket_family(&t, fd) {
            Ok(family) => family,
            Err(error) => return Ok(Response::ReturnErrno(error)),
        };
        let sa = match self.read_sockaddr(&t, addr, len, family) {
            Ok(sa) => sa,
            Err(e) => return Ok(Response::ReturnErrno(e)),
        };
        let mut fs = t.proc_.files.lock().unwrap();
        let entry = match fs.get_mut(fd) {
            Some(FdEntry::Socket(entry)) => entry,
            Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
            None => return Ok(Response::ReturnErrno(errno::EBADF)),
        };
        let (handle, kind, ipv6, nonblocking) = (
            entry.handle,
            entry.kind,
            entry.family == AF_INET6,
            entry.nonblocking,
        );
        match kind {
            SockKind::Udp => {
                // Stage 26: default-deny egress — datagram destinations
                // outside the policy fail before any netstack work.
                if let Err(e) = self.egress.check_datagram(sa.ip, sa.port, true) {
                    return Ok(Response::ReturnErrno(e));
                }
                // Linux implicitly binds a fresh UDP socket during connect,
                // even before any payload is sent. Programs such as ping use
                // connect + getsockname to discover the route-selected source
                // address, so local bookkeeping alone is insufficient.
                let mut net = self.net.lock().unwrap();
                let Some(ns) = net.as_mut() else {
                    return Ok(Response::ReturnErrno(errno::EAFNOSUPPORT));
                };
                if ns.udp_local_port(handle).is_none()
                    && let Err(error) = ns.udp_bind(handle, 0, ipv6)
                {
                    return Ok(Response::ReturnErrno(error));
                }
                entry.peer = Some(sa);
                entry.state = SockState::Connected;
                Ok(Response::ReturnValue(0))
            }
            SockKind::Icmp | SockKind::RawIcmp => {
                if let Err(e) = self.egress.check_datagram(sa.ip, sa.port, false) {
                    return Ok(Response::ReturnErrno(e));
                }
                entry.peer = Some(sa);
                entry.state = SockState::Connected;
                Ok(Response::ReturnValue(0))
            }
            SockKind::Tcp => {
                let (target, prefix) = match self.egress.tcp_target(sa.ip, sa.port) {
                    Ok(mapped) => mapped,
                    Err(error) => return Ok(Response::ReturnErrno(error)),
                };
                match entry.state {
                    SockState::Connecting => {
                        return Ok(Response::ReturnErrno(libc::EALREADY));
                    }
                    SockState::Connected => {
                        return Ok(Response::ReturnErrno(errno::EISCONN));
                    }
                    SockState::Listening => {
                        return Ok(Response::ReturnErrno(errno::EISCONN));
                    }
                    SockState::Fresh | SockState::Bound(_) => {}
                }
                let mut net = self.net.lock().unwrap();
                let Some(ns) = net.as_mut() else {
                    return Ok(Response::ReturnErrno(errno::EAFNOSUPPORT));
                };
                // A transparent mapping carries its trusted ingress prefix
                // into the netstack, which flushes it ahead of guest bytes.
                if let Err(error) = ns.tcp_connect_start(handle, target.ip(), target.port(), prefix) {
                    return Ok(Response::ReturnErrno(error));
                }
                // Keep the logical destination for getpeername without
                // changing the reactor's ownership of TCP handshake state.
                entry.peer = (target.ip() != sa.ip || target.port() != sa.port).then_some(sa);
                entry.state = SockState::Connecting;
                trace!("connect(fd={fd}, {sa:?}) -> handshake started");
                drop(net);
                drop(fs);
                if nonblocking {
                    Ok(Response::ReturnErrno(errno::EINPROGRESS))
                } else {
                    Err(PendingSyscall::Connect(PendingConnect {
                        task: t,
                        fd,
                        handle,
                        deadline: Instant::now() + CONNECT_TIMEOUT,
                    }))
                }
            }
        }
    }

    /// Observe one TCP handshake without sleeping or restarting it.
    ///
    /// The fd table remains locked while the netstack is inspected, matching
    /// the repository's `files → net` order and preventing close/dup2 from
    /// destroying or replacing the handle between validation and polling.
    fn connect_snapshot(
        &self,
        t: &Task,
        fd: i32,
        expected_handle: avisor_netstack::SocketHandle,
        timed_out: bool,
    ) -> ConnectSnapshot {
        let mut fs = t.proc_.files.lock().unwrap();
        let entry = match fs.get_mut(fd) {
            Some(FdEntry::Socket(entry))
                if entry.kind == SockKind::Tcp
                    && entry.state == SockState::Connecting
                    && entry.handle == expected_handle =>
            {
                entry
            }
            Some(FdEntry::Socket(_)) => {
                return ConnectSnapshot::Complete(Response::ReturnErrno(errno::EINVAL));
            }
            Some(_) => {
                return ConnectSnapshot::Complete(Response::ReturnErrno(errno::ENOTSOCK));
            }
            None => return ConnectSnapshot::Complete(Response::ReturnErrno(errno::EBADF)),
        };
        let mut net = self.net.lock().unwrap();
        let Some(ns) = net.as_mut() else {
            return ConnectSnapshot::Complete(Response::ReturnErrno(errno::EAFNOSUPPORT));
        };
        match ns.tcp_connect_status(expected_handle) {
            Some(Ok(())) => {
                entry.state = SockState::Connected;
                trace!("connect(fd={fd}) -> established");
                ConnectSnapshot::Complete(Response::ReturnValue(0))
            }
            Some(Err(error)) => {
                entry.state = SockState::Fresh;
                trace!("connect(fd={fd}) -> errno {error}");
                ConnectSnapshot::Complete(Response::ReturnErrno(error))
            }
            None if timed_out => {
                // The old blocking loop stopped driving at 20 seconds. Abort
                // explicitly so no hidden handshake survives after the guest
                // observes ETIMEDOUT, and permit a later reconnect attempt.
                ns.tcp_abort(expected_handle);
                entry.state = SockState::Fresh;
                trace!("connect(fd={fd}) -> ETIMEDOUT");
                ConnectSnapshot::Complete(Response::ReturnErrno(errno::ETIMEDOUT))
            }
            None => ConnectSnapshot::Pending,
        }
    }

    /// `accept(sockfd, addr, len)` — `man 2 accept`.
    ///
    /// smoltcp's listening socket *becomes* the connection, so accepting
    /// means: hand the established socket to the new fd, and install a fresh
    /// listener on the same port for the next client.
    pub(crate) fn sys_accept(
        &self,
        t: std::sync::Arc<Task>,
        fd: u64,
        addr: u64,
        addr_len: u64,
        flags: i32,
    ) -> Result<Response, PendingSyscall> {
        if flags & !ACCEPT4_ALLOWED_FLAGS != 0 {
            return Ok(Response::ReturnErrno(errno::EINVAL));
        }
        let fd = fd as u32 as i32;
        let nonblocking = {
            let fs = t.proc_.files.lock().unwrap();
            match fs.get(fd) {
                Some(FdEntry::UnixSocket(socket)) if socket.lock().unwrap().listening => {
                    fs.slot(fd)
                        .is_some_and(|slot| slot.status & avisor_abi::poll::O_NONBLOCK != 0)
                }
                Some(FdEntry::UnixSocket(_)) => {
                    return Ok(Response::ReturnErrno(errno::EINVAL));
                }
                Some(FdEntry::Socket(entry))
                    if entry.kind == SockKind::Tcp
                        && entry.state == SockState::Listening =>
                {
                    // accept4's SOCK_NONBLOCK applies only to the returned
                    // open file description; it does not turn this wait into
                    // a nonblocking accept operation.
                    entry.nonblocking
                }
                Some(FdEntry::Socket(_)) => return Ok(Response::ReturnErrno(errno::EINVAL)),
                Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
                None => return Ok(Response::ReturnErrno(errno::EBADF)),
            }
        };
        match self.accept_snapshot(&t, fd, addr, addr_len, flags) {
            AcceptSnapshot::Complete(response) => Ok(response),
            AcceptSnapshot::WouldBlock if nonblocking => {
                Ok(Response::ReturnErrno(errno::EAGAIN))
            }
            AcceptSnapshot::WouldBlock => Err(PendingSyscall::Accept(PendingAccept {
                task: t,
                fd,
                addr,
                addr_len,
                flags,
            })),
        }
    }

    /// Attempt one nonblocking accept snapshot and finalize it if ready.
    ///
    /// The fd table is revalidated on every reactor pass because another
    /// guest thread may close or replace the listener while this notification
    /// is pending.
    fn accept_snapshot(
        &self,
        t: &Task,
        fd: i32,
        addr: u64,
        addr_len: u64,
        flags: i32,
    ) -> AcceptSnapshot {
        // Keep the fd table locked through the netstack handoff. Otherwise a
        // concurrent close/dup2 could replace this slot after the readiness
        // snapshot, causing us to consume a connection from an unreferenced
        // listener and overwrite an unrelated replacement descriptor.
        let mut fs = t.proc_.files.lock().unwrap();
        if let Some(FdEntry::UnixSocket(socket)) = fs.get(fd) {
            let mut state = socket.lock().unwrap();
            if !state.listening {
                return AcceptSnapshot::Complete(Response::ReturnErrno(errno::EINVAL));
            }
            let Some(connection) = state.pending.pop_front() else {
                return AcceptSnapshot::WouldBlock;
            };
            if addr != 0 {
                let response =
                    write_unix_address(t, addr, addr_len, &connection.endpoint.peer_name);
                if !matches!(response, Response::ReturnValue(0)) {
                    // Copy faults must not consume a queued connection.
                    state.pending.push_front(connection);
                    return AcceptSnapshot::Complete(response);
                }
            }
            let status = libc::O_RDWR as u32
                | if flags & SOCK_NONBLOCK_C != 0 {
                    avisor_abi::poll::O_NONBLOCK
                } else {
                    0
                };
            drop(state);
            let conn_fd = fs.install_slot(FdSlot {
                entry: FdEntry::UnixStream(connection.endpoint),
                cloexec: flags & SOCK_CLOEXEC_C != 0,
                status,
            });
            trace!("accept(AF_UNIX, fd={fd}) -> fd {conn_fd}");
            return AcceptSnapshot::Complete(Response::ReturnValue(i64::from(conn_fd)));
        }
        let (handle, family) = match fs.get(fd) {
            Some(FdEntry::Socket(entry))
                if entry.kind == SockKind::Tcp && entry.state == SockState::Listening =>
            {
                (entry.handle, entry.family)
            }
            Some(FdEntry::Socket(_)) => {
                return AcceptSnapshot::Complete(Response::ReturnErrno(errno::EINVAL));
            }
            Some(_) => {
                return AcceptSnapshot::Complete(Response::ReturnErrno(errno::ENOTSOCK));
            }
            None => return AcceptSnapshot::Complete(Response::ReturnErrno(errno::EBADF)),
        };
        let mut net = self.net.lock().unwrap();
        let Some(ns) = net.as_mut() else {
            return AcceptSnapshot::Complete(Response::ReturnErrno(errno::EAFNOSUPPORT));
        };
        if !ns.tcp_is_established(handle) {
            return AcceptSnapshot::WouldBlock;
        }

        // The listener is now the connection. Swap in a fresh listener.
        let (local, remote) = ns.tcp_endpoints(handle);
        let local_port = local.map(|(_, p)| p).unwrap_or(0);
        let new_listener = ns.tcp_open();
        if let Err(e) = ns.tcp_listen(new_listener, local_port, family == AF_INET6) {
            ns.remove(new_listener);
            return AcceptSnapshot::Complete(Response::ReturnErrno(e));
        }

        // Repoint the listening fd at the fresh listener; the established
        // handle moves to a brand-new fd.
        let Some(FdEntry::Socket(listener)) = fs.get_mut(fd) else {
            unreachable!("listener fd stayed locked during accept handoff");
        };
        listener.handle = new_listener;

        // Linux treats addrlen as a socklen_t pointer, not as the capacity
        // itself. Complete both guest-memory writes before publishing the new
        // fd; if either faults, abort the consumed connection while leaving
        // the replacement listener usable.
        if addr != 0
            && let Some((ip, port)) = remote
        {
            let capacity = match child_mem::read(t.mem_pid(), addr_len, 4) {
                Ok(bytes) => u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize,
                Err(error) => {
                    ns.tcp_abort(handle);
                    ns.remove(handle);
                    return AcceptSnapshot::Complete(Response::ReturnErrno(errno_of(&error)));
                }
            };
            let bytes = socket::serialize_sockaddr_inet(&SockAddrInet {
                ip,
                port,
                flowinfo: 0,
                scope_id: 0,
            });
            let copied = capacity.min(bytes.len());
            if let Err(error) = child_mem::write(t.mem_pid(), addr, &bytes[..copied]) {
                ns.tcp_abort(handle);
                ns.remove(handle);
                return AcceptSnapshot::Complete(Response::ReturnErrno(errno_of(&error)));
            }
            if let Err(error) =
                child_mem::write(t.mem_pid(), addr_len, &(bytes.len() as u32).to_le_bytes())
            {
                ns.tcp_abort(handle);
                ns.remove(handle);
                return AcceptSnapshot::Complete(Response::ReturnErrno(errno_of(&error)));
            }
        }
        drop(net);

        let conn_fd = fs.install_flags(
            FdEntry::Socket(SocketEntry {
                handle,
                lifetime: Arc::new(()),
                kind: SockKind::Tcp,
                family,
                state: SockState::Connected,
                peer: None,
                pending_error: 0,
                // Linux accept does not inherit O_NONBLOCK from the listener;
                // only accept4(SOCK_NONBLOCK) sets it on the new description.
                nonblocking: flags & SOCK_NONBLOCK_C != 0,
            }),
            flags & SOCK_CLOEXEC_C != 0,
            0,
        );
        drop(fs);

        trace!("accept(fd={fd}) -> fd {conn_fd}");
        AcceptSnapshot::Complete(Response::ReturnValue(i64::from(conn_fd)))
    }

    /// `sendto(sockfd, buf, len, flags, dest, destlen)` — `man 2 sendto`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sys_sendto(
        &self,
        t: std::sync::Arc<Task>,
        fd: u64,
        buf: u64,
        len: u64,
        flags: u64,
        dest: u64,
        destlen: u64,
    ) -> Result<Response, PendingSyscall> {
        let fd = fd as u32 as i32;
        if len > MAX_SEND_COPY {
            return Ok(Response::ReturnErrno(errno::EINVAL));
        }
        let data = match child_mem::read(t.mem_pid(), buf, len) {
            Ok(d) => d,
            Err(e) => return Ok(Response::ReturnErrno(errno_of(&e))),
        };
        let dest = if dest != 0 {
            let family = match self.socket_family(&t, fd) {
                Ok(family) => family,
                Err(error) => return Ok(Response::ReturnErrno(error)),
            };
            match self.read_sockaddr(&t, dest, destlen, family) {
                Ok(sa) => Some(sa),
                Err(e) => return Ok(Response::ReturnErrno(e)),
            }
        } else {
            None
        };
        self.send_bytes(t, fd, data, flags as i32, dest)
    }

    /// `recvfrom(sockfd, buf, len, flags, src, srclen)` — `man 2 recvfrom`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sys_recvfrom(
        &self,
        t: std::sync::Arc<Task>,
        fd: u64,
        buf: u64,
        len: u64,
        flags: u64,
        src: u64,
        srclen: u64,
    ) -> Result<Response, PendingSyscall> {
        let fd = fd as u32 as i32;
        let dontwait = flags as i32 & MSG_DONTWAIT != 0;
        let (handle, kind, nonblocking) = {
            let fs = t.proc_.files.lock().unwrap();
            match fs.get(fd) {
                Some(FdEntry::Socket(entry)) => {
                    (entry.handle, entry.kind, entry.nonblocking)
                }
                Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
                None => return Ok(Response::ReturnErrno(errno::EBADF)),
            }
        };
        let nonblocking = nonblocking || dontwait;
        let output = RecvOutput::Flat {
            buf,
            len: len.min(16 * 1024 * 1024) as usize,
            src,
            src_len: srclen,
        };
        if output.capacity() == 0 && kind == SockKind::Tcp {
            return Ok(Response::ReturnValue(0));
        }
        match self.recv_snapshot(&t, fd, handle, kind, &output) {
            RecvSnapshot::Complete(response) => Ok(response),
            RecvSnapshot::Pending if nonblocking => Ok(Response::ReturnErrno(errno::EAGAIN)),
            RecvSnapshot::Pending => Err(PendingSyscall::Recv(PendingRecv {
                task: t,
                fd,
                handle,
                kind,
                output,
            })),
        }
    }

    /// `sendmsg(sockfd, msghdr, flags)` — `man 2 sendmsg`. Iovecs and the
    /// destination are supported; ancillary data is refused (`EOPNOTSUPP`).
    pub(crate) async fn sys_sendmsg(
        &self,
        t: std::sync::Arc<Task>,
        fd: u64,
        msg: u64,
        flags: u64,
    ) -> Result<Response, PendingSyscall> {
        let hdr = match child_mem::read(t.mem_pid(), msg, 56) {
            Ok(h) => h,
            Err(e) => return Ok(Response::ReturnErrno(errno_of(&e))),
        };
        let name = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let namelen = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as u64;
        let iov = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let iovlen = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
        let control = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
        let controllen = u64::from_le_bytes(hdr[40..48].try_into().unwrap());
        if iovlen > 1024 {
            return Ok(Response::ReturnErrno(errno::EINVAL));
        }
        let mut data = Vec::new();
        let raw = match child_mem::read(t.mem_pid(), iov, iovlen * 16) {
            Ok(d) => d,
            Err(e) => return Ok(Response::ReturnErrno(errno_of(&e))),
        };
        for c in raw.chunks_exact(16) {
            let base = u64::from_le_bytes(c[0..8].try_into().unwrap());
            let l = u64::from_le_bytes(c[8..16].try_into().unwrap());
            let Ok(length) = usize::try_from(l) else {
                return Ok(Response::ReturnErrno(errno::EINVAL));
            };
            let Some(total_length) = data.len().checked_add(length) else {
                return Ok(Response::ReturnErrno(errno::EINVAL));
            };
            if total_length > MAX_SEND_COPY as usize {
                return Ok(Response::ReturnErrno(errno::EINVAL));
            }
            match child_mem::read(t.mem_pid(), base, l) {
                Ok(d) => data.extend_from_slice(&d),
                Err(e) => return Ok(Response::ReturnErrno(errno_of(&e))),
            }
        }
        let fd = fd as u32 as i32;
        let unix_kind = {
            let files = t.proc_.files.lock().unwrap();
            match files.get(fd) {
                Some(FdEntry::UnixStream(_)) => Some(SOCK_STREAM),
                Some(FdEntry::UnixDatagram(_)) => Some(SOCK_DGRAM),
                _ => None,
            }
        };
        if let Some(kind) = unix_kind {
            if flags as i32 & !MSG_DONTWAIT != 0 {
                return Ok(Response::ReturnErrno(errno::EOPNOTSUPP));
            }
            let ancillary = match read_unix_ancillary(&t, control, controllen) {
                Ok(ancillary) => ancillary,
                Err(error) => return Ok(Response::ReturnErrno(error)),
            };
            if kind == SOCK_STREAM {
                if name != 0 {
                    return Ok(Response::ReturnErrno(errno::EISCONN));
                }
                return crate::pollables::unix_stream_sendmsg(
                    t,
                    fd,
                    data,
                    ancillary,
                    flags as i32 & MSG_DONTWAIT != 0,
                );
            }
            let (endpoint, nonblocking) = {
                let files = t.proc_.files.lock().unwrap();
                let endpoint = match files.get(fd) {
                    Some(FdEntry::UnixDatagram(endpoint)) => Arc::clone(endpoint),
                    _ => unreachable!("Unix datagram kind was checked above"),
                };
                let nonblocking = files.slot(fd).is_some_and(|slot| {
                    slot.status & avisor_abi::poll::O_NONBLOCK != 0
                }) || flags as i32 & MSG_DONTWAIT != 0;
                (endpoint, nonblocking)
            };
            let target = if name != 0 {
                if endpoint.peer.lock().unwrap().is_some() {
                    return Ok(Response::ReturnErrno(errno::EISCONN));
                }
                let destination = match self.read_unix_address(&t, name, namelen).await {
                    Ok(destination) => destination,
                    Err(error) => return Ok(Response::ReturnErrno(error)),
                };
                match self
                    .unix_sockets
                    .lock()
                    .unwrap()
                    .lookup_datagram(&destination)
                {
                    Ok(target) => Arc::clone(&target.incoming),
                    Err(error) => return Ok(Response::ReturnErrno(error)),
                }
            } else {
                let peer = endpoint.peer.lock().unwrap();
                let Some(target) = peer.as_ref() else {
                    return Ok(Response::ReturnErrno(errno::ENOTCONN));
                };
                let Some(target) = target.upgrade() else {
                    return Ok(Response::ReturnErrno(errno::ECONNREFUSED));
                };
                target
            };
            return crate::pollables::unix_datagram_sendmsg_to(
                t,
                fd,
                endpoint,
                target,
                data,
                ancillary,
                nonblocking,
            );
        }
        if controllen > 0 {
            trace!("Internet sendmsg with ancillary data -> EOPNOTSUPP");
            return Ok(Response::ReturnErrno(errno::EOPNOTSUPP));
        }
        let destination = if name != 0 {
            let family = match self.socket_family(&t, fd) {
                Ok(family) => family,
                Err(error) => return Ok(Response::ReturnErrno(error)),
            };
            match self.read_sockaddr(&t, name, namelen, family) {
                Ok(address) => Some(address),
                Err(error) => return Ok(Response::ReturnErrno(error)),
            }
        } else {
            None
        };
        self.send_bytes(t, fd, data, flags as i32, destination)
    }

    /// `sendmmsg(sockfd, msgvec, vlen, flags)` — `man 2 sendmmsg`.
    ///
    /// Each x86-64 `mmsghdr` contains a 56-byte `msghdr`, a four-byte
    /// `msg_len`, and four bytes of alignment padding. Entries are sent in
    /// order through [`Kernel::sys_sendmsg`], and each successful byte count
    /// is copied back to `msg_len`. Linux returns the completed prefix if a
    /// later entry fails, which is important for callers that retry the
    /// unsent suffix.
    ///
    /// Avisor cannot currently attach one reactor continuation to the middle
    /// of a batch. If a blocking entry would park, this method therefore
    /// returns the completed prefix, or `EAGAIN` when no entry was sent.
    /// Nonblocking sockets, including glibc's DNS resolver sockets, have the
    /// same observable behavior as Linux.
    pub(crate) async fn sys_sendmmsg(
        &self,
        t: std::sync::Arc<Task>,
        fd: u64,
        msgvec: u64,
        vlen: u64,
        flags: u64,
    ) -> Response {
        const MMSGHDR_SIZE: u64 = 64;
        const MSG_LEN_OFFSET: u64 = 56;
        const UIO_MAXIOV: u64 = 1024;

        // Linux treats an empty batch as a successful no-op.
        if vlen == 0 {
            return Response::ReturnValue(0);
        }
        if vlen > UIO_MAXIOV {
            return Response::ReturnErrno(errno::EINVAL);
        }
        let Some(array_len) = vlen.checked_mul(MMSGHDR_SIZE) else {
            return Response::ReturnErrno(errno::EINVAL);
        };
        // Validate the complete user array before sending anything. This
        // prevents a late EFAULT from turning an already-transmitted packet
        // into an apparent total failure.
        if let Err(error) = child_mem::read(t.mem_pid(), msgvec, array_len) {
            return Response::ReturnErrno(errno_of(&error));
        }

        let mut completed = 0u64;
        for index in 0..vlen {
            let Some(message) =
                msgvec.checked_add(index.saturating_mul(MMSGHDR_SIZE))
            else {
                return if completed == 0 {
                    Response::ReturnErrno(errno::EINVAL)
                } else {
                    Response::ReturnValue(completed as i64)
                };
            };
            let response =
                self.sys_sendmsg(std::sync::Arc::clone(&t), fd, message, flags).await;
            let sent = match response {
                Ok(Response::ReturnValue(sent)) => sent,
                Ok(Response::ReturnErrno(error)) => {
                    return if completed == 0 {
                        Response::ReturnErrno(error)
                    } else {
                        Response::ReturnValue(completed as i64)
                    };
                }
                Ok(Response::Continue) => {
                    return if completed == 0 {
                        Response::ReturnErrno(errno::EINVAL)
                    } else {
                        Response::ReturnValue(completed as i64)
                    };
                }
                Err(_pending) => {
                    return if completed == 0 {
                        Response::ReturnErrno(errno::EAGAIN)
                    } else {
                        Response::ReturnValue(completed as i64)
                    };
                }
            };
            let Ok(sent) = u32::try_from(sent) else {
                return if completed == 0 {
                    Response::ReturnErrno(errno::EINVAL)
                } else {
                    Response::ReturnValue(completed as i64)
                };
            };
            if let Err(error) =
                child_mem::write(t.mem_pid(), message + MSG_LEN_OFFSET, &sent.to_le_bytes())
            {
                return if completed == 0 {
                    Response::ReturnErrno(errno_of(&error))
                } else {
                    Response::ReturnValue(completed as i64)
                };
            }
            completed += 1;
        }
        Response::ReturnValue(completed as i64)
    }

    /// `recvmsg(sockfd, msghdr, flags)` — `man 2 recvmsg`. Iovecs are filled
    /// in order; `msg_flags` is set to 0; no ancillary data is produced.
    pub(crate) fn sys_recvmsg(
        &self,
        t: std::sync::Arc<Task>,
        fd: u64,
        msg: u64,
        flags: u64,
    ) -> Result<Response, PendingSyscall> {
        let hdr = match child_mem::read(t.mem_pid(), msg, 56) {
            Ok(h) => h,
            Err(e) => return Ok(Response::ReturnErrno(errno_of(&e))),
        };
        let name = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let name_len = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
        let iov = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let iovlen_raw = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
        let control = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
        let control_capacity = u64::from_le_bytes(hdr[40..48].try_into().unwrap());
        if iovlen_raw > 1024 {
            return Ok(Response::ReturnErrno(errno::EINVAL));
        }
        let iovlen = iovlen_raw as usize;

        let raw = match child_mem::read(t.mem_pid(), iov, (iovlen * 16) as u64) {
            Ok(d) => d,
            Err(e) => return Ok(Response::ReturnErrno(errno_of(&e))),
        };
        let mut capacity = 0usize;
        let mut iovecs = Vec::with_capacity(iovlen);
        for c in raw.chunks_exact(16) {
            let base = u64::from_le_bytes(c[0..8].try_into().unwrap());
            let len = u64::from_le_bytes(c[8..16].try_into().unwrap());
            let Ok(len) = usize::try_from(len) else {
                return Ok(Response::ReturnErrno(errno::EINVAL));
            };
            capacity = match capacity.checked_add(len) {
                Some(total) => total.min(16 * 1024 * 1024),
                None => return Ok(Response::ReturnErrno(errno::EINVAL)),
            };
            iovecs.push((base, len));
        }

        let fd32 = fd as u32 as i32;
        let unix_kind = {
            let files = t.proc_.files.lock().unwrap();
            match files.get(fd32) {
                Some(FdEntry::UnixStream(_)) => Some(SOCK_STREAM),
                Some(FdEntry::UnixDatagram(_)) => Some(SOCK_DGRAM),
                _ => None,
            }
        };
        if let Some(kind) = unix_kind {
            if flags as i32 & !(MSG_DONTWAIT | MSG_CMSG_CLOEXEC) != 0 {
                return Ok(Response::ReturnErrno(errno::EOPNOTSUPP));
            }
            let Ok(control_capacity) = usize::try_from(control_capacity) else {
                return Ok(Response::ReturnErrno(errno::EINVAL));
            };
            let message = crate::pollables::UnixMessageOutput {
                msg,
                control,
                control_capacity,
                cloexec: flags as i32 & MSG_CMSG_CLOEXEC != 0,
            };
            if kind == SOCK_STREAM {
                if name != 0
                    && let Err(error) =
                        child_mem::write(t.mem_pid(), msg + 8, &0u32.to_le_bytes())
                {
                    return Ok(Response::ReturnErrno(errno_of(&error)));
                }
                return crate::pollables::unix_stream_recvmsg(
                    t,
                    fd32,
                    iov,
                    iovlen_raw,
                    message,
                    flags as i32 & MSG_DONTWAIT != 0,
                );
            }
            let source_output = (name != 0).then_some((name, msg + 8));
            return crate::pollables::unix_datagram_recvmsg(
                t,
                fd32,
                iov,
                iovlen_raw,
                source_output,
                message,
            );
        }
        let (handle, kind, nonblocking) = {
            let fs = t.proc_.files.lock().unwrap();
            match fs.get(fd32) {
                Some(FdEntry::Socket(entry)) => {
                    (entry.handle, entry.kind, entry.nonblocking)
                }
                Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
                None => return Ok(Response::ReturnErrno(errno::EBADF)),
            }
        };
        let output = RecvOutput::Message {
            msg,
            iovecs,
            capacity,
            name,
            name_len,
        };
        if output.capacity() == 0 && kind == SockKind::Tcp {
            return Ok(Response::ReturnValue(0));
        }
        match self.recv_snapshot(&t, fd32, handle, kind, &output) {
            RecvSnapshot::Complete(response) => Ok(response),
            RecvSnapshot::Pending
                if nonblocking || flags as i32 & MSG_DONTWAIT != 0 =>
            {
                Ok(Response::ReturnErrno(errno::EAGAIN))
            }
            RecvSnapshot::Pending => Err(PendingSyscall::Recv(PendingRecv {
                task: t,
                fd: fd32,
                handle,
                kind,
                output,
            })),
        }
    }

    /// Attempt one socket receive and complete its retained guest output plan.
    ///
    /// The fd table remains locked through the netstack snapshot so a
    /// concurrent close or dup2 cannot invalidate the smoltcp handle between
    /// validation and data consumption.
    fn recv_snapshot(
        &self,
        t: &Task,
        fd: i32,
        expected_handle: avisor_netstack::SocketHandle,
        expected_kind: SockKind,
        output: &RecvOutput,
    ) -> RecvSnapshot {
        let fs = t.proc_.files.lock().unwrap();
        match fs.get(fd) {
            Some(FdEntry::Socket(entry))
                if entry.handle == expected_handle && entry.kind == expected_kind => {}
            Some(FdEntry::Socket(_)) => {
                return RecvSnapshot::Complete(Response::ReturnErrno(errno::EINVAL));
            }
            Some(_) => return RecvSnapshot::Complete(Response::ReturnErrno(errno::ENOTSOCK)),
            None => return RecvSnapshot::Complete(Response::ReturnErrno(errno::EBADF)),
        }
        let mut net = self.net.lock().unwrap();
        let Some(ns) = net.as_mut() else {
            return RecvSnapshot::Complete(Response::ReturnErrno(errno::EAFNOSUPPORT));
        };
        let received = match expected_kind {
            SockKind::Tcp => match ns.tcp_recv_once(expected_handle, output.capacity()) {
                Ok(Some(TcpRecv::Data(data))) => Some((data, None)),
                Ok(Some(TcpRecv::Eof)) => Some((Vec::new(), None)),
                Ok(None) => None,
                Err(error) => {
                    return RecvSnapshot::Complete(Response::ReturnErrno(error));
                }
            },
            SockKind::Udp => match ns.udp_recv_from_once(expected_handle, output.capacity()) {
                Ok(Some((data, ip, port))) => {
                    Some((
                        data,
                        Some(SockAddrInet {
                            ip,
                            port,
                            flowinfo: 0,
                            scope_id: 0,
                        }),
                    ))
                }
                Ok(None) => None,
                Err(error) => {
                    return RecvSnapshot::Complete(Response::ReturnErrno(error));
                }
            },
            SockKind::Icmp | SockKind::RawIcmp => match ns.icmp_recv_from_once(
                expected_handle,
                if expected_kind == SockKind::RawIcmp {
                    u16::MAX as usize
                } else {
                    output.capacity()
                },
            ) {
                Ok(Some((icmp, ip))) => {
                    let data = if expected_kind == SockKind::RawIcmp {
                        raw_icmp_packet(
                            ip,
                            ns.local_ip(false)
                                .ok()
                                .and_then(|address| match address {
                                    std::net::IpAddr::V4(address) => Some(address),
                                    std::net::IpAddr::V6(_) => None,
                                })
                                .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED),
                            &icmp,
                            output.capacity(),
                        )
                    } else {
                        icmp
                    };
                    Some((
                        data,
                        Some(SockAddrInet {
                            ip: std::net::IpAddr::V4(ip),
                            port: 0,
                            flowinfo: 0,
                            scope_id: 0,
                        }),
                    ))
                }
                Ok(None) => None,
                Err(error) => {
                    return RecvSnapshot::Complete(Response::ReturnErrno(error));
                }
            },
        };
        let Some((data, source)) = received else {
            return RecvSnapshot::Pending;
        };
        drop(net);
        drop(fs);
        RecvSnapshot::Complete(complete_recv_output(t, output, &data, source))
    }

    /// Shared immediate-or-pending send path for write/sendto/sendmsg.
    fn send_bytes(
        &self,
        t: std::sync::Arc<Task>,
        fd: i32,
        data: Vec<u8>,
        flags: i32,
        destination: Option<SockAddrInet>,
    ) -> Result<Response, PendingSyscall> {
        let (identity, peer, nonblocking) = {
            let fs = t.proc_.files.lock().unwrap();
            match fs.get(fd) {
                Some(FdEntry::Socket(entry)) => {
                    (
                        SocketIdentity {
                            handle: entry.handle,
                            kind: entry.kind,
                            family: entry.family,
                        },
                        entry.peer,
                        entry.nonblocking,
                    )
                }
                Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
                None => return Ok(Response::ReturnErrno(errno::EBADF)),
            }
        };
        let destination = match identity.kind {
            SockKind::Tcp if destination.is_some() => {
                return Ok(Response::ReturnErrno(errno::EISCONN));
            }
            SockKind::Tcp => None,
            SockKind::Udp => match destination.or(peer) {
                Some(address) => Some(address),
                None => return Ok(Response::ReturnErrno(errno::ENOTCONN)),
            },
            SockKind::Icmp | SockKind::RawIcmp => match destination.or(peer) {
                Some(address) => Some(address),
                None => return Ok(Response::ReturnErrno(libc::EDESTADDRREQ)),
            },
        };
        // Stage 26: default-deny egress — a datagram send outside the policy
        // fails before any payload reaches the netstack. TCP sends carry no
        // destination here (connect-time check covers them).
        if let Some(dest) = destination
            && let Err(e) = self.egress.check_datagram(
                dest.ip,
                dest.port,
                identity.kind == SockKind::Udp,
            )
        {
            return Ok(Response::ReturnErrno(e));
        }
        match self.send_snapshot(
            &t,
            fd,
            identity,
            &data,
            destination,
        ) {
            SendSnapshot::Complete(response) => Ok(response),
            SendSnapshot::Pending
                if nonblocking || flags & MSG_DONTWAIT != 0 =>
            {
                Ok(Response::ReturnErrno(errno::EAGAIN))
            }
            SendSnapshot::Pending => Err(PendingSyscall::Send(PendingSend {
                task: t,
                fd,
                identity,
                data,
                destination,
            })),
        }
    }

    /// Attempt one socket send without sleeping.
    ///
    /// The fd table remains locked through the netstack enqueue so close or
    /// dup2 cannot destroy/replace the expected handle between validation and
    /// payload consumption.
    fn send_snapshot(
        &self,
        t: &Task,
        fd: i32,
        identity: SocketIdentity,
        data: &[u8],
        destination: Option<SockAddrInet>,
    ) -> SendSnapshot {
        let fs = t.proc_.files.lock().unwrap();
        match fs.get(fd) {
            Some(FdEntry::Socket(entry))
                if entry.handle == identity.handle
                    && entry.kind == identity.kind
                    && entry.family == identity.family => {}
            Some(FdEntry::Socket(_)) => {
                return SendSnapshot::Complete(Response::ReturnErrno(errno::EINVAL));
            }
            Some(_) => return SendSnapshot::Complete(Response::ReturnErrno(errno::ENOTSOCK)),
            None => return SendSnapshot::Complete(Response::ReturnErrno(errno::EBADF)),
        }
        let mut net = self.net.lock().unwrap();
        let Some(ns) = net.as_mut() else {
            return SendSnapshot::Complete(Response::ReturnErrno(errno::EAFNOSUPPORT));
        };
        let result = match identity.kind {
            SockKind::Tcp => ns.tcp_send_once(identity.handle, data),
            SockKind::Udp => {
                let Some(destination) = destination else {
                    return SendSnapshot::Complete(Response::ReturnErrno(errno::ENOTCONN));
                };
                if let Some(reply) = self.egress.dns_reply(destination.ip, destination.port, data) {
                    // Queue before completing the send. Dispatch publishes
                    // the readiness change through the same reactor as wire I/O.
                    let source = std::net::SocketAddr::new(destination.ip, destination.port);
                    ns.udp_deliver_local(identity.handle, source, reply)
                        .map(|()| Some(data.len()))
                } else {
                    ns.udp_send_to_once(
                        identity.handle,
                        data,
                        destination.ip,
                        destination.port,
                        identity.family == AF_INET6,
                    )
                }
            }
            SockKind::Icmp | SockKind::RawIcmp => {
                let Some(destination) = destination else {
                    return SendSnapshot::Complete(Response::ReturnErrno(libc::EDESTADDRREQ));
                };
                let std::net::IpAddr::V4(ip) = destination.ip else {
                    return SendSnapshot::Complete(Response::ReturnErrno(errno::EAFNOSUPPORT));
                };
                ns.icmp_send_to_once(identity.handle, data, ip)
            }
        };
        match result {
            Ok(Some(sent)) => SendSnapshot::Complete(Response::ReturnValue(sent as i64)),
            Ok(None) => SendSnapshot::Pending,
            Err(error) => SendSnapshot::Complete(Response::ReturnErrno(error)),
        }
    }

    /// `shutdown(sockfd, how)` — `man 2 shutdown`. SHUT_WR/SHUT_RDWR send
    /// FIN; SHUT_RD is a local no-op at this stage (documented).
    pub(crate) fn sys_shutdown(&self, t: &Task, fd: u64, how: u64) -> Response {
        let fd = fd as u32 as i32;
        let mut fs = t.proc_.files.lock().unwrap();
        let entry = socket_entry!(fs, fd);
        if entry.kind != SockKind::Tcp {
            return Response::ReturnErrno(errno::ENOTCONN);
        }
        let handle = entry.handle;
        drop(fs);
        if how == 1 || how == 2 {
            // SHUT_WR or SHUT_RDWR: orderly FIN. Errors are impossible to
            // report meaningfully from shutdown's simple contract here.
            let _ = with_net!(self, |ns: &mut NetStack| -> Result<(), i32> {
                ns.tcp_close(handle);
                Ok(())
            });
        }
        Response::ReturnValue(0)
    }

    /// `getsockname`/`getpeername(sockfd, addr, len)` — `man 2 getsockname`.
    pub(crate) fn sys_getsockname(&self, t: &Task, fd: u64, addr: u64, len_ptr: u64, peer: bool) -> Response {
        let fd = fd as u32 as i32;
        {
            let files = t.proc_.files.lock().unwrap();
            match files.get(fd) {
                Some(FdEntry::UnixStream(endpoint)) => {
                    let name = if peer {
                        endpoint.peer_name.clone()
                    } else {
                        endpoint.local_name.clone()
                    };
                    drop(files);
                    return write_unix_address(t, addr, len_ptr, &name);
                }
                Some(FdEntry::UnixDatagram(endpoint)) => {
                    let name = if peer {
                        let peer_name = endpoint.peer_name.lock().unwrap();
                        if let Some(name) = peer_name.as_ref() {
                            name.clone()
                        } else if endpoint.peer.lock().unwrap().is_some() {
                            Vec::new()
                        } else {
                            return Response::ReturnErrno(errno::ENOTCONN);
                        }
                    } else {
                        endpoint
                            .local_name
                            .lock()
                            .unwrap()
                            .clone()
                            .unwrap_or_default()
                    };
                    drop(files);
                    return write_unix_address(t, addr, len_ptr, &name);
                }
                Some(FdEntry::UnixSocket(socket)) => {
                    if peer {
                        return Response::ReturnErrno(errno::ENOTCONN);
                    }
                    let name = socket
                        .lock()
                        .unwrap()
                        .address
                        .as_ref()
                        .map(UnixAddress::sun_path_bytes)
                        .unwrap_or_default();
                    drop(files);
                    return write_unix_address(t, addr, len_ptr, &name);
                }
                _ => {}
            }
        }
        let mut fs = t.proc_.files.lock().unwrap();
        let entry = socket_entry!(fs, fd);
        let (handle, kind, family, state, stored_peer) = (
            entry.handle,
            entry.kind,
            entry.family,
            entry.state,
            entry.peer,
        );
        drop(fs);

        let result: Option<SockAddrInet> = match kind {
            SockKind::Udp => {
                if peer {
                    stored_peer
                } else {
                    let mut net = self.net.lock().unwrap();
                    let Some(ns) = net.as_mut() else {
                        return Response::ReturnErrno(errno::EAFNOSUPPORT);
                    };
                    let port = ns.udp_local_port(handle).unwrap_or(0);
                    Some(SockAddrInet {
                        // A connected wildcard socket reports the concrete
                        // route-selected source. Before connect, Linux keeps
                        // reporting the wildcard address.
                        ip: if state == SockState::Connected {
                            match ns.local_ip(family == AF_INET6) {
                                Ok(ip) => ip,
                                Err(error) => return Response::ReturnErrno(error),
                            }
                        } else {
                            unspecified_for_family(family)
                        },
                        port,
                        flowinfo: 0,
                        scope_id: 0,
                    })
                }
            }
            SockKind::Icmp | SockKind::RawIcmp => {
                if peer {
                    stored_peer
                } else {
                    let net = self.net.lock().unwrap();
                    let Some(ns) = net.as_ref() else {
                        return Response::ReturnErrno(errno::EAFNOSUPPORT);
                    };
                    Some(SockAddrInet {
                        ip: if state == SockState::Connected {
                            match ns.local_ip(false) {
                                Ok(ip) => ip,
                                Err(error) => return Response::ReturnErrno(error),
                            }
                        } else {
                            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
                        },
                        port: 0,
                        flowinfo: 0,
                        scope_id: 0,
                    })
                }
            }
            SockKind::Tcp => {
                let mut net = self.net.lock().unwrap();
                let Some(ns) = net.as_mut() else {
                    return Response::ReturnErrno(errno::EAFNOSUPPORT);
                };
                let (local, remote) = ns.tcp_endpoints(handle);
                let ep = if peer { remote } else { local };
                ep.map(|(ip, port)| SockAddrInet {
                    ip,
                    port,
                    flowinfo: 0,
                    scope_id: 0,
                })
                .map(|address| {
                    if peer {
                        stored_peer.unwrap_or(address)
                    } else {
                        address
                    }
                })
                .or(if peer || state == SockState::Fresh {
                    None
                } else {
                    Some(SockAddrInet {
                        ip: unspecified_for_family(family),
                        port: 0,
                        flowinfo: 0,
                        scope_id: 0,
                    })
                })
            }
        };
        let sa = match result {
            Some(sa) => sa,
            None => return Response::ReturnErrno(errno::ENOTCONN),
        };
        let bytes = socket::serialize_sockaddr_inet(&sa);
        // Write the family-specific full size back through socklen_t.
        let cap = match child_mem::read(t.mem_pid(), len_ptr, 4) {
            Ok(b) => u32::from_le_bytes(b[0..4].try_into().unwrap()) as usize,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let n = cap.min(bytes.len());
        if let Err(e) = child_mem::write(t.mem_pid(), addr, &bytes[..n]) {
            return Response::ReturnErrno(errno_of(&e));
        }
        let _ = child_mem::write(
            t.mem_pid(),
            len_ptr,
            &(bytes.len() as u32).to_le_bytes(),
        );
        Response::ReturnValue(0)
    }

    /// `setsockopt` — `SO_PASSCRED` for Unix sockets; other options are no-ops.
    pub(crate) fn sys_setsockopt(
        &self,
        t: &Task,
        fd: u64,
        level: u64,
        optname: u64,
        optval: u64,
        optlen: u64,
    ) -> Response {
        let fd = fd as u32 as i32;
        let fs = t.proc_.files.lock().unwrap();
        if level as i32 == socket::SOL_SOCKET && optname as i32 == SO_PASSCRED {
            if optlen < 4 {
                return Response::ReturnErrno(errno::EINVAL);
            }
            let enabled = match child_mem::read(t.mem_pid(), optval, 4) {
                Ok(bytes) => i32::from_le_bytes(bytes[0..4].try_into().unwrap()) != 0,
                Err(error) => return Response::ReturnErrno(errno_of(&error)),
            };
            match fs.get(fd) {
                Some(FdEntry::UnixStream(endpoint)) => endpoint.set_passcred(enabled),
                Some(FdEntry::UnixDatagram(endpoint)) => endpoint.set_passcred(enabled),
                Some(FdEntry::UnixSocket(socket)) => socket.lock().unwrap().passcred = enabled,
                Some(FdEntry::Socket(_)) => return Response::ReturnErrno(errno::ENOPROTOOPT),
                Some(_) => return Response::ReturnErrno(errno::ENOTSOCK),
                None => return Response::ReturnErrno(errno::EBADF),
            }
            return Response::ReturnValue(0);
        }
        if !matches!(
            fs.get(fd),
            Some(
                FdEntry::Socket(_)
                    | FdEntry::UnixStream(_)
                    | FdEntry::UnixDatagram(_)
                    | FdEntry::UnixSocket(_)
            )
        ) {
            return Response::ReturnErrno(errno::EBADF);
        }
        trace!("setsockopt(fd={fd}) -> no-op (documented)");
        Response::ReturnValue(0)
    }

    /// `getsockopt` — `SO_ERROR` (returns and clears pending errors, the
    /// non-blocking-connect completion channel) and `SO_TYPE`.
    pub(crate) fn sys_getsockopt(
        &self,
        t: &Task,
        fd: u64,
        level: u64,
        optname: u64,
        optval: u64,
        optlen: u64,
    ) -> Response {
        let fd = fd as u32 as i32;
        if level as i32 != socket::SOL_SOCKET {
            return Response::ReturnErrno(errno::ENOPROTOOPT);
        }
        let value: i32 = match optname as i32 {
            socket::SO_ERROR => {
                // Snapshot what we need without holding the lock across the
                // netstack call.
                let (kind_state, handle) = {
                    let fs = t.proc_.files.lock().unwrap();
                    match fs.get(fd) {
                        Some(FdEntry::Socket(s)) => (s.state, Some(s.handle)),
                        Some(FdEntry::UnixStream(_)) => {
                            return write_socket_option(t, optval, optlen, 0);
                        }
                        Some(FdEntry::UnixDatagram(_)) => {
                            return write_socket_option(t, optval, optlen, 0);
                        }
                        Some(FdEntry::UnixSocket(_)) => {
                            return write_socket_option(t, optval, optlen, 0);
                        }
                        Some(_) => return Response::ReturnErrno(errno::ENOTSOCK),
                        None => return Response::ReturnErrno(errno::EBADF),
                    }
                };
                if kind_state == SockState::Connecting {
                    let handle = handle.unwrap();
                    let status: Result<Option<Result<(), i32>>, i32> =
                        with_net!(self, |ns: &mut NetStack| Ok(ns.tcp_connect_status(handle)));
                    let mut fs = t.proc_.files.lock().unwrap();
                    let entry = socket_entry!(fs, fd);
                    match status {
                        Ok(Some(Ok(()))) => entry.state = SockState::Connected,
                        Ok(Some(Err(e))) => entry.pending_error = e,
                        _ => {} // still in progress: SO_ERROR reads 0
                    }
                    entry.pending_error
                } else {
                    let mut fs = t.proc_.files.lock().unwrap();
                    let entry = socket_entry!(fs, fd);
                    let e = entry.pending_error;
                    entry.pending_error = 0; // SO_ERROR clears on read
                    e
                }
            }
            socket::SO_TYPE => {
                let fs = t.proc_.files.lock().unwrap();
                match fs.get(fd) {
                    Some(FdEntry::Socket(s)) => match s.kind {
                        SockKind::Tcp => SOCK_STREAM,
                        SockKind::Udp => SOCK_DGRAM,
                        SockKind::Icmp => SOCK_DGRAM,
                        SockKind::RawIcmp => SOCK_RAW,
                    },
                    Some(FdEntry::UnixStream(_)) => SOCK_STREAM,
                    Some(FdEntry::UnixDatagram(_)) => SOCK_DGRAM,
                    Some(FdEntry::UnixSocket(_)) => SOCK_STREAM,
                    Some(_) => return Response::ReturnErrno(errno::ENOTSOCK),
                    None => return Response::ReturnErrno(errno::EBADF),
                }
            }
            SO_PASSCRED => {
                let files = t.proc_.files.lock().unwrap();
                match files.get(fd) {
                    Some(FdEntry::UnixStream(endpoint)) => i32::from(endpoint.passcred()),
                    Some(FdEntry::UnixDatagram(endpoint)) => i32::from(endpoint.passcred()),
                    Some(FdEntry::UnixSocket(socket)) => {
                        i32::from(socket.lock().unwrap().passcred)
                    }
                    Some(FdEntry::Socket(_)) => {
                        return Response::ReturnErrno(errno::ENOPROTOOPT);
                    }
                    Some(_) => return Response::ReturnErrno(errno::ENOTSOCK),
                    None => return Response::ReturnErrno(errno::EBADF),
                }
            }
            other => {
                trace!("getsockopt(fd={fd}, opt={other}) -> ENOPROTOOPT");
                return Response::ReturnErrno(errno::ENOPROTOOPT);
            }
        };
        write_socket_option(t, optval, optlen, value)
    }

    /// `poll(fds, nfds, timeout_ms)` — `man 2 poll`.
    pub(crate) fn sys_poll(
        &self,
        t: std::sync::Arc<Task>,
        fds_ptr: u64,
        nfds: u64,
        timeout_ms: i32,
    ) -> Result<Response, PendingSyscall> {
        let deadline = if timeout_ms < 0 {
            None
        } else {
            Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
        };
        self.poll_common(t, fds_ptr, nfds, deadline, None)
    }

    /// `ppoll(fds, nfds, timeout_ts, sigmask, sigsetsize)` — `man 2 ppoll`.
    /// A non-NULL sigmask is swapped in as the thread's temporary blocked
    /// set for the duration of the wait and restored on every exit path
    /// (Stage 24, mirroring the kernel's `set_user_sigmask`).
    pub(crate) fn sys_ppoll(
        &self,
        t: std::sync::Arc<Task>,
        fds_ptr: u64,
        nfds: u64,
        ts_ptr: u64,
        sigmask: crate::signal::SigmaskArg,
    ) -> Result<Response, PendingSyscall> {
        let deadline = if ts_ptr == 0 {
            None
        } else {
            match child_mem::read(t.mem_pid(), ts_ptr, 16) {
                Ok(b) => {
                    let sec = i64::from_le_bytes(b[0..8].try_into().unwrap());
                    let nsec = i64::from_le_bytes(b[8..16].try_into().unwrap());
                    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                        return Ok(Response::ReturnErrno(errno::EINVAL));
                    }
                    Some(Instant::now() + Duration::new(sec as u64, nsec as u32))
                }
                Err(e) => return Ok(Response::ReturnErrno(errno_of(&e))),
            }
        };
        let mask_swap = match crate::signal::parse_wait_sigmask(&t, sigmask) {
            Ok(Some(mask)) => Some(Box::new(WaitMaskSwap::install(std::sync::Arc::clone(&t), mask))),
            Ok(None) => None,
            Err(errno) => return Ok(Response::ReturnErrno(errno)),
        };
        self.poll_common(t, fds_ptr, nfds, deadline, mask_swap)
    }

    /// The shared poll implementation: snapshot readiness, and if nothing is
    /// ready, sleep on the union of interesting host fds (netstack packet fd
    /// + stdio) bounded by the deadline, then re-check.
    fn poll_common(
        &self,
        t: std::sync::Arc<Task>,
        fds_ptr: u64,
        nfds: u64,
        deadline: Option<Instant>,
        mask_swap: Option<Box<WaitMaskSwap>>,
    ) -> Result<Response, PendingSyscall> {
        if nfds > 1024 {
            return Ok(Response::ReturnErrno(errno::EINVAL));
        }
        let bytes = match child_mem::read(t.mem_pid(), fds_ptr, nfds * 8) {
            Ok(b) => b,
            Err(e) => return Ok(Response::ReturnErrno(errno_of(&e))),
        };
        let mut fds = socket::parse_pollfds(&bytes);
        match self.poll_fds_snapshot(&t, &mut fds) {
            Ok(ready) if ready > 0 || timeout_zero(&deadline) => {
                // Restore before the dispatch wrapper's deliver_on_answer so
                // signal deliverability is evaluated under the original mask.
                if let Some(swap) = &mask_swap {
                    swap.restore();
                }
                let out = socket::serialize_pollfds(&fds);
                Ok(match child_mem::write(t.mem_pid(), fds_ptr, &out) {
                    Ok(()) => Response::ReturnValue(ready as i64),
                    Err(e) => Response::ReturnErrno(errno_of(&e)),
                })
            }
            Ok(_) => Err(PendingSyscall::Poll(PendingPoll {
                task: t,
                fds_ptr,
                fds,
                deadline,
                mask_swap,
            })),
            Err(response) => Ok(response),
        }
    }

    /// Compute one nonblocking readiness snapshot for a pollfd vector.
    ///
    /// Host-backed descriptors use a zero-time native `poll(2)`; all virtual
    /// descriptors use [`fd_readiness`]. This method never sleeps and is
    /// therefore safe for both a syscall worker's initial check and the
    /// pending-syscall reactor's repeated checks.
    pub(crate) fn poll_fds_snapshot(
        &self,
        t: &Task,
        fds: &mut [socket::PollFd],
    ) -> Result<usize, Response> {
        let mut host_waits: Vec<libc::pollfd> = Vec::new();
        {
            let fs = t.proc_.files.lock().unwrap();
            let mut net = self.net.lock().unwrap();
            for f in &mut *fds {
                f.revents = 0;
                if f.fd < 0 {
                    continue;
                }
                if let Some(FdEntry::Stdio { host_fd } | FdEntry::Tty { host_fd }) = fs.get(f.fd) {
                    host_waits.push(libc::pollfd {
                        fd: *host_fd,
                        events: f.events as libc::c_short,
                        revents: 0,
                    });
                    continue;
                }
                if let Some(FdEntry::SignalFd(state)) = fs.get(f.fd) {
                    let mask = state.lock().unwrap().mask;
                    f.revents = fd_readiness(&fs, &mut net, f.fd, f.events as u32) as i16;
                    if signalfd_mask_ready(t, mask) {
                        f.revents |= POLLIN;
                    }
                    continue;
                }
                f.revents = fd_readiness(&fs, &mut net, f.fd, f.events as u32) as i16;
            }
            if let Some(ns) = net.as_mut() {
                host_waits.push(libc::pollfd {
                    fd: ns.raw_fd(),
                    events: POLLIN as libc::c_short,
                    revents: 0,
                });
            }
        }
        if !host_waits.is_empty() {
            // SAFETY: `host_waits` is a valid mutable pollfd array and the
            // zero timeout prevents this readiness snapshot from blocking.
            let result =
                unsafe { libc::poll(host_waits.as_mut_ptr(), host_waits.len() as libc::nfds_t, 0) };
            if result < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(Response::ReturnErrno(errno_of(&error)));
                }
            }
            let fs = t.proc_.files.lock().unwrap();
            for f in &mut *fds {
                if let Some(FdEntry::Stdio { host_fd } | FdEntry::Tty { host_fd }) = fs.get(f.fd)
                    && let Some(wait) = host_waits.iter().find(|wait| wait.fd == *host_fd)
                {
                    f.revents = wait.revents & (f.events | POLLERR | POLLHUP | POLLNVAL);
                }
            }
        }
        Ok(fds.iter().filter(|fd| fd.revents != 0).count())
    }

    /// `select(nfds, rfds, wfds, efds, timeout)` / `pselect6(...)` —
    /// `man 2 select`. The three fd_sets are translated onto the shared
    /// pollfd readiness loop and translated back: `POLLIN`/errors mark the
    /// read set, `POLLOUT` the write set; the except set is never reported
    /// (no OOB data exists in the sandbox — documented). `pselect6`'s sixth
    /// argument points to a `{ sigset_t *ss, size_t ss_len }` pair whose
    /// mask is swapped in for the duration of the wait (Stage 24); plain
    /// `select` ignores it.
    pub(crate) fn sys_select(
        &self,
        t: std::sync::Arc<Task>,
        nfds: u64,
        sets: SelectSets,
        timeout: u64,
        pselect: bool,
        sig_pair: u64,
    ) -> Result<Response, PendingSyscall> {
        if nfds > 1024 {
            return Ok(Response::ReturnErrno(errno::EINVAL));
        }
        let words = (nfds as usize).div_ceil(64);
        let nbytes = words * 8;
        let read_set = match read_fds_set(&t, sets.readfds, nbytes) {
            Ok(s) => s,
            Err(e) => return Ok(Response::ReturnErrno(e)),
        };
        let write_set = match read_fds_set(&t, sets.writefds, nbytes) {
            Ok(s) => s,
            Err(e) => return Ok(Response::ReturnErrno(e)),
        };
        // exceptfds is read (validating the pointer) but never reported on.
        if let Err(e) = read_fds_set(&t, sets.exceptfds, nbytes) {
            return Ok(Response::ReturnErrno(e));
        }
        let deadline = match select_deadline(&t, timeout, pselect) {
            Ok(d) => d,
            Err(e) => return Ok(Response::ReturnErrno(e)),
        };
        // pselect6's sigmask argument is a pointer to the {ss, ss_len} pair;
        // a NULL outer pointer means no swap (glibc passes exactly that for
        // a NULL sigmask).
        let mask_swap = if pselect {
            match parse_pselect6_sigmask(&t, sig_pair) {
                Ok(Some(mask)) => {
                    Some(Box::new(WaitMaskSwap::install(std::sync::Arc::clone(&t), mask)))
                }
                Ok(None) => None,
                Err(errno) => return Ok(Response::ReturnErrno(errno)),
            }
        } else {
            None
        };

        // One pollfd per watched bit, tagged with its set so revents can be
        // routed back into the right bitmap.
        let mut fds: Vec<socket::PollFd> = Vec::new();
        let mut tags: Vec<(bool, bool)> = Vec::new(); // (is_read, is_write)
        for fd in 0..nfds as usize {
            let bit = |set: &[u64]| set.get(fd / 64).is_some_and(|w| w & (1 << (fd % 64)) != 0);
            let (r, w) = (bit(&read_set), bit(&write_set));
            if !r && !w {
                continue;
            }
            let mut events = 0;
            if r {
                events |= POLLIN;
            }
            if w {
                events |= POLLOUT;
            }
            fds.push(socket::PollFd { fd: fd as i32, events, revents: 0 });
            tags.push((r, w));
        }

        match self.poll_fds_snapshot(&t, &mut fds) {
            Ok(ready) if ready > 0 || timeout_zero(&deadline) => {
                // Restore before the dispatch wrapper's deliver_on_answer so
                // signal deliverability is evaluated under the original mask.
                if let Some(swap) = &mask_swap {
                    swap.restore();
                }
                Ok(complete_select(&t, &fds, &tags, sets, nbytes))
            }
            Ok(_) => Err(PendingSyscall::Select(PendingSelect {
                task: t,
                fds,
                tags,
                sets,
                nbytes,
                deadline,
                mask_swap,
            })),
            Err(response) => Ok(response),
        }
    }

    /// Return the immutable address family of one Internet socket fd.
    fn socket_family(&self, t: &Task, fd: i32) -> Result<u16, i32> {
        let files = t.proc_.files.lock().unwrap();
        match files.get(fd) {
            Some(FdEntry::Socket(entry)) => Ok(entry.family),
            Some(_) => Err(errno::ENOTSOCK),
            None => Err(errno::EBADF),
        }
    }

    /// Read and parse a family-matched Internet sockaddr from the child.
    fn read_sockaddr(
        &self,
        t: &Task,
        addr: u64,
        len: u64,
        expected_family: u16,
    ) -> Result<SockAddrInet, i32> {
        if !(16..=128).contains(&len) {
            return Err(errno::EINVAL);
        }
        let bytes = child_mem::read(t.mem_pid(), addr, len).map_err(|e| errno_of(&e))?;
        match socket::parse_sockaddr_inet(&bytes) {
            Ok(sa)
                if (expected_family == AF_INET && sa.ip.is_ipv4())
                    || (expected_family == AF_INET6 && sa.ip.is_ipv6()) =>
            {
                Ok(sa)
            }
            Ok(_) => Err(errno::EAFNOSUPPORT),
            Err(socket::SockAddrError::TooShort) => Err(errno::EINVAL),
            Err(socket::SockAddrError::UnsupportedFamily(fam)) => {
                trace!("sockaddr family {fam} -> EAFNOSUPPORT");
                Err(errno::EAFNOSUPPORT)
            }
        }
    }

    /// Tear down a socket fd's netstack state (close path).
    pub(crate) fn sock_destroy(&self, entry: SocketEntry) {
        // `dup*` and fork clone fd-table entries. Linux keeps their shared
        // socket alive until the final reference closes; removing smoltcp
        // state earlier leaves the surviving descriptor with a stale handle
        // and makes SocketSet::get_mut panic. The passed entry owns one token,
        // so a count above one means another descriptor still references it.
        if Arc::strong_count(&entry.lifetime) != 1 {
            return;
        }
        let mut net = self.net.lock().unwrap();
        if let Some(ns) = net.as_mut() {
            match entry.kind {
                SockKind::Tcp => {
                    // Orderly FIN if we ever connected; the follow-up poll in
                    // tcp_close transmits it before we drop the socket.
                    if matches!(
                        entry.state,
                        SockState::Connected | SockState::Listening | SockState::Connecting
                    ) {
                        ns.tcp_close(entry.handle);
                    }
                    ns.remove(entry.handle);
                }
                SockKind::Udp => ns.remove(entry.handle),
                SockKind::Icmp | SockKind::RawIcmp => ns.remove(entry.handle),
            }
        }
    }
}

/// Build the packet shape returned by an IPv4 raw ICMP socket.
///
/// Linux includes the IPv4 header on raw-socket receive even when the sender
/// did not set `IP_HDRINCL`; smoltcp's ICMP socket exposes only the transport
/// bytes. Avisor synthesizes the fixed, option-free header from the known
/// route endpoints and computes its Internet checksum. smoltcp does not retain
/// the received IPv4 TTL or identification in its ICMP queue, so the synthetic
/// header uses TTL 64 and identification zero. Short guest buffers receive the
/// packet prefix, matching `recvfrom(2)` datagram truncation.
fn raw_icmp_packet(
    source: std::net::Ipv4Addr,
    destination: std::net::Ipv4Addr,
    icmp: &[u8],
    capacity: usize,
) -> Vec<u8> {
    let total_length = IPV4_HEADER_LEN
        .saturating_add(icmp.len())
        .min(u16::MAX as usize);
    let icmp_length = total_length - IPV4_HEADER_LEN;
    let mut packet = vec![0u8; total_length];
    packet[0] = 0x45; // IPv4, five 32-bit words, no options.
    packet[2..4].copy_from_slice(&(total_length as u16).to_be_bytes());
    packet[6..8].copy_from_slice(&0u16.to_be_bytes()); // no fragmentation flags/offset
    packet[8] = 64;
    packet[9] = IPPROTO_ICMP as u8;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    let checksum = internet_checksum(&packet[..IPV4_HEADER_LEN]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet[IPV4_HEADER_LEN..].copy_from_slice(&icmp[..icmp_length]);
    packet.truncate(capacity);
    packet
}

/// Compute the RFC 1071 one's-complement checksum used by IPv4 headers.
fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in bytes.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from(chunk[0]) << 8
        };
        sum += u32::from(word);
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Write a completed receive into its retained guest output shape.
///
/// `recvfrom(2)` and `recvmsg(2)` report the full source-address size even
/// when the caller supplied a shorter buffer. Payload bytes have already
/// been consumed from smoltcp, matching Linux's behavior when a later user
/// memory copy faults.
fn complete_recv_output(
    t: &Task,
    output: &RecvOutput,
    data: &[u8],
    source: Option<SockAddrInet>,
) -> Response {
    match output {
        RecvOutput::Flat {
            buf,
            src,
            src_len,
            ..
        } => {
            if let Err(error) = child_mem::write(t.mem_pid(), *buf, data) {
                return Response::ReturnErrno(errno_of(&error));
            }
            if *src != 0
                && let Some(source) = source
            {
                let capacity = match child_mem::read(t.mem_pid(), *src_len, 4) {
                    Ok(bytes) => u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize,
                    Err(error) => return Response::ReturnErrno(errno_of(&error)),
                };
                let bytes = socket::serialize_sockaddr_inet(&source);
                let copied = capacity.min(bytes.len());
                if let Err(error) = child_mem::write(t.mem_pid(), *src, &bytes[..copied]) {
                    return Response::ReturnErrno(errno_of(&error));
                }
                if let Err(error) =
                    child_mem::write(t.mem_pid(), *src_len, &(bytes.len() as u32).to_le_bytes())
                {
                    return Response::ReturnErrno(errno_of(&error));
                }
            }
            Response::ReturnValue(data.len() as i64)
        }
        RecvOutput::Message {
            msg,
            iovecs,
            name,
            name_len,
            ..
        } => {
            let mut offset = 0usize;
            for (base, len) in iovecs {
                if offset >= data.len() {
                    break;
                }
                let copied = (*len).min(data.len() - offset);
                if let Err(error) =
                    child_mem::write(t.mem_pid(), *base, &data[offset..offset + copied])
                {
                    return Response::ReturnErrno(errno_of(&error));
                }
                offset += copied;
            }
            if *name != 0
                && let Some(source) = source
            {
                let bytes = socket::serialize_sockaddr_inet(&source);
                let copied = (*name_len).min(bytes.len());
                if let Err(error) = child_mem::write(t.mem_pid(), *name, &bytes[..copied]) {
                    return Response::ReturnErrno(errno_of(&error));
                }
                if let Err(error) =
                    child_mem::write(t.mem_pid(), *msg + 8, &(bytes.len() as u32).to_le_bytes())
                {
                    return Response::ReturnErrno(errno_of(&error));
                }
            }
            if let Err(error) = child_mem::write(t.mem_pid(), *msg + 48, &0i32.to_le_bytes()) {
                return Response::ReturnErrno(errno_of(&error));
            }
            if let Err(error) = child_mem::write(t.mem_pid(), *msg + 40, &0u64.to_le_bytes()) {
                return Response::ReturnErrno(errno_of(&error));
            }
            Response::ReturnValue(offset as i64)
        }
    }
}

/// True when the caller passed timeout 0 (poll must not sleep).
fn timeout_zero(deadline: &Option<Instant>) -> bool {
    deadline.is_some_and(|d| d <= Instant::now())
}

/// The three select fd_set pointers, grouped (NULL = not interested).
#[derive(Clone, Copy)]
pub(crate) struct SelectSets {
    /// Read-interest bitmap pointer.
    pub readfds: u64,
    /// Write-interest bitmap pointer.
    pub writefds: u64,
    /// Exception-interest bitmap pointer (validated, never reported).
    pub exceptfds: u64,
}

/// Rebuild and write select's destructive output fd sets from poll readiness.
///
/// The exception set is always cleared because Avisor has no out-of-band
/// socket-data model.
fn complete_select(
    t: &Task,
    fds: &[socket::PollFd],
    tags: &[(bool, bool)],
    sets: SelectSets,
    nbytes: usize,
) -> Response {
    let mut out_read = vec![0u8; nbytes];
    let mut out_write = vec![0u8; nbytes];
    let out_except = vec![0u8; nbytes];
    let mut total = 0usize;
    for (fd, &(was_read, was_write)) in fds.iter().zip(tags.iter()) {
        let index = fd.fd as usize;
        let mut descriptor_ready = false;
        // Linux select treats error and hangup as readability.
        if was_read && fd.revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL) != 0 {
            out_read[index / 8] |= 1 << (index % 8);
            descriptor_ready = true;
        }
        if was_write && fd.revents & POLLOUT != 0 {
            out_write[index / 8] |= 1 << (index % 8);
            descriptor_ready = true;
        }
        if descriptor_ready {
            total += 1;
        }
    }
    if sets.readfds != 0
        && let Err(error) = child_mem::write(t.mem_pid(), sets.readfds, &out_read)
    {
        return Response::ReturnErrno(errno_of(&error));
    }
    if sets.writefds != 0
        && let Err(error) = child_mem::write(t.mem_pid(), sets.writefds, &out_write)
    {
        return Response::ReturnErrno(errno_of(&error));
    }
    if sets.exceptfds != 0
        && let Err(error) = child_mem::write(t.mem_pid(), sets.exceptfds, &out_except)
    {
        return Response::ReturnErrno(errno_of(&error));
    }
    Response::ReturnValue(total as i64)
}

/// Read one select fd_set bitmap (NULL → empty).
fn read_fds_set(t: &Task, ptr: u64, nbytes: usize) -> Result<Vec<u64>, i32> {
    let mut set = vec![0u64; nbytes / 8];
    if ptr == 0 {
        return Ok(set);
    }
    let bytes = child_mem::read(t.mem_pid(), ptr, nbytes as u64).map_err(|e| errno_of(&e))?;
    for (i, chunk) in bytes.chunks_exact(8).enumerate() {
        set[i] = u64::from_le_bytes(chunk.try_into().unwrap());
    }
    Ok(set)
}

/// Return the wildcard address associated with one Internet socket family.
fn unspecified_for_family(family: u16) -> std::net::IpAddr {
    if family == AF_INET6 {
        std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
    } else {
        std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    }
}

/// Compute the select deadline from a timeval (`select`) or timespec
/// (`pselect6`) pointer; NULL means "block forever".
fn select_deadline(t: &Task, ptr: u64, pselect: bool) -> Result<Option<Instant>, i32> {
    if ptr == 0 {
        return Ok(None);
    }
    let b = child_mem::read(t.mem_pid(), ptr, 16).map_err(|e| errno_of(&e))?;
    let sec = i64::from_le_bytes(b[0..8].try_into().unwrap());
    let frac = i64::from_le_bytes(b[8..16].try_into().unwrap());
    if sec < 0 || frac < 0 {
        return Err(errno::EINVAL);
    }
    let dur = if pselect {
        if frac >= 1_000_000_000 {
            return Err(errno::EINVAL);
        }
        Duration::new(sec as u64, frac as u32)
    } else {
        if frac >= 1_000_000 {
            return Err(errno::EINVAL);
        }
        Duration::new(sec as u64, (frac as u32) * 1000)
    };
    Ok(Some(Instant::now() + dur))
}

/// Unmarshal `pselect6`'s sixth argument: a pointer to
/// `{ sigset_t *ss, size_t ss_len }` (glibc passes NULL when the caller's
/// sigmask is NULL). The pair's contents then follow the shared
/// `set_user_sigmask` rules in [`crate::signal::parse_wait_sigmask`]: a NULL
/// inner pointer with a nonzero length is `EINVAL`, a wrong length is
/// `EINVAL`, and an unreadable pointer — outer or inner — is `EFAULT`.
fn parse_pselect6_sigmask(
    t: &Task,
    ptr: u64,
) -> Result<Option<avisor_abi::signal::SigSet>, i32> {
    if ptr == 0 {
        return Ok(None);
    }
    let b = child_mem::read(t.mem_pid(), ptr, 16).map_err(|e| errno_of(&e))?;
    let ss = u64::from_le_bytes(b[0..8].try_into().unwrap());
    let ss_len = u64::from_le_bytes(b[8..16].try_into().unwrap());
    crate::signal::parse_wait_sigmask(t, crate::signal::SigmaskArg { ptr: ss, size: ss_len })
}

/// errno passthrough helper (same rule as handlers.rs).
fn errno_of(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(errno::EINVAL)
}
