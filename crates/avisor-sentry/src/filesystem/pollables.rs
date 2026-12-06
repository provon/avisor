//! The Stage 4 pollable-fd family: `pipe`/`pipe2`, `eventfd2`, `timerfd_*`,
//! `signalfd4`, `epoll_*`, plus the small descriptor-management syscalls
//! (`dup*`/`fcntl`/`chdir`/`getcwd`/`umask`/`ioctl`) and the unified
//! readiness helper all of them (and Stage 3's `poll`) share.
//!
//! The design rule: every fd kind answers two questions — "what do
//! `read`/`write` do" and "when is it ready" — and the answers live next to
//! each other. Readiness is *snapshot* based (compute, then retry after a
//! bounded delay), the same discipline `crate::sock::poll_common` established
//! in Stage 3. Stage 14 moves poll-family waits, pipe I/O, direct
//! eventfd/timerfd/signalfd scalar and vectored reads, and scalar eventfd
//! writes into the shared reactor. There are no condition variables or
//! background threads per descriptor. Stage 21 turns the remaining legacy
//! sleep-retry loops (`read_fd`/`write_fd`) into `tokio::time::sleep` awaits
//! and the readiness snapshots into async reactor polls; the snapshot logic
//! itself is unchanged.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use avisor_abi::errno;
use avisor_abi::poll::*;
use avisor_abi::signal::{SigSet, sigdelset, sigismember};
use avisor_netstack::NetStack;

use crate::child_mem;
use crate::fs::{
    EpollInterest, EpollState, EventFdState, Expiry, FdEntry, FdSlot, FdTable, MemFileState,
    PIPE_CAPACITY, SignalFdState, TimerFdState, UNIX_DATAGRAM_CAPACITY, UNIX_STREAM_CAPACITY,
    UnixAncillary, UnixCredentials, UnixDatagramEndpoint, UnixDatagramPacket, UnixDatagramQueue,
    UnixStreamEndpoint,
};
use crate::handlers::{Kernel, errno_of};
use crate::reactor::PendingSyscall;
use crate::seccomp::Response;
use crate::signal::WaitMaskSwap;
use crate::task::Task;
use crate::trace;

/// Linux guarantees atomic pipe writes no larger than `PIPE_BUF`.
///
/// Linux x86_64 defines this as one page (4096 bytes). The virtual pipe uses
/// the same threshold even though its total capacity is larger.
const PIPE_BUF: usize = 4096;
/// Defensive cap for payload copied from guest iovecs before a pipe write.
///
/// This matches `child_mem::read` and direct `write(2)`. It prevents an
/// untrusted iovec array from retaining unbounded supervisor memory while a
/// full pipe keeps the syscall pending.
const MAX_PIPE_WRITE_COPY: usize = 16 * 1024 * 1024;
/// `MSG_CTRUNC` from `linux/socket.h`.
const MSG_CTRUNC: u32 = 0x08;
/// `MSG_TRUNC` from `linux/socket.h`.
const MSG_TRUNC: u32 = 0x20;
/// `SOL_SOCKET` ancillary level.
const SOL_SOCKET: i32 = 1;
/// `SCM_RIGHTS` ancillary type.
const SCM_RIGHTS: i32 = 1;
/// `SCM_CREDENTIALS` ancillary type.
const SCM_CREDENTIALS: i32 = 2;

/// Guest output metadata retained by a pending Unix `recvmsg(2)`.
#[derive(Debug, Clone)]
pub struct UnixMessageOutput {
    /// Address of the guest `struct msghdr`.
    pub msg: u64,
    /// Guest ancillary-data buffer.
    pub control: u64,
    /// Caller-provided ancillary-data capacity.
    pub control_capacity: usize,
    /// Whether installed `SCM_RIGHTS` descriptors receive `FD_CLOEXEC`.
    pub cloexec: bool,
}

/// Guest output layout retained by a pending pipe read.
enum ReadOutput {
    /// `read(2)` writes one contiguous guest range.
    Flat {
        /// Guest destination address.
        address: u64,
        /// Maximum byte count.
        length: usize,
    },
    /// `readv(2)` scatters into a copied iovec array.
    Vector {
        /// Guest destination ranges in caller order.
        iovecs: Vec<(u64, usize)>,
        /// Checked sum of all iovec lengths.
        capacity: usize,
    },
}

impl ReadOutput {
    /// Return the maximum number of bytes this output layout accepts.
    fn capacity(&self) -> usize {
        match self {
            Self::Flat { length, .. } => *length,
            Self::Vector { capacity, .. } => *capacity,
        }
    }

    /// Copy `data` into guest memory and return bytes successfully scattered.
    ///
    /// A fault before progress is returned as an errno. A fault after one or
    /// more complete/partial iovecs returns that progress, matching Linux's
    /// vectored-I/O short-result rule.
    fn write_data(&self, task: &Task, data: &[u8]) -> Result<usize, i32> {
        match self {
            Self::Flat { address, .. } => child_mem::write(task.mem_pid(), *address, data)
                .map(|()| data.len())
                .map_err(|error| errno_of(&error)),
            Self::Vector { iovecs, .. } => {
                let mut copied = 0;
                for &(address, length) in iovecs {
                    if copied == data.len() {
                        break;
                    }
                    let length = length.min(data.len() - copied);
                    if length == 0 {
                        continue;
                    }
                    match child_mem::write_partial(
                        task.mem_pid(),
                        address,
                        &data[copied..copied + length],
                    ) {
                        Ok(0) if copied == 0 => return Err(errno::EFAULT),
                        Ok(0) => break,
                        Ok(written) => {
                            copied += written;
                            if written < length {
                                break;
                            }
                        }
                        Err(error) if copied == 0 => return Err(errno_of(&error)),
                        Err(_) => break,
                    }
                }
                Ok(copied)
            }
        }
    }

    /// Copy a complete fixed-size descriptor record into guest memory.
    ///
    /// Eventfd, timerfd, and signalfd state is consumed only after the whole
    /// record is copied. A short `process_vm_writev(2)` transfer is therefore
    /// reported as `EFAULT`; retry remains safe because the descriptor value
    /// has not been consumed.
    fn write_record(&self, task: &Task, data: &[u8]) -> Result<(), i32> {
        match self.write_data(task, data) {
            Ok(written) if written == data.len() => Ok(()),
            Ok(_) => Err(errno::EFAULT),
            Err(error) => Err(error),
        }
    }
}

/// Deferred state for a blocking virtual-pipe `read(2)`.
///
/// The continuation retains the exact open pipe endpoint and a copied guest
/// output plan. Every retry verifies that the fd still names that endpoint
/// before inspecting or consuming shared queue data.
pub struct PendingPipeRead {
    task: Arc<Task>,
    fd: i32,
    endpoint: Arc<crate::fs::PipeEnd>,
    output: ReadOutput,
}

impl PendingPipeRead {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Attempt one pipe read snapshot without sleeping.
    ///
    /// Buffered data and EOF win over a simultaneously pending signal.
    /// `EINTR` is returned only while the queue is empty and writers remain.
    pub async fn poll(&self, _kernel: &Kernel) -> Option<Response> {
        match pipe_read_snapshot(&self.task, self.fd, &self.endpoint, &self.output) {
            PipeSnapshot::Complete(response) => {
                Some(crate::signal::deliver_on_answer(&self.task, response).await)
            }
            PipeSnapshot::Pending if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(&self.task, Response::ReturnErrno(errno::EINTR))
                    .await,
            ),
            PipeSnapshot::Pending => None,
        }
    }
}

/// Deferred state for a blocking virtual-pipe `write(2)`.
///
/// Payload bytes are copied before suspension. `written` retains progress for
/// writes larger than `PIPE_BUF`; small writes remain all-or-nothing.
pub struct PendingPipeWrite {
    task: Arc<Task>,
    fd: i32,
    endpoint: Arc<crate::fs::PipeEnd>,
    data: Vec<u8>,
    written: Mutex<usize>,
}

impl PendingPipeWrite {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Attempt one pipe write snapshot without sleeping.
    ///
    /// Once a large write has committed bytes, signal interruption or reader
    /// closure returns that partial count rather than discarding progress.
    pub async fn poll(&self, _kernel: &Kernel) -> Option<Response> {
        // The progress guard is scoped so it dies before the delivery
        // `.await` (std guards are !Send).
        let (snapshot, written) = {
            let mut written = self.written.lock().unwrap();
            let snapshot = pipe_write_snapshot(
                &self.task,
                self.fd,
                &self.endpoint,
                &self.data,
                &mut written,
            );
            (snapshot, *written)
        };
        match snapshot {
            PipeSnapshot::Complete(response) => {
                Some(crate::signal::deliver_on_answer(&self.task, response).await)
            }
            PipeSnapshot::Pending if crate::signal::deliverable_pending(&self.task) => {
                let response = if written > 0 {
                    Response::ReturnValue(written as i64)
                } else {
                    Response::ReturnErrno(errno::EINTR)
                };
                Some(crate::signal::deliver_on_answer(&self.task, response).await)
            }
            PipeSnapshot::Pending => None,
        }
    }
}

/// Exact descriptor state retained by a blocking pollable-fd read.
enum PollableReadState {
    /// An `eventfd(2)` counter.
    Counter(Arc<Mutex<EventFdState>>),
    /// A `timerfd_create(2)` expiration counter.
    Timer(Arc<Mutex<TimerFdState>>),
    /// A `signalfd4(2)` mask and process pending-signal source.
    Signal(Arc<Mutex<SignalFdState>>),
}

/// Deferred state for blocking eventfd, timerfd, and signalfd `read(2)`.
///
/// The continuation retains the exact descriptor state and guest destination.
/// Every snapshot revalidates fd identity before inspecting readiness.
pub struct PendingPollableRead {
    task: Arc<Task>,
    fd: i32,
    state: PollableReadState,
    output: ReadOutput,
}

impl PendingPollableRead {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Attempt one descriptor read without sleeping.
    ///
    /// Descriptor readiness wins over signal interruption. A blocked signal
    /// selected by signalfd is readiness, not a deliverable interruption.
    pub async fn poll(&self, _kernel: &Kernel) -> Option<Response> {
        match pollable_read_snapshot(&self.task, self.fd, &self.state, &self.output) {
            PollableSnapshot::Complete(response) => {
                Some(crate::signal::deliver_on_answer(&self.task, response).await)
            }
            PollableSnapshot::Pending if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(&self.task, Response::ReturnErrno(errno::EINTR))
                    .await,
            ),
            PollableSnapshot::Pending => None,
        }
    }
}

/// Deferred state for an eventfd `write(2)` waiting for counter capacity.
pub struct PendingEventFdWrite {
    task: Arc<Task>,
    fd: i32,
    state: Arc<Mutex<EventFdState>>,
    add: u64,
}

/// Deferred state for a blocking connected Unix stream read.
///
/// The continuation retains the exact endpoint and a copied scalar or
/// vectored output plan. Every retry revalidates fd identity before reading
/// bytes, observing EOF, or reporting invalidation.
pub struct PendingUnixStreamRead {
    task: Arc<Task>,
    fd: i32,
    endpoint: Arc<UnixStreamEndpoint>,
    output: ReadOutput,
    message: Option<UnixMessageOutput>,
}

impl PendingUnixStreamRead {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Attempt one stream read without sleeping.
    ///
    /// Buffered bytes and peer EOF win over a simultaneously deliverable
    /// signal. Empty live streams remain pending.
    pub async fn poll(&self, _kernel: &Kernel) -> Option<Response> {
        match unix_stream_read_snapshot(
            &self.task,
            self.fd,
            &self.endpoint,
            &self.output,
            self.message.as_ref(),
        ) {
            PipeSnapshot::Complete(response) => {
                Some(crate::signal::deliver_on_answer(&self.task, response).await)
            }
            PipeSnapshot::Pending if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(&self.task, Response::ReturnErrno(errno::EINTR))
                    .await,
            ),
            PipeSnapshot::Pending => None,
        }
    }
}

/// Deferred state for a blocking connected Unix stream write.
///
/// Input bytes are copied before suspension. Positive partial progress ends a
/// stream write immediately; only a completely full peer queue remains
/// pending.
pub struct PendingUnixStreamWrite {
    task: Arc<Task>,
    fd: i32,
    endpoint: Arc<UnixStreamEndpoint>,
    data: Vec<u8>,
    ancillary: Option<UnixAncillary>,
    suppress_sigpipe: bool,
}

/// Deferred state for a blocking connected Unix datagram read.
///
/// The continuation retains a copied output plan and the exact endpoint.
/// Completion copies at most one packet to guest memory and then discards
/// that whole packet, including any truncated tail.
pub struct PendingUnixDatagramRead {
    task: Arc<Task>,
    fd: i32,
    endpoint: Arc<UnixDatagramEndpoint>,
    output: ReadOutput,
    source_output: Option<(u64, u64)>,
    message: Option<UnixMessageOutput>,
}

impl PendingUnixDatagramRead {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Attempt one packet receive without occupying a syscall worker.
    pub async fn poll(&self, _kernel: &Kernel) -> Option<Response> {
        match unix_datagram_read_snapshot(
            &self.task,
            self.fd,
            &self.endpoint,
            &self.output,
            self.source_output,
            self.message.as_ref(),
        ) {
            PipeSnapshot::Complete(response) => {
                Some(crate::signal::deliver_on_answer(&self.task, response).await)
            }
            PipeSnapshot::Pending if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(&self.task, Response::ReturnErrno(errno::EINTR))
                    .await,
            ),
            PipeSnapshot::Pending => None,
        }
    }
}

/// Deferred state for a blocking connected Unix datagram write.
///
/// The copied packet is committed atomically only when the peer queue has
/// capacity for the entire payload.
pub struct PendingUnixDatagramWrite {
    task: Arc<Task>,
    fd: i32,
    endpoint: Arc<UnixDatagramEndpoint>,
    target: Arc<Mutex<UnixDatagramQueue>>,
    data: Vec<u8>,
    ancillary: UnixAncillary,
}

impl PendingUnixDatagramWrite {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Attempt one atomic packet enqueue without occupying a worker.
    pub async fn poll(&self, _kernel: &Kernel) -> Option<Response> {
        match unix_datagram_write_snapshot(
            &self.task,
            self.fd,
            &self.endpoint,
            &self.target,
            &self.data,
            &self.ancillary,
        ) {
            PipeSnapshot::Complete(response) => {
                Some(crate::signal::deliver_on_answer(&self.task, response).await)
            }
            PipeSnapshot::Pending if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(&self.task, Response::ReturnErrno(errno::EINTR))
                    .await,
            ),
            PipeSnapshot::Pending => None,
        }
    }
}

impl PendingUnixStreamWrite {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Attempt one stream write without sleeping.
    pub async fn poll(&self, _kernel: &Kernel) -> Option<Response> {
        match unix_stream_write_snapshot(
            &self.task,
            self.fd,
            &self.endpoint,
            &self.data,
            self.ancillary.as_ref(),
            self.suppress_sigpipe,
        ) {
            PipeSnapshot::Complete(response) => {
                Some(crate::signal::deliver_on_answer(&self.task, response).await)
            }
            PipeSnapshot::Pending if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(&self.task, Response::ReturnErrno(errno::EINTR))
                    .await,
            ),
            PipeSnapshot::Pending => None,
        }
    }
}

impl PendingEventFdWrite {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Attempt one eventfd counter addition without sleeping.
    pub async fn poll(&self, _kernel: &Kernel) -> Option<Response> {
        match eventfd_write_snapshot(&self.task, self.fd, &self.state, self.add) {
            PollableSnapshot::Complete(response) => {
                Some(crate::signal::deliver_on_answer(&self.task, response).await)
            }
            PollableSnapshot::Pending if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(&self.task, Response::ReturnErrno(errno::EINTR))
                    .await,
            ),
            PollableSnapshot::Pending => None,
        }
    }
}

/// Result of one virtual-pipe queue operation.
enum PipeSnapshot {
    /// Data, EOF, an error, or a completed/partial write ends the syscall.
    Complete(Response),
    /// The same live endpoint cannot currently make progress.
    Pending,
}

/// Result of one eventfd, timerfd, or signalfd operation.
enum PollableSnapshot {
    /// Data, an error, or a completed counter addition ends the syscall.
    Complete(Response),
    /// The same live descriptor cannot currently make progress.
    Pending,
}

/// Deferred state for `poll(2)` and `ppoll(2)`.
///
/// The pollfd array is copied from the guest during dispatch so the reactor
/// never depends on the caller mutating it while blocked. Completion writes
/// only the `revents` fields back, matching Linux's syscall contract.
/// `ppoll` with a non-NULL sigmask carries its temporary-mask guard (Stage
/// 24); plain `poll` carries `None`.
pub struct PendingPoll {
    pub(crate) task: Arc<Task>,
    pub(crate) fds_ptr: u64,
    pub(crate) fds: Vec<avisor_abi::socket::PollFd>,
    pub(crate) deadline: Option<Instant>,
    // Boxed to keep the PendingSyscall enum small (clippy::result_large_err).
    pub(crate) mask_swap: Option<Box<WaitMaskSwap>>,
}

impl PendingPoll {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Deadline used by the reactor's nearest-deadline timer.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Host descriptors and event masks watched by this poll continuation.
    pub(crate) fn host_waits(&self) -> Vec<(i32, u32)> {
        host_waits_for_pollfds(&self.task, &self.fds)
    }

    /// Restore a swapped-in temporary wait mask before a non-signal
    /// completion (readiness, timeout, error); a no-op for plain `poll`.
    fn restore_mask(&self) {
        if let Some(swap) = &self.mask_swap {
            swap.restore();
        }
    }

    /// Check fd readiness, timeout, and signal interruption once.
    ///
    /// `None` leaves the seccomp notification parked. A returned response is
    /// signal-wrapped and ready for the reactor to send exactly once.
    pub async fn poll(&self, kernel: &Kernel) -> Option<Response> {
        let mut fds = self.fds.clone();
        match kernel.poll_fds_snapshot(&self.task, &mut fds) {
            Err(response) => {
                self.restore_mask();
                Some(crate::signal::deliver_on_answer(&self.task, response).await)
            }
            Ok(ready) if ready > 0 => {
                self.restore_mask();
                let bytes = avisor_abi::socket::serialize_pollfds(&fds);
                let response = match child_mem::write(self.task.mem_pid(), self.fds_ptr, &bytes) {
                    Ok(()) => Response::ReturnValue(ready as i64),
                    Err(error) => Response::ReturnErrno(errno_of(&error)),
                };
                Some(crate::signal::deliver_on_answer(&self.task, response).await)
            }
            // A signal deliverable under the *temporary* mask breaks the
            // wait. With a swapped mask the restore is deferred to the
            // delivery itself; `None` from `interrupt` means a signalfd
            // read consumed the signal concurrently — keep waiting.
            Ok(_) if crate::signal::deliverable_pending(&self.task) => match &self.mask_swap {
                Some(swap) => swap.interrupt().await,
                None => Some(
                    crate::signal::deliver_on_answer(
                        &self.task,
                        Response::ReturnErrno(errno::EINTR),
                    )
                    .await,
                ),
            },
            Ok(_) if deadline_expired(self.deadline) => {
                self.restore_mask();
                let bytes = avisor_abi::socket::serialize_pollfds(&fds);
                let response = match child_mem::write(self.task.mem_pid(), self.fds_ptr, &bytes) {
                    Ok(()) => Response::ReturnValue(0),
                    Err(error) => Response::ReturnErrno(errno_of(&error)),
                };
                Some(crate::signal::deliver_on_answer(&self.task, response).await)
            }
            Ok(_) => None,
        }
    }
}

/// Deferred state for `epoll_wait(2)`, `epoll_pwait(2)`, and
/// `epoll_pwait2(2)`.
///
/// The epoll interest set remains in the process fd table. The continuation
/// stores only the output buffer, result cap, and deadline needed to repeat
/// nonblocking readiness snapshots in the reactor, plus the temporary-mask
/// guard when a `pwait` variant swapped one in (Stage 24).
pub struct PendingEpollWait {
    task: Arc<Task>,
    epfd: i32,
    events_ptr: u64,
    maxevents: u64,
    deadline: Option<Instant>,
    // Boxed to keep the PendingSyscall enum small (clippy::result_large_err).
    mask_swap: Option<Box<WaitMaskSwap>>,
}

fn deadline_expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

impl PendingEpollWait {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Deadline used by the reactor's nearest-deadline timer.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Current host-backed interests in the retained epoll instance.
    pub(crate) fn host_waits(&self) -> Vec<(i32, u32)> {
        let files = self.task.proc_.files.lock().unwrap();
        let Some(FdEntry::EpollFd(state)) = files.get(self.epfd) else {
            return Vec::new();
        };
        let epoll = state.lock().unwrap();
        epoll
            .interests
            .iter()
            .filter_map(|(fd, interest)| {
                if !interest.armed {
                    return None;
                }
                match files.get(*fd) {
                    Some(FdEntry::Stdio { host_fd } | FdEntry::Tty { host_fd }) => {
                        Some((*host_fd, interest.events & !(EPOLLET | EPOLLONESHOT)))
                    }
                    _ => None,
                }
            })
            .collect()
    }

    /// Restore a swapped-in temporary wait mask before a non-signal
    /// completion (readiness, timeout, error); a no-op for plain
    /// `epoll_wait`.
    fn restore_mask(&self) {
        if let Some(swap) = &self.mask_swap {
            swap.restore();
        }
    }

    /// Check epoll readiness, timeout, and signal interruption once.
    ///
    /// Readiness wins over a concurrently pending signal, as it does in the
    /// poll-family path. `None` keeps the notification parked.
    pub async fn poll(&self, kernel: &Kernel) -> Option<Response> {
        match epoll_snapshot(
            kernel,
            &self.task,
            self.epfd,
            self.events_ptr,
            self.maxevents,
        ) {
            Err(response) => {
                self.restore_mask();
                Some(crate::signal::deliver_on_answer(&self.task, response).await)
            }
            Ok(Some(response)) => {
                self.restore_mask();
                Some(crate::signal::deliver_on_answer(&self.task, response).await)
            }
            // See PendingPoll::poll for the deferred-restore protocol.
            Ok(None) if crate::signal::deliverable_pending(&self.task) => match &self.mask_swap {
                Some(swap) => swap.interrupt().await,
                None => Some(
                    crate::signal::deliver_on_answer(
                        &self.task,
                        Response::ReturnErrno(errno::EINTR),
                    )
                    .await,
                ),
            },
            Ok(None) if deadline_expired(self.deadline) => {
                self.restore_mask();
                Some(crate::signal::deliver_on_answer(&self.task, Response::ReturnValue(0)).await)
            }
            Ok(None) => None,
        }
    }
}

/// How long legacy vectored pollable-fd paths sleep between readiness
/// rechecks.
const BLOCK_TICK: Duration = Duration::from_millis(5);

// Poll bits as u32 (values per `uapi/asm-generic/poll.h`, identical to the
// i16 constants in abi::socket used on the pollfd wire). Internal
// readiness math is u32; wire conversion happens at the boundaries.
const POLLIN: u32 = 0x001;
const POLLOUT: u32 = 0x004;
const POLLERR: u32 = 0x008;
const POLLHUP: u32 = 0x010;
const POLLNVAL: u32 = 0x020;

/// Translate copied pollfds to their supervisor-owned host descriptors.
pub(crate) fn host_waits_for_pollfds(
    task: &Task,
    fds: &[avisor_abi::socket::PollFd],
) -> Vec<(i32, u32)> {
    let files = task.proc_.files.lock().unwrap();
    fds.iter()
        .filter_map(|pollfd| match files.get(pollfd.fd) {
            Some(FdEntry::Stdio { host_fd } | FdEntry::Tty { host_fd }) => {
                Some((*host_fd, pollfd.events as u16 as u32))
            }
            _ => None,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The unified readiness helper
// ---------------------------------------------------------------------------

/// Compute the readiness of `fd` for the events in `events`, mirroring
/// `poll(2)` semantics: only requested bits are set, plus error bits.
///
/// This is the single place that knows every fd kind's readiness rule;
/// `poll_common` (Stage 3) and `epoll_wait` (Stage 4) are both thin loops
/// over this function, so poll and epoll can never disagree about a fd.
///
/// Stdio is the deliberate exception: its readiness comes from the host fds
/// the caller polls itself (Stage 3 design, kept), so this returns 0 for
/// stdio and the caller folds host results in.
pub fn fd_readiness(files: &FdTable, net: &mut Option<NetStack>, fd: i32, events: u32) -> u32 {
    if fd < 0 {
        return 0; // ignored per POSIX
    }
    let want_in = events & POLLIN != 0;
    let want_out = events & POLLOUT != 0;
    let mut revents = 0u32;
    match files.get(fd) {
        Some(FdEntry::Stdio { .. }) | Some(FdEntry::Tty { .. }) => {}
        Some(FdEntry::File { .. }) | Some(FdEntry::Dir { .. }) | Some(FdEntry::MemFile(_)) => {
            // Regular files, directories, and Sentry-synthesized files are
            // always ready (POSIX).
            if want_in {
                revents |= POLLIN;
            }
            if want_out {
                revents |= POLLOUT;
            }
        }
        Some(FdEntry::SynthDir { .. }) => {
            // Synthetic directories are always readable.
            if want_in {
                revents |= POLLIN;
            }
        }
        Some(FdEntry::TmpfsFile { .. }) | Some(FdEntry::TmpfsDir { .. }) => {
            // tmpfs files and directories are always ready.
            if want_in {
                revents |= POLLIN;
            }
            if want_out {
                revents |= POLLOUT;
            }
        }
        Some(FdEntry::NullDev { .. }) => {
            // /dev/null and /dev/zero never block in either direction.
            if want_in {
                revents |= POLLIN;
            }
            if want_out {
                revents |= POLLOUT;
            }
        }
        Some(FdEntry::Socket(s)) => {
            let Some(ns) = net.as_mut() else {
                return POLLNVAL;
            };
            let handle = s.handle;
            match s.kind {
                crate::fs::SockKind::Tcp => match s.state {
                    crate::fs::SockState::Listening => {
                        if ns.tcp_is_established(handle) && want_in {
                            revents |= POLLIN;
                        }
                    }
                    crate::fs::SockState::Connecting => match ns.tcp_connect_status(handle) {
                        Some(Ok(())) => {
                            if want_out {
                                revents |= POLLOUT;
                            }
                        }
                        Some(Err(_)) => revents |= POLLERR,
                        None => {}
                    },
                    _ => {
                        let (r, w) = ns.tcp_readiness(handle);
                        if r && want_in {
                            revents |= POLLIN;
                        }
                        if w && want_out {
                            revents |= POLLOUT;
                        }
                        if !r && !w {
                            revents |= POLLHUP & (events | POLLHUP);
                        }
                    }
                },
                crate::fs::SockKind::Udp => {
                    let (r, w) = ns.udp_readiness(handle);
                    if r && want_in {
                        revents |= POLLIN;
                    }
                    if w && want_out {
                        revents |= POLLOUT;
                    }
                }
                crate::fs::SockKind::Icmp | crate::fs::SockKind::RawIcmp => {
                    let (r, w) = ns.icmp_readiness(handle);
                    if r && want_in {
                        revents |= POLLIN;
                    }
                    if w && want_out {
                        revents |= POLLOUT;
                    }
                }
            }
        }
        Some(FdEntry::UnixStream(endpoint)) => {
            let incoming = endpoint.incoming.lock().unwrap();
            if (!incoming.buf.is_empty() || !incoming.writer_open) && want_in {
                revents |= POLLIN;
            }
            if !incoming.writer_open {
                revents |= POLLHUP;
            }
            drop(incoming);
            let outgoing = endpoint.outgoing.lock().unwrap();
            if !outgoing.reader_open {
                revents |= POLLERR;
            } else if outgoing.buf.len() < UNIX_STREAM_CAPACITY && want_out {
                revents |= POLLOUT;
            }
        }
        Some(FdEntry::UnixDatagram(endpoint)) => {
            let incoming = endpoint.incoming.lock().unwrap();
            if !incoming.packets.is_empty() && want_in {
                revents |= POLLIN;
            }
            drop(incoming);
            let peer = endpoint
                .peer
                .lock()
                .unwrap()
                .as_ref()
                .and_then(std::sync::Weak::upgrade);
            let Some(outgoing) = peer else {
                return revents | if want_out { POLLOUT } else { 0 };
            };
            let outgoing = outgoing.lock().unwrap();
            // Native connected AF_UNIX datagrams remain poll-writable after
            // peer close; the next send reports ECONNREFUSED. Readiness
            // therefore reflects queue capacity, not peer lifetime.
            if outgoing.bytes < UNIX_DATAGRAM_CAPACITY && want_out {
                revents |= POLLOUT;
            }
        }
        Some(FdEntry::UnixSocket(socket)) => {
            let state = socket.lock().unwrap();
            if state.listening && !state.pending.is_empty() && want_in {
                revents |= POLLIN;
            }
        }
        Some(FdEntry::PipeRead { inner }) => {
            let p = inner.queue.lock().unwrap();
            if !p.buf.is_empty() && want_in {
                revents |= POLLIN;
            }
            if !p.write_open {
                revents |= POLLHUP;
            }
        }
        Some(FdEntry::PipeWrite { inner }) => {
            let p = inner.queue.lock().unwrap();
            if !p.read_open {
                revents |= POLLERR; // no readers: writes fail with EPIPE
            } else if p.buf.len() < PIPE_CAPACITY && want_out {
                revents |= POLLOUT;
            }
        }
        Some(FdEntry::EventFd(state)) => {
            let e = state.lock().unwrap();
            if e.counter > 0 && want_in {
                revents |= POLLIN;
            }
            if e.counter < e.max && want_out {
                revents |= POLLOUT;
            }
        }
        Some(FdEntry::TimerFd(state)) => {
            let mut timer = state.lock().unwrap();
            timer.fire_due();
            if timer.expirations > 0 && want_in {
                revents |= POLLIN;
            }
            if want_out {
                revents |= POLLOUT; // always settable
            }
        }
        Some(FdEntry::SignalFd(_)) => {
            // Readiness depends on the process pending set, which needs the
            // signals mutex; callers use `signalfd_ready` (this reports the
            // not-ready case so a raw 0 means "maybe — check").
        }
        Some(FdEntry::EpollFd(_)) => revents |= POLLERR, // epoll-on-epoll: refused at ADD
        Some(FdEntry::RealFd { .. }) | None => revents = POLLNVAL,
    }
    revents
}

/// Readiness for a signalfd given its mask: ready iff the process has a
/// pending signal in the mask. Lock-order safe to call with the files lock
/// already held (signals is innermost). The mask comes from the caller so
/// the fd state lock isn't needed here either.
pub(crate) fn signalfd_mask_ready(t: &Task, mask: SigSet) -> bool {
    let signals = t.proc_.signals.lock().unwrap();
    signals.pending & mask != 0
}

// ---------------------------------------------------------------------------
// read/write for the Stage 4 kinds
// ---------------------------------------------------------------------------

/// `read` on a PipeRead/EventFd/TimerFd/SignalFd/MemFile fd (the caller has
/// already matched the kind and dropped the files lock).
///
/// Async since Stage 21: the legacy blocking loops below park on
/// `tokio::time::sleep` instead of `std::thread::sleep`, so a blocked guest
/// read yields its executor worker (the Stage 14 reactor paths already
/// avoid occupying one at all).
pub async fn read_fd(_k: &Kernel, t: &Task, fd: i32, buf: u64, count: u64) -> Response {
    // What to read, decided under one scoped fd-table guard: std guards are
    // not `Send`, so the guard must die before any of the sleep `.await`s
    // below (a branch-local `drop` does not convince the generator analysis
    // when later arms use the same binding).
    enum ReadTarget {
        PipeRead(Arc<crate::fs::PipeEnd>, bool),
        EventFd(Arc<Mutex<EventFdState>>, bool),
        TimerFd(Arc<Mutex<TimerFdState>>, bool),
        SignalFd(Arc<Mutex<SignalFdState>>, bool),
        MemFile(Arc<Mutex<MemFileState>>),
        NullDev(bool),
        BadFd,
    }
    let target = {
        let files = t.proc_.files.lock().unwrap();
        let nonblock = files.slot(fd).is_some_and(|s| s.status & O_NONBLOCK != 0);
        match files.get(fd) {
            Some(FdEntry::PipeRead { inner }) => ReadTarget::PipeRead(Arc::clone(inner), nonblock),
            Some(FdEntry::EventFd(state)) => ReadTarget::EventFd(Arc::clone(state), nonblock),
            Some(FdEntry::TimerFd(state)) => ReadTarget::TimerFd(Arc::clone(state), nonblock),
            Some(FdEntry::SignalFd(state)) => ReadTarget::SignalFd(Arc::clone(state), nonblock),
            Some(FdEntry::MemFile(state)) => ReadTarget::MemFile(Arc::clone(state)),
            Some(FdEntry::NullDev { zero }) => ReadTarget::NullDev(*zero),
            _ => ReadTarget::BadFd,
        }
    };
    match target {
        ReadTarget::PipeRead(inner, nonblock) => {
            loop {
                // One locked attempt per iteration; the guard is scoped so
                // it dies before the sleep `.await` (std guards are !Send).
                enum Attempt {
                    Data(Vec<u8>),
                    Eof,
                    Blocked,
                }
                let attempt = {
                    let mut p = inner.queue.lock().unwrap();
                    if !p.buf.is_empty() {
                        let n = (count as usize).min(p.buf.len());
                        Attempt::Data(p.buf.drain(..n).collect())
                    } else if !p.write_open {
                        Attempt::Eof
                    } else {
                        Attempt::Blocked
                    }
                };
                match attempt {
                    Attempt::Data(chunk) => {
                        return match child_mem::write(t.mem_pid(), buf, &chunk) {
                            Ok(()) => Response::ReturnValue(chunk.len() as i64),
                            Err(e) => Response::ReturnErrno(errno_of(&e)),
                        };
                    }
                    Attempt::Eof => return Response::ReturnValue(0), // all writers closed
                    Attempt::Blocked => {
                        if nonblock {
                            return Response::ReturnErrno(errno::EAGAIN);
                        }
                        tokio::time::sleep(BLOCK_TICK).await;
                    }
                }
            }
        }
        ReadTarget::EventFd(state, nonblock) => loop {
            let value = {
                let mut e = state.lock().unwrap();
                if e.counter > 0 {
                    Some(if e.semaphore {
                        e.counter -= 1;
                        1
                    } else {
                        std::mem::take(&mut e.counter)
                    })
                } else {
                    None
                }
            };
            match value {
                Some(value) => {
                    return match child_mem::write(t.mem_pid(), buf, &value.to_le_bytes()) {
                        Ok(()) => Response::ReturnValue(8),
                        Err(err) => Response::ReturnErrno(errno_of(&err)),
                    };
                }
                None => {
                    if nonblock {
                        return Response::ReturnErrno(errno::EAGAIN);
                    }
                    tokio::time::sleep(BLOCK_TICK).await;
                }
            }
        },
        ReadTarget::TimerFd(state, nonblock) => loop {
            let expirations = {
                let mut timer = state.lock().unwrap();
                timer.fire_due();
                if timer.expirations > 0 {
                    let n = timer.expirations;
                    timer.expirations = 0;
                    Some(n)
                } else {
                    None
                }
            };
            match expirations {
                Some(n) => {
                    return match child_mem::write(t.mem_pid(), buf, &n.to_le_bytes()) {
                        Ok(()) => Response::ReturnValue(8),
                        Err(err) => Response::ReturnErrno(errno_of(&err)),
                    };
                }
                None => {
                    if nonblock {
                        return Response::ReturnErrno(errno::EAGAIN);
                    }
                    tokio::time::sleep(BLOCK_TICK).await;
                }
            }
        },
        ReadTarget::SignalFd(state, nonblock) => {
            if count < 128 {
                return Response::ReturnErrno(errno::EINVAL);
            }
            loop {
                let mask = state.lock().unwrap().mask;
                let info = {
                    let mut signals = t.proc_.signals.lock().unwrap();
                    let hit = signals.pending_for(t.real_tid) & mask;
                    if hit == 0 {
                        None
                    } else {
                        let signo = hit.trailing_zeros() as i32 + 1;
                        signals.clear_pending(t.real_tid, signo);
                        let sender = signals
                            .pending_thread
                            .iter()
                            .find_map(|(&tid, &set)| sigismember(set, signo).then_some(tid));
                        // signalfd_siginfo has a different ABI from siginfo_t:
                        // ssi_pid starts at byte 12, with no aligned union.
                        let mut bytes = [0u8; 128];
                        bytes[..4].copy_from_slice(&(signo as u32).to_le_bytes());
                        bytes[12..16].copy_from_slice(&sender.unwrap_or(0).to_le_bytes());
                        Some(bytes)
                    }
                };
                if let Some(bytes) = info {
                    return match child_mem::write(t.mem_pid(), buf, &bytes) {
                        Ok(()) => Response::ReturnValue(128),
                        Err(e) => Response::ReturnErrno(errno_of(&e)),
                    };
                }
                if nonblock {
                    return Response::ReturnErrno(errno::EAGAIN);
                }
                tokio::time::sleep(BLOCK_TICK).await;
            }
        }
        ReadTarget::MemFile(state) => {
            let mut st = state.lock().unwrap();
            if st.offset >= st.content.len() as u64 {
                return Response::ReturnValue(0); // EOF
            }
            let n = (count as usize).min(st.content.len() - st.offset as usize);
            let chunk = st.content[st.offset as usize..st.offset as usize + n].to_vec();
            st.offset += n as u64;
            drop(st);
            match child_mem::write(t.mem_pid(), buf, &chunk) {
                Ok(()) => Response::ReturnValue(n as i64),
                Err(e) => Response::ReturnErrno(errno_of(&e)),
            }
        }
        ReadTarget::NullDev(zero) => {
            if !zero {
                return Response::ReturnValue(0); // /dev/null: instant EOF
            }
            // /dev/zero: an endless run of zero bytes.
            let n = count.min(16 * 1024 * 1024) as usize;
            match child_mem::write(t.mem_pid(), buf, &vec![0u8; n]) {
                Ok(()) => Response::ReturnValue(n as i64),
                Err(e) => Response::ReturnErrno(errno_of(&e)),
            }
        }
        ReadTarget::BadFd => Response::ReturnErrno(errno::EBADF),
    }
}

/// Start a blocking-capable eventfd, timerfd, or signalfd `read(2)`.
///
/// Nonblocking descriptors return immediate `EAGAIN`. Eventfd and timerfd
/// require an eight-byte destination; signalfd requires 128 bytes.
pub fn pollable_read(
    task: Arc<Task>,
    fd: i32,
    buf: u64,
    count: u64,
) -> Result<Response, PendingSyscall> {
    pollable_read_output(
        task,
        fd,
        ReadOutput::Flat {
            address: buf,
            length: usize::try_from(count).unwrap_or(usize::MAX),
        },
    )
}

/// Start a blocking-capable vectored eventfd, timerfd, or signalfd read.
///
/// The iovec metadata is copied before suspension. Its aggregate capacity
/// must hold the descriptor's complete fixed-size record.
pub fn pollable_readv(
    task: Arc<Task>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: u64,
) -> Result<Response, PendingSyscall> {
    let iovecs = match read_guest_iovecs(&task, iov_ptr, iovcnt) {
        Ok(iovecs) => iovecs,
        Err(response) => return Ok(response),
    };
    if iovecs.is_empty() {
        return Ok(Response::ReturnValue(0));
    }
    {
        let files = task.proc_.files.lock().unwrap();
        match files.get(fd) {
            Some(FdEntry::EventFd(_)) => {}
            // Timerfd and signalfd implement vectored reads through a scalar
            // fixed-record helper: the complete record must fit in iovec 0.
            Some(FdEntry::TimerFd(_)) if iovecs.first().is_none_or(|&(_, length)| length < 8) => {
                return Ok(Response::ReturnErrno(errno::EINVAL));
            }
            Some(FdEntry::SignalFd(_))
                if iovecs.first().is_none_or(|&(_, length)| length < 128) =>
            {
                return Ok(Response::ReturnErrno(errno::EINVAL));
            }
            Some(FdEntry::TimerFd(_)) | Some(FdEntry::SignalFd(_)) => {}
            Some(_) | None => return Ok(Response::ReturnErrno(errno::EBADF)),
        }
    }
    let mut capacity = 0usize;
    for &(_, length) in &iovecs {
        capacity = match capacity.checked_add(length) {
            Some(capacity) if capacity <= isize::MAX as usize => capacity,
            _ => return Ok(Response::ReturnErrno(errno::EINVAL)),
        };
    }
    pollable_read_output(task, fd, ReadOutput::Vector { iovecs, capacity })
}

/// Shared immediate-or-pending path for scalar and vectored pollable reads.
fn pollable_read_output(
    task: Arc<Task>,
    fd: i32,
    output: ReadOutput,
) -> Result<Response, PendingSyscall> {
    let (state, nonblocking, record_size) = {
        let files = task.proc_.files.lock().unwrap();
        let nonblocking = files
            .slot(fd)
            .is_some_and(|slot| slot.status & O_NONBLOCK != 0);
        let (state, record_size) = match files.get(fd) {
            Some(FdEntry::EventFd(state)) => (PollableReadState::Counter(Arc::clone(state)), 8),
            Some(FdEntry::TimerFd(state)) => (PollableReadState::Timer(Arc::clone(state)), 8),
            Some(FdEntry::SignalFd(state)) => (PollableReadState::Signal(Arc::clone(state)), 128),
            Some(_) | None => return Ok(Response::ReturnErrno(errno::EBADF)),
        };
        (state, nonblocking, record_size)
    };
    if output.capacity() < record_size {
        return Ok(Response::ReturnErrno(errno::EINVAL));
    }
    match pollable_read_snapshot(&task, fd, &state, &output) {
        PollableSnapshot::Complete(response) => Ok(response),
        PollableSnapshot::Pending if nonblocking => Ok(Response::ReturnErrno(errno::EAGAIN)),
        PollableSnapshot::Pending => Err(PendingSyscall::PollableRead(PendingPollableRead {
            task,
            fd,
            state,
            output,
        })),
    }
}

/// Start an eventfd `write(2)`, deferring additions that would overflow.
///
/// The first eight guest bytes are copied before suspension. `u64::MAX` is
/// invalid; an addition above the current counter capacity waits unless the
/// descriptor is nonblocking.
pub fn eventfd_write(task: Arc<Task>, fd: i32, data: &[u8]) -> Result<Response, PendingSyscall> {
    if data.len() < 8 {
        return Ok(Response::ReturnErrno(errno::EINVAL));
    }
    let add = u64::from_le_bytes(data[..8].try_into().unwrap());
    if add == u64::MAX {
        return Ok(Response::ReturnErrno(errno::EINVAL));
    }
    let (state, nonblocking) = {
        let files = task.proc_.files.lock().unwrap();
        let state = match files.get(fd) {
            Some(FdEntry::EventFd(state)) => Arc::clone(state),
            Some(_) | None => return Ok(Response::ReturnErrno(errno::EBADF)),
        };
        let nonblocking = files
            .slot(fd)
            .is_some_and(|slot| slot.status & O_NONBLOCK != 0);
        (state, nonblocking)
    };
    match eventfd_write_snapshot(&task, fd, &state, add) {
        PollableSnapshot::Complete(response) => Ok(response),
        PollableSnapshot::Pending if nonblocking => Ok(Response::ReturnErrno(errno::EAGAIN)),
        PollableSnapshot::Pending => Err(PendingSyscall::EventFdWrite(PendingEventFdWrite {
            task,
            fd,
            state,
            add,
        })),
    }
}

/// Validate and reject eventfd `writev(2)` like native Linux.
///
/// Eventfd provides a scalar write operation but no `write_iter` method, so
/// Linux returns zero for an empty iovec array and otherwise `EINVAL` after
/// validating the array. No request can become pending through this API.
pub fn eventfd_writev(
    task: Arc<Task>,
    _fd: i32,
    iov_ptr: u64,
    iovcnt: u64,
) -> Result<Response, PendingSyscall> {
    match read_guest_iovecs(&task, iov_ptr, iovcnt) {
        Ok(iovecs) if iovecs.is_empty() => Ok(Response::ReturnValue(0)),
        Ok(_) => Ok(Response::ReturnErrno(errno::EINVAL)),
        Err(response) => Ok(response),
    }
}

/// Attempt one eventfd, timerfd, or signalfd read snapshot.
///
/// Guest output is written before counters or pending bits are consumed, so
/// an `EFAULT` leaves descriptor state unchanged.
fn pollable_read_snapshot(
    task: &Task,
    fd: i32,
    expected: &PollableReadState,
    output: &ReadOutput,
) -> PollableSnapshot {
    let files = task.proc_.files.lock().unwrap();
    let valid = match (files.get(fd), expected) {
        (Some(FdEntry::EventFd(actual)), PollableReadState::Counter(expected)) => {
            Arc::ptr_eq(actual, expected)
        }
        (Some(FdEntry::TimerFd(actual)), PollableReadState::Timer(expected)) => {
            Arc::ptr_eq(actual, expected)
        }
        (Some(FdEntry::SignalFd(actual)), PollableReadState::Signal(expected)) => {
            Arc::ptr_eq(actual, expected)
        }
        _ => false,
    };
    if !valid {
        return PollableSnapshot::Complete(Response::ReturnErrno(errno::EBADF));
    }
    match expected {
        PollableReadState::Counter(state) => {
            let mut event = state.lock().unwrap();
            drop(files);
            if event.counter == 0 {
                return PollableSnapshot::Pending;
            }
            let value = if event.semaphore { 1 } else { event.counter };
            if let Err(error) = output.write_record(task, &value.to_le_bytes()) {
                return PollableSnapshot::Complete(Response::ReturnErrno(error));
            }
            if event.semaphore {
                event.counter -= 1;
            } else {
                event.counter = 0;
            }
            PollableSnapshot::Complete(Response::ReturnValue(8))
        }
        PollableReadState::Timer(state) => {
            let mut timer = state.lock().unwrap();
            drop(files);
            timer.fire_due();
            if timer.expirations == 0 {
                return PollableSnapshot::Pending;
            }
            let expirations = timer.expirations;
            if let Err(error) = output.write_record(task, &expirations.to_le_bytes()) {
                return PollableSnapshot::Complete(Response::ReturnErrno(error));
            }
            timer.expirations = 0;
            PollableSnapshot::Complete(Response::ReturnValue(8))
        }
        PollableReadState::Signal(state) => {
            let mask = state.lock().unwrap().mask;
            drop(files);
            let mut signals = task.proc_.signals.lock().unwrap();
            let hit = signals.pending_for(task.real_tid) & mask;
            if hit == 0 {
                return PollableSnapshot::Pending;
            }
            let signo = hit.trailing_zeros() as i32 + 1;
            let sender = signals
                .pending_thread
                .iter()
                .find_map(|(&tid, &set)| sigismember(set, signo).then_some(tid));
            let mut bytes = [0u8; 128];
            bytes[..4].copy_from_slice(&(signo as u32).to_le_bytes());
            bytes[12..16].copy_from_slice(&sender.unwrap_or(0).to_le_bytes());
            if let Err(error) = output.write_record(task, &bytes) {
                return PollableSnapshot::Complete(Response::ReturnErrno(error));
            }
            signals.clear_pending(task.real_tid, signo);
            PollableSnapshot::Complete(Response::ReturnValue(128))
        }
    }
}

/// Attempt one eventfd counter addition against the expected descriptor.
fn eventfd_write_snapshot(
    task: &Task,
    fd: i32,
    expected: &Arc<Mutex<EventFdState>>,
    add: u64,
) -> PollableSnapshot {
    let files = task.proc_.files.lock().unwrap();
    match files.get(fd) {
        Some(FdEntry::EventFd(actual)) if Arc::ptr_eq(actual, expected) => {}
        Some(_) | None => {
            return PollableSnapshot::Complete(Response::ReturnErrno(errno::EBADF));
        }
    }
    let mut event = expected.lock().unwrap();
    drop(files);
    if event.counter > event.max - add {
        return PollableSnapshot::Pending;
    }
    event.counter += add;
    PollableSnapshot::Complete(Response::ReturnValue(8))
}

/// Start a direct virtual-pipe `read(2)` or return its deferred continuation.
///
/// A zero-length read completes immediately. Empty blocking pipes transfer
/// notification ownership to the reactor; nonblocking pipes return `EAGAIN`.
pub fn pipe_read(t: Arc<Task>, fd: i32, buf: u64, count: u64) -> Result<Response, PendingSyscall> {
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    pipe_read_output(
        t,
        fd,
        ReadOutput::Flat {
            address: buf,
            length: count,
        },
    )
}

/// Start a virtual-pipe `readv(2)` using a copied iovec output plan.
///
/// The iovec array is imported before suspension. Empty arrays and arrays
/// whose aggregate capacity is zero complete immediately, as on Linux.
pub fn pipe_readv(
    t: Arc<Task>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: u64,
) -> Result<Response, PendingSyscall> {
    let iovecs = match read_guest_iovecs(&t, iov_ptr, iovcnt) {
        Ok(iovecs) => iovecs,
        Err(response) => return Ok(response),
    };
    let mut capacity = 0usize;
    for &(_, length) in &iovecs {
        capacity = match capacity.checked_add(length) {
            Some(capacity) if capacity <= isize::MAX as usize => capacity,
            _ => return Ok(Response::ReturnErrno(errno::EINVAL)),
        };
    }
    pipe_read_output(t, fd, ReadOutput::Vector { iovecs, capacity })
}

/// Shared immediate-or-pending path for flat and vectored pipe reads.
fn pipe_read_output(t: Arc<Task>, fd: i32, output: ReadOutput) -> Result<Response, PendingSyscall> {
    if output.capacity() == 0 {
        return Ok(Response::ReturnValue(0));
    }
    let (endpoint, nonblocking) = {
        let files = t.proc_.files.lock().unwrap();
        match files.get(fd) {
            Some(FdEntry::PipeRead { inner }) => (
                Arc::clone(inner),
                files
                    .slot(fd)
                    .is_some_and(|slot| slot.status & O_NONBLOCK != 0),
            ),
            Some(_) => return Ok(Response::ReturnErrno(errno::EBADF)),
            None => return Ok(Response::ReturnErrno(errno::EBADF)),
        }
    };
    match pipe_read_snapshot(&t, fd, &endpoint, &output) {
        PipeSnapshot::Complete(response) => Ok(response),
        PipeSnapshot::Pending if nonblocking => Ok(Response::ReturnErrno(errno::EAGAIN)),
        PipeSnapshot::Pending => Err(PendingSyscall::PipeRead(PendingPipeRead {
            task: t,
            fd,
            endpoint,
            output,
        })),
    }
}

/// Start a direct virtual-pipe `write(2)` or return its deferred continuation.
///
/// The payload is copied before this function is called. Small writes wait
/// for `PIPE_BUF` atomic capacity; large writes retain committed progress.
pub fn pipe_write(t: Arc<Task>, fd: i32, data: Vec<u8>) -> Result<Response, PendingSyscall> {
    if data.is_empty() {
        return Ok(Response::ReturnValue(0));
    }
    let (endpoint, nonblocking) = {
        let files = t.proc_.files.lock().unwrap();
        match files.get(fd) {
            Some(FdEntry::PipeWrite { inner }) => (
                Arc::clone(inner),
                files
                    .slot(fd)
                    .is_some_and(|slot| slot.status & O_NONBLOCK != 0),
            ),
            Some(_) => return Ok(Response::ReturnErrno(errno::EBADF)),
            None => return Ok(Response::ReturnErrno(errno::EBADF)),
        }
    };
    let mut written = 0;
    match pipe_write_snapshot(&t, fd, &endpoint, &data, &mut written) {
        PipeSnapshot::Complete(response) => Ok(response),
        PipeSnapshot::Pending if nonblocking => {
            if written > 0 {
                Ok(Response::ReturnValue(written as i64))
            } else {
                Ok(Response::ReturnErrno(errno::EAGAIN))
            }
        }
        PipeSnapshot::Pending => Err(PendingSyscall::PipeWrite(PendingPipeWrite {
            task: t,
            fd,
            endpoint,
            data,
            written: Mutex::new(written),
        })),
    }
}

/// Start a virtual-pipe `writev(2)` after copying its iovec payload.
///
/// Aggregate payload length controls `PIPE_BUF` atomicity. Payloads above the
/// supervisor's 16 MiB copy cap return `EINVAL` rather than retaining
/// unbounded memory while the pipe is full.
pub fn pipe_writev(
    t: Arc<Task>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: u64,
) -> Result<Response, PendingSyscall> {
    let iovecs = match read_guest_iovecs(&t, iov_ptr, iovcnt) {
        Ok(iovecs) => iovecs,
        Err(response) => return Ok(response),
    };
    let mut total = 0usize;
    for &(_, length) in &iovecs {
        total = match total.checked_add(length) {
            Some(total) if total <= MAX_PIPE_WRITE_COPY => total,
            _ => return Ok(Response::ReturnErrno(errno::EINVAL)),
        };
    }
    let mut data = Vec::with_capacity(total);
    for (address, length) in iovecs {
        if length == 0 {
            continue;
        }
        match child_mem::read(t.mem_pid(), address, length as u64) {
            Ok(segment) => data.extend_from_slice(&segment),
            Err(error) => return Ok(Response::ReturnErrno(errno_of(&error))),
        }
    }
    pipe_write(t, fd, data)
}

/// Start a scalar connected Unix stream `read(2)`.
///
/// Empty live queues become reactor continuations; peer closure returns EOF.
pub fn unix_stream_read(
    task: Arc<Task>,
    fd: i32,
    buf: u64,
    count: u64,
) -> Result<Response, PendingSyscall> {
    unix_stream_read_output(
        task,
        fd,
        ReadOutput::Flat {
            address: buf,
            length: usize::try_from(count).unwrap_or(usize::MAX),
        },
    )
}

/// Start a connected Unix stream `readv(2)` with copied iovec metadata.
pub fn unix_stream_readv(
    task: Arc<Task>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: u64,
) -> Result<Response, PendingSyscall> {
    let iovecs = match read_guest_iovecs(&task, iov_ptr, iovcnt) {
        Ok(iovecs) => iovecs,
        Err(response) => return Ok(response),
    };
    let mut capacity = 0usize;
    for &(_, length) in &iovecs {
        capacity = match capacity.checked_add(length) {
            Some(capacity) if capacity <= isize::MAX as usize => capacity,
            _ => return Ok(Response::ReturnErrno(errno::EINVAL)),
        };
    }
    unix_stream_read_output(task, fd, ReadOutput::Vector { iovecs, capacity })
}

/// Start a Unix stream `recvmsg(2)` with retained message/control outputs.
pub fn unix_stream_recvmsg(
    task: Arc<Task>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: u64,
    message: UnixMessageOutput,
    dontwait: bool,
) -> Result<Response, PendingSyscall> {
    let iovecs = match read_guest_iovecs(&task, iov_ptr, iovcnt) {
        Ok(iovecs) => iovecs,
        Err(response) => return Ok(response),
    };
    let capacity = iovecs.iter().try_fold(0usize, |total, &(_, length)| {
        total
            .checked_add(length)
            .filter(|sum| *sum <= isize::MAX as usize)
    });
    let Some(capacity) = capacity else {
        return Ok(Response::ReturnErrno(errno::EINVAL));
    };
    let output = ReadOutput::Vector { iovecs, capacity };
    let (endpoint, nonblocking) = {
        let files = task.proc_.files.lock().unwrap();
        let endpoint = match files.get(fd) {
            Some(FdEntry::UnixStream(endpoint)) => Arc::clone(endpoint),
            Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
            None => return Ok(Response::ReturnErrno(errno::EBADF)),
        };
        let nonblocking = files
            .slot(fd)
            .is_some_and(|slot| slot.status & O_NONBLOCK != 0);
        (endpoint, nonblocking || dontwait)
    };
    match unix_stream_read_snapshot(&task, fd, &endpoint, &output, Some(&message)) {
        PipeSnapshot::Complete(response) => Ok(response),
        PipeSnapshot::Pending if nonblocking => Ok(Response::ReturnErrno(errno::EAGAIN)),
        PipeSnapshot::Pending => Err(PendingSyscall::UnixStreamRead(PendingUnixStreamRead {
            task,
            fd,
            endpoint,
            output,
            message: Some(message),
        })),
    }
}

/// Shared immediate-or-pending path for Unix stream reads.
fn unix_stream_read_output(
    task: Arc<Task>,
    fd: i32,
    output: ReadOutput,
) -> Result<Response, PendingSyscall> {
    if output.capacity() == 0 {
        return Ok(Response::ReturnValue(0));
    }
    let (endpoint, nonblocking) = {
        let files = task.proc_.files.lock().unwrap();
        let endpoint = match files.get(fd) {
            Some(FdEntry::UnixStream(endpoint)) => Arc::clone(endpoint),
            Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
            None => return Ok(Response::ReturnErrno(errno::EBADF)),
        };
        let nonblocking = files
            .slot(fd)
            .is_some_and(|slot| slot.status & O_NONBLOCK != 0);
        (endpoint, nonblocking)
    };
    match unix_stream_read_snapshot(&task, fd, &endpoint, &output, None) {
        PipeSnapshot::Complete(response) => Ok(response),
        PipeSnapshot::Pending if nonblocking => Ok(Response::ReturnErrno(errno::EAGAIN)),
        PipeSnapshot::Pending => Err(PendingSyscall::UnixStreamRead(PendingUnixStreamRead {
            task,
            fd,
            endpoint,
            output,
            message: None,
        })),
    }
}

/// Start a scalar or gathered-vectored unnamed Unix stream write.
pub fn unix_stream_write(
    task: Arc<Task>,
    fd: i32,
    data: Vec<u8>,
) -> Result<Response, PendingSyscall> {
    unix_stream_send(task, fd, data, false)
}

/// Send on a connected Unix stream, honoring `MSG_NOSIGNAL` on both
/// immediate and deferred `EPIPE` without changing ordinary `write(2)`.
pub fn unix_stream_send(
    task: Arc<Task>,
    fd: i32,
    data: Vec<u8>,
    suppress_sigpipe: bool,
) -> Result<Response, PendingSyscall> {
    if data.is_empty() {
        return Ok(Response::ReturnValue(0));
    }
    let (endpoint, nonblocking) = {
        let files = task.proc_.files.lock().unwrap();
        let endpoint = match files.get(fd) {
            Some(FdEntry::UnixStream(endpoint)) => Arc::clone(endpoint),
            Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
            None => return Ok(Response::ReturnErrno(errno::EBADF)),
        };
        let nonblocking = files
            .slot(fd)
            .is_some_and(|slot| slot.status & O_NONBLOCK != 0);
        (endpoint, nonblocking)
    };
    match unix_stream_write_snapshot(&task, fd, &endpoint, &data, None, suppress_sigpipe) {
        PipeSnapshot::Complete(response) => Ok(response),
        PipeSnapshot::Pending if nonblocking => Ok(Response::ReturnErrno(errno::EAGAIN)),
        PipeSnapshot::Pending => Err(PendingSyscall::UnixStreamWrite(PendingUnixStreamWrite {
            task,
            fd,
            endpoint,
            data,
            ancillary: None,
            suppress_sigpipe,
        })),
    }
}

/// Start a Unix stream `sendmsg(2)` with copied payload and rights metadata.
pub fn unix_stream_sendmsg(
    task: Arc<Task>,
    fd: i32,
    data: Vec<u8>,
    ancillary: UnixAncillary,
    dontwait: bool,
) -> Result<Response, PendingSyscall> {
    if data.is_empty() && ancillary.rights.is_empty() {
        return Ok(Response::ReturnValue(0));
    }
    if data.is_empty() {
        // Linux stream ancillary data needs at least one ordinary byte to
        // anchor the control record.
        return Ok(Response::ReturnValue(0));
    }
    let (endpoint, nonblocking) = {
        let files = task.proc_.files.lock().unwrap();
        let endpoint = match files.get(fd) {
            Some(FdEntry::UnixStream(endpoint)) => Arc::clone(endpoint),
            Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
            None => return Ok(Response::ReturnErrno(errno::EBADF)),
        };
        let nonblocking = files
            .slot(fd)
            .is_some_and(|slot| slot.status & O_NONBLOCK != 0);
        (endpoint, nonblocking || dontwait)
    };
    match unix_stream_write_snapshot(&task, fd, &endpoint, &data, Some(&ancillary), false) {
        PipeSnapshot::Complete(response) => Ok(response),
        PipeSnapshot::Pending if nonblocking => Ok(Response::ReturnErrno(errno::EAGAIN)),
        PipeSnapshot::Pending => Err(PendingSyscall::UnixStreamWrite(PendingUnixStreamWrite {
            task,
            fd,
            endpoint,
            data,
            ancillary: Some(ancillary),
            suppress_sigpipe: false,
        })),
    }
}

/// Start a connected Unix stream `writev(2)` after copying all input bytes.
pub fn unix_stream_writev(
    task: Arc<Task>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: u64,
) -> Result<Response, PendingSyscall> {
    let iovecs = match read_guest_iovecs(&task, iov_ptr, iovcnt) {
        Ok(iovecs) => iovecs,
        Err(response) => return Ok(response),
    };
    let mut total = 0usize;
    for &(_, length) in &iovecs {
        total = match total.checked_add(length) {
            Some(total) if total <= MAX_PIPE_WRITE_COPY => total,
            _ => return Ok(Response::ReturnErrno(errno::EINVAL)),
        };
    }
    let mut data = Vec::with_capacity(total);
    for (address, length) in iovecs {
        if length == 0 {
            continue;
        }
        match child_mem::read(task.mem_pid(), address, length as u64) {
            Ok(segment) => data.extend_from_slice(&segment),
            Err(error) => return Ok(Response::ReturnErrno(errno_of(&error))),
        }
    }
    unix_stream_write(task, fd, data)
}

/// Start a scalar connected Unix datagram receive.
pub fn unix_datagram_read(
    task: Arc<Task>,
    fd: i32,
    buf: u64,
    count: u64,
) -> Result<Response, PendingSyscall> {
    unix_datagram_read_output(
        task,
        fd,
        ReadOutput::Flat {
            address: buf,
            length: usize::try_from(count).unwrap_or(usize::MAX),
        },
        None,
    )
}

/// Start a scalar Unix datagram receive with optional source-address output.
///
/// `source_output` contains the guest `sockaddr_un` and `socklen_t` pointers
/// supplied to `recvfrom(2)`. Both address and payload copies complete before
/// the packet is consumed, so `EFAULT` never loses a message.
pub fn unix_datagram_recvfrom(
    task: Arc<Task>,
    fd: i32,
    buf: u64,
    count: u64,
    source_output: Option<(u64, u64)>,
) -> Result<Response, PendingSyscall> {
    unix_datagram_read_output(
        task,
        fd,
        ReadOutput::Flat {
            address: buf,
            length: usize::try_from(count).unwrap_or(usize::MAX),
        },
        source_output,
    )
}

/// Start a vectored connected Unix datagram receive.
pub fn unix_datagram_readv(
    task: Arc<Task>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: u64,
) -> Result<Response, PendingSyscall> {
    let iovecs = match read_guest_iovecs(&task, iov_ptr, iovcnt) {
        Ok(iovecs) => iovecs,
        Err(response) => return Ok(response),
    };
    let mut capacity = 0usize;
    for &(_, length) in &iovecs {
        capacity = match capacity.checked_add(length) {
            Some(capacity) if capacity <= isize::MAX as usize => capacity,
            _ => return Ok(Response::ReturnErrno(errno::EINVAL)),
        };
    }
    unix_datagram_read_output(task, fd, ReadOutput::Vector { iovecs, capacity }, None)
}

/// Start a Unix datagram `recvmsg(2)` with source and control outputs.
pub fn unix_datagram_recvmsg(
    task: Arc<Task>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: u64,
    source_output: Option<(u64, u64)>,
    message: UnixMessageOutput,
) -> Result<Response, PendingSyscall> {
    let iovecs = match read_guest_iovecs(&task, iov_ptr, iovcnt) {
        Ok(iovecs) => iovecs,
        Err(response) => return Ok(response),
    };
    let capacity = iovecs.iter().try_fold(0usize, |total, &(_, length)| {
        total
            .checked_add(length)
            .filter(|sum| *sum <= isize::MAX as usize)
    });
    let Some(capacity) = capacity else {
        return Ok(Response::ReturnErrno(errno::EINVAL));
    };
    let output = ReadOutput::Vector { iovecs, capacity };
    let (endpoint, nonblocking) = {
        let files = task.proc_.files.lock().unwrap();
        let endpoint = match files.get(fd) {
            Some(FdEntry::UnixDatagram(endpoint)) => Arc::clone(endpoint),
            Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
            None => return Ok(Response::ReturnErrno(errno::EBADF)),
        };
        let nonblocking = files
            .slot(fd)
            .is_some_and(|slot| slot.status & O_NONBLOCK != 0);
        (endpoint, nonblocking)
    };
    match unix_datagram_read_snapshot(&task, fd, &endpoint, &output, source_output, Some(&message))
    {
        PipeSnapshot::Complete(response) => Ok(response),
        PipeSnapshot::Pending if nonblocking => Ok(Response::ReturnErrno(errno::EAGAIN)),
        PipeSnapshot::Pending => Err(PendingSyscall::UnixDatagramRead(PendingUnixDatagramRead {
            task,
            fd,
            endpoint,
            output,
            source_output,
            message: Some(message),
        })),
    }
}

fn unix_datagram_read_output(
    task: Arc<Task>,
    fd: i32,
    output: ReadOutput,
    source_output: Option<(u64, u64)>,
) -> Result<Response, PendingSyscall> {
    let (endpoint, nonblocking) = {
        let files = task.proc_.files.lock().unwrap();
        let endpoint = match files.get(fd) {
            Some(FdEntry::UnixDatagram(endpoint)) => Arc::clone(endpoint),
            Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
            None => return Ok(Response::ReturnErrno(errno::EBADF)),
        };
        let nonblocking = files
            .slot(fd)
            .is_some_and(|slot| slot.status & O_NONBLOCK != 0);
        (endpoint, nonblocking)
    };
    match unix_datagram_read_snapshot(&task, fd, &endpoint, &output, source_output, None) {
        PipeSnapshot::Complete(response) => Ok(response),
        PipeSnapshot::Pending if nonblocking => Ok(Response::ReturnErrno(errno::EAGAIN)),
        PipeSnapshot::Pending => Err(PendingSyscall::UnixDatagramRead(PendingUnixDatagramRead {
            task,
            fd,
            endpoint,
            output,
            source_output,
            message: None,
        })),
    }
}

/// Start an atomic connected Unix datagram send.
pub fn unix_datagram_write(
    task: Arc<Task>,
    fd: i32,
    data: Vec<u8>,
) -> Result<Response, PendingSyscall> {
    if data.len() > UNIX_DATAGRAM_CAPACITY {
        return Ok(Response::ReturnErrno(libc::EMSGSIZE));
    }
    let (endpoint, target, nonblocking) = {
        let files = task.proc_.files.lock().unwrap();
        let endpoint = match files.get(fd) {
            Some(FdEntry::UnixDatagram(endpoint)) => Arc::clone(endpoint),
            Some(_) => return Ok(Response::ReturnErrno(errno::ENOTSOCK)),
            None => return Ok(Response::ReturnErrno(errno::EBADF)),
        };
        let nonblocking = files
            .slot(fd)
            .is_some_and(|slot| slot.status & O_NONBLOCK != 0);
        let peer = endpoint.peer.lock().unwrap();
        let Some(target) = peer.as_ref() else {
            return Ok(Response::ReturnErrno(errno::ENOTCONN));
        };
        let Some(target) = target.upgrade() else {
            return Ok(Response::ReturnErrno(errno::ECONNREFUSED));
        };
        drop(peer);
        (endpoint, target, nonblocking)
    };
    unix_datagram_write_to(task, fd, endpoint, target, data, nonblocking)
}

/// Start an atomic Unix datagram send to one already-resolved destination.
///
/// The target queue is captured before suspension so unlink and rebinding
/// cannot redirect an in-flight syscall to a different endpoint.
pub fn unix_datagram_write_to(
    task: Arc<Task>,
    fd: i32,
    endpoint: Arc<UnixDatagramEndpoint>,
    target: Arc<Mutex<UnixDatagramQueue>>,
    data: Vec<u8>,
    nonblocking: bool,
) -> Result<Response, PendingSyscall> {
    if data.len() > UNIX_DATAGRAM_CAPACITY {
        return Ok(Response::ReturnErrno(libc::EMSGSIZE));
    }
    let ancillary = UnixAncillary {
        rights: Vec::new(),
        credentials: credentials_of(&task),
    };
    match unix_datagram_write_snapshot(&task, fd, &endpoint, &target, &data, &ancillary) {
        PipeSnapshot::Complete(response) => Ok(response),
        PipeSnapshot::Pending if nonblocking => Ok(Response::ReturnErrno(errno::EAGAIN)),
        PipeSnapshot::Pending => Err(PendingSyscall::UnixDatagramWrite(
            PendingUnixDatagramWrite {
                task,
                fd,
                endpoint,
                target,
                data,
                ancillary,
            },
        )),
    }
}

/// Start an atomic Unix datagram message carrying virtual rights.
pub fn unix_datagram_sendmsg_to(
    task: Arc<Task>,
    fd: i32,
    endpoint: Arc<UnixDatagramEndpoint>,
    target: Arc<Mutex<UnixDatagramQueue>>,
    data: Vec<u8>,
    ancillary: UnixAncillary,
    nonblocking: bool,
) -> Result<Response, PendingSyscall> {
    if data.len() > UNIX_DATAGRAM_CAPACITY {
        return Ok(Response::ReturnErrno(libc::EMSGSIZE));
    }
    match unix_datagram_write_snapshot(&task, fd, &endpoint, &target, &data, &ancillary) {
        PipeSnapshot::Complete(response) => Ok(response),
        PipeSnapshot::Pending if nonblocking => Ok(Response::ReturnErrno(errno::EAGAIN)),
        PipeSnapshot::Pending => Err(PendingSyscall::UnixDatagramWrite(
            PendingUnixDatagramWrite {
                task,
                fd,
                endpoint,
                target,
                data,
                ancillary,
            },
        )),
    }
}

/// Start a gathered-vectored connected Unix datagram send.
pub fn unix_datagram_writev(
    task: Arc<Task>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: u64,
) -> Result<Response, PendingSyscall> {
    let iovecs = match read_guest_iovecs(&task, iov_ptr, iovcnt) {
        Ok(iovecs) => iovecs,
        Err(response) => return Ok(response),
    };
    let mut total = 0usize;
    for &(_, length) in &iovecs {
        total = match total.checked_add(length) {
            Some(total) if total <= UNIX_DATAGRAM_CAPACITY => total,
            _ => return Ok(Response::ReturnErrno(libc::EMSGSIZE)),
        };
    }
    let mut data = Vec::with_capacity(total);
    for (address, length) in iovecs {
        match child_mem::read(task.mem_pid(), address, length as u64) {
            Ok(segment) => data.extend_from_slice(&segment),
            Err(error) => return Ok(Response::ReturnErrno(errno_of(&error))),
        }
    }
    unix_datagram_write(task, fd, data)
}

/// Import and validate an x86_64 `struct iovec` array from guest memory.
fn read_guest_iovecs(
    task: &Task,
    iov_ptr: u64,
    iovcnt: u64,
) -> Result<Vec<(u64, usize)>, Response> {
    if iovcnt > 1024 {
        return Err(Response::ReturnErrno(errno::EINVAL));
    }
    if iovcnt == 0 {
        return Ok(Vec::new());
    }
    let raw = child_mem::read(task.mem_pid(), iov_ptr, iovcnt * 16)
        .map_err(|error| Response::ReturnErrno(errno_of(&error)))?;
    let mut iovecs = Vec::with_capacity(iovcnt as usize);
    for entry in raw.chunks_exact(16) {
        let address = u64::from_le_bytes(entry[0..8].try_into().unwrap());
        let length = u64::from_le_bytes(entry[8..16].try_into().unwrap());
        let length = usize::try_from(length).map_err(|_| Response::ReturnErrno(errno::EINVAL))?;
        iovecs.push((address, length));
    }
    Ok(iovecs)
}

/// Attempt one read from the expected virtual pipe endpoint.
///
/// Guest memory is written before queue bytes are removed. An `EFAULT`
/// therefore leaves pipe contents untouched, matching Linux's copy-to-user
/// ordering rather than losing data on a bad destination.
fn pipe_read_snapshot(
    t: &Task,
    fd: i32,
    expected: &Arc<crate::fs::PipeEnd>,
    output: &ReadOutput,
) -> PipeSnapshot {
    let files = t.proc_.files.lock().unwrap();
    match files.get(fd) {
        Some(FdEntry::PipeRead { inner }) if Arc::ptr_eq(inner, expected) => {}
        Some(_) => return PipeSnapshot::Complete(Response::ReturnErrno(errno::EBADF)),
        None => return PipeSnapshot::Complete(Response::ReturnErrno(errno::EBADF)),
    }
    let mut pipe = expected.queue.lock().unwrap();
    drop(files);
    if pipe.buf.is_empty() {
        return if pipe.write_open {
            PipeSnapshot::Pending
        } else {
            PipeSnapshot::Complete(Response::ReturnValue(0))
        };
    }
    let length = output.capacity().min(pipe.buf.len());
    let data: Vec<u8> = pipe.buf.iter().take(length).copied().collect();
    match output.write_data(t, &data) {
        Ok(0) => PipeSnapshot::Complete(Response::ReturnErrno(errno::EFAULT)),
        Ok(written) => {
            pipe.buf.drain(..written);
            PipeSnapshot::Complete(Response::ReturnValue(written as i64))
        }
        Err(error) => PipeSnapshot::Complete(Response::ReturnErrno(error)),
    }
}

/// Attempt to append bytes to the expected virtual pipe endpoint.
///
/// Small writes are committed only when the complete payload fits. Large
/// writes consume all currently available capacity and retain their offset
/// for the next reactor pass.
fn pipe_write_snapshot(
    t: &Task,
    fd: i32,
    expected: &Arc<crate::fs::PipeEnd>,
    data: &[u8],
    written: &mut usize,
) -> PipeSnapshot {
    let files = t.proc_.files.lock().unwrap();
    match files.get(fd) {
        Some(FdEntry::PipeWrite { inner }) if Arc::ptr_eq(inner, expected) => {}
        Some(_) | None if *written > 0 => {
            return PipeSnapshot::Complete(Response::ReturnValue(*written as i64));
        }
        Some(_) => return PipeSnapshot::Complete(Response::ReturnErrno(errno::EBADF)),
        None => return PipeSnapshot::Complete(Response::ReturnErrno(errno::EBADF)),
    }
    let mut pipe = expected.queue.lock().unwrap();
    drop(files);
    if !pipe.read_open {
        if *written > 0 {
            return PipeSnapshot::Complete(Response::ReturnValue(*written as i64));
        }
        drop(pipe);
        raise_sigpipe_if_default(t);
        return PipeSnapshot::Complete(Response::ReturnErrno(errno::EPIPE));
    }
    let remaining = data.len() - *written;
    let space = PIPE_CAPACITY - pipe.buf.len();
    if data.len() <= PIPE_BUF && space < remaining {
        return PipeSnapshot::Pending;
    }
    let length = space.min(remaining);
    if length == 0 {
        return PipeSnapshot::Pending;
    }
    pipe.buf.extend(&data[*written..*written + length]);
    *written += length;
    if *written == data.len() {
        PipeSnapshot::Complete(Response::ReturnValue(*written as i64))
    } else {
        PipeSnapshot::Pending
    }
}

/// Attempt one read from the exact connected Unix stream endpoint.
fn unix_stream_read_snapshot(
    task: &Task,
    fd: i32,
    expected: &Arc<UnixStreamEndpoint>,
    output: &ReadOutput,
    message: Option<&UnixMessageOutput>,
) -> PipeSnapshot {
    let files = task.proc_.files.lock().unwrap();
    match files.get(fd) {
        Some(FdEntry::UnixStream(actual)) if Arc::ptr_eq(actual, expected) => {}
        Some(_) => return PipeSnapshot::Complete(Response::ReturnErrno(errno::ENOTSOCK)),
        None => return PipeSnapshot::Complete(Response::ReturnErrno(errno::EBADF)),
    }
    let mut incoming = expected.incoming.lock().unwrap();
    drop(files);
    if incoming.buf.is_empty() {
        return if incoming.writer_open {
            PipeSnapshot::Pending
        } else {
            PipeSnapshot::Complete(Response::ReturnValue(0))
        };
    }
    let length = output.capacity().min(incoming.buf.len());
    let data: Vec<u8> = incoming.buf.iter().take(length).copied().collect();
    match output.write_data(task, &data) {
        Ok(0) => PipeSnapshot::Complete(Response::ReturnErrno(errno::EFAULT)),
        Ok(written) => {
            let ancillary = incoming
                .ancillary
                .front()
                .filter(|(offset, _)| *offset < written)
                .map(|(_, ancillary)| ancillary.clone());
            if let Some(message) = message
                && let Err(error) = write_unix_control(
                    task,
                    message,
                    ancillary.as_ref(),
                    expected.passcred(),
                    false,
                )
            {
                return PipeSnapshot::Complete(Response::ReturnErrno(error));
            }
            incoming.buf.drain(..written);
            while incoming
                .ancillary
                .front()
                .is_some_and(|(offset, _)| *offset < written)
            {
                incoming.ancillary.pop_front();
            }
            for (offset, _) in &mut incoming.ancillary {
                *offset -= written;
            }
            PipeSnapshot::Complete(Response::ReturnValue(written as i64))
        }
        Err(error) => PipeSnapshot::Complete(Response::ReturnErrno(error)),
    }
}

/// Attempt one write to the exact connected Unix stream endpoint.
fn unix_stream_write_snapshot(
    task: &Task,
    fd: i32,
    expected: &Arc<UnixStreamEndpoint>,
    data: &[u8],
    ancillary: Option<&UnixAncillary>,
    suppress_sigpipe: bool,
) -> PipeSnapshot {
    let files = task.proc_.files.lock().unwrap();
    match files.get(fd) {
        Some(FdEntry::UnixStream(actual)) if Arc::ptr_eq(actual, expected) => {}
        Some(_) => return PipeSnapshot::Complete(Response::ReturnErrno(errno::ENOTSOCK)),
        None => return PipeSnapshot::Complete(Response::ReturnErrno(errno::EBADF)),
    }
    let mut outgoing = expected.outgoing.lock().unwrap();
    drop(files);
    if !outgoing.reader_open {
        drop(outgoing);
        if !suppress_sigpipe {
            raise_sigpipe_if_default(task);
        }
        return PipeSnapshot::Complete(Response::ReturnErrno(errno::EPIPE));
    }
    let space = UNIX_STREAM_CAPACITY - outgoing.buf.len();
    if space == 0 {
        return PipeSnapshot::Pending;
    }
    let written = space.min(data.len());
    let offset = outgoing.buf.len();
    outgoing.buf.extend(&data[..written]);
    if written > 0
        && let Some(ancillary) = ancillary
    {
        outgoing.ancillary.push_back((offset, ancillary.clone()));
    }
    PipeSnapshot::Complete(Response::ReturnValue(written as i64))
}

/// Attempt one receive from the exact connected Unix datagram endpoint.
fn unix_datagram_read_snapshot(
    task: &Task,
    fd: i32,
    expected: &Arc<UnixDatagramEndpoint>,
    output: &ReadOutput,
    source_output: Option<(u64, u64)>,
    message: Option<&UnixMessageOutput>,
) -> PipeSnapshot {
    let files = task.proc_.files.lock().unwrap();
    match files.get(fd) {
        Some(FdEntry::UnixDatagram(actual)) if Arc::ptr_eq(actual, expected) => {}
        Some(_) => return PipeSnapshot::Complete(Response::ReturnErrno(errno::ENOTSOCK)),
        None => return PipeSnapshot::Complete(Response::ReturnErrno(errno::EBADF)),
    }
    let mut incoming = expected.incoming.lock().unwrap();
    drop(files);
    let Some(packet) = incoming.packets.front() else {
        return PipeSnapshot::Pending;
    };
    let copied = output.capacity().min(packet.data.len());
    if let Some((address, length_pointer)) = source_output
        && let Err(error) =
            write_unix_datagram_source(task, address, length_pointer, packet.source.as_deref())
    {
        return PipeSnapshot::Complete(Response::ReturnErrno(error));
    }
    if copied > 0 {
        match output.write_data(task, &packet.data[..copied]) {
            Ok(written) if written == copied => {}
            Ok(_) => return PipeSnapshot::Complete(Response::ReturnErrno(errno::EFAULT)),
            Err(error) => return PipeSnapshot::Complete(Response::ReturnErrno(error)),
        }
    }
    if let Some(message) = message
        && let Err(error) = write_unix_control(
            task,
            message,
            Some(&packet.ancillary),
            expected.passcred(),
            copied < packet.data.len(),
        )
    {
        return PipeSnapshot::Complete(Response::ReturnErrno(error));
    }
    let packet = incoming
        .packets
        .pop_front()
        .expect("front packet remains while queue is locked");
    incoming.bytes -= packet.data.len();
    PipeSnapshot::Complete(Response::ReturnValue(copied as i64))
}

/// Install received rights and serialize Unix ancillary records.
///
/// Newly installed slots are removed if either control-data or `msghdr`
/// output faults. Rights that do not fit are dropped and `MSG_CTRUNC` is set.
fn write_unix_control(
    task: &Task,
    output: &UnixMessageOutput,
    ancillary: Option<&UnixAncillary>,
    passcred: bool,
    payload_truncated: bool,
) -> Result<(), i32> {
    let empty = UnixAncillary {
        rights: Vec::new(),
        credentials: credentials_of(task),
    };
    let ancillary = ancillary.unwrap_or(&empty);
    let mut control = Vec::new();
    let mut installed = Vec::new();
    let mut flags = if payload_truncated { MSG_TRUNC } else { 0 };

    if !ancillary.rights.is_empty() && output.control_capacity >= 20 {
        let available = output.control_capacity.saturating_sub(16) / 4;
        let count = available.min(ancillary.rights.len());
        let mut files = task.proc_.files.lock().unwrap();
        for slot in ancillary.rights.iter().take(count) {
            let mut slot = slot.clone();
            slot.cloexec = output.cloexec;
            installed.push(files.install_slot(slot));
        }
        drop(files);
        append_cmsg(
            &mut control,
            SCM_RIGHTS,
            &installed
                .iter()
                .flat_map(|fd| fd.to_le_bytes())
                .collect::<Vec<_>>(),
        );
        if count < ancillary.rights.len() {
            flags |= MSG_CTRUNC;
        }
    } else if !ancillary.rights.is_empty() {
        flags |= MSG_CTRUNC;
    }

    if passcred {
        let mut credentials = Vec::with_capacity(12);
        credentials.extend_from_slice(&ancillary.credentials.pid.to_le_bytes());
        credentials.extend_from_slice(&ancillary.credentials.uid.to_le_bytes());
        credentials.extend_from_slice(&ancillary.credentials.gid.to_le_bytes());
        let padded = align_cmsg(control.len());
        let needed = padded + 16 + credentials.len();
        if needed <= output.control_capacity {
            control.resize(padded, 0);
            append_cmsg(&mut control, SCM_CREDENTIALS, &credentials);
        } else {
            flags |= MSG_CTRUNC;
        }
    }
    control.truncate(output.control_capacity);

    let result = (|| {
        if !control.is_empty() {
            child_mem::write(task.mem_pid(), output.control, &control)
                .map_err(|error| errno_of(&error))?;
        }
        child_mem::write(
            task.mem_pid(),
            output.msg + 40,
            &(control.len() as u64).to_le_bytes(),
        )
        .map_err(|error| errno_of(&error))?;
        child_mem::write(task.mem_pid(), output.msg + 48, &flags.to_le_bytes())
            .map_err(|error| errno_of(&error))
    })();
    if result.is_err() {
        let mut files = task.proc_.files.lock().unwrap();
        for fd in installed {
            files.remove_slot(fd);
        }
    }
    result
}

/// Append one naturally aligned x86-64 `cmsghdr`.
fn append_cmsg(control: &mut Vec<u8>, kind: i32, data: &[u8]) {
    control.resize(align_cmsg(control.len()), 0);
    control.extend_from_slice(&(16 + data.len() as u64).to_le_bytes());
    control.extend_from_slice(&SOL_SOCKET.to_le_bytes());
    control.extend_from_slice(&kind.to_le_bytes());
    control.extend_from_slice(data);
    control.resize(align_cmsg(control.len()), 0);
}

/// Align one ancillary offset to `sizeof(size_t)` on x86-64.
fn align_cmsg(length: usize) -> usize {
    (length + 7) & !7
}

/// Attempt one atomic send to the exact connected Unix datagram endpoint.
fn unix_datagram_write_snapshot(
    task: &Task,
    fd: i32,
    expected: &Arc<UnixDatagramEndpoint>,
    target: &Arc<Mutex<UnixDatagramQueue>>,
    data: &[u8],
    ancillary: &UnixAncillary,
) -> PipeSnapshot {
    let files = task.proc_.files.lock().unwrap();
    match files.get(fd) {
        Some(FdEntry::UnixDatagram(actual)) if Arc::ptr_eq(actual, expected) => {}
        Some(_) => return PipeSnapshot::Complete(Response::ReturnErrno(errno::ENOTSOCK)),
        None => return PipeSnapshot::Complete(Response::ReturnErrno(errno::EBADF)),
    }
    drop(files);
    let mut outgoing = target.lock().unwrap();
    if !outgoing.reader_open {
        return PipeSnapshot::Complete(Response::ReturnErrno(errno::ECONNREFUSED));
    }
    if outgoing.bytes + data.len() > UNIX_DATAGRAM_CAPACITY {
        return PipeSnapshot::Pending;
    }
    outgoing.bytes += data.len();
    outgoing.packets.push_back(UnixDatagramPacket {
        data: data.to_vec(),
        source: expected.local_name.lock().unwrap().clone(),
        ancillary: ancillary.clone(),
    });
    PipeSnapshot::Complete(Response::ReturnValue(data.len() as i64))
}

/// Snapshot the sender identity attached to Unix ancillary metadata.
fn credentials_of(task: &Task) -> UnixCredentials {
    let credentials = task.proc_.creds.lock().unwrap();
    UnixCredentials {
        pid: task.virtual_tgid,
        uid: credentials.euid,
        gid: credentials.egid,
    }
}

/// Copy one datagram sender address to `recvfrom(2)` output arguments.
///
/// Linux reports length zero for an unnamed sender. Named senders use the
/// normal family-plus-`sun_path` length and may be truncated to the caller's
/// supplied address capacity.
fn write_unix_datagram_source(
    task: &Task,
    address: u64,
    length_pointer: u64,
    source: Option<&[u8]>,
) -> Result<(), i32> {
    let capacity = child_mem::read(task.mem_pid(), length_pointer, 4)
        .map_err(|error| errno_of(&error))
        .map(|bytes| u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize)?;
    let Some(source) = source else {
        child_mem::write(task.mem_pid(), length_pointer, &0u32.to_le_bytes())
            .map_err(|error| errno_of(&error))?;
        return Ok(());
    };
    let mut bytes = Vec::with_capacity(2 + source.len());
    bytes.extend_from_slice(&avisor_abi::socket::AF_UNIX.to_le_bytes());
    bytes.extend_from_slice(source);
    if address != 0 {
        child_mem::write(task.mem_pid(), address, &bytes[..capacity.min(bytes.len())])
            .map_err(|error| errno_of(&error))?;
    }
    child_mem::write(
        task.mem_pid(),
        length_pointer,
        &(bytes.len() as u32).to_le_bytes(),
    )
    .map_err(|error| errno_of(&error))
}

/// Deliver Linux's default `SIGPIPE` action before returning `EPIPE`.
fn raise_sigpipe_if_default(t: &Task) {
    let disposition = {
        let signals = t.proc_.signals.lock().unwrap();
        signals.handler_of(avisor_abi::signal::SIGPIPE)
    };
    if disposition == avisor_abi::signal::SIG_DFL {
        // SAFETY: the target is the sandbox descendant that issued this
        // write, and SIGPIPE is the native default-action carrier.
        unsafe { libc::kill(t.real_tid, avisor_abi::signal::SIGPIPE) };
    }
}

/// `write` on a PipeWrite/EventFd fd.
///
/// Async for the same reason as [`read_fd`]: the full-pipe/full-counter
/// retry loops sleep on the runtime's timer, not on the OS thread.
pub async fn write_fd(_k: &Kernel, t: &Task, fd: i32, data: &[u8]) -> Response {
    // Same scoped-classification discipline as read_fd: the fd-table guard
    // dies before any sleep `.await`.
    enum WriteTarget {
        PipeWrite(Arc<crate::fs::PipeEnd>, bool),
        EventFd(Arc<Mutex<EventFdState>>, bool),
        MemFile(Arc<Mutex<MemFileState>>),
        NullDev,
        BadFd,
    }
    let target = {
        let files = t.proc_.files.lock().unwrap();
        let nonblock = files.slot(fd).is_some_and(|s| s.status & O_NONBLOCK != 0);
        match files.get(fd) {
            Some(FdEntry::PipeWrite { inner }) => {
                WriteTarget::PipeWrite(Arc::clone(inner), nonblock)
            }
            Some(FdEntry::EventFd(state)) => WriteTarget::EventFd(Arc::clone(state), nonblock),
            Some(FdEntry::MemFile(state)) => WriteTarget::MemFile(Arc::clone(state)),
            Some(FdEntry::NullDev { .. }) => WriteTarget::NullDev,
            _ => WriteTarget::BadFd,
        }
    };
    match target {
        WriteTarget::PipeWrite(inner, nonblock) => {
            let mut written = 0usize;
            while written < data.len() {
                enum Attempt {
                    Wrote(usize),
                    Closed,
                    Full,
                }
                let attempt = {
                    let mut p = inner.queue.lock().unwrap();
                    if !p.read_open {
                        Attempt::Closed
                    } else {
                        let space = PIPE_CAPACITY - p.buf.len();
                        if space > 0 {
                            let n = space.min(data.len() - written);
                            p.buf.extend(&data[written..written + n]);
                            Attempt::Wrote(n)
                        } else {
                            Attempt::Full
                        }
                    }
                };
                match attempt {
                    Attempt::Wrote(n) => {
                        written += n;
                    }
                    Attempt::Closed => {
                        raise_sigpipe_if_default(t);
                        return Response::ReturnErrno(errno::EPIPE);
                    }
                    Attempt::Full => {
                        if nonblock {
                            return if written > 0 {
                                Response::ReturnValue(written as i64)
                            } else {
                                Response::ReturnErrno(errno::EAGAIN)
                            };
                        }
                        tokio::time::sleep(BLOCK_TICK).await;
                    }
                }
            }
            Response::ReturnValue(written as i64)
        }
        WriteTarget::EventFd(state, nonblock) => {
            if data.len() < 8 {
                return Response::ReturnErrno(errno::EINVAL);
            }
            let add = u64::from_le_bytes(data[0..8].try_into().unwrap());
            if add == u64::MAX {
                return Response::ReturnErrno(errno::EINVAL); // overflow by definition
            }
            loop {
                let added = {
                    let mut e = state.lock().unwrap();
                    if e.counter + add <= e.max {
                        e.counter += add;
                        true
                    } else {
                        false
                    }
                };
                if added {
                    return Response::ReturnValue(8);
                }
                if nonblock {
                    return Response::ReturnErrno(errno::EAGAIN);
                }
                tokio::time::sleep(BLOCK_TICK).await;
            }
        }
        WriteTarget::MemFile(state) => {
            // memfd content is writable; /proc stubs are not (they get the
            // same EBADF the missing arm produced before Stage 5).
            let writable = state.lock().unwrap().writable;
            if !writable {
                return Response::ReturnErrno(errno::EBADF);
            }
            let mut st = state.lock().unwrap();
            let start = st.offset as usize;
            let end = start + data.len();
            if end > st.content.len() {
                st.content.resize(end, 0);
            }
            st.content[start..end].copy_from_slice(data);
            st.offset = end as u64;
            Response::ReturnValue(data.len() as i64)
        }
        WriteTarget::NullDev => {
            // Writes to /dev/null and /dev/zero vanish (the byte count is
            // still reported, per POSIX).
            Response::ReturnValue(data.len() as i64)
        }
        WriteTarget::BadFd => Response::ReturnErrno(errno::EBADF),
    }
}

// ---------------------------------------------------------------------------
// pipe / dup / fcntl
// ---------------------------------------------------------------------------

/// `pipe(fds)` / `pipe2(fds, flags)` — `man 2 pipe2`. Both ends are
/// installed back to back; `O_CLOEXEC`/`O_NONBLOCK` are recorded in the
/// slots (the shared queue itself ignores them).
pub fn sys_pipe(_k: &Kernel, t: &Task, fds_ptr: u64, flags: i32) -> Response {
    let cloexec = (flags as u32) & O_CLOEXEC != 0;
    let status = (flags as u32) & O_NONBLOCK;
    if flags as u32 & !(O_CLOEXEC | O_NONBLOCK) != 0 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let (reader, writer) = crate::fs::PipeEnd::pair();
    let mut files = t.proc_.files.lock().unwrap();
    let r = files.install_slot(FdSlot {
        entry: FdEntry::PipeRead { inner: reader },
        cloexec,
        status: status | libc::O_RDONLY as u32,
    });
    let w = files.install_slot(FdSlot {
        entry: FdEntry::PipeWrite { inner: writer },
        cloexec,
        status: status | libc::O_WRONLY as u32,
    });
    drop(files);
    let bytes = [r.to_le_bytes(), w.to_le_bytes()].concat();
    match child_mem::write(t.mem_pid(), fds_ptr, &bytes) {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => {
            let mut files = t.proc_.files.lock().unwrap();
            files.remove_slot(r);
            files.remove_slot(w);
            Response::ReturnErrno(errno_of(&e))
        }
    }
}

/// `dup`/`dup2`/`dup3` — copy a slot (the entry + descriptor flags; two
/// Linux fds naming one open description).
pub fn sys_dup(k: &Kernel, t: &Task, old: u64, new: Option<u64>, cloexec: bool) -> Response {
    // (see handlers.rs dispatch for the argument widths)
    let old = old as u32 as i32;
    let mut files = t.proc_.files.lock().unwrap();
    let Some(slot) = files.slot(old).cloned() else {
        return Response::ReturnErrno(errno::EBADF);
    };
    let Some(new) = new else {
        let fd = files.install_slot(slot);
        return Response::ReturnValue(i64::from(fd));
    };
    // dup2/dup3 semantics with an explicit target.
    let new = new as u32 as i32;
    if new == old {
        return if files.contains(new) {
            Response::ReturnValue(i64::from(new))
        } else {
            Response::ReturnErrno(errno::EBADF)
        };
    }
    if !(0..1_048_576).contains(&new) {
        return Response::ReturnErrno(errno::EBADF);
    }
    // Close the occupant first (dup2 silently replaces it).
    if let Some(victim) = files.remove_slot(new) {
        close_slot_side_effects(k, victim);
        files.remove_from_epoll_sets(new);
    }
    let mut slot = slot;
    slot.cloexec = cloexec;
    files.install_slot_at(new, slot);
    Response::ReturnValue(i64::from(new))
}

/// Release a slot overwritten by dup2(2) or removed by execve(2).
/// Sockets need an explicit FIN; reference-counted descriptions drop normally.
pub(crate) fn close_slot_side_effects(k: &Kernel, slot: FdSlot) {
    if let FdEntry::Socket(entry) = slot.entry {
        k.sock_destroy(entry);
    }
}

/// `fcntl(fd, cmd, arg)` — `man 2 fcntl`. The useful subset: descriptor
/// flags (`FD_CLOEXEC`), status flags (`O_APPEND`/`O_NONBLOCK`), and
/// duplication. Advisory locking reports "no locks" — a lock manager is
/// beyond Stage 4 (documented).
pub fn sys_fcntl(k: &Kernel, t: &Task, fd: u64, cmd: i32, arg: u64) -> Response {
    let _ = k;
    let fd = fd as u32 as i32;
    let mut files = t.proc_.files.lock().unwrap();
    match cmd {
        F_GETFD => match files.slot(fd) {
            Some(s) => Response::ReturnValue(i64::from(s.cloexec as i32 & FD_CLOEXEC)),
            None => Response::ReturnErrno(errno::EBADF),
        },
        F_SETFD => match files.slot_mut(fd) {
            Some(s) => {
                s.cloexec = arg as i32 & FD_CLOEXEC != 0;
                Response::ReturnValue(0)
            }
            None => Response::ReturnErrno(errno::EBADF),
        },
        F_GETFL => match files.slot(fd) {
            Some(s) => {
                if let FdEntry::Stdio { host_fd }
                | FdEntry::Tty { host_fd }
                | FdEntry::RealFd { fd: host_fd } = &s.entry
                {
                    // Inherited descriptors retain the host open
                    // description. In particular, F_GETFL must expose the
                    // access mode (`O_RDONLY`/`O_WRONLY`/`O_RDWR`), because
                    // runtimes such as libuv use it to decide whether a pipe
                    // is readable or writable.
                    //
                    // SAFETY: F_GETFL takes no third argument and `host_fd`
                    // names the host descriptor represented by this entry.
                    let flags = unsafe { libc::fcntl(*host_fd, libc::F_GETFL) };
                    if flags < 0 {
                        return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
                    }
                    return Response::ReturnValue(i64::from(flags));
                }
                let mut fl = s.status as i64;
                // INET sockets predate slot-authoritative status flags and
                // retain a mirrored nonblocking bit in their socket entry.
                if let FdEntry::Socket(sock) = &s.entry
                    && sock.nonblocking
                {
                    fl |= O_NONBLOCK as i64;
                }
                Response::ReturnValue(fl)
            }
            None => Response::ReturnErrno(errno::EBADF),
        },
        F_SETFL => {
            let Ok(status) = u32::try_from(arg) else {
                return Response::ReturnErrno(errno::EINVAL);
            };
            match files.slot_mut(fd) {
                Some(s) => {
                    if let FdEntry::Stdio { host_fd }
                    | FdEntry::Tty { host_fd }
                    | FdEntry::RealFd { fd: host_fd } = &s.entry
                    {
                        // Linux F_SETFL changes the shared open description,
                        // so applying it to the represented host fd also
                        // updates every virtual duplicate of this entry.
                        //
                        // SAFETY: F_SETFL consumes the integer flag value;
                        // `host_fd` is the live host descriptor represented
                        // by the inherited entry.
                        let result =
                            unsafe { libc::fcntl(*host_fd, libc::F_SETFL, status as libc::c_int) };
                        if result < 0 {
                            return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
                        }
                    }
                    s.status =
                        (s.status & !(O_APPEND | O_NONBLOCK)) | (status & (O_APPEND | O_NONBLOCK));
                    if let FdEntry::Socket(sock) = &mut s.entry {
                        sock.nonblocking = status & O_NONBLOCK != 0;
                    }
                    Response::ReturnValue(0)
                }
                None => Response::ReturnErrno(errno::EBADF),
            }
        }
        F_DUPFD | F_DUPFD_CLOEXEC => {
            let min = (arg as u32 as i32).max(0);
            let Some(slot) = files.slot(fd) else {
                return Response::ReturnErrno(errno::EBADF);
            };
            let Some(target) = files.first_free_at(min) else {
                return Response::ReturnErrno(errno::EMFILE);
            };
            let mut slot = slot.clone();
            slot.cloexec = cmd == F_DUPFD_CLOEXEC;
            files.install_slot_at(target, slot);
            Response::ReturnValue(i64::from(target))
        }
        F_GETLK => {
            // No lock manager: everything is unlocked. `struct flock`'s
            // l_type (i16 @0) = F_UNLCK.
            if arg == 0 {
                return Response::ReturnErrno(errno::EFAULT);
            }
            match child_mem::write(t.mem_pid(), arg, &1i16.to_le_bytes()) {
                Ok(()) => Response::ReturnValue(0),
                Err(e) => Response::ReturnErrno(errno_of(&e)),
            }
        }
        F_SETLK | F_SETLKW => Response::ReturnValue(0), // no-op success
        _ => {
            trace!("fcntl(fd={fd}, cmd={cmd}) -> EINVAL (unimplemented)");
            Response::ReturnErrno(errno::EINVAL)
        }
    }
}

// ---------------------------------------------------------------------------
// cwd / umask / ioctl
// ---------------------------------------------------------------------------

/// `chdir(path)` — validates the directory through the Gofer, then updates
/// the virtual cwd.
pub async fn sys_chdir(k: &Kernel, t: &Task, path: u64) -> Response {
    let resolved = match k
        .resolve_path_pub(t, avisor_abi::AT_FDCWD as u64, path)
        .await
    {
        Ok(r) => r,
        Err(e) => return Response::ReturnErrno(e),
    };
    let stat = k.gofer.lock().await.getattr_path(&resolved, false).await;
    match stat {
        Ok(stat)
            if u32::from_le_bytes(stat[24..28].try_into().unwrap()) & libc::S_IFMT
                == libc::S_IFDIR =>
        {
            t.proc_.files.lock().unwrap().set_cwd(resolved);
            Response::ReturnValue(0)
        }
        Ok(_) => Response::ReturnErrno(errno::ENOTDIR),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `fchdir(fd)` — like `chdir`, starting from a dirfd.
pub async fn sys_fchdir(k: &Kernel, t: &Task, fd: u64) -> Response {
    let fd = fd as u32 as i32;
    let path = {
        let files = t.proc_.files.lock().unwrap();
        match files.get(fd) {
            Some(FdEntry::Dir { path, .. }) => path.clone(),
            Some(_) => return Response::ReturnErrno(errno::ENOTDIR),
            None => return Response::ReturnErrno(errno::EBADF),
        }
    };
    match k.gofer.lock().await.getattr_path(&path, false).await {
        Ok(_) => {
            t.proc_.files.lock().unwrap().set_cwd(path);
            Response::ReturnValue(0)
        }
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `getcwd(buf, size)` — synthesizes the absolute virtual cwd.
pub fn sys_getcwd(_k: &Kernel, t: &Task, buf: u64, size: u64) -> Response {
    let cwd = t.proc_.files.lock().unwrap().cwd().to_string();
    let abs = if cwd.is_empty() {
        "/".to_string()
    } else {
        format!("/{cwd}")
    };
    let bytes = abs.as_bytes();
    if bytes.len() + 1 > size as usize {
        return Response::ReturnErrno(errno::ERANGE);
    }
    let mut out = bytes.to_vec();
    out.push(0);
    match child_mem::write(t.mem_pid(), buf, &out) {
        Ok(()) => Response::ReturnValue(out.len() as i64),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `umask(mask)` — swap the per-process mode mask, returning the old one.
pub fn sys_umask(t: &Task, mask: u64) -> Response {
    let mut um = t.proc_.umask.lock().unwrap();
    let old = *um;
    *um = mask as u32 & 0o777;
    Response::ReturnValue(i64::from(old))
}

// ---------------------------------------------------------------------------
// eventfd / timerfd / signalfd
// ---------------------------------------------------------------------------

/// `memfd_create(name, flags)` — an anonymous in-Sentry file (a writable
/// [`FdEntry::MemFile`]): reads/writes/truncate all work against the shared
/// content, so dup/fork see one file. `MFD_CLOEXEC` is the descriptor flag;
/// `MFD_ALLOW_SEALING` is accepted (F_ADD_SEALS itself is unimplemented and
/// fails EINVAL, like a memfd without the flag — close enough for glibc's
/// probes); `MFD_HUGETLB` is refused EINVAL (no hugetlb in the toy mm).
pub fn sys_memfd_create(_k: &Kernel, t: &Task, _name: u64, flags: i32) -> Response {
    // memfd_create flag values (linux/memfd.h): CLOEXEC=1, ALLOW_SEALING=2,
    // HUGETLB=4 (refused), NOEXEC_SEAL/EXEC (6.3+) are not accepted yet.
    const MFD_CLOEXEC: i32 = 0x0001;
    const MFD_ALLOW_SEALING: i32 = 0x0002;
    if flags & !(MFD_CLOEXEC | MFD_ALLOW_SEALING) != 0 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let state = MemFileState {
        content: Vec::new(),
        offset: 0,
        writable: true,
    };
    let entry = FdEntry::MemFile(Arc::new(Mutex::new(state)));
    let fd = t
        .proc_
        .files
        .lock()
        .unwrap()
        .install_flags(entry, flags & MFD_CLOEXEC != 0, 0);
    trace!("memfd_create -> fd {fd}");
    Response::ReturnValue(i64::from(fd))
}

/// `eventfd2(initval, flags)` — `man 2 eventfd`.
pub fn sys_eventfd2(_k: &Kernel, t: &Task, initval: u64, flags: i32) -> Response {
    let state = Arc::new(Mutex::new(EventFdState {
        counter: initval,
        semaphore: flags & EFD_SEMAPHORE != 0,
        max: EFD_COUNTER_MAX,
    }));
    let cloexec = flags & EFD_CLOEXEC != 0;
    let status = (flags as u32) & O_NONBLOCK;
    let fd = t
        .proc_
        .files
        .lock()
        .unwrap()
        .install_flags(FdEntry::EventFd(state), cloexec, status);
    Response::ReturnValue(i64::from(fd))
}

/// `timerfd_create(clockid, flags)` — `man 2 timerfd`. The clock is
/// recorded; no timer is armed until `timerfd_settime`.
pub fn sys_timerfd_create(_k: &Kernel, t: &Task, clockid: i32, flags: i32) -> Response {
    if !matches!(
        clockid,
        CLOCK_REALTIME
            | CLOCK_MONOTONIC
            | CLOCK_BOOTTIME
            | CLOCK_REALTIME_ALARM
            | CLOCK_BOOTTIME_ALARM
    ) {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let state = Arc::new(Mutex::new(TimerFdState {
        clockid,
        interval: None,
        next: None,
        expirations: 0,
    }));
    let cloexec = flags & TFD_CLOEXEC != 0;
    let status = (flags as u32) & O_NONBLOCK;
    let fd = t
        .proc_
        .files
        .lock()
        .unwrap()
        .install_flags(FdEntry::TimerFd(state), cloexec, status);
    Response::ReturnValue(i64::from(fd))
}

/// `timerfd_settime(fd, flags, new, old)` — arms the timer.
/// `TFD_TIMER_ABSTIME` is accepted: the absolute value is converted to a
/// relative deadline against the matching clock's anchor (see
/// [`clock_anchor`]).
pub fn sys_timerfd_settime(
    _k: &Kernel,
    t: &Task,
    fd: u64,
    flags: i32,
    new_ptr: u64,
    old_ptr: u64,
) -> Response {
    let fd = fd as u32 as i32;
    let spec = match child_mem::read(t.mem_pid(), new_ptr, 32) {
        Ok(b) => match Itimerspec::from_bytes(&b) {
            Some(s) => s,
            None => return Response::ReturnErrno(errno::EINVAL),
        },
        Err(e) => return Response::ReturnErrno(errno_of(&e)),
    };
    if !(0..1_000_000_000).contains(&spec.interval_nsec)
        || !(0..1_000_000_000).contains(&spec.value_nsec)
        || spec.interval_sec < 0
        || spec.value_sec < 0
    {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let files = t.proc_.files.lock().unwrap();
    let Some(FdEntry::TimerFd(state)) = files.get(fd) else {
        return Response::ReturnErrno(if files.contains(fd) {
            errno::EINVAL
        } else {
            errno::EBADF
        });
    };
    let state = Arc::clone(state);
    drop(files);

    let interval = (spec.interval_sec > 0 || spec.interval_nsec > 0)
        .then(|| Duration::new(spec.interval_sec as u64, spec.interval_nsec as u32));
    let clockid = state.lock().unwrap().clockid;
    let realtime = clockid == CLOCK_REALTIME || clockid == CLOCK_REALTIME_ALARM;
    let rel = Duration::new(spec.value_sec as u64, spec.value_nsec as u32);
    let deadline_from = |d: Duration| {
        if realtime {
            Expiry::Real(SystemTime::now() + d)
        } else {
            Expiry::Mono(Instant::now() + d)
        }
    };
    let next = if flags & TFD_TIMER_ABSTIME != 0 {
        let anchor = clock_anchor(clockid);
        if rel <= anchor {
            deadline_from(Duration::ZERO) // already expired
        } else {
            deadline_from(rel - anchor)
        }
    } else {
        deadline_from(rel)
    };

    let mut timer = state.lock().unwrap();
    if old_ptr != 0 {
        let remaining = match timer.next {
            Some(Expiry::Mono(at)) => at
                .checked_duration_since(Instant::now())
                .unwrap_or_default(),
            Some(Expiry::Real(at)) => at.duration_since(SystemTime::now()).unwrap_or_default(),
            None => Duration::ZERO,
        };
        let old = Itimerspec {
            interval_sec: timer.interval.map(|d| d.as_secs() as i64).unwrap_or(0),
            interval_nsec: timer.interval.map(|d| d.subsec_nanos() as i64).unwrap_or(0),
            value_sec: remaining.as_secs() as i64,
            value_nsec: remaining.subsec_nanos() as i64,
        };
        // SAFETY: Itimerspec is a plain 32-byte repr(C) struct.
        let bytes =
            unsafe { std::slice::from_raw_parts(&old as *const Itimerspec as *const u8, 32) };
        if let Err(e) = child_mem::write(t.mem_pid(), old_ptr, bytes) {
            return Response::ReturnErrno(errno_of(&e));
        }
    }
    timer.interval = interval;
    // it_value == {0,0} disarms (even with an interval set), per man timerfd_settime.
    timer.next = (spec.value_sec != 0 || spec.value_nsec != 0).then_some(next);
    timer.expirations = 0;
    Response::ReturnValue(0)
}

/// Clock anchor: seconds since boot for monotonic-family clocks, since the
/// epoch for realtime clocks — the value an absolute `itimerspec` is
/// measured against. `/proc/uptime` gives the monotonic anchor without any
/// syscall (reading it from the Sentry keeps both sides consistent enough
/// for a learning sandbox).
fn clock_anchor(clockid: i32) -> Duration {
    if clockid == CLOCK_REALTIME || clockid == CLOCK_REALTIME_ALARM {
        SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
    } else {
        let uptime = std::fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| {
                s.split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<f64>().ok())
            })
            .unwrap_or(0.0);
        Duration::from_secs_f64(uptime)
    }
}

/// `timerfd_gettime(fd, cur)` — reports the remaining time and interval.
pub fn sys_timerfd_gettime(_k: &Kernel, t: &Task, fd: u64, cur_ptr: u64) -> Response {
    let fd = fd as u32 as i32;
    let files = t.proc_.files.lock().unwrap();
    let Some(FdEntry::TimerFd(state)) = files.get(fd) else {
        return Response::ReturnErrno(if files.contains(fd) {
            errno::EINVAL
        } else {
            errno::EBADF
        });
    };
    let state = Arc::clone(state);
    drop(files);
    let mut timer = state.lock().unwrap();
    timer.fire_due();
    let remaining = match timer.next {
        Some(Expiry::Mono(at)) => at
            .checked_duration_since(Instant::now())
            .unwrap_or_default(),
        Some(Expiry::Real(at)) => at.duration_since(SystemTime::now()).unwrap_or_default(),
        None => Duration::ZERO,
    };
    let cur = Itimerspec {
        interval_sec: timer.interval.map(|d| d.as_secs() as i64).unwrap_or(0),
        interval_nsec: timer.interval.map(|d| d.subsec_nanos() as i64).unwrap_or(0),
        value_sec: remaining.as_secs() as i64,
        value_nsec: remaining.subsec_nanos() as i64,
    };
    // SAFETY: Itimerspec is a plain 32-byte repr(C) struct.
    let bytes = unsafe { std::slice::from_raw_parts(&cur as *const Itimerspec as *const u8, 32) };
    match child_mem::write(t.mem_pid(), cur_ptr, bytes) {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `signalfd4(fd, mask, flags)` — installs/replaces the mask on `fd` (-1
/// creates a new fd). Reads consume matching signals from the process
/// pending set, one 128-byte `signalfd_siginfo` per signal.
pub fn sys_signalfd4(t: &Task, fd: u64, mask_ptr: u64, sigsetsize: u64, flags: i32) -> Response {
    if sigsetsize != 8 || flags & !(SFD_CLOEXEC | O_NONBLOCK as i32) != 0 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let fd = fd as i32; // -1 means "create"
    let cloexec = flags & SFD_CLOEXEC != 0;
    let status = (flags as u32) & O_NONBLOCK;
    let mask = match child_mem::read(t.mem_pid(), mask_ptr, 8) {
        Ok(bytes) => u64::from_le_bytes(bytes.try_into().unwrap()),
        Err(error) => return Response::ReturnErrno(errno_of(&error)),
    };
    let mask = sigdelset(sigdelset(mask, libc::SIGKILL), libc::SIGSTOP);
    let mut files = t.proc_.files.lock().unwrap();
    if fd == -1 {
        let state = Arc::new(Mutex::new(SignalFdState { mask }));
        let new_fd = files.install_flags(FdEntry::SignalFd(state), cloexec, status);
        return Response::ReturnValue(i64::from(new_fd));
    }
    match files.get_mut(fd) {
        Some(FdEntry::SignalFd(state)) => {
            state.lock().unwrap().mask = mask;
            Response::ReturnValue(i64::from(fd))
        }
        Some(_) => Response::ReturnErrno(errno::EINVAL),
        None => Response::ReturnErrno(errno::EBADF),
    }
}

// ---------------------------------------------------------------------------
// epoll
// ---------------------------------------------------------------------------

/// `epoll_create1(flags)` — `man 2 epoll_create`.
pub fn sys_epoll_create1(_k: &Kernel, t: &Task, flags: i32) -> Response {
    let state = Arc::new(Mutex::new(EpollState::default()));
    let cloexec = flags & EPOLL_CLOEXEC != 0;
    let fd = t
        .proc_
        .files
        .lock()
        .unwrap()
        .install_flags(FdEntry::EpollFd(state), cloexec, 0);
    Response::ReturnValue(i64::from(fd))
}

/// `epoll_ctl(epfd, op, fd, event)` — add/modify/delete an interest.
pub fn sys_epoll_ctl(
    k: &Kernel,
    t: &Task,
    epfd: u64,
    op: i32,
    fd: u64,
    event_ptr: u64,
) -> Response {
    let _ = k;
    let epfd = epfd as u32 as i32;
    let fd = fd as u32 as i32;
    let files = t.proc_.files.lock().unwrap();
    let Some(FdEntry::EpollFd(state)) = files.get(epfd) else {
        return Response::ReturnErrno(if files.contains(epfd) {
            errno::EINVAL
        } else {
            errno::EBADF
        });
    };
    let state = Arc::clone(state);
    let target_ok = files.contains(fd);
    let target_is_epoll = matches!(files.get(fd), Some(FdEntry::EpollFd(_)));
    drop(files);
    if !target_ok && op != EPOLL_CTL_DEL {
        return Response::ReturnErrno(errno::EBADF);
    }
    if target_is_epoll {
        return Response::ReturnErrno(errno::EPERM);
    }
    let event = if event_ptr != 0 {
        match child_mem::read(t.mem_pid(), event_ptr, 12) {
            Ok(b) => match EpollEvent::from_bytes(&b) {
                Some(e) => Some(e),
                None => return Response::ReturnErrno(errno::EINVAL),
            },
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        }
    } else {
        None
    };
    let mut ep = state.lock().unwrap();
    match op {
        EPOLL_CTL_ADD => {
            if ep.interests.contains_key(&fd) {
                return Response::ReturnErrno(errno::EEXIST);
            }
            let Some(e) = event else {
                return Response::ReturnErrno(errno::EINVAL);
            };
            ep.interests.insert(
                fd,
                EpollInterest {
                    events: e.events,
                    data: e.data,
                    last_ready: 0,
                    armed: true,
                },
            );
            Response::ReturnValue(0)
        }
        EPOLL_CTL_MOD => {
            let Some(interest) = ep.interests.get_mut(&fd) else {
                return Response::ReturnErrno(errno::ENOENT);
            };
            let Some(e) = event else {
                return Response::ReturnErrno(errno::EINVAL);
            };
            interest.events = e.events;
            interest.data = e.data;
            interest.armed = true; // re-arm ONESHOT
            Response::ReturnValue(0)
        }
        EPOLL_CTL_DEL => {
            if ep.interests.remove(&fd).is_none() {
                return Response::ReturnErrno(errno::ENOENT);
            }
            Response::ReturnValue(0)
        }
        _ => Response::ReturnErrno(errno::EINVAL),
    }
}

/// `epoll_wait(epfd, events, maxevents, timeout)` — the readiness loop.
///
/// Level-triggered interests report while ready; `EPOLLET` interests report
/// only when readiness changes since the last report; `EPOLLONESHOT`
/// interests arm once and sleep until MOD. Error bits are always delivered.
pub fn sys_epoll_wait(
    k: &Kernel,
    t: Arc<Task>,
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    timeout_ms: i32,
) -> Result<Response, PendingSyscall> {
    epoll_wait_core(
        k,
        t,
        epfd,
        events_ptr,
        maxevents,
        ms_deadline(timeout_ms),
        // epoll_wait takes no sigmask: the NULL/0 pair means "no swap".
        crate::signal::SigmaskArg { ptr: 0, size: 0 },
    )
}

/// `epoll_pwait(epfd, events, maxevents, timeout_ms, sigmask, sigsetsize)` —
/// `man 2 epoll_pwait`. `epoll_wait` with a temporary signal mask installed
/// for the duration of the wait (Stage 24).
pub fn sys_epoll_pwait(
    k: &Kernel,
    t: Arc<Task>,
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    timeout_ms: i32,
    sigmask: crate::signal::SigmaskArg,
) -> Result<Response, PendingSyscall> {
    epoll_wait_core(
        k,
        t,
        epfd,
        events_ptr,
        maxevents,
        ms_deadline(timeout_ms),
        sigmask,
    )
}

/// `epoll_pwait2(epfd, events, maxevents, timeout_ts, sigmask, sigsetsize)` —
/// `man 2 epoll_pwait2` (kernel 5.11+). `epoll_pwait` with a relative
/// timespec timeout pointer instead of a milliseconds `int`.
pub fn sys_epoll_pwait2(
    k: &Kernel,
    t: Arc<Task>,
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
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
    epoll_wait_core(k, t, epfd, events_ptr, maxevents, deadline, sigmask)
}

/// The deadline for a millisecond timeout argument: negative means forever.
fn ms_deadline(timeout_ms: i32) -> Option<Instant> {
    if timeout_ms < 0 {
        None
    } else {
        Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
    }
}

/// The shared epoll wait implementation after timeout decoding: one
/// readiness snapshot, then either an immediate answer or a reactor
/// continuation. The sigmask pair is validated and, when non-NULL, swapped
/// in before the first snapshot — the kernel's `set_user_sigmask` ordering —
/// and restored on every non-parked exit; the parked continuation owns the
/// guard from there (Stage 24).
fn epoll_wait_core(
    k: &Kernel,
    t: Arc<Task>,
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    deadline: Option<Instant>,
    sigmask: crate::signal::SigmaskArg,
) -> Result<Response, PendingSyscall> {
    let epfd = epfd as u32 as i32;
    // Native epoll_wait rejects only maxevents <= 0; there is no upper
    // bound (redis passes maxclients+128, far above the old 1024 teaching
    // cap). The write below is bounded by the number of READY events, not
    // by maxevents, so no huge buffer is ever produced.
    if maxevents == 0 {
        return Ok(Response::ReturnErrno(errno::EINVAL));
    }
    let mask_swap = match crate::signal::parse_wait_sigmask(&t, sigmask) {
        Ok(Some(mask)) => Some(Box::new(WaitMaskSwap::install(Arc::clone(&t), mask))),
        Ok(None) => None,
        Err(errno) => return Ok(Response::ReturnErrno(errno)),
    };
    match epoll_snapshot(k, &t, epfd, events_ptr, maxevents) {
        Err(response) => {
            if let Some(swap) = &mask_swap {
                swap.restore();
            }
            Ok(response)
        }
        Ok(Some(response)) => {
            if let Some(swap) = &mask_swap {
                swap.restore();
            }
            Ok(response)
        }
        Ok(None) if deadline_expired(deadline) => {
            if let Some(swap) = &mask_swap {
                swap.restore();
            }
            Ok(Response::ReturnValue(0))
        }
        Ok(None) => Err(PendingSyscall::EpollWait(PendingEpollWait {
            task: t,
            epfd,
            events_ptr,
            maxevents,
            deadline,
            mask_swap,
        })),
    }
}

/// Compute one nonblocking `epoll_wait(2)` readiness snapshot.
///
/// `Ok(None)` means no interest is ready. The function updates edge-trigger
/// and one-shot bookkeeping exactly once for this snapshot and never sleeps,
/// so workers and the pending-syscall reactor can call it safely.
fn epoll_snapshot(
    k: &Kernel,
    t: &Task,
    epfd: i32,
    events_ptr: u64,
    maxevents: u64,
) -> Result<Option<Response>, Response> {
    let ready: Vec<EpollEvent> = {
        let files = t.proc_.files.lock().unwrap();
        let Some(FdEntry::EpollFd(state)) = files.get(epfd) else {
            return Err(Response::ReturnErrno(if files.contains(epfd) {
                errno::EINVAL
            } else {
                errno::EBADF
            }));
        };
        let mut ep = state.lock().unwrap();
        let mut net = k.net.lock().unwrap();
        let mut out = Vec::new();
        let fds: Vec<i32> = ep.interests.keys().copied().collect();
        let mut host_ready = Vec::new();
        let mut host_waits = Vec::new();
        for &fd in &fds {
            let Some(interest) = ep.interests.get(&fd) else {
                continue;
            };
            if !interest.armed {
                continue;
            }
            if let Some(FdEntry::Stdio { host_fd } | FdEntry::Tty { host_fd }) = files.get(fd) {
                host_ready.push(fd);
                host_waits.push(libc::pollfd {
                    fd: *host_fd,
                    events: (interest.events & !(EPOLLET | EPOLLONESHOT)) as libc::c_short,
                    revents: 0,
                });
            }
        }
        if !host_waits.is_empty() {
            // SAFETY: `host_waits` owns a valid contiguous pollfd array, and
            // the zero timeout makes this a nonblocking readiness snapshot.
            unsafe {
                libc::poll(host_waits.as_mut_ptr(), host_waits.len() as libc::nfds_t, 0);
            }
        }
        for fd in fds {
            let Some(interest) = ep.interests.get_mut(&fd) else {
                continue;
            };
            if !interest.armed {
                continue;
            }
            let events = interest.events;
            let mut revents =
                fd_readiness(&files, &mut net, fd, events & !(EPOLLET | EPOLLONESHOT));
            if let Some(index) = host_ready.iter().position(|candidate| *candidate == fd) {
                let requested = events as libc::c_short;
                revents |= (host_waits[index].revents
                    & (requested
                        | POLLERR as libc::c_short
                        | POLLHUP as libc::c_short
                        | POLLNVAL as libc::c_short)) as u32;
            }
            if let Some(FdEntry::SignalFd(state)) = files.get(fd)
                && signalfd_mask_ready(t, state.lock().unwrap().mask)
            {
                revents |= POLLIN;
            }
            let always = revents & (POLLERR | POLLHUP);
            let report = if events & EPOLLET != 0 {
                revents & !interest.last_ready
            } else {
                revents
            };
            interest.last_ready = revents;
            let delivered = report | always;
            if delivered == 0 {
                continue;
            }
            if events & EPOLLONESHOT != 0 {
                interest.armed = false;
            }
            out.push(EpollEvent {
                events: delivered,
                data: interest.data,
            });
            if out.len() as u64 >= maxevents {
                break;
            }
        }
        out
    };
    if ready.is_empty() {
        return Ok(None);
    }
    let mut bytes = Vec::with_capacity(ready.len() * 12);
    for event in &ready {
        bytes.extend_from_slice(&event.to_bytes());
    }
    Ok(Some(
        match child_mem::write(t.mem_pid(), events_ptr, &bytes) {
            Ok(()) => Response::ReturnValue(ready.len() as i64),
            Err(error) => Response::ReturnErrno(errno_of(&error)),
        },
    ))
}
