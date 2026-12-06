# Syscall Compatibility Matrix

Per-syscall coverage of Avisor's virtualization, updated as stages land
(see [`LEARNING_PLAN.md`](LEARNING_PLAN.md)). Each syscall handler lands
together with an integration test and an entry in this table.

Legend:

- ✅ **virtualized** — reimplemented by the Sentry; the host kernel never sees the call
- 🔁 **continued** — trapped, then `SECCOMP_USER_NOTIF_FLAG_CONTINUE` executes it
  for real in the sandboxed thread (used where the effect is inherently
  thread-local; each entry names the stage that will virtualize it)
- 🟡 **partial** — implemented for a subset of cases; the rest is refused
- ⬜ **planned** — not trapped yet or refused with `ENOSYS`
- ⛔ **refused by design** — deliberately `ENOSYS`/`EPERM`, with the reason recorded

## Stage 26 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `connect` | 42 | ✅ | With `--egress`, a default-deny egress policy permits only the gateway's address (`EPERM` otherwise); without it, behavior is unchanged. The policy is enforced at the syscall boundary, not in smoltcp. |
| UDP/ICMP `sendto`, `sendmsg`, connected sends | 44, 46 | ✅ | Under an active egress policy every datagram send fails with `EPERM` (the gateway is TCP-only); without `--egress`, unchanged. |

Stage 26 also adds the `avisor-egress` gateway process (not a syscall):
a supervisor-forked companion that terminates proxied guest TLS, validates
each request against a configured route, injects or replaces a credential
header, and relays to a verified upstream. See
[`design/https-egress-mediation.md`](design/https-egress-mediation.md).

## Stage 24 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `ppoll` | 271 | ✅ | The temporary signal mask is validated (`EINVAL`/`EFAULT`, NULL mask ignores `sigsetsize`), swapped in for the wait, and restored on readiness, timeout, error, cancellation, and signal interruption — matching the kernel's `set_user_sigmask`/`restore_user_sigmask`. |
| `pselect6` | 270 | ✅ | Same mask protocol via the `{ss, ss_len}` pair argument; destructive fd-set output semantics unchanged. |
| `epoll_pwait` | 281 | ✅ | Same mask protocol over `epoll_wait`'s readiness core. |
| `epoll_pwait2` | 441 | ✅ | New: `epoll_pwait` with a relative timespec timeout (kernel 5.11+), same mask protocol. |
| `rt_sigsuspend` | 130 | 🟡 | Mask restore timing corrected to the kernel's `TIF_RESTORE_SIGMASK` protocol: the woken handler runs under the *temporary* mask and the original mask is reinstalled at the handler's `rt_sigreturn` (a per-thread LIFO stack, so nested handlers restore in order). |

Signal-interrupted waits follow the native ordering exactly: the delivery
decision runs under the temporary mask (a signal it unblocks wakes the wait
with `EINTR`; one it blocks does not), readiness and timeouts restore the
original mask before the answer, and a woken handler executes under the
temporary mask with the restore landing at `rt_sigreturn`.

## Stage 18 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `clock_gettime` | 228 | ✅ | Now usually served by the **vDSO** (no trap): REALTIME/MONOTONIC/RAW/BOOTTIME + COARSE interpolate from a TSC-calibrated vvar page; CPU/alarm clocks forward to the trapped path from inside the vDSO. COARSE variants newly served (full resolution, documented). Trapped semantics unchanged, epochs shared with the vDSO. |
| `gettimeofday`, `time`, `getcpu` | 96, 201, 309 | ✅ | Served by the vDSO when glibc uses it; trapped path unchanged. |

## Stage 17 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `getuid`, `geteuid`, `getgid`, `getegid` | 102, 107, 104, 108 | ✅ | The virtual credentials (root by default, `--user UID[:GID]`); were CONTINUE. |
| `getresuid`, `getresgid` | 118, 120 | ✅ | The virtual r/e/s triples. |
| `setuid`, `setgid` | 105, 106 | ✅ | `man 2` rules on the virtual triple: root sets everything; a dropped process gets EPERM for ids outside its triple. |
| `setreuid`, `setregid` | 113, 114 | ✅ | The swap/saved-id rules, including the suid-follows-euid rule. |
| `setresuid`, `setresgid` | 117, 119 | ✅ | Root may set anything; non-root shuffles only its own triple; fsuid follows euid. |
| `setfsuid`, `setfsgid` | 122, 123 | ✅ | Always succeed; return the previous fs id (`man 2 setfsuid`). |
| `getgroups`, `setgroups` | 115, 116 | ✅ | Virtual supplementary groups (default `[0]`); setgroups is root-only with `man 2` size semantics. Were CONTINUE (leaking host groups). |
| `capget`, `capset` | 125, 126 | 🟡 | Derived from the virtual euid: root reports/keeps the full effective+permitted set; individual cap sets are not tracked. |
| Unix `SCM_CREDENTIALS` | (ancillary) | ✅ | Carries the virtual euid/egid, consistent with `getuid`. |
| `statx` | 332 | 🟡 | Now accepts `AT_NO_AUTOMOUNT` (glibc's lstat) and answers for synthetic mounts and container files; mask stays advisory. |
| `epoll_create` | 213 | ✅ | Legacy alias of `epoll_create1(0)` with the `man 2` `size > 0` check (redis's ae loop uses it). |
| `epoll_wait`, `epoll_pwait` | 232, 271 | ✅ | The `maxevents <= 1024` teaching cap is gone (native rejects only `maxevents <= 0`); redis passes `maxclients + 128`. |

Signal delivery gained two Stage 17 mechanisms: **per-thread masks and
thread-directed pending sets** (glibc's setxid broadcast requires both), and
the **signal kick** — a real `SIGWINCH` whose sandbox disposition is a no-op
handler performing one trapped `getpid`, sent to targets blocked in
CONTINUE'd host waits so pending virtual signals actually deliver. Tasks
with an in-flight notification are never kicked (their answer path delivers;
a real signal during a seccomp wait would corrupt the syscall with EINTR).

File-ownership presentation: the Gofer translates stat uid/gid for the
rootless view — files the host user owns appear `0:0`, unmapped host ids
appear as the overflow id 65534; `chown` accepts virtual 0 and returns
EPERM for unmapped ids (rootless-podman semantics).

## Stage 16 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `uname` | 63 | ✅ | Nodename/domainname now come from the container's UTS identity (`--hostname`/`--domainname`, mutated by `sethostname`); previously hard-coded. The same identity backs `/proc/sys/kernel/*` and `/sys/kernel/hostname`. |
| `sethostname` | 170 | ✅ | Updates the container's virtual UTS identity (length ≤ 64 per `man 2`). Native requires `CAP_SYS_ADMIN` over the UTS ns; the sandbox's identity is Sentry state, so no capability check exists. |
| `setdomainname` | 171 | ✅ | The domainname half of the same identity. |

Read-only mounts (`--read-only`, masked dirs, injected `/etc` files) add
`EROFS` to the existing file-mutation syscalls (`openat` with write intent,
`mkdirat`, `unlinkat`, `renameat2`, `symlinkat`, `linkat`, `fchmodat`,
`fchownat`, `truncate`) — enforced Sentry-side before the Gofer, and again
by the Gofer's 9P layer / Landlock rights / `MS_RDONLY` pivot remount.

## Stage 15 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `socketpair` | 53 | 🟡 | Unnamed `AF_UNIX` `SOCK_STREAM` and `SOCK_DGRAM` pairs are Sentry-resident, full-duplex, and reactor-backed. `SOCK_NONBLOCK`, `SOCK_CLOEXEC`, scalar/vectored I/O, connected `send`/`recv`, poll/epoll readiness, and dup/fork lifetime are preserved. Streams provide EOF and `SIGPIPE`/`EPIPE`; datagrams preserve atomic packets, truncation/discard, zero-length packets, and `ECONNREFUSED` after final peer close. `SOCK_SEQPACKET` remains unsupported. |
| `socket`, `bind`, `listen`, `connect` | 41, 49, 50, 42 | 🟡 | Pathname and byte-exact abstract `AF_UNIX` `SOCK_STREAM` and `SOCK_DGRAM` names resolve through a Sentry registry; payloads never reach the Gofer or host socket stack. Pathname nodes stat as `S_IFSOCK` and persist until unlink; abstract names expire with the bound open description. A full stream listen queue returns `EAGAIN` instead of parking a blocking connect. |
| `accept`, `accept4` | 43, 288 | ✅ | Unix listeners share the Stage 14 accept continuation. Pending connections report listener readability; accepted endpoints preserve peer names and requested `SOCK_NONBLOCK`/`SOCK_CLOEXEC`. |
| Unix-stream `read`, `readv`, `write`, `writev` | 0, 19, 1, 20 | ✅ | Empty reads and completely full writes use Stage 14 continuations. Reads copy before consuming queued bytes; writes complete on positive partial progress; fd replacement and endpoint identity are revalidated. |
| Unix-stream `send`, `recv` | 44, 45 | 🟡 | Connected calls with zero flags and no explicit address share the stream I/O path. Addressed stream operations and nonzero per-call flags remain unsupported; vectored message and ancillary operations use `sendmsg`/`recvmsg`. |
| Unix-stream `getsockname`, `getpeername` | 51, 52 | ✅ | Unnamed, pathname, and abstract names preserve native family-plus-name lengths. Unconnected peer lookup returns `ENOTCONN`. |
| Unix-stream `getsockopt` | 55 | 🟡 | `SOL_SOCKET/SO_TYPE` returns `SOCK_STREAM`; `SOL_SOCKET/SO_ERROR` returns zero. Other options return `ENOPROTOOPT`. |
| Unix-stream `ioctl` | 16 | 🟡 | `FIONBIO`, `FIONREAD`, and no-op `FIOASYNC` are supported. Connected `FIONREAD` reports the incoming queue; listener `FIONREAD` reports zero. |
| Unix-stream `sendto` | 44 | 🟡 | Connected streams support `MSG_NOSIGNAL`, including deferred writes. A closed peer still returns `EPIPE` without generating `SIGPIPE` for that call. |
| Unix-datagram `read`, `readv`, `write`, `writev` | 0, 19, 1, 20 | ✅ | Unnamed connected pairs preserve one atomic packet per write, zero-length packets, truncating receive with tail discard, copy-before-consume, and atomic queue-capacity waits. Blocking operations use typed Stage 14 continuations with fd identity revalidation. |
| Unix-datagram `sendto`, `send` | 44 | 🟡 | Connected sends and explicit pathname/abstract destinations preserve atomic packets and reactor-backed capacity waits. Destination lookup is captured before waiting so unlink/rebind cannot redirect an in-flight send. Nonzero flags remain unsupported; message/ancillary forms use `sendmsg`. |
| Unix-datagram `recvfrom`, `recv` | 45 | 🟡 | One packet is copied and consumed per call; truncation discards the tail. `recvfrom` reports a bound sender's exact pathname/abstract address and length zero for an unnamed sender. Payload and source-address copies complete before consumption. Nonzero flags remain unsupported; message/ancillary forms use `recvmsg`. |
| Unix-datagram naming/options/ioctl | 51, 52, 55, 16 | 🟡 | Bound and connected names are reported; unnamed socket pairs report family-only names. `SO_TYPE` returns `SOCK_DGRAM`, `SO_ERROR` returns zero, and `FIONREAD` reports the first queued packet length. |
| Unix `sendmsg`, `recvmsg` | 46, 47 | ✅ | Stream and datagram iovecs use the reactor-backed Unix transport paths. Datagrams preserve destination/source names and `MSG_TRUNC`; stream controls are anchored to the first associated byte. |
| Unix `SCM_RIGHTS` | 46, 47 | ✅ | Sends clone virtual fd slots at send time; receives install lowest-free virtual fds transactionally. `MSG_CMSG_CLOEXEC`, partial control-buffer delivery, `MSG_CTRUNC`, descriptor sharing, and dropped excess rights are preserved without exposing host fds. |
| Unix `SCM_CREDENTIALS` / `SO_PASSCRED` | 46, 47, 54, 55 | ✅ | Receivers enabling `SO_PASSCRED` obtain the sender's virtual pid/uid/gid. Explicit credentials must exactly match the sender; the option round-trips through `getsockopt`. |

## Stage 14 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `poll`, `ppoll` | 7, 271 | 🟡 | Immediate readiness snapshot or event-driven pending-reactor continuation; virtual pipes and inherited host fds verified; `ppoll`'s temporary signal mask is swapped and restored per the Stage 24 protocol. |
| `epoll_wait`, `epoll_pwait` | 232, 281 | 🟡 | Immediate readiness snapshot or event-driven pending-reactor continuation; level, approximate edge, and one-shot bookkeeping retained; `epoll_pwait`'s temporary signal mask is swapped and restored per the Stage 24 protocol. |
| `select`, `pselect6` | 23, 270 | 🟡 | Immediate readiness snapshot or event-driven pending-reactor continuation; destructive read/write/except fd-set outputs preserved; except-set/OOB data unsupported; `pselect6`'s temporary signal mask is swapped and restored per the Stage 24 protocol. |
| `accept`, `accept4` | 43, 288 | ✅ | Blocking waits use a pending-reactor continuation; nonblocking listeners return immediate `EAGAIN`; accepted-fd flags and optional peer-address output are preserved. |
| `connect` | 42 | ✅ | Blocking TCP handshakes use a pending-reactor continuation with signal interruption and a 20-second cap; nonblocking sockets return immediate `EINPROGRESS`. UDP connect remains local bookkeeping. |
| socket `read`, `recvfrom`, `recvmsg` | 0, 45, 47 | 🟡 | Blocking TCP/UDP receives use a pending-reactor continuation; TCP EOF, UDP source addresses, copied `recvmsg` iovecs, `O_NONBLOCK`, and `MSG_DONTWAIT` are preserved; ancillary data remains unsupported. |
| socket `write`, `sendto`, `sendmsg` | 1, 44, 46 | 🟡 | Blocking TCP/UDP sends use a pending-reactor continuation with copied payloads; TCP partial writes, UDP datagram atomicity, `O_NONBLOCK`, and `MSG_DONTWAIT` are preserved; ancillary data and payload copies above 16 MiB remain unsupported. |
| pipe `read`, `readv`, `write`, `writev` | 0, 19, 1, 20 | ✅ | Empty reads and full writes use pending-reactor continuations; copied `readv` output plans, copied `writev` payloads, `O_NONBLOCK`, EOF, `SIGPIPE`/`EPIPE`, partial large writes, and aggregate 4096-byte `PIPE_BUF` atomicity are preserved. |
| eventfd/timerfd/signalfd `read`/`readv`, eventfd `write`/`writev` | 0, 19, 1, 20 | 🟡 | Supported blocking waits use typed reactor continuations; eventfd `readv` scatters an eight-byte record, while timerfd/signalfd require the complete record in iovec 0. Zero iovecs return 0; native nonempty eventfd `writev` returns `EINVAL`. `EFD_SEMAPHORE`, overflow-write wakeups, lazy timer expiration, one pending signal per signalfd read, copy-before-consume, `O_NONBLOCK`, and `EINTR` are preserved. |
| `rt_sigsuspend` | 130 | 🟡 | Temporary-mask waits use a cleanup-safe pending-reactor continuation; signal wakeup returns `EINTR` and restores the old mask at the woken handler's `rt_sigreturn` (Stage 24 timing), and synthesizes SIGCHLD from host zombies. Masks are per-thread (Stage 17). |
| `rt_sigtimedwait` | 128 | 🟡 | Consumes the lowest matching pending signal, supports optional `siginfo_t`, zero-timeout polling, finite or infinite pending-reactor waits, `EAGAIN` timeout, and argument validation. Synthesized sender metadata is currently zero. |
| `getitimer`, `setitimer` | 36, 38 | 🟡 | Process-scoped `ITIMER_REAL` uses sandbox monotonic deadlines and queues `SIGALRM` from the reactor, interrupting blocked continuations. One-shot and periodic reloads are supported; CPU-time timers return `EINVAL`. |
| `timer_create`, `timer_settime`, `timer_gettime`, `timer_getoverrun`, `timer_delete` | 222–226 | 🟡 | Process-owned virtual POSIX timers support `CLOCK_REALTIME`/`CLOCK_MONOTONIC`, relative and `TIMER_ABSTIME` arms, one-shot and periodic reloads, `SIGEV_SIGNAL`, `SIGEV_NONE`, and Linux `SIGEV_THREAD_ID`. Expiry is event-driven through the pending-syscall reactor; `SI_TIMER` and `sigev_value` support glibc's userspace `SIGEV_THREAD` helper. Timers are not inherited by `fork` and are deleted by `exec`. |
| `getxattr`, `lgetxattr`, `fgetxattr`, `listxattr`, `llistxattr`, `flistxattr` | 191–196 | 🟡 | Read-only xattr operations explicitly return `EOPNOTSUPP`, matching a Linux filesystem without xattr support. Host attributes are not exposed until the 9P protocol gains a confined xattr transport. This differs intentionally from `ENOSYS`, which Vim can misinterpret as `SIZE_MAX` while preserving metadata during save. |

## Stage 13 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| anonymous `mmap` | 9 | ✅ | Sparse 4 GiB private arena supports large `PROT_NONE|MAP_NORESERVE` runtime reservations and anonymous executable mappings. Trusted materialization authorization is task-local so concurrent mappings from sibling runtime threads cannot consume it. |
| `mprotect` | 10 | 🔁 | CONTINUE on the sandbox's real VMA, including executable JIT transitions; host kernel validates the request. |
| `io_uring_setup` | 425 | ⛔ | `ENOSYS`; `io_uring` is out of scope. Node.js falls back successfully. |

## Stage 11 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| file `mmap` MAP_SHARED | 9 | ✅ | Page cache in the shared arena: one physical copy across processes, copy-in at mmap, write-back at msync/munmap/exit; extent-keyed (overlaps are separate copies — documented). `munmap` page-rounds file-size lengths before releasing cached extents, matching Linux and preventing `ldconfig` scans from exhausting the arena. |
| `mmap` MAP_SHARED\|ANONYMOUS | 9 | ✅ | Shared arena (was COW across fork — wrong). |
| `msync` | 26 | 🟡 | Real write-back for cached shared extents; no-op elsewhere. |

## Stage 12 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `nanosleep`, `clock_nanosleep` | 35, 230 | ✅ | Pending-syscall reactor retains the seccomp notification until deadline or virtual-signal interruption; caught signals return `EINTR` + `rem`; no worker is occupied per sleeper. (Numbers corrected in Stage 18's follow-up: 230/243 were mistranscribed from the i386 table and masked by glibc's clock_nanosleep.) |

## Stage 8 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `mount` | 165 | 🟡 | tmpfs only (Sentry-side instance); the mount point must be an existing directory; other types `ENODEV`. |
| `umount2` | 166 | 🟡 | Detaches a tmpfs mount; `EBUSY` while any fd references the instance; built-ins `EINVAL`. |
| path resolution | (all path syscalls) | ✅ | Component-wise VFS walk: per-mount symlink expansion (ELOOP at 40), `..` against the resolved directory, follow-final flag honored. |
| `/proc`, `/sys`, `/dev` | via `openat`/`getdents64` | ✅ | Enumerable synthetic directories (`SynthDir`); `/proc/self` aliases the caller's pid; `/proc/*/exe` is a real symlink. |
| tmpfs files/dirs | via `openat` et al. | ✅ | Sentry-side inode tree: shared content per inode, per-description offsets, hard links as node clones, rename/symlink/link/truncate inside the instance; `EXDEV` across instances. |

## Stage 7 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `futex` | 202 | 🔁 | CONTINUE: threads are real kernel threads in a real shared address space, so the kernel's wait/wake/timeout/PI/robust-list semantics are preserved exactly. Virtual signals cannot interrupt a futex wait (documented). |
| `clone` with `CLONE_THREAD` | 56 | 🟡 | Threads share the Process (fd table, memory tracker, signals) via tgid-matched snapshot claiming; exec from a multithreaded process is not de-threaded (documented). |

## Stage 6 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `PT_INTERP` / file `mmap` | via `execve`, 9 | 🟡 | Interpreter loaded from the rootfs with its own bias; Gofer-backed private and read-only shared file mappings with eager snapshots (not a coherent page cache). |

## Stage 5 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `clock_gettime`, `clock_getres`, `time`, `gettimeofday` | 228, 229, 201, 96 | ✅ | Virtual clocks: separately rebased MONOTONIC/MONOTONIC_RAW/BOOTTIME, realtime passthrough, CPU clocks from `/proc/<pid>/stat`; 1ns reported resolution. |
| `nanosleep`, `clock_nanosleep` | 35, 230 | ✅ | Superseded by Stage 12's pending-syscall reactor. |
| `getrandom` | 318 | ✅ | Per-sandbox xoshiro256** seeded once at spawn; `GRND_RANDOM` same pool, `GRND_NONBLOCK` no-op (documented). |
| `ioctl` | 16 | 🟡 | Per-fd-kind dispatch: vetted terminal set and `FIONBIO` CONTINUE on identity stdio; duplicated stdio and `/dev/tty` translate the 36-byte x86-64 kernel termios ABI instead of copying glibc's 60-byte structure; pipes/files/TCP answer `FIONREAD`, and UDP reports the next datagram length without consuming it. Virtual pipes and sockets support `FIONBIO`; other requests return `ENOTTY`. |
| `chmod`, `fchmod`, `fchmodat`, `fchmodat2` | 90, 91, 268, 452 | ✅ | Path form via confined parent + `fchmodat`; fid form via 9P `Tsetattr`. No umask (correct). |
| `chown`, `lchown`, `fchown`, `fchownat` | 92–94, 260 | ✅ | Same two paths; `-1` fields unchanged. |
| `truncate`, `ftruncate` | 76, 77 | ✅ | Path form opens writable in the Gofer; fid form via `Tsetattr`; memfd resizes in-Sentry. |
| `rename`, `renameat`, `renameat2` | 82, 264, 316 | ✅ | Both parents confined; RENAME_* flags pass through. |
| `symlink`, `symlinkat`, `link`, `linkat` | 88, 266, 86, 265 | ✅ | Target stored verbatim; hard links confined; `AT_SYMLINK_FOLLOW` refused. |
| `fsync`, `fdatasync`, `syncfs` | 74, 75, 306 | ✅ | Fid sync via `Tfsync`; `syncfs` is a global `sync(2)`. |
| `statx` | 332 | 🟡 | `STATX_BASIC_STATS` only (no btime/attributes); `AT_EMPTY_PATH` works. |
| `statfs`, `fstatfs` | 137, 138 | 🟡 | Gofer-backed paths/fids return the host filesystem's native x86_64 `struct statfs`; synthetic and in-memory filesystems currently report the container root filesystem because they do not enforce independent block quotas. |
| `readv`, `pread64`, `pwrite64` | 19, 17, 18 | ✅ | Per-iovec reads with the kernel's short-read stop rule; blocking pipe `readv` uses the Stage 14 reactor with copied iovec metadata; positioned I/O is native to 9P. |
| `select`, `pselect6` | 23, 270 | 🟡 | Shares the pollfd readiness core; except-set never reported; `pselect6` sigmask swapped per the Stage 24 protocol. |
| `mremap` | 25 | 🟡 | Private arena only: shrink stays in place; growth first unmaps the allocator-reserved arena tail and performs a real in-place host `mremap`; `MREMAP_MAYMOVE` falls back to trusted child-side fixed relocation only when the virtual tail is occupied. VMA contents/protections remain kernel-managed and the extended tail is zero-filled; guest-requested `MREMAP_FIXED` remains unsupported. |
| `memfd_create` | 319 | 🟡 | Anonymous writable MemFile; no hugetlb, no seals. |
| `uname` | 63 | ✅ | Virtual utsname; nodename/domainname from the container identity since Stage 16 (was `sandbox`/empty). |
| `sysinfo` | 99 | ✅ | Sandbox uptime, host-derived memory, live task count. |
| `prlimit64`, `getrlimit`, `setrlimit` | 302, 97, 160 | 🟡 | Per-process stored table with sane defaults; **not enforced** (documented). `RLIMIT_NOFILE` defaults to soft/hard 1024 because advertising a million-entry hard limit makes GnuPG issue a million individually intercepted cleanup closes without adding useful virtual-fd capacity. |
| `prctl` | 157 | 🟡 | Name get/set, dumpable, per-thread keepcaps get/set (inherited by children and cleared on exec), seccomp-mode=2, no_new_privs, capbset; rest `EINVAL`. |
| `sched_getaffinity`, `sched_setaffinity` | 204, 203 | 🟡 | Reports all online CPUs; setter is a validated no-op. |
| `sched_get/setparam`, `sched_get/setscheduler` | 143, 142, 145, 144 | 🟡 | `SCHED_OTHER` stubs; nonzero priority `EINVAL`. |
| `capget`, `capset` | 125, 126 | 🟡 | All-zero capability set; nonzero `capset` → `EPERM`. |
| `getcpu`, `getpriority`, `setpriority` | 309, 140, 141 | ✅ | CPU 0/node 0; priority 0 (wire-encoded +20); setter validated no-op. |
| `setuid`, `setgid`, `setreuid`, `setregid`, `setresuid`, `setresgid` | 105, 106, 113, 114, 117, 119 | ✅ | Virtual credentials with `man 2` semantics since Stage 17 (was: only the real ids accepted). |
| `getgroups`, `setgroups` | 115, 116 | ✅ | Virtual supplementary groups since Stage 17 (was CONTINUE). |
| `flock`, `fadvise64`, `madvise`, `msync` | 73, 221, 28, 26 | 🟡 | Documented no-ops (advisory locking stays stubbed). |
| `mount`, `umount2` | 165, 166 | ⛔ | `EPERM` — the native unprivileged answer; no tmpfs virtualization. |
| `unshare`, `setns` | 272, 308 | ⛔ | `ENOSYS` by design (namespaces). |
| `/dev/null`, `/dev/zero` | via `openat` | ✅ | Virtual device nodes in the Sentry; no host device touched. |
| `/dev/tty` | via `openat` | ✅ | Supervisor-owned host fd (`FdEntry::Tty`); foreground `run` opens the CLI terminal, while managed exec duplicates its task-specific retained PTY; terminal ioctls are performed supervisor-side; managed `TIOCGPGRP`, `TIOCSPGRP`, and `TIOCGSID` use Sentry-owned virtual terminal IDs because the detached shim is outside the exec's host terminal session; `ENXIO` when the task has no controlling terminal. |
| `getpgrp`, `getpgid`, `setpgid`, `getsid`, `setsid` | 111, 121, 109, 124, 112 | 🟡 | Host process-group/session operations execute under the lifecycle tracer; PID arguments and positive results are translated through the Sentry PID namespace. Terminal foreground-group ioctls use the same translation. |
| `mkdir`, `rmdir`, `unlink` (legacy nrs) | 83, 84, 87 | ✅ | Aliases of the `*at` handlers; `mkdir("/")` is `EEXIST`. |

## Stage 4 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `clone`, `fork`, `vfork`, `clone3` | 56–58, 435 | 🟡 | The host creates the real task, while the Sentry allocates monotonic virtual PIDs/TIDs starting at 1 and rewrites parent-visible results through the narrow lifecycle tracer. `clone3` v0 supports ordinary process/thread creation; namespace, pidfd, explicit PID-selection, cgroup, and `CLONE_CLEAR_SIGHAND` extensions are refused. `CLONE_PARENT_SETTID` remains host-backed for pthread compatibility. Guest vfork executes as host fork because emulated exec cannot release a native vfork parent; PID/wait behavior is preserved, but temporary VM sharing and strict parent suspension differ. |
| `close_range` | 436 | 🟡 | Closes populated virtual descriptors in an inclusive range without scanning holes; `CLOSE_RANGE_CLOEXEC` is supported. `CLOSE_RANGE_UNSHARE` returns `EINVAL` because the current process model cannot split a shared fd table independently. Pre-jump real-fd host backing may remain until task exit after a range close. |
| `utimes`, `utimensat` | 235, 280 | ✅ | Resolve virtual paths and update timestamps through a confined Gofer `utimensat`; null timestamp pointers, `UTIME_NOW`, `UTIME_OMIT`, dirfd lookup, and `AT_SYMLINK_NOFOLLOW` are supported. Linux's `utimensat(fd, NULL, times, 0)` extension uses fid-target `futimens` semantics, as required by GNU tar. |
| `execve` | 59 | 🟡 | ELF or `#!` script replacement through the Gofer and in-process trampoline. Scripts use Linux-style interpreter/optional-argument argv rewriting, nested scripts are bounded at four redirects with `ELOOP`, and executable input may use the full 256 MiB staging capacity, with final admission based on loadable segments plus stack metadata. |
| `wait4`, `waitid`, `exit`, `exit_group` | 61, 247, 60, 231 | 🟡 | Real parent/child relationships and exit-status encoding remain host-backed; selectors, returned child PIDs, and `waitid` `si_pid` are translated to virtual IDs. Blocking exact-child waits pause until ptrace relinquishes that child, while broad/group waits enter Linux immediately so another eligible child cannot deadlock behind an unrelated tracee. |
| `getpid`, `getppid`, `gettid` | 39, 110, 186 | ✅ | Sentry-owned IDs: init is PID/TID 1 with PPID 0; processes and threads receive monotonic namespace-local IDs. |
| `kill`, `tkill`, `tgkill` | 62, 200, 234 | 🟡 | Positive PID/TID arguments resolve through the virtual namespace; virtual dispositions for tracked tasks are delivered at notification boundaries. |
| `rt_sigaction`, `rt_sigprocmask`, `rt_sigpending` | 13, 14, 127 | 🟡 | Native x86-64 wire layout, toy per-process signal state. |
| `rt_sigreturn` | 15 | 🔁 | Kernel restores its own unmodified context. |
| `rt_sigsuspend`, `sigaltstack` | 130, 131 | 🟡 | Suspend uses the Stage 14 reactor with old-mask restoration; alternate-stack metadata is stored but not used for delivery. |
| `pipe`, `pipe2`, `dup`, `dup2`, `dup3`, `fcntl` | 22, 293, 32, 33, 292, 72 | 🟡 | Reference-counted pipe ends and Gofer descriptions across fork and dup; scalar and vectored blocking pipe I/O use the Stage 14 reactor with aggregate `PIPE_BUF` atomicity; inherited host descriptors and virtual files preserve `F_GETFL` access/status flags, including distinct read/write pipe ends; virtual status flags are per slot; no actual advisory locks. |
| `eventfd2`, `timerfd_create`, `timerfd_settime`, `timerfd_gettime`, `signalfd4` | 290, 283, 286, 287, 289 | 🟡 | Sentry counters, lazy expiry, and one pending signal per read; blocking eventfd reads/writes and timerfd/signalfd reads use the Stage 14 reactor; no complete timer clock/flag support. |
| `epoll_create1`, `epoll_ctl`, `epoll_wait`, `epoll_pwait`, `accept4` | 291, 233, 232, 281, 288 | 🟡 | Level-triggered server verified; approximate edge tracking, one-shot supported, inherited host descriptors preserve requested read/write readiness, `epoll_pwait` sigmask swapped per the Stage 24 protocol. |
| `chdir`, `fchdir`, `getcwd`, `umask`, `ioctl` | 80, 81, 79, 95, 16 | 🟡 | Virtual cwd and umask; narrow ioctl subset. |
| `/proc` and `/sys` through `openat`, `read`, `fstat`, `readlinkat`, `getdents64` | 257, 0, 5, 267, 217 | 🟡 | Synthetic read-only files; `/proc` enumerates namespace-local guest process leaders, excludes the managed launcher's reserved PID zero, and reports virtual PID/TGID/PPID/process-group fields. See the [Stage 19 design notes](design/stage-19-virtual-pid-namespace.md). |

## Stage 3 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `socket` | 41 | ✅ | `AF_INET` and `AF_INET6` `SOCK_STREAM`/TCP and `SOCK_DGRAM`/UDP can coexist when repeated same-interface `--net` options configure both families. IPv4 Linux ping sockets and `AF_INET/SOCK_RAW/IPPROTO_ICMP` Echo sockets are supported; other raw protocols and ICMPv6 sockets remain unsupported. |
| `bind` | 49 | ✅ | IPv4/IPv6 TCP records the port (bound at listen); UDP binds immediately (port 0 → ephemeral) to the configured family address. |
| `listen` | 50 | 🟡 | Backlog ignored: smoltcp queues one pending connection per listener. |
| `connect` | 42 | ✅ | IPv4/IPv6 blocking TCP handshakes use the Stage 14 reactor with a 20-second cap; nonblocking sockets return `EINPROGRESS` and complete via `poll` + `SO_ERROR`; UDP connect records the same-family peer and performs Linux-compatible implicit ephemeral binding. |
| `accept`, `accept4` | 43, 288 | ✅ | The established smoltcp socket moves to the new fd and a fresh listener atomically replaces it; blocking waits use the Stage 14 reactor, while nonblocking requests return `EAGAIN`. |
| `sendto`, `send`, `write`-on-socket | 44 | ✅ | Blocking buffer-full waits use the Stage 14 reactor with copied payloads; TCP partial sends; UDP atomic datagrams and ephemeral auto-bind; ICMP Echo datagrams use smoltcp's ICMP socket; `EISCONN` on TCP+dest; `O_NONBLOCK`/`MSG_DONTWAIT` → `EAGAIN`. |
| `recvfrom`, `recv`, `read`-on-socket | 45 | ✅ | Blocking waits use the Stage 14 reactor; TCP EOF → 0; UDP reports IPv4 `sockaddr_in` or IPv6 `sockaddr_in6` sources and ICMP reports IPv4 sources. Raw ICMP Echo receives include a synthesized 20-byte IPv4 header (TTL 64, identification zero); `O_NONBLOCK`/`MSG_DONTWAIT` → `EAGAIN`. |
| `sendmsg` | 46 | 🟡 | Blocking buffer-full waits use the Stage 14 reactor; copied iovecs + address; ancillary data refused (`EOPNOTSUPP`); payload copies above 16 MiB return `EINVAL`. |
| `sendmmsg` | 307 | 🟡 | Ordered `sendmsg` batches update each `msg_len` and return Linux-style completed prefixes. A blocking batch that would park returns its completed prefix, or `EAGAIN` before the first send. |
| `recvmsg` | 47 | 🟡 | Blocking waits use the Stage 14 reactor with copied iovecs; UDP source in `msg_name`, `msg_flags`=0; no ancillary data. |
| `shutdown` | 48 | 🟡 | SHUT_WR/SHUT_RDWR send FIN; SHUT_RD is a local no-op. |
| `getsockname`, `getpeername` | 51, 52 | ✅ | From smoltcp endpoints with family-correct 16-byte `sockaddr_in` or 28-byte `sockaddr_in6`; connected UDP reports the configured source and implicit ephemeral port, while an unbound socket reports its family wildcard; unconnected peer lookup returns `ENOTCONN`. |
| `setsockopt` | 54 | 🟡 | Accepted as no-ops (documented). |
| `getsockopt` | 55 | 🟡 | `SO_ERROR` (async-connect channel, clears on read) and `SO_TYPE`; rest `ENOPROTOOPT`. |
| `poll` | 7 | ✅ | Aggregates sockets (smoltcp readiness), files (always ready), stdio (native poll). |
| `ppoll` | 271 | ✅ | Timespec timeout; sigmask swapped and restored per the Stage 24 protocol. |

## Stage 2 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `openat` | 257 | ✅ | Virtual path resolution (cwd, `.`/`..`) in the Sentry; confined open in the Gofer via `openat2(RESOLVE_IN_ROOT \| RESOLVE_NO_MAGICLINKS)`. `O_CREAT` etc. pass through. |
| `read` | 0 | ✅ | Identity stdio CONTINUEs (see `write`); Gofer `Tread` (positioned) for files; dup'd stdio read by the supervisor. Directories → `EISDIR`. |
| `close` | 3 | ✅ | Gofer `Tclunk` for Gofer fds; stdio entries just leave the virtual table; the child's real pre-jump fds get CONTINUE. Left the filter allow-list this stage. |
| `getdents64` | 217 | ✅ | Gofer proxies raw host `linux_dirent64` records (already the child's ABI); the Sentry tracks the `d_off` resume cookie per fd. |
| `lseek` | 8 | ✅ | Sentry-side offset bookkeeping (9P reads are positioned); `SEEK_END` via `Tgetattr`; `lseek(dir,0,SET)` = rewinddir; stdio → `ESPIPE`. |
| `fstat` | 5 | ✅ | Extended: Gofer fds stat via `Tgetattr` (raw `struct stat` passthrough); stdio unchanged. |
| `newfstatat` | 262 | ✅ | `AT_EMPTY_PATH` → fstat; path form → `Tgetattr` by path (`AT_SYMLINK_NOFOLLOW` honored). |
| `readlink`, `readlinkat` | 89, 267 | ✅ | Gofer `Treadlink` pins the final component with `O_PATH \| O_NOFOLLOW`, returns native `EINVAL` for an existing non-symlink, then uses `readlinkat(fd, "")` without following an actual link. |
| `access`, `faccessat`, `faccessat2` | 21, 269, 439 | ✅ | Gofer `Taccess` via `faccessat2` on an `O_PATH` handle (`faccessat2`'s flag argument is ignored for now — documented). |
| `mkdirat` | 258 | ✅ | Confine-the-parent: `openat2(O_PATH|O_DIRECTORY)` on the parent, then `mkdirat(basename)`. |
| `unlinkat` | 263 | ✅ | Same pattern; `AT_REMOVEDIR` honored (rmdir). |
| file `mmap` | 9 | 🟡 | Stage 6 eager Gofer snapshot in the mmap arena; private and read-only shared mappings work, writable shared mappings are `EACCES`; no coherent page cache. |
| `statx` | 332 | ⬜ | Default `ENOSYS` arm. |

## Stage 1 coverage

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `write` | 1 | ✅ | Identity stdio (fd == host fd) CONTINUEs — the kernel writes directly, preserving tty semantics; dup'd stdio is written by the supervisor to the stored host fd. |
| `writev` | 20 | ✅ | Pipe writes gather copied iovecs and use the Stage 14 reactor with aggregate `PIPE_BUF` atomicity; inherited host fds use one host write. |
| `fstat` | 5 | ✅ | Supervisor `fstat`s its own fd (0–2) and copies the 144-byte `struct stat` into the child. Landed early because glibc stdio requires it. |
| `newfstatat` | 262 | 🟡 | Only `AT_EMPTY_PATH` with an empty path (= `fstat`). Path resolution is Stage 2. |
| `brk` | 12 | ✅ | Virtualized by the `BrkTracker` over the pre-mapped brk arena; follows the kernel contract (returns current break on failure, never errno). Growth explicitly zeroes the newly exposed pages, matching Linux's unmap-above-the-break behavior across a shrink/re-grow. |
| `mmap` | 9 | 🟡 | Anonymous mappings and Gofer-backed file snapshots use a sparse 4 GiB pre-mapped arena. `MAP_FIXED` overlays and executable mappings work through a trusted child trampoline. Each accepted mapping is recorded in the Sentry's VMA table (range, protection, backing) — the model a checkpoint will export. |
| `munmap` | 11 | 🟡 | Lengths are rounded up to whole pages as on Linux. Arena ranges are virtual frees with free-list coalescing, and the VMA table drops or splits the affected records; non-arena ranges 🔁 CONTINUE; partial arena overlaps return `EINVAL`. |
| `mprotect` | 10 | 🔁 | CONTINUE: the sandbox owns the real VMA, and the host validates alignment/ranges/permissions. Executable anonymous pages support JIT runtimes. The Sentry records the requested protection in its VMA table for checkpointing (the record is optimistic; the host remains the enforcer). |
| `futex` | 202 | 🔁 | Native wait/wake on the sandbox tasks' real shared address space; required by dynamically linked glibc startup. |
| `exit`, `exit_group` | 60, 231 | 🔁 | Must end the calling thread/process; CONTINUE. Stage 4 keeps CONTINUE but adds exit-status virtualization. |
| `arch_prctl` | 158 | 🔁 | `ARCH_SET_FS` installs TLS in the calling thread — cannot be done remotely. |
| `set_tid_address` | 218 | 🔁 | Per-thread kernel bookkeeping. Stage 4 virtualizes with the thread model. |
| `set_robust_list` | 273 | 🔁 | Same as above. |
| `rseq` | 334 | 🔁 | Same as above. |
| `getpid`, `gettid`, `getppid` | 39, 186, 110 | 🔁 | Real ids, including in Stage 4. |
| `getuid`, `geteuid`, `getgid`, `getegid` | 102–108 | ✅ | Virtual credentials since Stage 17 (rootless container; was CONTINUE). |
| `uname` | 63 | 🔁 | Transparent; Stage 5 serves a virtual utsname. |
| `getrandom` | 318 | 🔁 | Transparent; Stage 5 virtualizes randomness/time. |
| `clock_gettime` | 228 | 🔁 | Reached only because the loader provides no vDSO (`AT_SYSINFO_EHDR`); Stage 5. |
| `prlimit64` | 302 | 🔁 | Transparent read of real limits. |
| everything else | — | ⬜ | Default arm: `ENOSYS` + trace line. `readlink` (`/proc/self/exe` probe) is knowingly refused — static glibc tolerates it. |

## Known gaps carried forward

## Stage 20 runtime control

Stage 20 adds no guest-visible Linux syscall. `avisor create --id NAME`
retains a per-container shim, and `avisor exec NAME PROGRAM` asks its existing
Sentry to create another process. The hidden launcher uses private trapped
number `0xA715`; ordinary guest tasks receive `ENOSYS` for it.
The externally created process otherwise uses this same compatibility matrix,
the same Gofer connection, VFS/tmpfs mounts, virtual PID namespace, UTS
identity, Unix-socket namespace, netstack, and pending-syscall reactor.

- **fd identity for stdio**: fds 0–2 are the supervisor's identically-numbered
  fds; identity reads/writes CONTINUE, and dup'd stdio fds are serviced by
  the supervisor on the stored host fd. A future stage should route stdio
  through explicit entries.
- **Virtual normalization precedes symlink expansion**: RESOLVED in Stage 8 —
  the VFS walks components and expands symlinks before `..` applies
  (`open("link/..")` now matches Linux).
- **The Gofer process is not itself sandboxed** (no chroot/namespaces —
  unprivileged Avisor can't). Its attack surface is one file; gVisor
  strips its gofer's mount namespace via the privileged `runsc`. See
  [`design/security-boundary.md`](design/security-boundary.md).
- **x32 ABI leak** (from Stage 0, still open): x32 syscalls fall through to
  USER_NOTIF and are refused as unknown numbers — fail closed, but should
  become an explicit arch check.
- **TOCTOU on child memory**: `process_vm_readv` copies race with a
  multi-threaded child. Safe while children are single-threaded and blocked;
  Stage 4 made children real, so the race is real — handlers that
  validate-then-use a buffer are exposed. gVisor answers with
  `HostMemory` copying rules.
- **Arenas never shrink**: `munmap` in the arena updates the free list and the
  Sentry's descriptive VMA table; host pages stay mapped. Toy scope, documented
  in [`design/address-space-model.md`](design/address-space-model.md).
- **Grandchild lifetime**: catchable CLI signals trigger process-group cleanup.
  `SIGKILL` of the supervisor does not guarantee descendant cleanup.
- **rlimits are a stored fiction** (Stage 5): get/set round-trips work;
  nothing enforces them.
- **Terminal state is host-wide** (Stage 5): guest termios changes touch the
  CLI's terminal; the supervisor restores it only on the clean exit path.
- **The sandbox PRNG is not a CSPRNG** (Stage 5): xoshiro256** is fine for a
  learning sandbox and unacceptable for anything else.
- **SIGCHLD wakeup latency** (Stage 5/14): virtual sigsuspend discovers
  child death by polling `/proc` every 2 ms, so `wait` can lag a child exit
  by up to one interval.
