# Avisor — Multi-Stage Learning Plan

> Goal: reimplement most of gVisor's functionality in Rust, one subsystem at a time,
> learning the underlying kernel concepts deeply at each step.
>
> How to use this plan: work through the stages in order. Each stage has **Concepts to
> learn**, **Implementation tasks**, a **Milestone** that must pass before moving on, and
> **Study material**. Do not skip ahead — later stages depend on the mental model built
> in earlier ones.

---

## Stage 0 — Foundations: How Syscalls and Sandboxing Work

> ✅ Complete — learning document: [`docs/stages/stage-0-foundations.md`](stages/stage-0-foundations.md)
> ([commit `f66b1fa`](https://github.com/provon/avisor/commit/f66b1fa0a57894ec49fdc2fde9cca911a1d680fe))

Before writing any kernel code, build the mental model.

**Concepts to learn**
- What a syscall actually is: ring 3 → ring 0 transition, `syscall`/`sysret`, the x86_64
  syscall ABI (nr in `rax`, args in `rdi, rsi, rdx, r10, r8, r9`, return in `rax`).
- The Linux seccomp mechanism: classic BPF filters vs. `SECCOMP_RET_USER_NOTIF`
  (kernel ≥ 5.0) and `SECCOMP_USER_NOTIF_FLAG_CONTINUE` (kernel ≥ 5.9).
- How gVisor's Sentry intercepts syscalls (its `pkg/sentry/platform` layer) and why
  Avisor uses `seccomp-notify` instead of `ptrace` or KVM.
- Reading a syscall trace: `strace -f` fluency.

**Implementation tasks**
- [x] Write a tiny C or Rust program that makes syscalls directly via inline assembly
      (no libc wrappers) and print the results — prove you can drive the ABI by hand.
      → `examples/raw_syscalls.rs`
- [x] Write a minimal `seccomp-notify` supervisor: install a filter on a child process,
      receive one notification (e.g. `getpid`), answer it, let the child exit.
      → `src/seccomp.rs`, `src/supervisor.rs`
- [x] Convert the existing `src/main.rs` hello-world into a `avisor-cli` skeleton
      that can spawn a child under a trivial seccomp filter.
      → `src/main.rs` (`demo-getpid` — retired after Stage 21 — and `run` subcommands)

**Milestone:** ✅ **PASSED** (2026-12-01) — `avisor demo-getpid`: the child's
`getpid()` returned `4242424` (a value above the kernel's `pid_max` ceiling, chosen by
the supervisor) while its real pid, shown via unfiltered `gettid`, was different.
(The `demo-getpid` command was retired after Stage 21; the milestone is preserved
in git history.)

**Study material**
- `man 2 syscall`, `man 2 seccomp`
- gVisor docs: *Architecture Guide → Platform*
- kernel source: `kernel/seccomp.c` (skim `seccomp_do_user_notification`)

---

## Stage 1 — Minimal Viable Kernel (matches README Phase 1)

> ✅ Complete — learning document: [`docs/stages/stage-1-minimal-kernel.md`](stages/stage-1-minimal-kernel.md)
> ([commit `bdddb46`](https://github.com/provon/avisor/commit/bdddb46c82f822d3718376ad943029de540b1ba0))

Run a static binary that prints and exits.

**Concepts to learn**
- ELF format: `e_phdr`, `PT_LOAD` segments, `p_vaddr`/`p_memsz`/`p_filesz`, entry point.
- Process address spaces: `mmap` semantics, `PROT_*`, `MAP_*`, `brk` vs `mmap` allocation.
- `arch_prctl(ARCH_SET_FS)` and thread-local storage.
- Why glibc/musl startup code (`_start` → `__libc_start_main`) makes the syscall calls
  it does before `main`.

**Implementation tasks**
- [x] Create the crate layout from the README: `avisor-abi` (syscall numbers,
      errno, structs) and `avisor-sentry` (loader, dispatch).
- [x] ELF loader: parse a static x86_64 ELF, map its `PT_LOAD` segments into the sandbox
      address space, set up an initial stack with `argv`/`envp`/`auxv`.
- [x] Install a seccomp filter routing all syscalls to `USER_NOTIF`.
- [x] Worker thread pool: receive notifications, dispatch on syscall number.
- [x] Syscall handlers: `exit`, `exit_group`, `write`, `writev`, `brk`, `mmap`,
      `munmap`, `arch_prctl`, `set_tid_address`, `set_robust_list`, `rseq`.
      (Plus `mprotect`, `fstat`, `newfstatat` — pulled in by glibc's startup.)
- [x] Toy virtual memory allocator for the sandbox's `mmap`/`brk` (a linear region
      tracker; no demand paging yet).
- [x] Per-syscall integration tests under `tests/syscalls/`.

**Milestone:** ✅ **PASSED** (2026-12-01) — a static "hello world" prints and exits
with code 42 under full supervision, byte-identical to native execution
(`tests/syscalls.rs::hello_world_prints_and_exits`); `RUST_LOG=trace` logs every
intercepted syscall.

**Study material**
- `man 5 elf`, `man 2 mmap`, `man 2 brk`
- gVisor: `pkg/sentry/loader/`, `pkg/sentry/syscalls/linux/`

---

## Stage 2 — File System Virtualization (README Phase 2)

> ✅ Complete — learning document: [`docs/stages/stage-2-file-system.md`](stages/stage-2-file-system.md)
> ([commit `32b3421`](https://github.com/provon/avisor/commit/32b342162369288b333c60b7ab24964a11c49ab0))

Run real programs that touch files, without the Sentry ever opening a host file.

**Concepts to learn**
- The 9P protocol, specifically 9P2000.L extensions (`Tlopen`, `Tlread`, `Tlgetattr`,
  `Treaddir`, ...): fids, walks, qids.
- gVisor's Gofer model and *why* capability removal beats permission checking.
- Linux VFS concepts as seen from syscalls: fd tables, `struct file`, dentry/path
  resolution, `openat` semantics, `O_*` flags, `AT_*` flags.
- `getdents64` wire format.

**Implementation tasks**
- [x] `avisor-gofer` crate: 9P2000.L server over a Unix socket, rooted at a
      configurable sandbox root; path confinement (no escaping via `..` or symlinks).
      → codec in `avisor-abi::p9`; confinement via
      `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`
- [x] Minimal 9P client inside the Sentry. → `sentry::p9client`
- [x] Virtual fd table: sandbox `fd` → Gofer `fid` mapping, per-process.
      → `sentry::fs::FsState` (single process so far; per-process in Stage 4)
- [x] Syscalls: `openat`, `read`, `write` (files), `close`, `fstat`/`newfstatat`,
      `getdents64`, `lseek`, `readlinkat`, `access`, `mkdirat`, `unlinkat`.
- [x] `preinit` rootfs setup: a `--root` flag on the CLI; bind nothing from the host
      except through the Gofer.
- [x] Tests: `cat`, `ls` against the sandbox root, plus `..`/symlink escape tests
      (head is cat-with-a-limit; skipped as redundant).

**Milestone:** ✅ **PASSED** (2026-12-01) — `cat /etc/hostname` and `ls /` run inside
the sandbox against a rootfs directory, and `strace -f` shows the only open of a
sandbox path is the Gofer's confined `openat2`; the sandbox's own `openat` appears
as `<unfinished ...>` (intercepted, never executed). One escape test caught a real
confinement bug during development (a wrong `RESOLVE_IN_ROOT` constant).

**Study material**
- 9P2000.L protocol docs
- gVisor: `pkg/sentry/fs/`, `pkg/sentry/fsimpl/`, `runsc/gofer/`
- `man 2 openat`, `man 2 getdents64`

---

## Stage 3 — Network Stack (README Phase 3)

> ✅ Complete — learning document: [`docs/stages/stage-3-network-stack.md`](stages/stage-3-network-stack.md)
> ([commit `95b0876`](https://github.com/provon/avisor/commit/95b0876e4dac1ea3b9681a62acf7674740dc1cd7))

Give sandboxed programs real TCP/UDP sockets that terminate inside the Sentry.

**Concepts to learn**
- TCP/IP from the socket API down: `socket`/`bind`/`listen`/`connect` state machines,
  the `sockaddr` family of structs, `sendto`/`recvfrom`/`sendmsg`/`recvmsg`.
- `AF_PACKET` sockets: crafting/receiving raw Ethernet frames on the host NIC.
- How `smoltcp` models interfaces, sockets, and polls.
- gVisor's netstack architecture and its `AF_PACKET`/`tap` endpoints.
- `poll`/`epoll` semantics and how they aggregate heterogeneous fds.

**Implementation tasks**
- [x] `avisor-netstack` crate: embed `smoltcp`, create a virtual interface.
- [x] `AF_PACKET` bridge: host NIC ↔ smoltcp device (requires `CAP_NET_RAW`).
      Includes the CHECKSUM_PARTIAL lesson: RX checksum verification must be
      disabled or veth/NIC offload frames are dropped (see the stage doc).
- [x] Socket syscalls mapped onto smoltcp: `socket`, `bind`, `listen`, `connect`,
      `accept`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `shutdown`, `getsockname`,
      `getpeername`, `setsockopt`/`getsockopt` (minimal subset).
- [x] Integrate socket fds into the virtual fd table alongside file fds
      → `FdEntry::Socket`.
- [x] `poll`/`ppoll` aggregation over packet fds and internal queues
      → `sentry::sock::poll_common`.
- [x] Bonus (enabler): replaced the `sendmsg`-based fd handoff with
      `pidfd_getfd` + a shared page — the sandbox filter allow-list is now
      **empty**; every syscall is mediated.
- [x] Tests: a minimal TCP client fetching an HTTP response; a UDP echo
      (both over a veth pair under sudo, with skip logic).

**Milestone:** ✅ **PASSED** (2026-12-01) — a static HTTP client inside the sandbox
completed `GET /index.html` against a host server (HTTP/1.0 200 OK), and host-side
`tcpdump` on the veth NIC shows the full TCP flow (SYN, SYN-ACK, ACK, GET,
response, FIN) arriving via the NIC — never via the Gofer.

**Study material**
- `man 7 socket`, `man 7 packet`, `man 2 epoll`
- smoltcp examples and docs
- gVisor: `pkg/tcpip/`, `pkg/sentry/socket/`

---

## Stage 4 — Processes, Signals, and Compatibility (README Phase 4)

Run multi-process programs and event-driven servers.

**Concepts to learn**
- Process creation on Linux: `clone` flags (`CLONE_VM`, `CLONE_FILES`, `CLONE_FS`,
  `CLONE_THREAD`, ...), `fork` vs `clone` vs `vfork`, `execve` semantics, `wait4`/`waitpid`
  and zombie reaping.
- The Linux signal model: signal tables, `rt_sigaction`, `rt_sigprocmask`, signal
  delivery on syscall return, `signalfd`.
- Full `epoll` semantics: edge vs level triggering, `EPOLLONESHOT`, `eventfd`,
  `timerfd`, `signalfd`.
- Pseudo-filesystems: what `/proc` and `/sys` entries real programs actually read.

**Implementation tasks**
- [x] `clone`/`fork` under notification supervision: new address space, copied
      fd table, and an inherited notification channel tagged by task ID.
- [x] `execve`: re-run the static ELF loader in place.
- [x] `wait4`/`waitpid` with correct exit-status encoding.
- [x] Virtual signal table: `rt_sigaction`, `rt_sigprocmask`, `rt_sigpending`,
      `kill`, `tgkill`, `rt_sigreturn`; deliver signals on the notification return path.
- [x] Milestone subset of `epoll_create1`/`epoll_ctl`/`epoll_wait`, plus
      `eventfd2`, `timerfd_create`, `signalfd4`. See the compatibility matrix for limits.
- [x] Static `/proc` and `/sys` stubs served by the Sentry (`/proc/self/status`,
      `/proc/cpuinfo`, `/proc/meminfo`, `/proc/mounts`), upgraded to dynamic generation
      where cheap.
- [x] Tests: a multi-process pipeline with the fork-based `minish` shell fixture,
      and an `epoll`-based echo
      server handling concurrent connections.

**Milestone:** ✅ **PASSED** — `minish -c 'cat file | tr a-z A-Z > out'` matches
native `sh` byte for byte, using input larger than the virtual pipe. The epoll
echo server handles two simultaneously open TCP connections over TAP.

**Learning document:** [Stage 4 — Processes, Signals, and Compatibility](stages/stage-4-processes-signals-compatibility.md)

**Study material**
- `man 2 clone`, `man 2 execve`, `man 7 signal`, `man 7 epoll`
- gVisor: `pkg/sentry/kernel/`, `pkg/sentry/syscalls/linux/sys_clone.go`

---

## Stage 5 — Consolidation: "Most of gVisor's Common Functionality"

Broaden coverage until everyday programs just work, and document the whole system.

**Concepts to learn**
- The long tail of the syscall ABI: `ioctl` families, `fcntl` flags, `statx`,
  `getrandom`, `clock_gettime`/`nanosleep`, `uname`, `sysinfo`, `prlimit64`,
  `getrlimit`/`setrlimit`, `sched_*`, `cap_*`, `keyctl` (stubs), `memfd_create`.
- Time virtualization: vDSO interaction, why `clock_gettime` must be virtualized
  consistently.
- Where the real security boundary is: which host syscalls the Sentry itself makes,
  and what an attacker who escapes into the Sentry gains.

**Implementation tasks**
- [x] Sweep the syscall compatibility matrix in `docs/syscalls.md`: implement or
      deliberately stub every syscall in the top-200-by-usage list, marking
      `✅ implemented / 🟡 partial / ⛔ ENOSYS by design`.
- [x] `ioctl` framework with per-fd dispatch (terminal ioctls for `isatty`, `TIOCGWINSZ`).
- [x] Time & randomness: `clock_gettime`, `nanosleep`, `getrandom`.
- [x] Run the test suite from `tests/programs/`: `coreutils` subset, `busybox` applets,
      a static `python` or `node` binary as the stretch target.
- [x] Write `docs/design/security-boundary.md`: enumerate every host capability the
      Sentry retains and compare against gVisor's hardening.
- [x] Final pass on all design notes; fill gaps; update the README compatibility matrix.

**Milestone:** a statically linked `busybox sh` runs interactively inside the sandbox
and passes a scripted smoke suite (file ops, pipes, network client, signals, job
control basics); the compatibility matrix shows most common syscalls green.

**Status: ✅ complete** — see the
[Stage 5 learning document](stages/stage-5-consolidation.md) for concepts,
walkthrough, verification steps, and divergences. The static-python/node
stretch target was not attempted; busybox covers the milestone.

**Study material**
- gVisor syscall coverage table (`gvisor.dev/docs/user_guide/compatibility/`)
- LWN articles on seccomp, namespaces, and syscall interception

---

## Stage 6 — Dynamic Loading and File-Backed Memory Maps

> ✅ Implemented and verified — learning document:
> [`docs/stages/stage-6-dynamic-loading.md`](stages/stage-6-dynamic-loading.md).
> ([commit `18a6cad`](https://github.com/provon/avisor/commit/18a6cad))

Run ordinary dynamically linked distribution binaries without giving the
sandbox host file descriptors for its interpreter or shared libraries.

**Concepts learned**
- ELF `PT_INTERP`, interpreter load bias, and the distinct meanings of
  `AT_BASE`, `AT_ENTRY`, and the initial instruction pointer.
- The shared-object mapping sequence: span reservation, `MAP_FIXED` segment
  overlays, anonymous BSS, and final RELRO protections.
- Why seccomp user notification cannot inject memory mappings into a target
  process.
- The difference between an eager file snapshot and a coherent demand-paged
  page cache.

**Implementation tasks**
- [x] Parse and validate `PT_INTERP`.
- [x] Load the executable and interpreter with separate biases and correct
      auxiliary-vector values.
- [x] Implement Gofer-backed private and read-only shared file mappings.
- [x] Support executable and `MAP_FIXED` shared-object segment overlays.
- [x] Support dynamic startup and virtual dynamic `execve(2)`.
- [x] Compare a dynamic fixture with native execution and smoke-test system
      `/bin/echo` and Python 3.11.

**Milestone:** ✅ **PASSED** (2026-12-02) — dynamically linked hello-world
passes through both startup and virtual exec, `/bin/echo` runs normally, and
`/usr/bin/python3.11 -c 'print(...)'` completes under full syscall
supervision.

**Study material**
- `man 5 elf`, `man 2 mmap`, `man 3 getauxval`
- glibc `elf/rtld.c` and `elf/dl-map-segments.h`
- gVisor: `pkg/sentry/loader/`, `pkg/sentry/mm/`

---

## Stage 7 — Threads and Futexes

> ✅ Implemented and verified — learning document:
> [`docs/stages/stage-7-threads.md`](stages/stage-7-threads.md).

Run multithreaded programs (pthread, Python `threading`) under full syscall
supervision, with threads sharing the process's virtual state.

**Concepts learned**
- `CLONE_THREAD` semantics: one thread group (tgid), shared VM, fd table,
  and signal dispositions — and how that maps onto the Task/Process model.
- Why `/proc/<tid>/stat`'s ppid can never identify a thread's creator (it
  reports the group leader's parent), and claiming fork snapshots by shared
  thread group instead.
- Why futexes need no virtualization at all when the sandbox's threads are
  real kernel threads in a real shared address space (CONTINUE preserves
  atomic wait/wake, timeouts, PI, and robust-list death notification).
- The global exec/signal staging lock serializing concurrent deliveries.

**Implementation tasks**
- [x] Claim CLONE_THREAD snapshots by shared thread group (the fallback-
      process bug: threads ran with a private fd table and memory tracker).
- [x] `futex(2)` CONTINUE (landed with Stage 6's dynamic-loading work).
- [x] Thread fixture: mutex/condvar counter, thread-created pipe and mmap
      visible to the main thread, clean shutdown via the reaper's liveness
      sweep.
- [x] Stretch: Python 3.11 `threading` (4 threads, Lock, join) passes.

**Milestone:** ✅ **PASSED** (2026-12-02) — the pthread fixture and Python
`threading` both run correctly under full supervision; dead threads are
reaped without shutdown stalls.

**Study material**
- `man 2 clone`, `man 2 futex`, `man 7 futex`
- glibc `nptl/pthread_create.c`, `nptl/lowlevellock-futex.h`
- gVisor: `pkg/sentry/kernel/thread.go`, `pkg/sentry/futex/`

---

## Stage 8 — A Real VFS Layer

> ✅ Implemented and verified — learning document:
> [`docs/stages/stage-8-vfs.md`](stages/stage-8-vfs.md).

Replace string-based path normalization with a component-wise virtual
filesystem: a mount table, per-mount symlink resolution, enumerable
synthetic filesystems, and a Sentry-side tmpfs behind a virtualized
`mount(2)`.

**Concepts to learn**
- Linux path resolution: component-wise lookup, symlink expansion relative
  to the containing directory, `..` across mount points, ELOOP.
- The mount namespace as a longest-prefix table; mount crossing during
  resolution.
- gVisor's `pkg/sentry/vfs` (Mount/Dentry/Inode) and what a minimal
  learning VFS needs from it.
- tmpfs as a proof of the abstraction: a second real filesystem with no
  host backing.

**Implementation tasks**
- [x] `vfs` module: mount table + component-wise resolver (`.`, `..`,
      symlinks with ELOOP at 40, follow-final flag), host readlink via the
      Gofer.
- [x] Enumerable synthetic mounts: `/proc`, `/sys`, `/dev` directories with
      `getdents64` records; `/dev/{null,zero,tty}` as devfs entries.
- [x] tmpfs: Sentry-side inode tree (file/dir/symlink, shared per-inode
      content, per-description offsets); `mount`/`umount2` virtualization.
- [x] Rewire path handlers (open/stat/mkdir/unlink/rename/symlink/link/
      chmod/truncate/readlink/getdents) through the VFS.
- [x] busybox milestone: `mount -t tmpfs none /mnt && echo hi > /mnt/f &&
      cat /mnt/f && umount /mnt`; `ls /proc`, `ls /dev`; symlink/`..`
      semantics compared with native.

**Milestone:** ✅ **PASSED** (2026-12-02) — the busybox tmpfs round-trip
works (mount → write → read → umount, with EBUSY while a file is open),
`/proc` and `/dev` enumerate, and `link/..` resolution matches native.

**Study material**
- `man 2 mount`, `man 2 openat` (path resolution), `man 7 path_resolution`
- Linux `fs/namei.c` (`link_path_walk`), `fs/dcache.c`
- gVisor: `pkg/sentry/vfs/`, `pkg/sentry/fsimpl/tmpfs/`

---

## Stage 9 — Dentry Cache

> ✅ Implemented and verified — learning document:
> [`docs/stages/stage-9-dentry-cache.md`](stages/stage-9-dentry-cache.md).

Collapse repeated path-resolution round trips with a TTL'd, write-invalidated
cache of the resolver's per-component symlink checks.

**Concepts learned**
- Why a component-wise resolver pays N Gofer round trips per path, and how
  gVisor's dentry cache (`pkg/sentry/vfs/dentry.go`) answers it.
- Cache coherence without a kernel: TTL against host-side changes plus
  explicit invalidation on every namespace mutation.

**Implementation tasks**
- [x] `dentry` module: symlink-bit cache with negative entries, 500ms TTL,
      subtree invalidation; unit tests.
- [x] Invalidation wired into create/mkdir/unlink/rename/symlink/link and
      mount/umount.

**Milestone:** ✅ **PASSED** (2026-12-02) — 57 saved Gofer round trips across
three `cat /etc/os-release` runs (trace-verified); full suite green.

---

## Stage 10 — Sandboxing the Gofer

> ✅ Implemented and verified — learning document:
> [`docs/stages/stage-10-gofer-sandbox.md`](stages/stage-10-gofer-sandbox.md).

Confine the Gofer itself: Landlock where the kernel has it, a user+mount
namespace pivot_root where it does not, 9P confinement as the documented
fallback.

**Concepts learned**
- Why self-applied confinement (`RESOLVE_IN_ROOT`) is not a boundary against
  a compromised Gofer, and how gVisor's stripped mount namespace compares.
- Landlock's ruleset ABI (rights by kernel version) and the rootless
  namespace dance: uid_map before capabilities, private propagation, bind,
  pivot_root, detach.
- The overflow-uid trap: inside a fresh user namespace `getuid()` is 65534
  until uid_map is written — capture ids first.
- Namespace uid translation at the 9P boundary (chown and stat).

**Implementation tasks**
- [x] `landlock` module: ABI probe, ruleset, path-beneath rule, restrict;
      fork-based unit test.
- [x] `sandbox` module: userns+mountns pivot_root; fork-based unit test.
- [x] Three-level confinement in `serve()` with logging; uid translation.

**Milestone:** ✅ **PASSED** (2026-12-02) — the Gofer runs namespace-confined
on this host (Landlock absent), the full suite passes against it, and
`ls -ln` shows files owned by the real uid.

---

## Stage 11 — Page Cache and Coherent mmap

> ✅ Implemented and verified — learning document:
> [`docs/stages/stage-11-page-cache.md`](stages/stage-11-page-cache.md).

Replace Stage 6's incoherent eager file snapshots with a shared page cache:
one `MAP_SHARED` arena for the whole sandbox, extent-keyed caching, and
write-back at sync points.

**Concepts learned**
- Why demand paging is impossible without a fault mechanism (no userfaultfd)
  and what "coherent" can honestly mean here: one physical copy across
  processes, file coherence at msync/munmap/exit.
- The shared arena as the coherence domain (a global allocator, not
  per-process free lists) and the extent-keyed cache with refcounts.
- mprotect-only trampoline transactions for per-process protections.

**Implementation tasks**
- [x] Shared arena pre-mapped `MAP_SHARED` at spawn; survives fork and exec.
- [x] Page cache keyed by `(dev, ino, offset, len)` with refcounts and
      write-back by path; `msync` real; `munmap`/`exit_group` release;
      fork inheritance.
- [x] Linux-compatible page rounding for `munmap` lengths, including
      exact-file-size releases used by `ldconfig`.
- [x] `MAP_SHARED|ANONYMOUS` routed to the shared arena (fixes the Stage 1
      COW-across-fork wrongness).
- [x] Fixture: copy-in, msync write-back, fork coherence, munmap write-back,
      shared-anon coherence.

**Milestone:** ✅ **PASSED** (2026-12-02) — the fixture's five checks pass;
full suite (33/33) green.

---

## Stage 12 — Pending-Syscall Reactor

> ✅ Implemented and verified — learning document:
> [`docs/stages/stage-12-pending-syscall-reactor.md`](stages/stage-12-pending-syscall-reactor.md).
> ([commit `fa825d4`](https://github.com/provon/avisor/commit/fa825d4))

Park blocking guest syscalls without parking syscall-worker threads, while
keeping the implementation explicit and free of an async runtime.

**Concepts learned**
- Linux hrtimer wait queues and gVisor waiter registration.
- A seccomp notification ID as a suspended syscall continuation token.
- Exclusive notification ownership, task-death races, and deferred signal
  delivery.
- Why a small typed reactor is different from introducing Tokio.

**Implementation tasks**
- [x] Add immediate-versus-pending dispatch results.
- [x] Add one reactor thread with registration, cancellation, ID validation,
      final response delivery, and joined shutdown.
- [x] Migrate `nanosleep` and `clock_nanosleep` while preserving `EINTR`,
      `rem`, and staged virtual-signal delivery.
- [x] Add a starvation regression with more sleepers than the worker pool.
- [x] Compare the fixture against native execution with `strace`.

**Milestone:** ✅ **PASSED** (2026-12-02) — 16 simultaneous sleepers no
longer exhaust the maximum eight-worker pool; an unrelated trapped
`clock_gettime` completes before their deadlines.

**Study material**
- `man 2 seccomp_unotify`, `man 2 clock_nanosleep`
- Linux `kernel/time/hrtimer.c`
- gVisor: `pkg/waiter/`, `pkg/sentry/kernel/task_block.go`

---

## Stage 13 — Large Address Spaces and JIT Permissions

> ✅ Implemented and verified — learning document:
> [`docs/stages/stage-13-large-address-spaces.md`](stages/stage-13-large-address-spaces.md).
> ([commit `2d2e5a7`](https://github.com/provon/avisor/commit/2d2e5a7))

Support modern language runtimes whose startup reserves large sparse virtual
address regions and later enables executable permissions for JIT code.

**Concepts learned**
- `MAP_NORESERVE` virtual capacity versus committed physical memory.
- V8 pointer-compression tables, heap subspaces, and JIT code reservations.
- Why loader and virtual-exec arena setup must use identical mapping flags.
- Compatibility implications of W^X policy for JIT runtimes.

**Implementation tasks**
- [x] Enlarge the private arena from 256 MiB to a sparse 4 GiB reservation.
- [x] Apply `MAP_NORESERVE` during initial load and virtual `execve`.
- [x] Allow anonymous executable mappings and host-validated `mprotect`.
- [x] Add a 512 MiB reservation and executable-protection fixture.
- [x] Add an optional Node.js V8 initialization smoke test.

**Milestone:** ✅ **PASSED** (2026-12-02) — Node.js 24.13.0 initializes V8
and prints `node-v8-ok` under full supervision.

**Study material**
- `man 2 mmap`, `man 2 mprotect`, `man 2 munmap`
- V8 virtual memory and pointer compression documentation
- gVisor: `pkg/sentry/mm/`, `pkg/sentry/platform/`

---

## Stage 14 — I/O Pending-Syscall Reactor

> ✅ Implemented and verified — learning document:
> [`docs/stages/stage-14-io-pending-reactor.md`](stages/stage-14-io-pending-reactor.md).
> The commit link is added after this stage is committed.

Park poll-family readiness waits, blocking TCP handshakes, and blocking
socket data paths without occupying syscall workers, extending the explicit
Stage 12 reactor without introducing an async runtime.

**Concepts learned**
- Linux file wait queues and gVisor waiter registration.
- Readiness snapshots versus scheduling the retry.
- Retaining guest output pointers safely while seccomp blocks the task.
- Preserving epoll edge-trigger and one-shot state across deferred snapshots.

**Implementation tasks**
- [x] Add typed `PendingPoll` and `PendingEpollWait` continuations.
- [x] Split poll and epoll handlers into nonblocking readiness snapshots.
- [x] Migrate `poll`, `ppoll`, `epoll_wait`, and `epoll_pwait`.
- [x] Add `PendingSelect` and migrate `select` and `pselect6`.
- [x] Preserve timeout, `EINTR`, pollfd output, edge, and one-shot behavior.
- [x] Preserve destructive select fd-set output and descriptor-count behavior.
- [x] Add a mixed poll/epoll/select worker-starvation and wakeup regression.
- [x] Add `PendingAccept` and migrate blocking `accept` and `accept4`.
- [x] Add a sixteen-listener accept worker-starvation regression.
- [x] Add `PendingConnect` and migrate blocking TCP `connect`.
- [x] Add a sixteen-connector worker-starvation regression.
- [x] Add `PendingRecv` and migrate socket-backed `read`, `recvfrom`, and
      `recvmsg`.
- [x] Add a mixed sixteen-receiver starvation and wakeup regression.
- [x] Add `PendingSend` and migrate socket-backed `write`, `sendto`, and
      `sendmsg`.
- [x] Add a mixed sixteen-sender starvation and wakeup regression.
- [x] Add `PendingPipeRead` and `PendingPipeWrite` for virtual-pipe `read`,
      `readv`, `write`, and `writev`.
- [x] Add a combined empty-reader/full-writer starvation, wakeup, EOF,
      nonblocking, `EPIPE`, vectored-I/O, and aggregate `PIPE_BUF` regression.
- [x] Add `PendingPollableRead` for blocking eventfd, timerfd, and signalfd
      reads.
- [x] Add `PendingEventFdWrite` for counter-overflow waits.
- [x] Add a mixed sixteen-operation pollable-fd starvation and wakeup
      regression.
- [x] Migrate eventfd, timerfd, and signalfd `readv` with native fixed-record
      layout rules; preserve native `EINVAL` for eventfd `writev`.
- [x] Add `PendingSignalSuspend` and migrate `rt_sigsuspend`.
- [x] Add a twelve-process sigsuspend starvation, wakeup, and mask-restore
      regression.

**Milestone:** ✅ **PASSED** (2026-12-03) — sixteen concurrent virtual-pipe
readiness waits, blocking accepts, blocking connects, or blocking socket
receives or sends no longer exhaust the eight-worker pool. Sixteen direct
or vectored pipe readers and sixteen direct or vectored pipe writers can also
remain pending together without starving an unrelated trapped clock syscall.
Mixed eventfd reads/writes, timerfd reads, and signalfd reads preserve the
same invariant across supported scalar and vectored layouts. Twelve concurrent
`rt_sigsuspend` waits also preserve unrelated syscall progress and restore
their old masks after signal delivery.

**Study material**
- `man 2 poll`, `man 2 epoll_wait`, `man 2 select`, `man 2 accept`,
  `man 2 connect`, `man 2 recvfrom`, `man 2 recvmsg`, `man 2 sendto`,
  `man 2 sendmsg`, `man 2 pipe`, `man 2 readv`, `man 2 writev`, `man 7 pipe`,
  `man 2 eventfd`, `man 2 timerfd_create`, `man 2 signalfd`,
  `man 2 sigsuspend`, `man 7 epoll`
- Linux `fs/select.c`, `fs/eventpoll.c`
- gVisor: `pkg/waiter/`, `pkg/sentry/syscalls/linux/sys_poll.go`

---

## Post-Stage-14 Roadmap

The next compatibility work is ordered by application value and dependency:

1. **AF_UNIX and `socketpair(2)` virtualization.** Start with unnamed
   full-duplex stream socket pairs, then add pathname and abstract namespace
   sockets, datagrams, and ancillary `SCM_RIGHTS`/`SCM_CREDENTIALS`.
2. **Per-thread signal state and temporary wait masks.** Move masks to tasks
   and implement `ppoll`, `pselect6`, and `epoll_pwait` mask swapping.
3. **Exact epoll semantics.** Strengthen edge, one-shot, descriptor reuse,
   close races, and high-cardinality behavior.
4. **Event-driven reactor wakeups.** ✅ Completed in Stage 25: an atomic
   readiness generation, explicit virtual-state and netstack publication,
   nearest-deadline sleeps, and host-fd `AsyncFd` waits replace the bounded
   two-millisecond scan.
5. **Coherent file-backed shared mappings.** Unify `read`/`write`, `mmap`,
   `msync`, fork, and multiple mappings without `userfaultfd`.
6. **Process and thread correctness.** Add multithreaded `execve` de-threading,
   stronger targeted-signal lifecycle rules, and useful non-namespace
   `clone3` forms.
7. **Network compatibility.** Add meaningful socket options, listen backlog,
   read shutdown, IPv6, and selected ancillary-message support.

---

## Stage 15 — AF_UNIX Streams and Datagram Pairs

> ✅ Unnamed stream/datagram pairs plus pathname and abstract stream and
> datagram sockets are implemented and verified — learning document:
> [`docs/stages/stage-15-unix-sockets.md`](stages/stage-15-unix-sockets.md).
> ([commit `b3c5df7`](https://github.com/provon/avisor/commit/b3c5df7))

Virtualize local inter-process byte streams and packet-preserving unnamed
datagram pairs without proxying them through the host network stack or the
Gofer.

**Concepts to learn**
- Linux Unix-domain socket namespaces versus unnamed socket pairs.
- Full-duplex stream shutdown, EOF, `EPIPE`, and readiness semantics.
- Datagram atomicity, truncating receive semantics, and queue backpressure.
- gVisor's Sentry-resident Unix endpoint and connection model.
- Why pathname socket lookup belongs to the virtual VFS while payload queues
  remain Sentry resources.

**Implementation tasks**
- [x] Add an in-Sentry full-duplex Unix stream endpoint type.
- [x] Implement `socketpair(AF_UNIX, SOCK_STREAM, 0, sv)`.
- [x] Integrate scalar/vectored I/O, `poll`, `select`, and `epoll`.
- [x] Preserve `SOCK_NONBLOCK`, `SOCK_CLOEXEC`, EOF, `EPIPE`, and fd
      duplication/fork lifetime semantics.
- [x] Add native-comparison and worker-starvation integration tests.
- [x] Design pathname and abstract namespace binding before implementing
      `socket`/`bind`/`listen`/`connect`/`accept`.
- [x] Implement pathname and abstract `SOCK_STREAM` binding, listening,
      connecting, accepting, naming, stat, and unlink semantics.
- [x] Keep blocking Unix accepts in the pending-syscall reactor.
- [x] Add unnamed `socketpair(AF_UNIX, SOCK_DGRAM, 0, sv)` with atomic
      packet queues, scalar/vectored I/O, readiness, ioctls, and
      reactor-backed blocking.
- [x] Add pathname and abstract datagram bind/connect/sendto/recvfrom,
      source-address metadata, namespace lifetime, and reactor-backed waits.
- [x] Add Unix `sendmsg`/`recvmsg`, virtual `SCM_RIGHTS`,
      `SCM_CREDENTIALS`, `SO_PASSCRED`, control truncation, and
      `MSG_CMSG_CLOEXEC`.

**Milestone:** ✅ **PASSED** (2026-12-03) — twelve blocking Unix stream reads
or accepts, and twelve blocking Unix datagram receives, remain pending beyond
the eight-worker pool while an unrelated trapped clock syscall completes.
Native Linux and Avisor results match for unnamed stream/datagram pairs,
pathname and abstract stream/datagram sockets, bidirectional scalar/vectored
I/O, nonblocking operation, stream EOF and `EPIPE`, datagram packet boundaries,
truncation and source addresses, poll/epoll readiness, socket identity,
stat/unlink, dup, and fork.
Rights-bearing and credential-bearing stream/datagram messages also match
native descriptor sharing, close-on-exec, control truncation, and sender
identity while blocking `recvmsg` calls remain reactor-owned.

**Study material**
- `man 2 socketpair`, `man 7 unix`
- Linux `net/unix/af_unix.c`
- gVisor: `pkg/sentry/socket/unix/`, `pkg/sentry/socket/unix/transport/`

---

## Stage 16 — The Systematic Container Module

> ✅ Spec-driven container environments are implemented and verified —
> learning document:
> [`docs/stages/stage-16-container-module.md`](stages/stage-16-container-module.md).
> ([commit `c4aeefa`](https://github.com/provon/avisor/commit/c4aeefa))

Turn the container fragments (`--root`, hard-coded hostname, scattered
mount defaults) into one declarative `ContainerSpec` + `prepare()` pipeline,
modeled on kiri-init's materialize-before-fork discipline and enforced
virtually by the Sentry (the gVisor way), with the spec designed for reuse
by a future `avisor create/start/exec` daemon.

**Concepts to learn**
- What a container runtime actually assembles: rootfs, UTS identity, managed
  `/etc` files, extra mounts, masked paths, read-only policy, env, workdir.
- Why a user-space kernel virtualizes the container environment instead of
  wrapping the sandbox in real UTS/MNT namespaces (and which namespaces
  would matter: PID/USER — future work).
- kiri-init's setup ordering and start-refusal semantics; runc's
  `MaskedPaths` and read-only-root enforcement.
- One identity, three views: `uname` ↔ `/proc/sys/kernel/hostname` ↔
  `/sys/kernel/hostname` from a single kernel field, like a real UTS ns.

**Tasks**
- [x] `container.rs`: `ContainerSpec` (owned plain data), `MountPlan`,
      `Prepared`, `prepare()` validation + materialization.
- [x] VFS: per-mount `readonly`, `BindFile` (injected `/etc` files),
      `NullMask` + ro-empty-tmpfs masks, `Vfs::from_plan`.
- [x] `Kernel.identity`; virtualized `sethostname`/`setdomainname`;
      `/proc/sys/kernel/*`; `/proc/mounts` from the real table.
- [x] `EROFS` in every mutating handler; `spawn(Prepared)`; workdir
      create-or-fail; `close_range` child hygiene; fast start-failure.
- [x] Gofer read-only: 9P-layer `EROFS`, read-only Landlock rights,
      `MS_RDONLY` remount after the pivot.
- [x] CLI flags: `--hostname`, `--domainname`, `--env`, `--env-clear`,
      `--workdir`, `--read-only`, `--tmpfs`, `--mask`.

**Milestone:** ✅ **PASSED** (2026-12-03) — `--hostname agentbox
--domainname example.test --workdir /work --read-only --tmpfs /tmp` yields a
busybox shell whose `hostname`, `/etc/hostname`, `/etc/hosts`, `pwd`,
`/proc/mounts`, and `/proc/sys/kernel/hostname` all agree; writes outside
`/tmp` fail with `EROFS` (Sentry- and Gofer-enforced); `hostname newname`
updates every live view; a masked file reads empty and stats as a character
device; a missing workdir is created on a writable root and fails the start
on a read-only one. 57/57 integration tests green, including four new
Stage 16 tests.

**Study material**
- `man 2 sethostname`, `man 2 pivot_root`, `man 7 mount_namespaces`
- runc `libcontainer/rootfs_linux.go` (masked/readonly paths)
- kiri-init `crates/kiri-init/src/linux/container.rs` (`spawn`/`prepare`)
- gVisor: `runsc/fs`, `pkg/sentry/fsimpl/tmpfs` (runtime-generated /etc)

---

## Stage 17 — Rootless Container: Virtual Credentials

> ✅ The guest is root while the host side stays unprivileged — learning
> document:
> [`docs/stages/stage-17-rootless-credentials.md`](stages/stage-17-rootless-credentials.md).
> ([commit `f80d968`](https://github.com/provon/avisor/commit/f80d968))

Virtualize process credentials the way gVisor's `auth.Credentials` and
rootless podman do: the guest sees `uid=0(root)` and its files as
`root:root`, while every host operation keeps the supervisor's real
unprivileged ids. Fixes the `I have no name!` shell prompt (the host uid had
no entry in the container's `/etc/passwd`).

**Concepts to learn**
- The Linux credential model: r/e/s/fs id triples, supplementary groups, and
  the exact `man 2 setuid`/`setreuid`/`setresuid` permission rules.
- Rootless id mapping: one-entry `uid_map` (real user ↔ 0), the overflow id
  65534 for everything unmapped, and why chown to an unmapped id is EPERM.
- Why the Sentry virtualizes credentials instead of wrapping the sandbox in
  a real user namespace (the task table and signal delivery key on real
  tids; the Gofer's Stage 10 userns already provides the file-ownership
  mapping).
- How `getpwuid` closes the loop through the rootfs `/etc/passwd`.

**Tasks**
- [x] `Creds` on `Process` (threads share, fork copies), `--user UID[:GID]`.
- [x] The `get*id`/`set*id`/`getgroups`/`setgroups`/`setfsuid`/`setfsgid`
      family virtualized with man-2 semantics; `capget`/`capset` derive from
      the virtual euid.
- [x] Gofer ownership translation for the rootless view (namespaced and
      Landlock modes); `SCM_CREDENTIALS` carries virtual ids.
- [x] `/proc/<pid>/status` Uid/Gid/Groups lines.
- [x] `statx`: accept `AT_NO_AUTOMOUNT` (glibc's lstat), answer for
      synthetic mounts and container files.

**Milestone:** ✅ **PASSED** (2026-12-03) — a Debian rootfs shell starts as
`root@avisor` with `id` reporting `uid=0(root) groups=0(root)`;
`getpwuid(getuid())` resolves; created files stat as `root:root`; chown to
an unmapped uid is EPERM; `setresuid(1000,1000,1000)` succeeds as root and
the subsequent `setuid(0)` fails with EPERM. 60 integration tests green
(3 new), including the updated Stage 5 credential sweep and the Stage 15
ancillary-credential check against the virtual ids.

**Study material**
- `man 2 credentials`, `man 2 setuid`, `man 7 user_namespaces`
- gVisor: `pkg/sentry/kernel/auth/`, `runsc` rootless gofer id mapping
- rootless podman: `containers/common` pkg `rootless` idmap handling

---

## Stage 18 — The vDSO: Clock Reads Without Traps

> ✅ glibc clock reads are served in guest user space — learning document:
> [`docs/stages/stage-18-vdso.md`](stages/stage-18-vdso.md).
> ([commit `f7513e4`](https://github.com/provon/avisor/commit/f7513e4))

Build Avisor's own vDSO (`man 7 vdso`): a tiny ET_DYN mapped into every
guest and published via `AT_SYSINFO_EHDR`, so glibc's `clock_gettime` /
`gettimeofday` / `time` / `getcpu` stop trapping into the Sentry. An idle
containerized redis went from ~200 trapped time reads per second to zero
measurable idle CPU.

**Concepts to learn**
- The kernel vDSO contract: `AT_SYSINFO_EHDR`, `__vdso_*@LINUX_2.6`
  symbol versions, the vvar seqlock page, TSC `mult>>32` interpolation.
- glibc's loader-side acceptance path (`elf/setup-vdso.h`): the SONAME,
  the falsy-zero load-bias heuristic over PT_LOADs, and 2.36's removal of
  the ENOSYS fallback (any nonzero vDSO return is a hard error).
- Epoch consistency: one shared boot instant for the trapped clock path
  and every vDSO plan, so mixing both never turns time backwards.
- Graceful degradation: no `cc` at build time → empty blob → the loader
  skips the vDSO and everything behaves as before.

**Tasks**
- [x] `vdso/avisor_vdso.c` + version script + `build.rs` (cc soft
      dependency, `AVISOR_VDSO_BLOB` diagnostic override).
- [x] `vdso.rs`: blob parsing, one-time TSC calibration, vvar patching.
- [x] Loader: `attach_vdso` (segments join the plan for spawn AND exec),
      `AT_SYSINFO_EHDR` at the ELF header's mapped address.
- [x] `time.rs`: shared boot epochs; COARSE clocks served on both paths.
- [x] Unserved clocks forwarded to the trapped path via an inline
      `syscall` in the vDSO (glibc 2.36 has no ENOSYS fallback).
- [x] Integration test: vDSO/syscall consistency + trap-count regression.

**Milestone:** ✅ **PASSED** (2026-12-03) — 1000 glibc `clock_gettime`
calls produce zero trapped syscalls (the fixture's one deliberate direct
syscall is the only trap); vDSO and syscall readings agree within
calibration error; REALTIME/MONOTONIC/RAW/BOOTTIME/COARSE/CPU clocks all
work through glibc; idle redis-server holds +PONG at 0.00 s CPU per
10 s. 61/61 integration tests green.

**Study material**
- `man 7 vdso`; kernel `arch/x86/entry/vdso/vclock_gettime.c`
- glibc `elf/setup-vdso.h`, `sysdeps/unix/sysv/linux/dl-parse_auxv.h`,
  `sysdeps/unix/sysv/linux/clock_gettime.c`
- gVisor: `pkg/sentry/time` (clock warping) and its vDSO notes

---

## Stage 19 — Virtual PID Namespace

> ✅ Guest process IDs are allocated and translated by the Sentry — learning
> document:
> [`docs/stages/stage-19-virtual-pid-namespace.md`](stages/stage-19-virtual-pid-namespace.md).
> ([commit `67c9000`](https://github.com/provon/avisor/commit/67c9000))

Add a Sentry-owned PID namespace without wrapping the sandbox in a host PID
namespace. Linux continues to provide real tasks and parent/child mechanics;
the guest observes only monotonic namespace-local process and thread IDs.

**Concepts to learn**
- PID, TID, TGID, PPID, process-group, and session identity boundaries.
- Why seccomp notification cannot both continue a syscall and replace its
  return value.
- How gVisor's Sentry-owned task model differs from Avisor's host-task
  execution platform.
- Historical PID mappings for zombie selection and wait-result translation.

**Tasks**
- [x] Virtual identity and bidirectional mappings in `TaskTable`.
- [x] PID/TID getters, signals, limits, credentials, and procfs translation.
- [x] Narrow ptrace lifecycle translation for clone, wait, process groups,
      and sessions; ordinary syscalls remain seccomp user notifications.
- [x] Process, thread, wait, signal, process-group, and procfs integration
      coverage.

**Milestone:** ✅ **PASSED** (2026-12-03) — the initial process is PID/TID 1
with PPID 0; fork returns and wait reports PID 2; a later pthread has TID 3
and TGID 1; `/proc`, positive signal targets, and process-group queries agree.

**Study material**
- `man 7 pid_namespaces`, `man 2 clone`, `man 2 wait4`, `man 2 ptrace`
- Linux `kernel/pid.c`, `kernel/fork.c`, `kernel/exit.c`
- gVisor: `pkg/sentry/kernel/pid_namespace.go`

---

## Stage 20 — Persistent Container Lifecycle and Exec

> ✅ **COMPLETE** — learning notes:
> [`docs/stages/stage-20-container-lifecycle.md`](stages/stage-20-container-lifecycle.md);
> design:
> [`docs/design/stage-20-container-lifecycle.md`](design/stage-20-container-lifecycle.md);
> implementation:
> [commit `46b6cc8`](https://github.com/provon/avisor/commit/46b6cc8).

Keep `avisor run` as the direct foreground path while adding a persistent
per-container shim that retains a Sentry and creates additional processes in
its existing virtual kernel from another CLI session.

**Concepts to learn**
- Per-container shim and Sentry ownership boundaries.
- Why a multithreaded process must not directly reuse a fork-heavy launcher.
- Unix control protocols and descriptor passing with `SCM_RIGHTS`.
- PTY allocation, terminal relay, resize propagation, and detach semantics.
- The difference between another sandbox using one rootfs and another
  process sharing one virtual kernel.

**Tasks**
- [x] Versioned per-container shim control protocol over Unix sockets.
- [x] `create`, `list`, and `delete` lifecycle commands.
- [x] Sentry-owned additional-process creation in the existing task table.
- [x] `exec` with non-interactive stdio descriptor passing.
- [x] `exec -t` with an independent PTY and terminal relay.
- [x] Lifecycle, shared-state, PID, and interactive-session tests.

**Milestone:** From a second terminal, `avisor exec -t NAME /bin/bash`
starts a shell that observes the same virtual mounts, PID namespace,
filesystem state, Unix sockets, and network stack as the running container;
the original `avisor run` behavior and test suite remain unchanged.

**Study material**
- `man 7 unix`, `man 2 recvmsg`, `man 3 openpty`, `man 4 pts`
- runc `libcontainer/container_linux.go`
- gVisor `runsc/container` and `pkg/sentry/kernel`

---

## Stage 21 — Async Sentry Runtime (tokio)

> ✅ Implemented and verified — learning document:
> [`docs/stages/stage-21-async-sentry-runtime.md`](stages/stage-21-async-sentry-runtime.md);
> design record:
> [`docs/design/stage-21-async-runtime.md`](design/stage-21-async-runtime.md).
> Supersedes the "no async runtime" architecture constraint by explicit user
> decision.
> ([commit `fa691dd`](https://github.com/provon/avisor/commit/fa691dd))

Replace the blocking worker pool, the pending-syscall reactor thread, and
the netstack pump thread with one tokio multi-thread runtime that services
every guest syscall as an async task. The Gofer stays synchronous and
single-threaded; the main thread keeps process reaping and drives shutdown.

**Concepts to learn**
- How gVisor's Go runtime maps sentry work onto goroutines (M:N scheduling)
  and what the equivalent shape looks like in Rust.
- Readiness-driven I/O on a seccomp notification fd (`AsyncFd`) when the
  dequeue ioctl cannot be made reliably non-blocking.
- Structured concurrency for syscall dispatch: one spawned task per trapped
  syscall, bounded naturally because a guest thread blocks until answered.
- Cancellation safety: exactly-once seccomp responses across task switches.
- Async boundaries: awaiting a synchronous Gofer without blocking executor
  threads, and queuing `OpenFile` clunks out of `Drop`.

**Tasks**
- [x] tokio runtime built explicitly after the supervisor's forks (no
      `#[tokio::main]`), worker threads sized to the CPU count.
- [x] Async 9P client (tokio `UnixStream`) plus a clunk queue so
      `OpenFile::drop` never blocks.
- [x] Async dispatch tree: gofer calls awaited, staging-gate wait moved to
      the blocking pool, legacy blocking read/write loops use
      `tokio::time::sleep`, unbounded host I/O moves to `spawn_blocking`.
- [x] One `AsyncFd` accept task replaces the worker pool and its dequeue
      mutex; one spawned task per notification.
- [x] Reactor and netstack pump become runtime tasks.
- [x] Shutdown drains in-flight tasks within the existing grace bounds,
      then closes the Gofer.
- [x] Full test suite green; strace comparison unchanged.

**Milestone:** ✅ **PASSED** (2026-12-04) — the entire Stage 20 test suite
(63 syscall tests + 1 trace test) passes unmodified with no worker threads:
every guest syscall is serviced by a tokio task, the Gofer remains a
synchronous single-threaded process, and `avisor run` / managed lifecycle
behavior is unchanged (native-vs-avisor spot check and a managed
`create`/`exec`/`delete` cycle verified).

**Study material**
- Tokio docs: `io::unix::AsyncFd`, `task::JoinSet`,
  `sync::{Mutex, Semaphore, Notify}`, `task::spawn_blocking`
- gVisor: `pkg/sentry/kernel` (goroutine task model), `pkg/waiter`
- `man 2 seccomp` (`SECCOMP_IOCTL_NOTIF_RECV` blocking semantics)

---

## Stage 22 — IPv6 TCP and UDP

> ✅ Implemented and verified — learning document:
> [`docs/stages/stage-22-ipv6-networking.md`](stages/stage-22-ipv6-networking.md);
> design record:
> [`docs/design/stage-22-ipv6-networking.md`](design/stage-22-ipv6-networking.md).
> ([commit `00ccf54`](https://github.com/provon/avisor/commit/00ccf54))

Extend the existing smoltcp network stack and Internet socket ABI from IPv4
to IPv4 and IPv6 on one network attachment, without proxying traffic through
the host network stack.

**Concepts to learn**
- IPv6 Ethernet Neighbor Discovery versus IPv4 ARP.
- Linux `sockaddr_in6` byte order, flow information, and scope identifiers.
- Address-family identity as immutable socket state.
- Family-specific default routes and wildcard address reporting.

**Tasks**
- [x] Enable smoltcp IPv6 and configure IPv6 CIDRs/default routes.
- [x] Merge repeated same-interface `--net` options into one dual-stack
      smoltcp interface and one host bridge descriptor.
- [x] Parse and serialize Linux x86-64 `sockaddr_in6`.
- [x] Support `AF_INET6` TCP and UDP across bind, listen, connect,
      accept, send/receive, and socket-name calls.
- [x] Preserve the existing IPv4 and IPv4 ping-socket behavior.
- [x] Verify TCP and UDP over a real IPv6 veth pair.

**Milestone:** ✅ **PASSED** — one static guest acts as both client and server
for IPv6 TCP and UDP, and a Redis-style process binds IPv6 and IPv4 wildcard
listeners on the same port after repeated `--net` configuration.

**Study material**
- `man 7 ipv6`, `man 7 ip`, `man 7 raw`
- RFC 8200 (IPv6) and RFC 4861 (Neighbor Discovery)
- Linux `include/uapi/linux/in6.h`
- gVisor: `pkg/tcpip/header/ipv6.go`, `pkg/tcpip/network/ipv6`

---

## Stage 23 — Native Shebang Script Execution

> ✅ Implemented and verified — learning document:
> [`docs/stages/stage-23-shebang-execution.md`](stages/stage-23-shebang-execution.md);
> design record:
> [`docs/design/stage-23-shebang-execution.md`](design/stage-23-shebang-execution.md).
> ([commit `3cb1ea5`](https://github.com/provon/avisor/commit/3cb1ea5))

Extend initial launch and virtual `execve(2)` from ELF-only inputs to Linux
`#!` scripts without asking a shell to interpret non-ELF files.

**Concepts to learn**
- Linux binary-format dispatch and `fs/binfmt_script.c`.
- Kernel argv rewriting versus shell command-line parsing.
- Why script and interpreter paths must both remain inside the Gofer root.
- Bounded interpreter recursion and `ENOEXEC`, `ENOENT`, and `ELOOP`.

**Tasks**
- [x] Parse Linux shebang lines from the bounded 256-byte executable prefix.
- [x] Rewrite argv with one optional interpreter argument.
- [x] Resolve initial-launch and trapped-`execve` interpreters through 9P.
- [x] Support nested interpreter scripts with a four-redirect bound.
- [x] Compare direct script launch against native Linux.
- [x] Cover rootfs resolution, nested argv order, missing interpreters, and
      interpreter cycles.

**Milestone:** ✅ **PASSED** — `avisor run SCRIPT argument` matches native
Linux argv rewriting, trapped `execve(2)` executes rootfs-confined scripts,
and malformed interpreter chains return Linux-compatible errors to the old
image.

**Study material**
- `man 2 execve`
- Linux `fs/binfmt_script.c` and `include/uapi/linux/binfmts.h`
- gVisor `pkg/sentry/fsimpl/exec`

---

## Stage 24 — Signal-Aware Wait Syscalls

> ✅ Implemented and verified — learning document:
> [`docs/stages/stage-24-signal-aware-waits.md`](stages/stage-24-signal-aware-waits.md);
> design record:
> [`docs/design/stage-24-signal-aware-waits.md`](design/stage-24-signal-aware-waits.md).
> ([commit `4ce2a15`](https://github.com/provon/avisor/commit/4ce2a15))

Complete the Post-Stage-14 roadmap's "temporary wait masks" item: the
`p*` wait syscalls now install the caller's sigmask for the duration of the
wait and restore the original per-thread mask on every exit path, closing
the unblock-then-wait race for sandboxed programs.

**Concepts to learn**
- The kernel's `set_user_sigmask`/`restore_user_sigmask` pair
  (`fs/select.c`): argument validation (`EINVAL` for a wrong `sigsetsize`,
  `EFAULT` for a bad pointer, NULL mask ignores the size), SIGKILL/SIGSTOP
  sanitization, and `pselect6`'s `{ss, ss_len}` pair indirection.
- The `TIF_RESTORE_SIGMASK` protocol: on signal interruption the delivery
  decision *and* the handler run under the temporary mask; the original
  mask is pre-loaded into `uc_sigmask` and reinstalled by `rt_sigreturn`.
- Why readiness beats a simultaneously pending signal, and why a signal
  blocked by the *temporary* mask must not interrupt the wait.
- How a deferred restore maps onto a user-space kernel whose handler runs
  inside a staged trampoline frame: a per-thread LIFO restore stack consumed
  by the CONTINUE'd `rt_sigreturn` dispatch hook.

**Implementation tasks**
- [x] `signal::parse_wait_sigmask` + `SigmaskArg`: shared validation for
      all four syscalls, native-verified on kernel 5.15.
- [x] `signal::WaitMaskSwap`: the swap guard with three restore paths —
      immediate (readiness/timeout/error), deferred-to-`rt_sigreturn`
      (signal interruption, via the `suspend_restore` handshake and the
      per-thread `sigreturn_restore` LIFO stack), and `Drop`
      (cancellation/shutdown).
- [x] Migrate `PendingPoll`, `PendingSelect`, `PendingEpollWait`, and
      `PendingSignalSuspend` onto the guard; the reactor's existing
      `deliverable_pending` checks evaluate against the swapped mask with no
      reactor changes.
- [x] Key the deferred-restore state per thread (the Stage 14 single slot
      let concurrent masked waits in one process clobber each other).
- [x] `epoll_pwait2` (nr 441): timespec-timeout variant sharing the epoll
      wait core.
- [x] Native-comparison fixture covering EINTR, timeout, blocked-signal,
      readiness-beats-signal, in-handler mask observation, and argument
      validation for all four syscalls.
- [x] Reactor starvation regression: twelve masked waits across all four
      syscalls parked past the worker-pool ceiling.

**Milestone:** ✅ **PASSED** (2026-12-04) — `wait_sigmask` matches native
Linux byte for byte on EINTR, timeout, mask restoration, in-handler mask
observation, and `EINVAL`/`EFAULT` validation for `ppoll`, `pselect6`,
`epoll_pwait`, and `epoll_pwait2`; `wait_sigmask_reactor` parks twelve
masked waits beyond the eight-worker ceiling while an unrelated trapped
`clock_gettime` stays fast, and every waiter wakes with `EINTR`, runs its
handler, and observes the pre-wait mask restored.

**Study material**
- `man 2 ppoll`, `man 2 pselect6`, `man 2 epoll_pwait`, `man 2 sigsuspend`
- Linux `fs/select.c` (`set_user_sigmask`, `restore_user_sigmask`),
  `kernel/signal.c` (`set_restore_sigmask`, `sigmask_to_save`)
- gVisor: `pkg/sentry/syscalls/linux/sys_poll.go` (`BlockAndSwap`)

---

## Stage 25 — Event-Driven Reactor Wakeups

> ✅ Implemented and verified — learning document:
> [`docs/stages/stage-25-event-driven-reactor.md`](stages/stage-25-event-driven-reactor.md);
> design record:
> [`docs/design/stage-25-event-driven-reactor.md`](design/stage-25-event-driven-reactor.md).
> ([commit `58d62a2`](https://github.com/provon/avisor/commit/58d62a2))

Replace the pending-syscall reactor's two-millisecond full scan with explicit
state-transition notifications, deadline sleeps, and host descriptor
readiness while preserving its single-owner exactly-once response contract.

**Concepts to learn**
- Native wait queues and gVisor's `pkg/waiter` registration/notification
  model.
- Lost-wakeup prevention with a generation sampled around waiter
  registration.
- The difference between protocol timers and readiness polling.
- Cancellation-safe host descriptor registration with owned duplicates.

**Tasks**
- [x] Add a sandbox-wide readiness generation and Tokio notification.
- [x] Publish virtual-state changes after syscall dispatch and reactor
      completion.
- [x] Wake for actual smoltcp packet/protocol progress without forwarding
      idle protocol ticks.
- [x] Arm the nearest sleep/poll/connect/timerfd/interval-timer deadline.
- [x] Register inherited host descriptors through Tokio `AsyncFd`.
- [x] Verify an idle pending syscall is not repeatedly swept.
- [x] Re-run the existing pending-reactor and signal-mask regressions.

**Milestone:** ✅ **PASSED** (2026-12-04) — a pipe read remains pending for
250 milliseconds without the former two-millisecond scans, then completes
from an explicit pipe-write wake. Existing pending pipe, socket, poll-family,
timer, signal, and host-fd waits retain their exactly-once completion and
cancellation behavior.

**Study material**
- `man 2 poll`, `man 2 epoll_wait`, `man 7 pipe`, `man 7 signal`
- Linux `include/linux/wait.h`, `kernel/sched/wait.c`, `fs/select.c`
- gVisor `pkg/waiter`
- Tokio `sync::Notify`, `io::unix::AsyncFd`, and `time::sleep`

---

## Post-Stage-25 Groundwork: Address-Space Model

Checkpoint/restore needs the Sentry to describe an address space before it can
move one. The first increment is implemented: a descriptive VMA table inside
`AddressSpace` (formerly `ToyMemory`), heap-growth zeroing that matches
Linux's unmap-above-the-break behavior, and bookkeeping for every materialized
`mmap`/`mprotect`/`mremap`/shared mapping. Design record:
[`docs/design/address-space-model.md`](design/address-space-model.md).

---

## Stage 26 — HTTPS Egress Mediation

> ✅ Milestone 1 implemented and verified — design record (with the
> implementation decisions):
> [`docs/design/https-egress-mediation.md`](design/https-egress-mediation.md);
> learning document:
> [`docs/stages/stage-26-https-egress-mediation.md`](stages/stage-26-https-egress-mediation.md).
> ([commit `5ef2b22`](https://github.com/provon/avisor/commit/5ef2b22))

Let a sandboxed application call an approved HTTPS API without holding the
upstream credential: a host-side gateway terminates the guest's proxied TLS,
validates every request against a configured route, injects or replaces the
credential header, and forwards over a separately verified TLS connection —
while the Sentry's default-deny egress policy makes the gateway the only
reachable peer.

**Concepts to learn**
- Why TCP mediation and HTTP inspection are different operations: header
  injection requires the client to trust a proxy CA, the proxy to terminate
  client TLS, and a second, verified TLS session upstream.
- The forward-proxy `CONNECT` handshake and per-request authority
  validation (tunnel authority vs TLS SNI vs HTTP `Host`), including on
  reused keep-alive connections.
- Credential-injection patterns: route-level **inject** (strip duplicates,
  set one) versus **replace** (a sandbox-scoped placeholder the SDK carries
  instead of the token), and why unknown placeholders must be refused.
- Default-deny egress as the enforcement half: client routing configuration
  is not enforcement.
- Secrets hygiene: the CA private key and upstream token never enter the
  rootfs, the guest environment, CLI arguments, or logs.

**Implementation tasks**
- [x] `avisor-egress` crate: config parsing, rcgen CA + per-host leaf
      issuance, bounded HTTP/1.1 head parsing/rewriting, inject/replace
      rules, and the CONNECT→TLS→validate→inject→verified-upstream relay
      (blocking threads, connection/head/lifetime bounds).
- [x] Supervisor spawn: Gofer-style fork before container preparation, a
      socketpair handshake carrying only the public CA certificate, and
      EOF-driven teardown.
- [x] Container wiring: `--egress FILE`, the CA `BindFile` at
      `/etc/ssl/certs/avisor-egress-ca.pem` **and** appended to the rootfs's
      system CA bundle (no `SSL_CERT_FILE` needed), removal of inherited
      proxy environment variables, and the guest egress policy from the
      handshake.
- [x] `EgressPolicy` in the Sentry: `connect(2)` and datagram sends limited
      to the gateway address (`EPERM` otherwise); `Open` without `--egress`.
- [x] End-to-end verification with a local TLS upstream and a synthetic
      token: injection, replacement, authority refusal, relayed redirects,
      direct-egress denial, and token hygiene.

**Milestone:** ✅ **PASSED** (2026-12-04) — a sandboxed curl keeps its
original API URL and calls the allowed route without the upstream token and
without any proxy or CA environment configuration in transparent mode (the
Sentry's policy DNS and destination mapping select the gateway, while the
gateway CA rides the system bundle); the upstream sees
exactly one injected header even when the client sends duplicates; wrong
authorities, wrong placeholders, and direct egress fail without a
credential-bearing upstream request; redirects are relayed, not followed;
the token appears in neither the guest environment nor the gateway logs.

**Follow-up:** transparent mode uses in-Sentry policy DNS and exact TCP
destination mappings over a dedicated TAP. Applications keep their URLs
without proxy environment variables; Avisor removes inherited proxy
variables whenever egress mediation is active. DNS does not bind a host
port, so a preconfigured user-owned TAP supports rootless launch. See
[`docs/design/https-egress-mediation.md`](design/https-egress-mediation.md#milestone-2-transparent-mediation)
for setup and limitations.

**Study material**
- `man 2 connect`, RFC 9112 (HTTP/1.1 messaging), RFC 8446 (TLS 1.3)
- OpenShell `crates/openshell-supervisor-network/src/l7/` (the reference
  pipeline) and `docs/design/https-egress-mediation.md`
- rustls server/client configuration and rcgen certificate issuance

---

## Stage 27 — Scripted Egress Policies

> ✅ Milestone 1 implemented and verified — design doc:
> [`docs/design/egress-scripting.md`](design/egress-scripting.md);
> learning document:
> [`docs/stages/stage-27-egress-scripting.md`](stages/stage-27-egress-scripting.md).

Let business teams own egress traffic rules as external scripts: a per-route
Lua hook behind the gateway's declarative route table that switches traffic
on and off (method, path, header rules) and rewrites request heads (inject
auth tokens from host-side secrets, add or delete headers) — without the
sandbox ever holding the secret material and without new gateway code per
rule.

**Concepts to learn**
- Why the proxy world standardizes on embedded scripting for traffic policy
  (Envoy's Lua filter, OpenResty/Kong/APISIX), and how a declarative filter
  chain plus a scripted escape hatch divides security boundary from business
  policy.
- Embedding a sandboxed interpreter: library allow-listing (`string`,
  `table`, `math`, `utf8` only), removing file-reading base functions
  (`dofile`, `loadfile`), read-only tables via metatables, instruction-count
  hooks as a CPU budget, and allocator memory caps.
- Fail-closed policy design: every script error, budget exhaustion, or
  contract violation is a local denial, never a fallback to unscripted
  forwarding.
- Trust partitioning of headers: gateway-owned authority/framing fields
  (`host`, `content-length`, `transfer-encoding`, `connection`) versus
  script-owned business headers, and why the split must be enforced rather
  than documented.
- Lua 5.4 from Rust via `mlua`: state-per-connection lifecycles on a
  thread-per-connection proxy, refcounted table handles, and error hygiene
  (keeping script values out of security logs).

**Implementation tasks**
- [x] `script.rs` in `avisor-egress`: `ScriptDef` (startup-validated source
      plus secret files), a per-connection sandboxed `Vm` (restricted
      libraries, `dofile`/`loadfile` removed, read-only `secrets`, 200k
      instruction budget, 1 MiB memory cap, `print` routed to the gateway
      log), and the `on_request` contract (`allow` with header write-back,
      `deny` with status/body, everything else 502).
- [x] Header write-back semantics: lowercase exposure with RFC 9110 §5.3
      comma-joining, byte-identical pass-through of untouched headers,
      first-occurrence position/casing for changed ones, sorted appends for
      new ones, CR/LF rejection, and immutable gateway-owned headers.
- [x] Config: `mode = script` with `script = FILE` and repeatable
      `secret NAME = FILE` entries; strict key discipline in both directions
      (declarative keys rejected in script mode and vice versa); `header`
      moved into the `inject`/`replace` mode variants.
- [x] Proxy wiring: an `Inspector` per route (token vs script), one Lua VM
      per connection, deny responses with script-provided status/body, and
      log lines that name the route but never carry script values.
- [x] Verification: 14 unit tests on the contract and sandbox, plus
      `tests/syscalls.rs::stage27_scripted_egress_policy_gates_and_rewrites`
      driving the real gateway (scripted credential rewrite seen upstream
      exactly once, path/method gates with no upstream request, a
      sandbox-escaping script failing closed with 502, token hygiene).

**Milestone:** ✅ **PASSED** (2026-12-06) — a sandboxed curl calls the
scripted route and the upstream sees exactly the headers the business policy
produced (one credential from `secrets`, an added tenant header, a deleted
tracking header); requests outside the policy's method/path rules are denied
with the script's status and body and never reach the upstream; a script
that touches `io` fails closed with 502; the token appears in neither the
guest environment nor the gateway logs.

**Follow-up (not built):** response-side hooks (`on_response`), hot reload,
cross-connection state (rate limiting across connections), and a JS engine
backend behind the same hook trait if business teams ever need it.

**Study material**
- Envoy `source/extensions/filters/http/lua/` (the reference design) and
  `docs/design/egress-scripting.md`
- `mlua` documentation (sandboxing, hooks, memory limits) and the Lua 5.4
  manual §6 (standard libraries — what each flag exposes)
- RFC 9110 §5.3 (field-line combining) for the header-table semantics

---

## Stage 28 — Multi-Route Transparent Egress

> ✅ Milestone 3 implemented and verified — design record (Milestone 3
> section):
> [`docs/design/https-egress-mediation.md`](design/https-egress-mediation.md);
> learning document:
> [`docs/stages/stage-28-multi-route-transparent-egress.md`](stages/stage-28-multi-route-transparent-egress.md).

Generalize transparent egress from Milestone 2's single static mapping to
any number of approved domains with zero client configuration and zero
address bookkeeping: `transparent = true` in the gateway config (no
`synthetic_ip` needed — the pool base defaults to 198.18.0.1), and every
`[[route]]` is reachable by its own name.

**Concepts to learn**
- Why the synthetic address is a *trusted identity carrier*: DNS answers
  and connect mappings both live in the Sentry, so the name→address binding
  is established by trusted components at resolution time and cannot be
  forged by guest bytes — unlike SNI or HTTP Host, which the design forbids
  authorizing credentials from.
- The per-sandbox address pool: allocation on first resolution, stability
  per name, and the never-recycle rule (a stale guest DNS cache must not be
  able to steer one route's traffic into another route's credential).
- The trusted ingress prefix (`AVISOR-DST <host> <port>`): why the gateway
  may believe it (the guest cannot open a raw connection to the listener —
  the egress policy refuses it — so every accepted connection arrived
  through the Sentry's mapping path), and how the netstack guarantees the
  prefix precedes all guest bytes even for non-blocking connects (flush
  before send, "no room" until queued).
- Byte-exact protocol plumbing: replaying the bytes read past the prefix
  line into the TLS session (`PrefixedStream`), because the ClientHello can
  arrive in the same segment.
- Handshake framing: a terminator line (`END`) so a partial stream read can
  never be mistaken for a complete route list.

**Implementation tasks**
- [x] Config: `transparent = true` mode switch; `synthetic_ip` demoted to
      optional pool base (default `198.18.0.1`) and still implying the mode
      for Milestone-2 compatibility; single-route and port-443 restrictions
      dropped (hostname routes on any port).
- [x] Gateway: `TRANSPARENT <base>` + `ROUTE <host> <port>`* + `END`
      handshake; transparent ingress reads the bounded `AVISOR-DST` prefix,
      selects the route from its own config, and replays leftover bytes
      into TLS.
- [x] Sentry: `SyntheticPool` (append-only name↔address map behind the
      policy), pool-backed policy DNS (A per approved name, NODATA for
      AAAA, NXDOMAIN otherwise), `tcp_target` returning the wire endpoint
      plus the route's prefix, and port-dimension enforcement at connect.
- [x] Netstack: `tcp_connect_start` accepts the prefix; `tcp_send_once`
      flushes it before any guest byte (partial writes resume, close/abort
      drop it).
- [x] Verification: unit tests for pool stability, prefix construction,
      EPERM boundaries, and DNS wire behavior; stage26's single-route test
      passing unchanged on the new machinery; and
      `tests/syscalls.rs::stage28_multi_route_transparent_egress` (two
      hostnames, distinct pool addresses, per-route credentials observed at
      the upstream, NXDOMAIN for unapproved names, EPERM for the listener
      and unmapped ports, token hygiene).

**Milestone:** ✅ **PASSED** (2026-12-06) — two approved hostnames share
one transparent gateway with no proxy configuration and no configured
synthetic address: each resolves to its own stable pool address, each
route's upstream sees exactly its own credential, unapproved names do not
resolve, connections to the gateway listener or to unmapped ports fail with
`EPERM`, and `getpeername(2)` reports the synthetic peer.

**Follow-up (not built):** DNS over TCP, IPv6 synthetic addresses,
wildcard-free name sets only (exact hosts by design), shared-link
authentication, managed-container lifecycle, and per-connection policy
reload.

**Study material**
- `docs/design/https-egress-mediation.md` (Milestones 2–3) and RFC 2544
  §8.1 (why 198.18.0.0/15 is safe to use as synthetic space)
- Clash/sing-box "fake-ip" mode (the same DNS-to-mapping technique in a
  consumer proxy) and HAProxy's PROXY protocol (the same trusted-prefix
  idea between trusted hops)
- smoltcp TCP socket states (where the prefix flush must hook)

---

## Working Agreements for Every Stage

1. **One subsystem at a time** — finish the milestone before starting the next stage.
2. **Explain-then-build** — each new subsystem starts with a short written explanation
   of the native mechanism and gVisor's approach before any code lands.
3. **Tests travel with syscalls** — no handler lands without an integration test and a
   `docs/syscalls.md` entry.
4. **Trace-driven validation** — compare behavior against `strace` of the native binary.
5. **Comments are part of the deliverable** — per `AGENTS.md`, every module and public
   item documents what it virtualizes, the gVisor counterpart, and every `unsafe`
   invariant.
