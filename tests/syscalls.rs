//! Per-syscall integration tests (Stage 1).
//!
//! Each test builds a static fixture from `tests/programs/`, runs it under
//! `avisor run`, and asserts on output and exit status — the same binary
//! is also run natively where useful, so we compare against real Linux
//! behavior rather than against our own assumptions (`AGENTS.md` rule 4).
//!
//! Fixtures are compiled with `cc -static`; if no C compiler is available
//! the tests skip themselves (CI/dev boxes for this project are expected to
//! have one — the skip exists so `cargo test` stays usable elsewhere).

use std::io;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Where fixture binaries are built: a per-test-process temp directory.
fn fixture_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("avisor-tests-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create fixture dir");
    dir
}

/// Compile `tests/programs/<name>.c` to a static binary, returning its path.
/// Returns `None` (test skips) when no C compiler exists.
///
/// Each call compiles to a unique output path: tests run in parallel, and
/// two `cc` invocations writing the same file (or one test exec'ing a binary
/// another is rewriting) fails nondeterministically.
fn build_fixture(name: &str) -> Option<PathBuf> {
    if Command::new("cc")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_err()
    {
        eprintln!("SKIP: no `cc` available to build fixture {name}");
        return None;
    }
    static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/programs")
        .join(format!("{name}.c"));
    let out = fixture_dir().join(format!("{name}-{unique}"));
    let status = Command::new("cc")
        .args(["-static", "-O2", "-o"])
        .arg(&out)
        .arg(&src)
        .status()
        .expect("run cc");
    assert!(status.success(), "cc failed for {name}");
    Some(out)
}

/// Compile a dynamically linked fixture so Stage 6 exercises `PT_INTERP`
/// and the file-backed `mmap(2)` sequence used by the system dynamic loader.
fn build_dynamic_fixture(name: &str) -> Option<PathBuf> {
    if Command::new("cc")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_err()
    {
        eprintln!("SKIP: no `cc` available to build dynamic fixture {name}");
        return None;
    }
    static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/programs")
        .join(format!("{name}.c"));
    let output = fixture_dir().join(format!("{name}-dynamic-{unique}"));
    let status = Command::new("cc")
        .args(["-O2", "-o"])
        .arg(&output)
        .arg(&source)
        .status()
        .expect("run cc");
    assert!(status.success(), "cc failed for dynamic fixture {name}");
    Some(output)
}

/// Run `avisor run [--root DIR] <binary> [args…]` with a timeout;
/// returns (stdout, stderr, exit code).
fn run_mv(binary: &Path, root: Option<&Path>, args: &[&str]) -> (String, String, i32) {
    run_mv_flags(binary, root, &[], args)
}

/// [`run_mv`] with extra `avisor run` flags (the Stage 16 container flags).
fn run_mv_flags(
    binary: &Path,
    root: Option<&Path>,
    flags: &[&str],
    args: &[&str],
) -> (String, String, i32) {
    let avisor = env!("CARGO_BIN_EXE_avisor");
    let mut cmd = Command::new(avisor);
    cmd.arg("run");
    if let Some(root) = root {
        cmd.arg("--root").arg(root);
    }
    cmd.args(flags);
    cmd.arg(binary).args(args);
    let child = cmd
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn avisor");

    collect_sandbox(child, Duration::from_secs(15))
}

/// Bound sandbox runs and give the supervisor a chance to reap forked tasks.
fn collect_sandbox(mut child: std::process::Child, timeout: Duration) -> (String, String, i32) {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().expect("try_wait") {
            Some(_status) => {
                let out = child.wait_with_output().expect("collect output");
                let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
                let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
                return (stdout, stderr, _status.code().unwrap_or(-1));
            }
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            None => {
                // SAFETY: negative PID addresses the test command's private
                // process group, not the test runner's group.
                unsafe { libc::kill(-(child.id() as i32), libc::SIGTERM) };
                let cleanup_deadline = Instant::now() + Duration::from_secs(5);
                while matches!(child.try_wait(), Ok(None)) && Instant::now() < cleanup_deadline {
                    std::thread::sleep(Duration::from_millis(20));
                }
                let _ = child.kill();
                let _ = child.wait();
                panic!("sandbox timed out");
            }
        }
    }
}

/// Return every current Linux descendant of `root`, using the kernel's
/// per-task `children` list. Tests use host IDs only from outside Avisor;
/// guest output contains virtual IDs after Stage 19.
fn host_descendants(root: i32) -> Vec<i32> {
    let mut descendants = Vec::new();
    let mut pending = vec![root];
    while let Some(parent) = pending.pop() {
        let path = format!("/proc/{parent}/task/{parent}/children");
        let Ok(children) = std::fs::read_to_string(path) else {
            continue;
        };
        for child in children
            .split_whitespace()
            .filter_map(|value| value.parse::<i32>().ok())
        {
            descendants.push(child);
            pending.push(child);
        }
    }
    descendants
}

/// Run `avisor run <binary>` with a timeout; returns (stdout, exit code).
fn run_in_sandbox(binary: &Path) -> (String, i32) {
    let (stdout, stderr, code) = run_mv(binary, None, &[]);
    if code != 0 {
        eprintln!("--- sandbox stderr ---\n{stderr}");
    }
    (stdout, code)
}

/// Run a binary natively (the ground truth for comparison).
fn run_natively(binary: &Path) -> (String, i32) {
    let out = Command::new(binary).output().expect("run native");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

/// Stage 1 milestone: a static "hello world" prints and exits with the right
/// code — matching native execution exactly.
#[test]
fn hello_world_prints_and_exits() {
    let Some(bin) = build_fixture("hello") else {
        return;
    };

    let (native_out, native_code) = run_natively(&bin);
    let (sandbox_out, sandbox_code) = run_in_sandbox(&bin);

    assert_eq!(
        sandbox_out, native_out,
        "stdout must match native execution"
    );
    assert_eq!(
        sandbox_code, native_code,
        "exit code must match native execution"
    );
    assert_eq!(sandbox_out, "hello from sandbox\n");
    assert_eq!(sandbox_code, 42);
}

/// The toy allocator: brk growth, shrink/re-grow zeroing, and
/// mmap/munmap/realloc, all writable.
#[test]
fn memory_syscalls_use_the_toy_allocator() {
    let Some(bin) = build_fixture("mem") else {
        return;
    };

    let (sandbox_out, sandbox_code) = run_in_sandbox(&bin);

    assert_eq!(sandbox_out, "mem ok\n");
    assert_eq!(sandbox_code, 0);
}

/// Modern runtimes reserve large sparse address regions and JITs transition
/// anonymous pages to executable permissions.
#[test]
fn large_sparse_mmap_and_jit_protection_work() {
    let Some(bin) = build_fixture("large_mmap") else {
        return;
    };
    let native = run_natively(&bin);
    assert_eq!(native, ("large mmap ok\n".into(), 0));
    assert_eq!(run_in_sandbox(&bin), native);
}

/// Exit-code propagation without any output at all: the Stage 0 `run`
/// behavior, still intact through the Stage 1 rewrite.
#[test]
fn exit_code_propagates() {
    let Some(bin) = build_fixture("hello") else {
        return;
    };
    let (_out, code) = run_in_sandbox(&bin);
    assert_eq!(code, 42);
}

/// A malformed binary must be rejected by the loader, not crash the sentry.
#[test]
fn loader_rejects_garbage() -> io::Result<()> {
    let bogus = fixture_dir().join("not-an-elf");
    std::fs::write(&bogus, b"definitely not an elf")?;
    let avisor = env!("CARGO_BIN_EXE_avisor");
    let out = Command::new(avisor).arg("run").arg(&bogus).output()?;
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error"), "expected an error, got: {stderr}");
    Ok(())
}

/// Stage 6 milestone: the loader follows `PT_INTERP`, and `ld.so` maps libc
/// through Gofer-backed file snapshots before the program reaches `main`.
#[test]
fn dynamic_hello_loads_interpreter_and_libc() {
    let Some(binary) = build_dynamic_fixture("dynamic_hello") else {
        return;
    };

    let (native_out, native_code) = run_natively(&binary);
    let (sandbox_out, sandbox_code) = run_in_sandbox(&binary);

    assert_eq!(
        sandbox_out, native_out,
        "stdout must match native execution"
    );
    assert_eq!(
        sandbox_code, native_code,
        "exit code must match native execution"
    );
    assert_eq!(sandbox_out, "dynamic hello\n");
    assert_eq!(sandbox_code, 23);
}

// ---------------------------------------------------------------------------
// Stage 2: file-system virtualization
// ---------------------------------------------------------------------------

/// Build (once) a rootfs fixture directory with a few known files, returning
/// its path. Shared across tests (usage is read-only). Layout:
///   etc/hostname      "avisor-host\n"
///   etc/motd          "welcome\n"
///   bin/              (empty dir)
///   evil -> /etc      (absolute symlink: the confinement trap)
fn build_rootfs() -> &'static Path {
    static ROOTFS: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    ROOTFS.get_or_init(|| {
        let root = fixture_dir().join("rootfs");
        std::fs::create_dir_all(root.join("etc")).expect("mkdir etc");
        std::fs::create_dir_all(root.join("bin")).expect("mkdir bin");
        std::fs::write(root.join("etc/hostname"), "avisor-host\n").unwrap();
        std::fs::write(root.join("etc/motd"), "welcome\n").unwrap();
        // The escape attempt: an absolute symlink pointing at the HOST's /etc.
        let _ = std::fs::remove_file(root.join("evil"));
        std::os::unix::fs::symlink("/etc", root.join("evil")).expect("symlink evil");
        root
    })
}

/// Copy a fixture binary into the sandbox root and return its container
/// path. The program path is resolved INSIDE --root (container semantics),
/// so tests that run with a root must place the binary there first.
fn stage_in_root(root: &Path, bin: &Path) -> PathBuf {
    let name = bin.file_name().unwrap();
    let dir = root.join("bin");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(bin, dir.join(name)).unwrap();
    Path::new("/bin").join(name)
}

/// The Stage 2 milestone: `cat /etc/motd` inside the sandbox reads the
/// file from the sandbox root, matching native `cat` on the same file.
/// (Until Stage 16 this read /etc/hostname; that file is now a managed
/// container file — injected by the runtime like Docker's — so the gofer
/// read is exercised on an unmanaged file instead.)
#[test]
fn cat_reads_file_through_gofer() {
    let Some(cat) = build_fixture("cat") else {
        return;
    };
    let root = build_rootfs();
    let cat = stage_in_root(root, &cat);

    let (out, _err, code) = run_mv(&cat, Some(root), &["/etc/motd"]);
    assert_eq!(code, 0);
    assert_eq!(out, "welcome\n");

    // Ground truth: native cat on the same file.
    let native = Command::new("cat")
        .arg(root.join("etc/motd"))
        .output()
        .unwrap();
    assert_eq!(out, String::from_utf8_lossy(&native.stdout));
}

/// The milestone's other half: `ls /` inside the sandbox lists the rootfs.
#[test]
fn ls_lists_sandbox_root() {
    let Some(ls) = build_fixture("ls") else {
        return;
    };
    let root = build_rootfs();
    let ls = stage_in_root(root, &ls);

    let (out, _err, code) = run_mv(&ls, Some(root), &["/"]);
    assert_eq!(code, 0);
    assert_eq!(out, "bin\netc\nevil\n");
}

/// Confinement, attempt 1: `..` cannot climb out of the sandbox root. The
/// host's /etc/passwd exists; if the sandbox could reach it, cat would
/// succeed. It must fail instead.
#[test]
fn dotdot_cannot_escape_root() {
    let Some(cat) = build_fixture("cat") else {
        return;
    };
    let root = build_rootfs();
    let cat = stage_in_root(root, &cat);

    let (out, _err, code) = run_mv(&cat, Some(root), &["../../../../etc/passwd"]);
    assert_ne!(code, 0, "escaping via .. must fail");
    assert!(!out.contains("root:"), "host /etc/passwd leaked: {out}");
}

/// Confinement, attempt 2: an absolute symlink inside the rootfs (`evil ->
/// /etc`) must resolve *inside* the root (`/etc` of the sandbox), never to
/// the host's /etc. The sandbox has no etc/passwd, so cat must fail.
#[test]
fn absolute_symlink_cannot_escape_root() {
    let Some(cat) = build_fixture("cat") else {
        return;
    };
    let root = build_rootfs();
    let cat = stage_in_root(root, &cat);

    let (out, _err, code) = run_mv(&cat, Some(root), &["/evil/passwd"]);
    assert_ne!(code, 0, "escaping via absolute symlink must fail");
    assert!(
        !out.contains("root:"),
        "host /etc/passwd leaked through symlink: {out}"
    );
}

/// Relative paths resolve against the sandbox's virtual cwd (which starts
/// at the root).
#[test]
fn relative_paths_resolve_from_virtual_cwd() {
    let Some(cat) = build_fixture("cat") else {
        return;
    };
    let root = build_rootfs();
    let cat = stage_in_root(root, &cat);

    let (out, _err, code) = run_mv(&cat, Some(root), &["etc/motd"]);
    assert_eq!(code, 0);
    assert_eq!(out, "welcome\n");
}

// ---------------------------------------------------------------------------
// Stage 3: network stack
// ---------------------------------------------------------------------------

/// Run a command, returning success; helper for the veth plumbing.
fn run_ok(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// A veth pair for network tests: host side has `<subnet>.1/30`, the sandbox
/// side is left unconfigured (the netstack uses its MAC and `<subnet>.2`).
/// Tears itself down on Drop.
struct VethPair {
    host: String,
    sandbox: String,
    subnet: String,
}

impl VethPair {
    /// Create and configure a pair. Returns `None` (test skips) when sudo or
    /// iproute2 are unavailable.
    fn setup(tag: &str, subnet: &str) -> Option<Self> {
        if !run_ok("sudo", &["-n", "true"]) || !run_ok("ip", &["-V"]) {
            eprintln!("SKIP: network tests need passwordless sudo and iproute2");
            return None;
        }
        // Interface names are capped at 15 bytes: mv<pid-low-hex><tag>[hs].
        let base = format!("mv{:x}{tag}", std::process::id() & 0xffff);
        let pair = VethPair {
            host: format!("{base}h"),
            sandbox: format!("{base}s"),
            subnet: subnet.to_string(),
        };
        let ok = run_ok(
            "sudo",
            &[
                "-n",
                "ip",
                "link",
                "add",
                &pair.host,
                "type",
                "veth",
                "peer",
                "name",
                &pair.sandbox,
            ],
        ) && run_ok("sudo", &["-n", "ip", "link", "set", &pair.host, "up"])
            && run_ok("sudo", &["-n", "ip", "link", "set", &pair.sandbox, "up"])
            && run_ok(
                "sudo",
                &[
                    "-n",
                    "ip",
                    "addr",
                    "add",
                    &format!("{subnet}.1/30"),
                    "dev",
                    &pair.host,
                ],
            );
        if !ok {
            eprintln!("SKIP: veth setup failed");
            let _ = run_ok("sudo", &["-n", "ip", "link", "del", &pair.host]);
            return None;
        }
        Some(pair)
    }

    /// The `--net` spec for the sandbox side.
    fn net_spec(&self) -> String {
        format!("{}={subnet}.2/30", self.sandbox, subnet = self.subnet)
    }
}

impl Drop for VethPair {
    fn drop(&mut self) {
        // Deleting one end removes the pair.
        let _ = run_ok("sudo", &["-n", "ip", "link", "del", &self.host]);
    }
}

/// An IPv6 veth pair: the host owns `prefix::1/64` and smoltcp owns
/// `prefix::2/64` on the otherwise unconfigured peer.
struct Ipv6VethPair {
    host: String,
    sandbox: String,
    prefix: String,
}

impl Ipv6VethPair {
    /// Create one IPv6-only test link.
    ///
    /// Returns `None` when passwordless sudo or iproute2 is unavailable.
    fn setup(tag: &str, prefix: &str) -> Option<Self> {
        if !run_ok("sudo", &["-n", "true"]) || !run_ok("ip", &["-V"]) {
            eprintln!("SKIP: IPv6 network tests need passwordless sudo and iproute2");
            return None;
        }
        let base = format!("m6{:x}{tag}", std::process::id() & 0xffff);
        let pair = Self {
            host: format!("{base}h"),
            sandbox: format!("{base}s"),
            prefix: prefix.to_string(),
        };
        let host_address = format!("{prefix}::1/64");
        let ok = run_ok(
            "sudo",
            &[
                "-n",
                "ip",
                "link",
                "add",
                &pair.host,
                "type",
                "veth",
                "peer",
                "name",
                &pair.sandbox,
            ],
        ) && run_ok("sudo", &["-n", "ip", "link", "set", &pair.host, "up"])
            && run_ok("sudo", &["-n", "ip", "link", "set", &pair.sandbox, "up"])
            && run_ok(
                "sudo",
                &[
                    "-n",
                    "ip",
                    "-6",
                    "addr",
                    "add",
                    &host_address,
                    "dev",
                    &pair.host,
                    "nodad",
                ],
            );
        if !ok {
            eprintln!("SKIP: IPv6 veth setup failed");
            let _ = run_ok("sudo", &["-n", "ip", "link", "del", &pair.host]);
            return None;
        }
        Some(pair)
    }

    /// Return the sandbox-side IPv6 network specification.
    fn net_spec(&self) -> String {
        format!("{}={}::2/64", self.sandbox, self.prefix)
    }

    /// Return the host endpoint's IPv6 address.
    fn host_ip(&self) -> String {
        format!("{}::1", self.prefix)
    }
}

impl Drop for Ipv6VethPair {
    fn drop(&mut self) {
        let _ = run_ok("sudo", &["-n", "ip", "link", "del", &self.host]);
    }
}

/// A host-side server process, killed on Drop.
struct ServerGuard(std::process::Child);

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Wait until a TCP port accepts connections (server readiness).
fn wait_for_port(ip: &str, port: u16) -> bool {
    let addr = format!("{ip}:{port}");
    for _ in 0..250 {
        if std::net::TcpStream::connect(&addr).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

/// Run avisor with networking. `use_sudo` is required for the
/// AF_PACKET backend (CAP_NET_RAW); the tap backend runs WITHOUT it.
fn run_mv_net_opts(
    binary: &Path,
    net_spec: &str,
    args: &[&str],
    use_sudo: bool,
) -> (String, String, i32) {
    run_mv_net_root(binary, net_spec, args, use_sudo, None)
}

/// [`run_mv_net_opts`] with an optional sandbox `--root`.
fn run_mv_net_root(
    binary: &Path,
    net_spec: &str,
    args: &[&str],
    use_sudo: bool,
    root: Option<&Path>,
) -> (String, String, i32) {
    let avisor = env!("CARGO_BIN_EXE_avisor");
    let mut cmd = if use_sudo {
        let mut c = Command::new("sudo");
        c.arg("-n").arg(avisor);
        c
    } else {
        Command::new(avisor)
    };
    cmd.arg("run");
    if let Some(root) = root {
        cmd.arg("--root").arg(root);
    }
    cmd.arg("--net").arg(net_spec);
    cmd.arg(binary).args(args);
    let child = cmd
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn avisor");

    collect_sandbox(child, Duration::from_secs(30))
}

/// Run Avisor with multiple addresses on one network attachment.
fn run_mv_net_specs(
    binary: &Path,
    net_specs: &[&str],
    args: &[&str],
    use_sudo: bool,
) -> (String, String, i32) {
    let avisor = env!("CARGO_BIN_EXE_avisor");
    let mut command = if use_sudo {
        let mut command = Command::new("sudo");
        command.arg("-n").arg(avisor);
        command
    } else {
        Command::new(avisor)
    };
    command.arg("run");
    for spec in net_specs {
        command.arg("--net").arg(spec);
    }
    command
        .arg(binary)
        .args(args)
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = command.spawn().expect("spawn dual-stack avisor");
    collect_sandbox(child, Duration::from_secs(20))
}

// ---------------------------------------------------------------------------
// Stage 4: processes, signals and event-driven servers
// ---------------------------------------------------------------------------

/// Real wait4(2) must preserve exit codes and report ECHILD after reaping.
#[test]
fn stage4_fork_and_wait_match_linux() {
    let Some(bin) = build_fixture("fork_wait") else {
        return;
    };
    let native = run_natively(&bin);
    assert_eq!(native, ("fork ok\n".into(), 0));
    assert_eq!(run_in_sandbox(&bin), native);
}

/// `close_range` must operate on sparse virtual descriptors without scanning
/// to `UINT_MAX`; APT/GnuPG use it to avoid a million individual close calls.
#[test]
fn stage25_close_range_closes_sparse_virtual_descriptors() {
    let Some(bin) = build_fixture("close_range") else {
        return;
    };
    let native = run_natively(&bin);
    assert_eq!(native, ("close range ok\n".into(), 0));
    assert_eq!(run_in_sandbox(&bin), native);
}

/// APT preserves downloaded index timestamps with legacy `utimes(2)`.
#[test]
fn stage25_utimes_updates_gofer_backed_timestamps() {
    let Some(bin) = build_fixture("utimes") else {
        return;
    };
    let native = run_natively(&bin);
    assert_eq!(native, ("utimes ok\n".into(), 0));
    assert_eq!(run_in_sandbox(&bin), native);
}

/// GNU tar finalizes extracted directories through descriptor-target
/// `utimensat(fd, NULL, ...)` followed by `fchmod(fd, ...)`. Both operations
/// must mutate the Gofer-pinned inode rather than trying to read a null path.
#[test]
fn stage25_fd_target_metadata_matches_linux() {
    let Some(bin) = build_fixture("fd_metadata") else {
        return;
    };
    let native = run_natively(&bin);
    assert_eq!(native, ("fd metadata ok\n".into(), 0));
    assert_eq!(run_in_sandbox(&bin), native);
}

/// A redirected child exec must not corrupt or indefinitely suspend its
/// vfork parent. This matches the shell helper path used by apt-key.
#[test]
fn stage19_vfork_exec_uses_safe_host_fork_semantics() {
    let Some(bin) = build_fixture("vfork_exec") else {
        return;
    };
    let native = run_natively(&bin);
    assert_eq!(native, ("vfork exec ok\n".into(), 0));
    assert_eq!(run_in_sandbox(&bin), native);
}

/// Broad waits must reap an eligible child even while other ptrace-owned
/// descendants exist. This mirrors the nested helper topology used by APT's
/// signature verification and guards against stopping wait4 before Linux can
/// inspect the caller's actual child set.
#[test]
fn stage19_nested_broad_waits_do_not_deadlock() {
    let Some(bin) = build_fixture("nested_wait") else {
        return;
    };
    let native = run_natively(&bin);
    assert_eq!(native, ("nested wait ok\n".into(), 0));
    assert_eq!(run_in_sandbox(&bin), native);
}

/// Stage 19: the Sentry owns one PID namespace whose init is PID 1.
///
/// The fixture covers process and thread allocation, clone and wait return
/// translation, signal lookup, process groups, and the `/proc` view used by
/// `ps`. Host PID values must not escape through any of those surfaces.
#[test]
fn stage19_virtual_pid_namespace_is_consistent() {
    let Some(bin) = build_fixture("pid_namespace") else {
        return;
    };
    let (out, err, code) = run_mv(&bin, None, &[]);
    assert_eq!(code, 0, "PID namespace fixture failed: {err}\n{out}");
    assert_eq!(out, "pid namespace ok\n");
}

/// Stage 20: a detached per-container shim keeps one Sentry alive after the
/// creating CLI exits. A later `avisor exec` process must receive virtual PID
/// 2 and observe PID 1's virtual hostname and tmpfs mutation, proving this is
/// one virtual kernel rather than another sandbox sharing only a rootfs.
#[test]
fn stage20_managed_exec_joins_existing_virtual_kernel() {
    let Some(init) = build_fixture("managed_init") else {
        return;
    };
    let Some(exec) = build_fixture("managed_exec") else {
        return;
    };
    let Some(tty_exec) = build_fixture("managed_tty") else {
        return;
    };
    let id = format!(
        "test-{}-{}",
        std::process::id(),
        std::sync::atomic::AtomicU32::new(0).fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let avisor = env!("CARGO_BIN_EXE_avisor");

    let failed_id = format!("{id}-startup-error");
    let failed = Command::new(avisor)
        .args([
            "create",
            "--id",
            &failed_id,
            "--root",
            "/definitely/missing/avisor-rootfs",
            "/bin/true",
        ])
        .output()
        .expect("create invalid managed container");
    let failed_stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(!failed.status.success());
    assert!(
        failed_stderr.contains("managed container failed to start:"),
        "missing managed startup context: {failed_stderr}"
    );
    assert!(
        !failed_stderr.contains("failed to fill whole buffer"),
        "readiness EOF hid the managed startup error: {failed_stderr}"
    );

    let create = Command::new(avisor)
        .args(["create", "--id", &id, "--tmpfs", "/shared"])
        .arg(&init)
        .output()
        .expect("create managed container");
    assert!(
        create.status.success(),
        "create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );

    struct Cleanup {
        avisor: &'static str,
        id: String,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = Command::new(self.avisor)
                .args(["delete", &self.id])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    let _cleanup = Cleanup {
        avisor,
        id: id.clone(),
    };

    let listed = Command::new(avisor)
        .arg("list")
        .output()
        .expect("list managed containers");
    assert!(listed.status.success());
    assert!(
        String::from_utf8_lossy(&listed.stdout)
            .lines()
            .any(|line| line == id)
    );

    let executed = Command::new(avisor)
        .args(["exec", &id])
        .arg(&exec)
        .output()
        .expect("exec in managed container");
    assert!(
        executed.status.success(),
        "exec failed: {}",
        String::from_utf8_lossy(&executed.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&executed.stdout),
        "managed exec shared kernel ok\n"
    );

    let mut master = -1;
    let mut slave = -1;
    // SAFETY: openpty initializes both descriptor outputs on success.
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        },
        0,
        "open managed exec pty: {}",
        io::Error::last_os_error()
    );
    // SAFETY: openpty returned an owned slave descriptor.
    let slave = unsafe { std::os::unix::io::OwnedFd::from_raw_fd(slave) };
    let mut caller_termios = std::mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY: the PTY slave is a terminal and tcgetattr initializes the
    // output structure on success.
    assert_eq!(
        unsafe { libc::tcgetattr(slave.as_raw_fd(), caller_termios.as_mut_ptr()) },
        0,
        "read managed exec caller termios: {}",
        io::Error::last_os_error()
    );
    // SAFETY: tcgetattr succeeded above, so the termios snapshot is live.
    let mut caller_termios = unsafe { caller_termios.assume_init() };
    caller_termios.c_lflag &= !libc::ECHO;
    // SAFETY: applying a valid termios snapshot to the caller PTY models a
    // terminal multiplexer that launches Avisor while local echo is disabled.
    assert_eq!(
        unsafe { libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &caller_termios) },
        0,
        "disable managed exec caller echo: {}",
        io::Error::last_os_error()
    );
    let slave_out = slave.try_clone().expect("duplicate managed tty stdout");
    let slave_err = slave.try_clone().expect("duplicate managed tty stderr");
    let mut tty_command = Command::new(avisor);
    tty_command
        .args(["exec", "-t", &id])
        .arg(&tty_exec)
        .stdin(Stdio::from(slave))
        .stdout(Stdio::from(slave_out))
        .stderr(Stdio::from(slave_err));
    // The exec client itself needs a controlling terminal because `exec -t`
    // snapshots and temporarily changes its stdin terminal attributes.
    // SAFETY: pre_exec runs in the single-threaded command child.
    unsafe {
        tty_command.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut tty_child = tty_command.spawn().expect("spawn managed tty exec");
    let deadline = Instant::now() + Duration::from_secs(5);
    let tty_status = loop {
        if let Some(status) = tty_child.try_wait().expect("wait managed tty exec") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = tty_child.kill();
            let _ = tty_child.wait();
            panic!("managed tty exec timed out");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut tty_output = Vec::new();
    let output_deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < output_deadline {
        let mut pollfd = libc::pollfd {
            fd: master,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one live PTY master pollfd and a bounded timeout.
        if unsafe { libc::poll(&mut pollfd, 1, 50) } <= 0 {
            continue;
        }
        if pollfd.revents & libc::POLLIN == 0 {
            if pollfd.revents & libc::POLLHUP != 0 {
                break;
            }
            continue;
        }
        let mut buffer = [0u8; 1024];
        // SAFETY: buffer is writable and master remains owned by this test.
        let count = unsafe { libc::read(master, buffer.as_mut_ptr().cast(), buffer.len()) };
        if count <= 0 {
            break;
        }
        tty_output.extend_from_slice(&buffer[..count as usize]);
    }
    // SAFETY: close the PTY master after the relay client has exited.
    unsafe { libc::close(master) };
    assert!(
        tty_status.success(),
        "managed tty exec failed: {}",
        String::from_utf8_lossy(&tty_output)
    );
    assert!(
        String::from_utf8_lossy(&tty_output).contains("managed tty ready"),
        "managed tty output missing marker: {}",
        String::from_utf8_lossy(&tty_output)
    );
}

/// SIGTERM to the CLI must reap both the sandbox init and its fork child.
#[test]
fn stage4_shutdown_reaps_forked_tasks() {
    let Some(bin) = build_fixture("fork_wait") else {
        return;
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_avisor"))
        .arg("run")
        .arg(bin)
        .arg("park")
        .process_group(0)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let cli_pid = child.id() as i32;
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let ready = std::thread::spawn(move || {
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        line
    });
    let deadline = Instant::now() + Duration::from_secs(3);
    while !ready.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let host_pids = host_descendants(cli_pid);
    assert!(
        host_pids.len() >= 3,
        "expected gofer, sandbox init, and fork child; found {host_pids:?}"
    );
    // SAFETY: cli_pid names this test's still-owned child.
    assert_eq!(unsafe { libc::kill(cli_pid, libc::SIGTERM) }, 0);
    let (_, err, code) = collect_sandbox(child, Duration::from_secs(6));
    assert_eq!(code, 128 + libc::SIGTERM, "{err}");
    let line = ready.join().unwrap();
    let pids: Vec<i32> = line
        .split_whitespace()
        .map(|pid| pid.parse().unwrap())
        .collect();
    assert_eq!(pids.len(), 2, "fixture did not report both tasks");
    assert_eq!(pids, [1, 2], "fixture did not report virtual PID 1 and 2");
    for pid in host_pids {
        // SAFETY: signal zero only checks existence; it delivers no signal.
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "{pid} survived shutdown");
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
    }
}

/// The guest handler receives native siginfo and returns through rt_sigreturn.
#[test]
fn stage4_signal_delivery_matches_linux() {
    let Some(bin) = build_fixture("sig_hand") else {
        return;
    };
    let native = run_natively(&bin);
    assert_eq!(native, ("handler ran with siginfo\nsignals ok\n".into(), 0));
    assert_eq!(run_in_sandbox(&bin), native);
}

/// Exec must resume at the second image with its new argv and exit status.
#[test]
fn stage4_exec_replaces_image() {
    let Some(first) = build_fixture("exec_chain") else {
        return;
    };
    let Some(second) = build_fixture("second") else {
        return;
    };
    let second = second.to_str().unwrap();
    let native = Command::new(&first).arg(second).output().unwrap();
    let (out, err, code) = run_mv(&first, None, &[second]);
    assert_eq!(code, 42, "{err}");
    assert_eq!(Some(code), native.status.code());
    assert_eq!(out.as_bytes(), native.stdout);
}

/// Stage 6 also covers the in-process exec trampoline: the new image can be
/// dynamic even when the old image is the static Stage 4 fixture.
#[test]
fn dynamic_exec_loads_interpreter_and_libc() {
    let Some(first) = build_fixture("exec_chain") else {
        return;
    };
    let Some(second) = build_dynamic_fixture("dynamic_hello") else {
        return;
    };
    let second = second.to_str().unwrap();
    let native = Command::new(&first).arg(second).output().unwrap();
    let (out, err, code) = run_mv(&first, None, &[second]);
    assert_eq!(code, 23, "{err}");
    assert_eq!(Some(code), native.status.code());
    assert_eq!(out.as_bytes(), native.stdout);
}

/// Stage 23: the initial `avisor run` image may be a script. Linux passes the
/// complete text after the interpreter path as one optional argument, inserts
/// the script path, and preserves the caller's remaining arguments.
#[test]
fn shebang_initial_launch_matches_linux_argv() {
    let Some(interpreter) = build_fixture("shebang_interpreter") else {
        return;
    };
    let script = fixture_dir().join(format!("initial-script-{}", std::process::id()));
    std::fs::write(
        &script,
        format!("#!{} one two\nignored body\n", interpreter.display()),
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&script).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
    std::fs::set_permissions(&script, permissions).unwrap();

    let native = Command::new(&script).arg("tail").output().unwrap();
    let (out, err, code) = run_mv(&script, None, &["tail"]);
    assert_eq!(code, 43, "{err}");
    assert_eq!(Some(code), native.status.code());
    assert_eq!(out.as_bytes(), native.stdout);
}

/// A trapped `execve(2)` resolves both a script and its interpreter inside
/// the rootfs, then starts the interpreter with Linux's rewritten argv.
#[test]
fn shebang_virtual_exec_uses_rootfs_interpreter() {
    let Some(first) = build_fixture("exec_chain") else {
        return;
    };
    let Some(interpreter) = build_fixture("shebang_interpreter") else {
        return;
    };
    let root = fixture_dir().join(format!("shebang-exec-root-{}", std::process::id()));
    std::fs::create_dir_all(root.join("scripts")).unwrap();
    let first = stage_in_root(&root, &first);
    std::fs::copy(interpreter, root.join("bin/interpreter")).unwrap();
    std::fs::write(
        root.join("scripts/tool"),
        "#!bin/interpreter --script-mode\nignored body\n",
    )
    .unwrap();

    let (out, err, code) = run_mv(&first, Some(&root), &["/scripts/tool"]);
    assert_eq!(code, 43, "{err}");
    assert_eq!(
        out,
        concat!(
            "first: execving /scripts/tool\n",
            "argv[0]=<bin/interpreter>\n",
            "argv[1]=<--script-mode>\n",
            "argv[2]=</scripts/tool>\n",
            "argv[3]=<from-exec>\n"
        )
    );
}

/// Nested scripts are resolved iteratively. Each level inserts its own
/// interpreter, optional argument, and script path in Linux order.
#[test]
fn nested_shebangs_preserve_argument_order() {
    let Some(first) = build_fixture("exec_chain") else {
        return;
    };
    let Some(interpreter) = build_fixture("shebang_interpreter") else {
        return;
    };
    let root = fixture_dir().join(format!("nested-shebang-root-{}", std::process::id()));
    std::fs::create_dir_all(root.join("scripts")).unwrap();
    let first = stage_in_root(&root, &first);
    std::fs::copy(interpreter, root.join("bin/interpreter")).unwrap();
    std::fs::write(
        root.join("scripts/outer"),
        "#!/scripts/inner outer-argument\n",
    )
    .unwrap();
    std::fs::write(
        root.join("scripts/inner"),
        "#!/bin/interpreter inner-argument\n",
    )
    .unwrap();

    let (out, err, code) = run_mv(&first, Some(&root), &["/scripts/outer"]);
    assert_eq!(code, 43, "{err}");
    assert_eq!(
        out,
        concat!(
            "first: execving /scripts/outer\n",
            "argv[0]=</bin/interpreter>\n",
            "argv[1]=<inner-argument>\n",
            "argv[2]=</scripts/inner>\n",
            "argv[3]=<outer-argument>\n",
            "argv[4]=</scripts/outer>\n",
            "argv[5]=<from-exec>\n"
        )
    );
}

/// Missing interpreters return ENOENT to the old image, and cyclic/nested
/// script chains are bounded with ELOOP rather than hanging the Sentry.
#[test]
fn shebang_failures_return_linux_errno() {
    let Some(caller) = build_fixture("exec_errno") else {
        return;
    };
    let root = fixture_dir().join(format!("shebang-error-root-{}", std::process::id()));
    std::fs::create_dir_all(root.join("scripts")).unwrap();
    let caller = stage_in_root(&root, &caller);
    std::fs::write(root.join("scripts/missing"), "#!/no/such/interpreter\n").unwrap();
    std::fs::write(root.join("scripts/cycle-a"), "#!/scripts/cycle-b\n").unwrap();
    std::fs::write(root.join("scripts/cycle-b"), "#!/scripts/cycle-a\n").unwrap();

    let (out, err, code) = run_mv(
        &caller,
        Some(&root),
        &["/scripts/missing", &libc::ENOENT.to_string()],
    );
    assert_eq!((out.as_str(), code), ("exec errno=2\n", 0), "{err}");

    let (out, err, code) = run_mv(
        &caller,
        Some(&root),
        &["/scripts/cycle-a", &libc::ELOOP.to_string()],
    );
    assert_eq!((out.as_str(), code), ("exec errno=40\n", 0), "{err}");
}

/// The same fd syscalls operate on kernel fds natively and virtual fds here.
#[test]
fn stage4_pollables_and_proc() {
    let Some(bin) = build_fixture("pollables") else {
        return;
    };
    let native = run_natively(&bin);
    assert_eq!(native, ("pollables ok\n".into(), 0));
    assert_eq!(run_in_sandbox(&bin), native);
}

/// Real forks share pipe endpoints and Gofer file descriptions across dup2
/// and exec. Compare the redirected bytes with a native shell pipeline.
#[test]
fn stage4_shell_pipeline() {
    let Some(shell) = build_fixture("minish") else {
        return;
    };
    let Some(cat) = build_fixture("cat") else {
        return;
    };
    let Some(tr) = build_fixture("tr") else {
        return;
    };
    let root = fixture_dir().join("pipeline-root");
    std::fs::create_dir_all(root.join("bin")).unwrap();
    std::fs::copy(cat, root.join("bin/cat")).unwrap();
    std::fs::copy(tr, root.join("bin/tr")).unwrap();
    // Larger than the virtual pipe: the producer must block until the
    // consumer drains it, and the consumer must wait for the last writer.
    std::fs::write(root.join("file"), "aBc 123 xYz\n".repeat(12_000)).unwrap();
    let native = Command::new("sh")
        .current_dir(&root)
        .args(["-c", "cat file | tr a-z A-Z > native"])
        .output()
        .unwrap();
    assert!(native.status.success());
    let shell = stage_in_root(&root, &shell);
    let (_, err, code) = run_mv(&shell, Some(&root), &["-c", "cat file | tr a-z A-Z > out"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        std::fs::read(root.join("out")).unwrap(),
        std::fs::read(root.join("native")).unwrap()
    );
}

/// Two live TCP connections must both be serviced by one epoll server.
#[test]
fn stage4_epoll_echo_concurrent_connections() {
    let Some(echo) = build_fixture("epoll_echo") else {
        return;
    };
    let Some(tap) = TapGuard::setup("e", "10.204.0") else {
        return;
    };
    let spec = format!("tap:{}=10.204.0.2/30", tap.name);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_avisor"));
    cmd.args(["run", "--net", &spec])
        .arg(echo)
        .args(["10.204.0.2", "28082"])
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = cmd.spawn().unwrap();
    let clients = std::thread::spawn(|| -> io::Result<()> {
        let address = "10.204.0.2:28082".parse().unwrap();
        let connect = || {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                match std::net::TcpStream::connect_timeout(&address, Duration::from_millis(200)) {
                    Err(_) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20))
                    }
                    result => return result,
                }
            }
        };
        let mut first = connect()?;
        let mut second = connect()?;
        for (stream, message) in [(&mut first, b"first"), (&mut second, b"other")] {
            stream.set_read_timeout(Some(Duration::from_secs(3)))?;
            stream.set_write_timeout(Some(Duration::from_secs(3)))?;
            stream.write_all(message)?;
            let mut echoed = [0; 5];
            stream.read_exact(&mut echoed)?;
            assert_eq!(&echoed, message);
        }
        Ok(())
    });
    let (out, err, code) = collect_sandbox(child, Duration::from_secs(12));
    assert_eq!(code, 0, "{err}\n{out}");
    clients.join().unwrap().unwrap();
    assert_eq!(out, "epoll_echo: served 2 connections\n");
}

/// Run avisor under sudo (the AF_PACKET bridge needs CAP_NET_RAW).
fn run_mv_net(binary: &Path, net_spec: &str, args: &[&str]) -> (String, String, i32) {
    run_mv_net_opts(binary, net_spec, args, true)
}

/// A persistent tap device owned by the current user, for sudo-less runs.
/// Created (once, with sudo — the only privileged step) and deleted on Drop.
struct TapGuard {
    name: String,
}

impl TapGuard {
    /// Create and configure a persistent tap. Returns `None` (test skips)
    /// when sudo/iproute2 are unavailable for the one-time setup.
    fn setup(tag: &str, subnet: &str) -> Option<Self> {
        Self::setup_with_address(tag, Some(subnet))
    }

    /// Shared TAP creation path with optional host-side address assignment.
    fn setup_with_address(tag: &str, subnet: Option<&str>) -> Option<Self> {
        if !run_ok("sudo", &["-n", "true"]) || !run_ok("ip", &["-V"]) {
            eprintln!("SKIP: tap tests need passwordless sudo for one-time setup");
            return None;
        }
        let name = format!("mt{:x}{tag}", std::process::id() & 0xffff);
        let user = std::env::var("USER").unwrap_or_else(|_| "root".into());
        let mut ok = run_ok(
            "sudo",
            &[
                "-n", "ip", "tuntap", "add", "dev", &name, "mode", "tap", "user", &user,
            ],
        ) && run_ok("sudo", &["-n", "ip", "link", "set", &name, "up"]);
        if let Some(subnet) = subnet {
            ok = ok
                && run_ok(
                    "sudo",
                    &[
                        "-n",
                        "ip",
                        "addr",
                        "add",
                        &format!("{subnet}.1/30"),
                        "dev",
                        &name,
                    ],
                );
        }
        if !ok {
            eprintln!("SKIP: tap setup failed");
            let _ = run_ok("sudo", &["-n", "ip", "link", "del", &name]);
            return None;
        }
        Some(TapGuard { name })
    }
}

impl Drop for TapGuard {
    fn drop(&mut self) {
        let _ = run_ok("sudo", &["-n", "ip", "link", "del", &self.name]);
    }
}

/// Temporary firewall rule used to hold guest SYN packets until a test has
/// proved an unrelated syscall can run. Drop removes the exact rule.
struct IptablesGuard {
    args: Vec<String>,
    active: bool,
}

impl IptablesGuard {
    /// Insert one INPUT rule and return a guard that deletes it.
    fn insert(args: &[String]) -> Option<Self> {
        let mut insert = vec!["-n".to_string(), "iptables".to_string(), "-I".to_string()];
        insert.extend(args.iter().cloned());
        let insert_refs: Vec<&str> = insert.iter().map(String::as_str).collect();
        if !run_ok("sudo", &insert_refs) {
            return None;
        }
        Some(Self {
            args: args.to_vec(),
            active: true,
        })
    }

    /// Delete the rule now so held packets may flow.
    fn remove(&mut self) -> bool {
        if !self.active {
            return true;
        }
        let mut delete = vec!["-n".to_string(), "iptables".to_string(), "-D".to_string()];
        delete.extend(self.args.iter().cloned());
        let delete_refs: Vec<&str> = delete.iter().map(String::as_str).collect();
        let removed = run_ok("sudo", &delete_refs);
        if removed {
            self.active = false;
        }
        removed
    }
}

impl Drop for IptablesGuard {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

/// The sudo-less milestone: HTTP GET through a persistent tap, with the
/// avisor process running entirely unprivileged.
#[test]
fn http_get_through_tap_without_sudo() {
    let Some(http) = build_fixture("http") else {
        return;
    };
    let Some(tap) = TapGuard::setup("h", "10.203.0") else {
        return;
    };

    let www = fixture_dir().join("www-tap");
    std::fs::create_dir_all(&www).unwrap();
    std::fs::write(www.join("index.html"), "avisor-tap-ok\n").unwrap();
    let server = Command::new("python3")
        .args([
            "-m",
            "http.server",
            "28081",
            "--bind",
            "10.203.0.1",
            "--directory",
        ])
        .arg(&www)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn http server");
    let _server = ServerGuard(server);
    assert!(
        wait_for_port("10.203.0.1", 28081),
        "http server did not start"
    );

    // No sudo anywhere below this line: the tap is owned by us.
    let spec = format!("tap:{}=10.203.0.2/30", tap.name);
    let (out, err, code) =
        run_mv_net_opts(&http, &spec, &["10.203.0.1", "28081", "/index.html"], false);
    eprintln!("--- sandbox stderr ---\n{err}");
    assert_eq!(code, 0, "tap http fixture failed; stderr:\n{err}");
    assert!(out.contains("avisor-tap-ok"), "unexpected body: {out}");
}

/// The Stage 3 milestone: an HTTP GET from inside the sandbox, over a TCP
/// connection driven entirely by the in-Sentry netstack.
#[test]
fn http_get_through_netstack() {
    let Some(http) = build_fixture("http") else {
        return;
    };
    let Some(veth) = VethPair::setup("h", "10.200.0") else {
        return;
    };

    // Host-side HTTP server on the veth host address.
    let www = fixture_dir().join("www");
    std::fs::create_dir_all(&www).unwrap();
    std::fs::write(www.join("index.html"), "avisor-net-ok\n").unwrap();
    let server = Command::new("python3")
        .args([
            "-m",
            "http.server",
            "18080",
            "--bind",
            "10.200.0.1",
            "--directory",
        ])
        .arg(&www)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn http server");
    let _server = ServerGuard(server);
    assert!(
        wait_for_port("10.200.0.1", 18080),
        "http server did not start"
    );

    let (out, err, code) = run_mv_net(
        &http,
        &veth.net_spec(),
        &["10.200.0.1", "18080", "/index.html"],
    );
    eprintln!("--- sandbox stderr ---\n{err}");
    assert_eq!(code, 0, "http fixture failed; stderr:\n{err}");
    assert!(out.contains("avisor-net-ok"), "unexpected body: {out}");
}

/// UDP echo through the netstack: sendto/recvfrom with source reporting.
#[test]
fn udp_echo_through_netstack() {
    let Some(udp) = build_fixture("udp_echo") else {
        return;
    };
    let Some(veth) = VethPair::setup("u", "10.200.1") else {
        return;
    };

    // Host-side UDP echo server (python one-liner).
    let script = "import socket\n\
                  s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n\
                  s.bind(('10.200.1.1',19099))\n\
                  while True:\n\
                  \td,a=s.recvfrom(1024)\n\
                  \ts.sendto(d,a)\n";
    let server = Command::new("python3")
        .args(["-c", script])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn udp echo server");
    let _server = ServerGuard(server);
    std::thread::sleep(Duration::from_millis(300)); // UDP has no connect to probe

    let (out, err, code) = run_mv_net(&udp, &veth.net_spec(), &["10.200.1.1", "19099"]);
    eprintln!("--- sandbox stderr ---\n{err}");
    assert_eq!(code, 0, "udp fixture failed; stderr:\n{err}");
    assert!(out.contains("ping"), "unexpected reply: {out}");
    assert!(out.contains("10.200.1.1:19099"), "wrong source: {out}");
}

/// IPv4 raw ICMP sockets expose Linux's header-bearing receive ABI, which is
/// the socket mode used by BusyBox ping when it has raw-socket privileges.
#[test]
fn raw_icmp_ping_through_netstack() {
    let Some(ping) = build_fixture("raw_icmp_ping") else {
        return;
    };
    let Some(veth) = VethPair::setup("r", "10.200.2") else {
        return;
    };

    let (out, err, code) = run_mv_net(&ping, &veth.net_spec(), &["10.200.2.1"]);
    eprintln!("--- sandbox stderr ---\n{err}");
    assert_eq!(code, 0, "raw ICMP fixture failed; stderr:\n{err}");
    assert!(
        out.contains("raw ping reply from 10.200.2.1"),
        "unexpected reply: {out}"
    );
}

/// IPv6 TCP and UDP use the same smoltcp transport paths as IPv4 while
/// preserving 28-byte `sockaddr_in6` values at every syscall boundary.
#[test]
fn ipv6_tcp_udp_through_netstack() {
    let Some(binary) = build_fixture("ipv6_tcp_udp") else {
        return;
    };
    let Some(veth) = Ipv6VethPair::setup("n", "fd42:6176:6973:6f72") else {
        return;
    };
    let host_ip = veth.host_ip();
    let sandbox_ip = format!("{}::2", veth.prefix);
    let tcp_port = 28181;
    let udp_port = 28182;
    let listen_port = 28183;
    let bind_port = 28184;
    let tcp_listener =
        std::net::TcpListener::bind((host_ip.as_str(), tcp_port)).expect("bind IPv6 TCP server");
    tcp_listener
        .set_nonblocking(true)
        .expect("make IPv6 listener nonblocking");
    let tcp_server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let (mut stream, _) = loop {
            match tcp_listener.accept() {
                Ok(connection) => break connection,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "IPv6 TCP accept timed out");
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(error) => panic!("IPv6 TCP accept failed: {error}"),
            }
        };
        let mut request = [0u8; 4];
        stream
            .read_exact(&mut request)
            .expect("read IPv6 TCP request");
        assert_eq!(&request, b"tcp6");
        stream.write_all(b"tcp6!").expect("write IPv6 TCP reply");
    });
    let udp =
        std::net::UdpSocket::bind((host_ip.as_str(), udp_port)).expect("bind IPv6 UDP server");
    udp.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set IPv6 UDP timeout");
    let udp_server = std::thread::spawn(move || {
        let mut request = [0u8; 32];
        let (count, peer) = udp
            .recv_from(&mut request)
            .expect("receive IPv6 UDP request");
        udp.send_to(&request[..count], peer)
            .expect("echo IPv6 UDP request");
    });
    let tcp_target = format!("[{sandbox_ip}]:{listen_port}");
    let inbound_tcp = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut stream = loop {
            match std::net::TcpStream::connect(&tcp_target) {
                Ok(stream) => break stream,
                Err(_) => {
                    assert!(
                        Instant::now() < deadline,
                        "connect to sandbox IPv6 TCP listener timed out"
                    );
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        };
        stream
            .write_all(b"host6")
            .expect("write sandbox IPv6 TCP request");
        let mut reply = [0u8; 6];
        stream
            .read_exact(&mut reply)
            .expect("read sandbox IPv6 TCP reply");
        assert_eq!(&reply, b"host6!");
    });
    let udp_source = format!("[{host_ip}]:0");
    let udp_target = format!("[{sandbox_ip}]:{bind_port}");
    let inbound_udp = std::thread::spawn(move || {
        let socket = std::net::UdpSocket::bind(&udp_source).expect("bind host IPv6 UDP client");
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("set host IPv6 UDP client timeout");
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut reply = [0u8; 5];
        loop {
            socket
                .send_to(b"hostu", &udp_target)
                .expect("send sandbox IPv6 UDP request");
            match socket.recv_from(&mut reply) {
                Ok((count, _)) => {
                    assert_eq!(count, reply.len());
                    assert_eq!(&reply, b"hostu");
                    break;
                }
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::TimedOut =>
                {
                    assert!(Instant::now() < deadline, "sandbox IPv6 UDP echo timed out");
                }
                Err(error) => panic!("sandbox IPv6 UDP receive failed: {error}"),
            }
        }
    });

    let tcp_port = tcp_port.to_string();
    let udp_port = udp_port.to_string();
    let listen_port = listen_port.to_string();
    let bind_port = bind_port.to_string();
    let (out, err, code) = run_mv_net(
        &binary,
        &veth.net_spec(),
        &[
            &host_ip,
            &tcp_port,
            &udp_port,
            &sandbox_ip,
            &listen_port,
            &bind_port,
        ],
    );
    assert_eq!(code, 0, "IPv6 fixture failed: {err}\n{out}");
    assert_eq!(out, "ipv6 tcp udp ok\n");
    tcp_server.join().expect("join IPv6 TCP server");
    udp_server.join().expect("join IPv6 UDP server");
    inbound_tcp.join().expect("join IPv6 TCP client");
    inbound_udp.join().expect("join IPv6 UDP client");
}

/// Repeated `--net` options for one interface merge into one smoltcp device.
/// This matches Redis's IPv6-then-IPv4 wildcard-listener startup pattern.
#[test]
fn dual_stack_same_interface_supports_both_listener_families() {
    let Some(binary) = build_fixture("dual_stack_bind") else {
        return;
    };
    let Some(veth) = VethPair::setup("d", "10.219.0") else {
        return;
    };
    assert!(
        run_ok(
            "sudo",
            &[
                "-n",
                "ip",
                "-6",
                "addr",
                "add",
                "fd42:6176:6973:6f72::1/64",
                "dev",
                &veth.host,
                "nodad",
            ],
        ),
        "configure dual-stack host veth"
    );
    let ipv4 = veth.net_spec();
    let ipv6 = format!("{}=fd42:6176:6973:6f72::2/64", veth.sandbox);
    let (out, err, code) = run_mv_net_specs(&binary, &[&ipv4, &ipv6], &[], true);
    assert_eq!(code, 0, "dual-stack fixture failed: {err}\n{out}");
    assert_eq!(out, "dual stack bind ok\n");
}

/// UDP connect performs the native implicit bind and exposes the selected
/// source address through getsockname(2), as route-probing programs require.
#[test]
fn udp_connect_getsockname_reports_selected_source() {
    let Some(binary) = build_fixture("udp_connect_name") else {
        return;
    };
    assert_eq!(run_natively(&binary), ("udp connect name ok\n".into(), 0));

    let Some(tap) = TapGuard::setup("g", "10.218.0") else {
        return;
    };
    let spec = format!("tap:{}=10.218.0.2/30", tap.name);
    let sandbox = run_mv_net_opts(&binary, &spec, &["10.218.0.1", "10.218.0.2"], false);
    assert_eq!(sandbox.2, 0, "UDP name fixture failed: {}", sandbox.1);
    assert_eq!(sandbox.0, "udp connect name ok\n");
}

/// glibc's DNS resolver uses sendmmsg(2) to batch UDP queries. Verify the
/// generic batch contract against native Linux without requiring a TAP.
#[test]
fn sendmmsg_updates_lengths_and_preserves_order() {
    let Some(binary) = build_fixture("sendmmsg") else {
        return;
    };
    let native = run_natively(&binary);
    assert_eq!(native, ("sendmmsg ok\n".into(), 0));
    assert_eq!(run_in_sandbox(&binary), native);
}

/// Stage 5: virtual clocks and randomness — monotonic rebased uptime, a
/// plausible wall clock, resolvable CPU clocks, real nanosleep waiting, and
/// PRNG-served getrandom. See `docs/stages/stage-5-*.md` for the design.
#[test]
fn stage5_time_and_randomness_virtualized() {
    let Some(bin) = build_fixture("time_rng") else {
        return;
    };
    let (out, err, code) = run_mv(&bin, None, &[]);
    assert_eq!(code, 0, "time_rng failed: {err}");
    assert!(out.contains("time ok"), "missing clock checks: {out}");
    assert!(out.contains("rng ok"), "missing randomness checks: {out}");
}

/// `ITIMER_REAL` is process-scoped, reports its remaining duration through
/// `getitimer(2)`, queues SIGALRM, and interrupts a deferred sleep like Linux.
#[test]
fn interval_timer_interrupts_pending_sleep() {
    let Some(binary) = build_fixture("itimer") else {
        return;
    };
    let native = run_natively(&binary);
    assert_eq!(native, ("itimer ok\n".into(), 0));
    assert_eq!(run_in_sandbox(&binary), native);
}

/// Stage 12: more pending sleeps than the worker-pool maximum must not delay
/// an unrelated trapped syscall until a sleeper's deadline.
#[test]
fn stage12_pending_sleep_reactor_prevents_worker_starvation() {
    let Some(bin) = build_fixture("pending_reactor") else {
        return;
    };
    let (out, err, code) = run_mv(&bin, None, &[]);
    assert_eq!(code, 0, "pending reactor fixture failed: {err}");
    assert!(out.contains("reactor ok"), "unexpected stdout: {out}");
}

/// Stage 14: more concurrent poll/epoll waits than the worker-pool maximum
/// must not prevent an unrelated trapped syscall or pipe wakeups.
#[test]
fn stage14_io_pending_reactor_prevents_worker_starvation() {
    let Some(binary) = build_fixture("io_pending_reactor") else {
        return;
    };
    let native = run_natively(&binary);
    assert_eq!(native, ("io reactor ok\n".into(), 0));
    assert_eq!(run_in_sandbox(&binary), native);
}

/// Stage 14: more concurrent blocking accepts than the worker-pool maximum
/// must not prevent an unrelated trapped syscall from completing.
fn run_accept_reactor_fixture(
    mut command: Command,
    connect_ip: &str,
    base_port: u16,
) -> (String, String, std::process::ExitStatus) {
    command
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn accept reactor fixture");
    let stdout = child.stdout.take().expect("capture fixture stdout");
    let (line_sender, line_receiver) = std::sync::mpsc::channel();
    let stdout_reader = std::thread::spawn(move || {
        let mut output = String::new();
        let mut reader = BufReader::new(stdout);
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    output.push_str(&line);
                    let _ = line_sender.send(line);
                }
                Err(error) => return Err(error),
            }
        }
        Ok::<_, io::Error>(output)
    });
    let stderr = child.stderr.take().expect("capture fixture stderr");
    let stderr_reader = std::thread::spawn(move || {
        let mut output = String::new();
        BufReader::new(stderr).read_to_string(&mut output)?;
        Ok::<_, io::Error>(output)
    });

    let marker = line_receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("blocking accepts exhausted syscall workers");
    assert_eq!(marker, "accept reactor ready\n");
    let mut clients = Vec::new();
    for port in base_port..base_port + 16 {
        let client = std::net::TcpStream::connect_timeout(
            &format!("{connect_ip}:{port}").parse().unwrap(),
            Duration::from_secs(3),
        )
        .unwrap_or_else(|error| panic!("connect to accept listener {port}: {error}"));
        // Keep every connection established until all accept continuations
        // complete; dropping here could deliver FIN before the next 2 ms
        // reactor snapshot observes smoltcp's established state.
        clients.push(client);
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        match child.try_wait().expect("wait for accept reactor fixture") {
            Some(status) => break status,
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("accept reactor fixture timed out");
            }
        }
    };
    let output = stdout_reader.join().unwrap().unwrap();
    let errors = stderr_reader.join().unwrap().unwrap();
    drop(clients);
    (output, errors, status)
}

#[test]
fn stage14_accept_pending_reactor_prevents_worker_starvation() {
    let Some(binary) = build_fixture("accept_pending_reactor") else {
        return;
    };
    // Allocate a per-test-process block so a prior failed run cannot leave a
    // live listener on the next invocation's ports.
    let port_offset = (std::process::id() % 500) as u16 * 32;
    let native_base = 30000 + port_offset;
    let sandbox_base = native_base + 16;

    let mut native_command = Command::new(&binary);
    native_command.args(["127.0.0.1", &native_base.to_string()]);
    let native = run_accept_reactor_fixture(native_command, "127.0.0.1", native_base);
    assert!(
        native.2.success(),
        "native accept fixture failed:\n{}",
        native.1
    );
    assert_eq!(native.0, "accept reactor ready\naccept reactor ok\n");

    let Some(tap) = TapGuard::setup("a", "10.214.0") else {
        return;
    };
    let spec = format!("tap:{}=10.214.0.2/30", tap.name);
    let mut sandbox_command = Command::new(env!("CARGO_BIN_EXE_avisor"));
    sandbox_command
        .args(["run", "--net", &spec])
        .arg(binary)
        .args(["10.214.0.2", &sandbox_base.to_string()]);
    let sandbox = run_accept_reactor_fixture(sandbox_command, "10.214.0.2", sandbox_base);
    assert!(
        sandbox.2.success(),
        "sandbox accept fixture failed:\n{}",
        sandbox.1
    );
    assert_eq!(sandbox.0, native.0);
}

/// Run the connect fixture and return as soon as its progress marker arrives.
///
/// The caller owns the child after the marker so it can collect final output
/// while the firewall continues to hold connector threads in `connect(2)`.
fn spawn_connect_reactor_fixture(
    mut command: Command,
) -> (
    std::process::Child,
    std::thread::JoinHandle<io::Result<String>>,
    std::thread::JoinHandle<io::Result<String>>,
) {
    command
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn connect reactor fixture");
    let stdout = child.stdout.take().expect("capture connect fixture stdout");
    let (line_sender, line_receiver) = std::sync::mpsc::channel();
    let stdout_reader = std::thread::spawn(move || {
        let mut output = String::new();
        let mut reader = BufReader::new(stdout);
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    output.push_str(&line);
                    let _ = line_sender.send(line);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(output)
    });
    let stderr = child.stderr.take().expect("capture connect fixture stderr");
    let stderr_reader = std::thread::spawn(move || {
        let mut output = String::new();
        BufReader::new(stderr).read_to_string(&mut output)?;
        Ok(output)
    });
    let marker = line_receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("blocking connects exhausted syscall workers");
    assert_eq!(marker, "connect reactor ready\n");
    (child, stdout_reader, stderr_reader)
}

/// Collect a connect fixture after the harness has made all peers reachable.
fn finish_connect_reactor_fixture(
    child: std::process::Child,
    stdout_reader: std::thread::JoinHandle<io::Result<String>>,
    stderr_reader: std::thread::JoinHandle<io::Result<String>>,
) -> (String, String, std::process::ExitStatus) {
    let status = child
        .wait_with_output()
        .expect("wait for connect reactor fixture")
        .status;
    let output = stdout_reader.join().unwrap().unwrap();
    let errors = stderr_reader.join().unwrap().unwrap();
    (output, errors, status)
}

/// Stage 14: more blocking TCP connects than the worker-pool maximum must
/// not prevent an unrelated trapped syscall from completing.
#[test]
fn stage14_connect_pending_reactor_prevents_worker_starvation() {
    let Some(binary) = build_fixture("connect_pending_reactor") else {
        return;
    };
    let port_offset = (std::process::id() % 400) as u16 * 32;
    let native_base = 35000 + port_offset;
    let sandbox_base = native_base + 16;

    let native_port_range = format!("{native_base}:{}", native_base + 15);
    let native_firewall_args = vec![
        "INPUT".to_string(),
        "-i".to_string(),
        "lo".to_string(),
        "-p".to_string(),
        "tcp".to_string(),
        "--dport".to_string(),
        native_port_range,
        "-j".to_string(),
        "DROP".to_string(),
    ];
    let Some(_native_firewall) = IptablesGuard::insert(&native_firewall_args) else {
        eprintln!("SKIP: connect reactor test needs an iptables INPUT rule");
        return;
    };
    let mut native_command = Command::new(&binary);
    native_command.args(["127.0.0.1", &native_base.to_string()]);
    let native_process = spawn_connect_reactor_fixture(native_command);
    let native =
        finish_connect_reactor_fixture(native_process.0, native_process.1, native_process.2);
    assert!(
        native.2.success(),
        "native connect fixture failed:\n{}",
        native.1
    );
    assert_eq!(native.0, "connect reactor ready\nconnect reactor ok\n");

    let Some(tap) = TapGuard::setup("c", "10.215.0") else {
        return;
    };
    let port_range = format!("{sandbox_base}:{}", sandbox_base + 15);
    let firewall_args = vec![
        "INPUT".to_string(),
        "-i".to_string(),
        tap.name.clone(),
        "-p".to_string(),
        "tcp".to_string(),
        "--dport".to_string(),
        port_range,
        "-j".to_string(),
        "DROP".to_string(),
    ];
    let Some(mut firewall) = IptablesGuard::insert(&firewall_args) else {
        eprintln!("SKIP: connect reactor test needs an iptables INPUT rule");
        return;
    };
    let spec = format!("tap:{}=10.215.0.2/30", tap.name);
    let mut sandbox_command = Command::new(env!("CARGO_BIN_EXE_avisor"));
    sandbox_command
        .args(["run", "--net", &spec])
        .arg(binary)
        .args(["10.215.0.1", &sandbox_base.to_string()]);
    let sandbox_process = spawn_connect_reactor_fixture(sandbox_command);
    let sandbox =
        finish_connect_reactor_fixture(sandbox_process.0, sandbox_process.1, sandbox_process.2);
    assert!(firewall.remove(), "remove temporary SYN-drop rule");
    assert!(
        sandbox.2.success(),
        "sandbox connect fixture failed with {:?}:\nstdout:\n{}\nstderr:\n{}",
        sandbox.2,
        sandbox.0,
        sandbox.1,
    );
    assert_eq!(sandbox.0, native.0);
}

/// Run one receive-reactor fixture against a host listener. The server holds
/// all payloads until the fixture proves its main thread can run while every
/// receiver is blocked.
fn run_recv_reactor_fixture(
    mut command: Command,
    bind_ip: &str,
    port: u16,
) -> (String, String, std::process::ExitStatus) {
    let listener =
        std::net::TcpListener::bind(format!("{bind_ip}:{port}")).expect("bind recv server");
    let (release_sender, release_receiver) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || -> io::Result<()> {
        let mut connections = Vec::new();
        for _ in 0..16 {
            let (connection, _) = listener.accept()?;
            connections.push(connection);
        }
        release_receiver
            .recv()
            .map_err(|_| io::Error::other("receive fixture release channel closed"))?;
        for mut connection in connections {
            connection.write_all(b"x")?;
        }
        Ok(())
    });

    command
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn receive reactor fixture");
    let stdout = child.stdout.take().expect("capture receive fixture stdout");
    let (line_sender, line_receiver) = std::sync::mpsc::channel();
    let stdout_reader = std::thread::spawn(move || {
        let mut output = String::new();
        let mut reader = BufReader::new(stdout);
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    output.push_str(&line);
                    let _ = line_sender.send(line);
                }
                Err(error) => return Err(error),
            }
        }
        Ok::<_, io::Error>(output)
    });
    let stderr = child.stderr.take().expect("capture receive fixture stderr");
    let stderr_reader = std::thread::spawn(move || {
        let mut output = String::new();
        BufReader::new(stderr).read_to_string(&mut output)?;
        Ok::<_, io::Error>(output)
    });

    let marker = line_receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("blocking receives exhausted syscall workers");
    assert_eq!(marker, "recv reactor ready\n");
    release_sender.send(()).expect("release receive server");

    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        match child.try_wait().expect("wait for receive reactor fixture") {
            Some(status) => break status,
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("receive reactor fixture timed out");
            }
        }
    };
    server.join().unwrap().unwrap();
    let output = stdout_reader.join().unwrap().unwrap();
    let errors = stderr_reader.join().unwrap().unwrap();
    (output, errors, status)
}

/// Stage 14: more blocking socket receives than the worker-pool maximum must
/// not prevent unrelated syscalls, and all must resume when data arrives.
#[test]
fn stage14_recv_pending_reactor_prevents_worker_starvation() {
    let Some(binary) = build_fixture("recv_pending_reactor") else {
        return;
    };
    let port_offset = (std::process::id() % 1000) as u16;
    let native_port = 46000 + port_offset;
    let sandbox_port = 47000 + port_offset;

    let mut native_command = Command::new(&binary);
    native_command.args(["127.0.0.1", &native_port.to_string()]);
    let native = run_recv_reactor_fixture(native_command, "127.0.0.1", native_port);
    assert!(
        native.2.success(),
        "native receive fixture failed:\n{}",
        native.1
    );
    assert_eq!(native.0, "recv reactor ready\nrecv reactor ok\n");

    let Some(tap) = TapGuard::setup("r", "10.216.0") else {
        return;
    };
    let spec = format!("tap:{}=10.216.0.2/30", tap.name);
    let mut sandbox_command = Command::new(env!("CARGO_BIN_EXE_avisor"));
    sandbox_command
        .args(["run", "--net", &spec])
        .arg(binary)
        .args(["10.216.0.1", &sandbox_port.to_string()]);
    let sandbox = run_recv_reactor_fixture(sandbox_command, "10.216.0.1", sandbox_port);
    assert!(
        sandbox.2.success(),
        "sandbox receive fixture failed with {:?}:\nstdout:\n{}\nstderr:\n{}",
        sandbox.2,
        sandbox.0,
        sandbox.1,
    );
    assert_eq!(sandbox.0, native.0);
}

/// Run one send-reactor fixture against a host listener. The server accepts
/// every connection without reading until the fixture proves its main thread
/// can run while all send paths are full.
fn run_send_reactor_fixture(
    mut command: Command,
    bind_ip: &str,
    port: u16,
) -> (String, String, std::process::ExitStatus) {
    let listener =
        std::net::TcpListener::bind(format!("{bind_ip}:{port}")).expect("bind send server");
    let (release_sender, release_receiver) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || -> io::Result<()> {
        let mut connections = Vec::new();
        for _ in 0..16 {
            let (connection, _) = listener.accept()?;
            connections.push(connection);
        }
        release_receiver
            .recv()
            .map_err(|_| io::Error::other("send fixture release channel closed"))?;
        let readers: Vec<_> = connections
            .into_iter()
            .map(|mut connection| {
                std::thread::spawn(move || -> io::Result<()> {
                    let mut buffer = [0u8; 65536];
                    loop {
                        match connection.read(&mut buffer) {
                            Ok(0) => return Ok(()),
                            Ok(_) => {}
                            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {
                                return Ok(());
                            }
                            Err(error) => return Err(error),
                        }
                    }
                })
            })
            .collect();
        for reader in readers {
            reader.join().unwrap()?;
        }
        Ok(())
    });

    command
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn send reactor fixture");
    let stdout = child.stdout.take().expect("capture send fixture stdout");
    let (line_sender, line_receiver) = std::sync::mpsc::channel();
    let stdout_reader = std::thread::spawn(move || {
        let mut output = String::new();
        let mut reader = BufReader::new(stdout);
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    output.push_str(&line);
                    let _ = line_sender.send(line);
                }
                Err(error) => return Err(error),
            }
        }
        Ok::<_, io::Error>(output)
    });
    let stderr = child.stderr.take().expect("capture send fixture stderr");
    let stderr_reader = std::thread::spawn(move || {
        let mut output = String::new();
        BufReader::new(stderr).read_to_string(&mut output)?;
        Ok::<_, io::Error>(output)
    });

    let marker = line_receiver
        .recv_timeout(Duration::from_secs(15))
        .expect("blocking sends exhausted syscall workers");
    assert_eq!(marker, "send reactor ready\n");
    release_sender.send(()).expect("release send server");

    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        match child.try_wait().expect("wait for send reactor fixture") {
            Some(status) => break status,
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("send reactor fixture timed out");
            }
        }
    };
    server.join().unwrap().unwrap();
    let output = stdout_reader.join().unwrap().unwrap();
    let errors = stderr_reader.join().unwrap().unwrap();
    (output, errors, status)
}

/// Stage 14: more blocking socket sends than the worker-pool maximum must not
/// prevent unrelated syscalls, and all must resume when peers drain data.
#[test]
fn stage14_send_pending_reactor_prevents_worker_starvation() {
    let Some(binary) = build_fixture("send_pending_reactor") else {
        return;
    };
    let port_offset = (std::process::id() % 1000) as u16;
    let native_port = 48000 + port_offset;
    let sandbox_port = 49000 + port_offset;

    let mut native_command = Command::new(&binary);
    native_command.args(["127.0.0.1", &native_port.to_string()]);
    let native = run_send_reactor_fixture(native_command, "127.0.0.1", native_port);
    assert!(
        native.2.success(),
        "native send fixture failed:\n{}",
        native.1
    );
    assert_eq!(native.0, "send reactor ready\nsend reactor ok\n");

    let Some(tap) = TapGuard::setup("s", "10.217.0") else {
        return;
    };
    let spec = format!("tap:{}=10.217.0.2/30", tap.name);
    let mut sandbox_command = Command::new(env!("CARGO_BIN_EXE_avisor"));
    sandbox_command
        .args(["run", "--net", &spec])
        .arg(binary)
        .args(["10.217.0.1", &sandbox_port.to_string()]);
    let sandbox = run_send_reactor_fixture(sandbox_command, "10.217.0.1", sandbox_port);
    assert!(
        sandbox.2.success(),
        "sandbox send fixture failed with {:?}:\nstdout:\n{}\nstderr:\n{}",
        sandbox.2,
        sandbox.0,
        sandbox.1,
    );
    assert_eq!(sandbox.0, native.0);
}

/// Stage 14: empty-pipe reads and full-pipe writes use reactor continuations
/// while retaining native nonblocking, EOF, wakeup, and PIPE_BUF behavior.
#[test]
fn stage14_pipe_pending_reactor_prevents_worker_starvation() {
    let Some(binary) = build_fixture("pipe_pending_reactor") else {
        return;
    };
    let native = run_natively(&binary);
    assert_eq!(native, ("pipe reactor ready\npipe reactor ok\n".into(), 0));
    assert_eq!(run_in_sandbox(&binary), native);
}

/// Stage 14: mixed eventfd, timerfd, and signalfd waits exceed the worker
/// pool without starving unrelated trapped syscalls and resume on readiness.
#[test]
fn stage14_pollable_pending_reactor_prevents_worker_starvation() {
    let Some(binary) = build_fixture("pollable_pending_reactor") else {
        return;
    };
    let native = run_natively(&binary);
    assert_eq!(
        native,
        ("pollable reactor ready\npollable reactor ok\n".into(), 0)
    );
    assert_eq!(run_in_sandbox(&binary), native);
}

/// Stage 14: more concurrent `rt_sigsuspend` waits than the worker-pool
/// maximum must preserve unrelated progress, wakeup, and old-mask restore.
#[test]
fn stage14_sigsuspend_pending_reactor_prevents_worker_starvation() {
    let Some(binary) = build_fixture("sigsuspend_pending_reactor") else {
        return;
    };
    let native = run_natively(&binary);
    assert_eq!(
        native,
        (
            "sigsuspend reactor ready\nsigsuspend reactor ok\n".into(),
            0
        )
    );
    assert_eq!(run_in_sandbox(&binary), native);
}

/// Vim and other pthread users rely on `rt_sigtimedwait(2)` for helper-thread
/// timeout handling. Compare immediate, blocking, timeout, and validation
/// behavior against native Linux.
#[test]
fn stage24_sigtimedwait_matches_linux() {
    let Some(binary) = build_fixture("sigtimedwait") else {
        return;
    };
    let native = run_natively(&binary);
    assert_eq!(native, ("sigtimedwait ok\n".into(), 0));
    assert_eq!(run_in_sandbox(&binary), native);
}

/// Vim's timeout support combines a POSIX timer with a helper thread blocked
/// in `rt_sigtimedwait(2)`. Compare direct `SIGEV_SIGNAL`, `SI_TIMER`
/// metadata, lifecycle calls, and glibc's `SIGEV_THREAD` translation against
/// native Linux.
#[test]
fn stage25_posix_timers_match_linux() {
    let Some(binary) = build_fixture("posix_timers") else {
        return;
    };
    let native = run_natively(&binary);
    assert_eq!(native, ("posix timers ok\n".into(), 0));
    assert_eq!(run_in_sandbox(&binary), native);
}

/// Until 9P carries extended attributes, every read-only xattr form must
/// return the Linux filesystem capability error rather than `ENOSYS`. Vim's
/// metadata-preserving save path relies on this distinction.
#[test]
fn stage25_xattr_queries_report_unsupported_filesystem() {
    let Some(binary) = build_fixture("xattr_unsupported") else {
        return;
    };
    assert_eq!(
        run_in_sandbox(&binary),
        ("xattr unsupported ok\n".into(), 0)
    );
}

/// Stage 24: the p*-wait syscalls swap in a temporary signal mask for the
/// wait and restore the original per-thread mask on every exit path —
/// readiness, timeout, argument errors, and signal interruption (where the
/// handler runs under the temporary mask and the restore lands at
/// `rt_sigreturn`, matching the kernel's `TIF_RESTORE_SIGMASK` protocol).
#[test]
fn stage24_wait_sigmask_semantics() {
    let Some(binary) = build_fixture("wait_sigmask") else {
        return;
    };
    let native = run_natively(&binary);
    assert_eq!(
        native,
        (
            "ppoll eintr ok usr2_blocked=0\nppoll timeout ok\nppoll blocked ok\npselect eintr ok\nepoll_pwait eintr ok\nepoll_pwait2 eintr ok\nepoll_pwait2 timeout ok\nppoll ready ok\nsigmask validation ok\nwait sigmask ok\n".into(),
            0
        )
    );
    assert_eq!(run_in_sandbox(&binary), native);
}

/// Stage 24: a dozen masked waits (a mix of ppoll, pselect6, epoll_pwait,
/// and epoll_pwait2) parked in the pending-syscall reactor must not starve
/// unrelated trapped syscalls, and every waiter must wake with EINTR, run
/// its handler, and observe the pre-wait mask restored.
#[test]
fn stage24_wait_sigmask_reactor_prevents_worker_starvation() {
    let Some(binary) = build_fixture("wait_sigmask_reactor") else {
        return;
    };
    let native = run_natively(&binary);
    assert_eq!(
        native,
        (
            "wait sigmask reactor ready\nwait sigmask reactor ok\n".into(),
            0
        )
    );
    assert_eq!(run_in_sandbox(&binary), native);
}

/// Stage 25: an idle pending pipe read is revisited only for registration,
/// explicit state-change wakes, and deadlines. An expired unread timerfd must
/// not contribute a zero deadline forever. The old two-millisecond scan or a
/// zero-deadline loop would emit many sweep markers during the fixture's
/// quarter-second idle period.
#[test]
fn stage25_reactor_wakes_on_events_without_periodic_scanning() {
    let Some(binary) = build_fixture("event_driven_reactor") else {
        return;
    };
    let trace = fixture_dir().join(format!("event-reactor-{}.trace", std::process::id()));
    let trace_arg = trace.to_str().unwrap();
    let (out, err, code) = run_mv_flags(&binary, None, &["--trace-log", trace_arg], &[]);
    assert_eq!(code, 0, "event-driven reactor fixture failed: {err}");
    assert_eq!(out, "event reactor ok\n");

    let log = std::fs::read_to_string(trace).unwrap();
    let mut generations = std::collections::BTreeMap::<u64, usize>::new();
    for line in log.lines().filter(|line| line.contains("reactor sweep:")) {
        let generation = line
            .split("generation ")
            .nth(1)
            .and_then(|tail| tail.split(',').next())
            .and_then(|value| value.parse::<u64>().ok())
            .expect("reactor sweep generation");
        *generations.entry(generation).or_default() += 1;
    }
    assert!(
        !generations.is_empty(),
        "trace contained no reactor sweep markers"
    );
    let repeated = generations.values().copied().max().unwrap_or(0);
    assert!(
        repeated <= 5,
        "one unchanged generation was swept {repeated} times; periodic scanning remains"
    );
}

/// Stage 15: unnamed AF_UNIX stream pairs preserve native full-duplex,
/// readiness, flags, dup/fork lifetime, EOF/EPIPE, and reactor behavior.
#[test]
fn stage15_unix_socketpair_stream_semantics() {
    let Some(binary) = build_fixture("unix_socketpair") else {
        return;
    };
    let native = run_natively(&binary);
    assert_eq!(
        native,
        ("unix socketpair ready\nunix socketpair ok\n".into(), 0)
    );
    assert_eq!(run_in_sandbox(&binary), native);
}

/// Stage 15: pathname and abstract Unix stream listeners preserve native
/// names, virtual socket nodes, accept flags, unlink, and reactor behavior.
#[test]
fn stage15_named_unix_stream_semantics() {
    let Some(binary) = build_fixture("unix_named_stream") else {
        return;
    };
    let native = run_natively(&binary);
    assert_eq!(
        native,
        (
            "named unix accepts ready\nnamed unix streams ok\n".into(),
            0
        )
    );
    assert_eq!(run_in_sandbox(&binary), native);
}

/// Stage 15: unnamed AF_UNIX datagram pairs preserve packet boundaries,
/// truncation, readiness, descriptor lifetime, and reactor behavior.
#[test]
fn stage15_unix_datagram_pair_semantics() {
    let Some(binary) = build_fixture("unix_datagram_pair") else {
        return;
    };
    let native = run_natively(&binary);
    assert_eq!(
        native,
        ("unix datagram ready\nunix datagram ok\n".into(), 0)
    );
    assert_eq!(run_in_sandbox(&binary), native);
}

/// Stage 15: pathname and abstract Unix datagrams preserve native source
/// addressing, namespace lifetime, packet semantics, and reactor behavior.
#[test]
fn stage15_named_unix_datagram_semantics() {
    let Some(binary) = build_fixture("unix_named_datagram") else {
        return;
    };
    let native = run_natively(&binary);
    assert_eq!(
        native,
        (
            "named unix datagrams ready\nnamed unix datagrams ok\n".into(),
            0
        )
    );
    assert_eq!(run_in_sandbox(&binary), native);
}

/// Stage 15: Unix sendmsg/recvmsg transfer virtual descriptors and sender
/// credentials while ancillary-capable waits remain in the reactor.
#[test]
fn stage15_unix_ancillary_semantics() {
    let Some(binary) = build_fixture("unix_ancillary") else {
        return;
    };
    let native = run_natively(&binary);
    assert_eq!(
        native,
        ("unix ancillary ready\nunix ancillary ok\n".into(), 0)
    );
    assert_eq!(run_in_sandbox(&binary), native);
}

/// Stage 5: ioctl per-fd dispatch — the vetted terminal group continues to
/// a real pty (isatty, TIOCGWINSZ, termios), PID-bearing tty requests agree
/// with the virtual process group, pipes answer FIONREAD, regular files
/// answer FIONREAD = size − position, and unknown requests get ENOTTY.
#[test]
fn stage5_ioctl_per_fd_dispatch() {
    let Some(bin) = build_fixture("ioctl_demo") else {
        return;
    };
    // A pty pair with a harness-chosen window size; the slave becomes the
    // sandbox's stdin, so the guest sees a genuine terminal on fd 0.
    let mut master: libc::c_int = -1;
    let mut slave: libc::c_int = -1;
    let ws = libc::winsize {
        ws_row: 12,
        ws_col: 34,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: openpty fills both fds; null name/termios are allowed.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            &ws,
        )
    };
    assert!(rc == 0, "openpty: {}", std::io::Error::last_os_error());

    let avisor = env!("CARGO_BIN_EXE_avisor");
    // Stdio takes an owned fd; wrap the raw slave so it is closed on drop.
    let slave = unsafe { std::os::unix::io::OwnedFd::from_raw_fd(slave) };
    let mut cmd = Command::new(avisor);
    cmd.arg("run")
        .arg(&bin)
        .stdin(Stdio::from(slave))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // The pty must be the CLI session's controlling terminal. BusyBox job
    // control compares getpgrp() with TIOCGPGRP and loops on SIGTTIN when
    // those values come from different PID domains.
    // SAFETY: pre_exec runs after fork in the child; setsid and TIOCSCTTY
    // affect only that child and its inherited stdin.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        })
    };
    let child = cmd.spawn().expect("spawn avisor");
    let (out, err, code) = collect_sandbox(child, Duration::from_secs(15));
    // SAFETY: master is a live fd we own; close exactly once.
    unsafe { libc::close(master) };
    assert_eq!(code, 0, "ioctl_demo failed: {err}");
    assert!(out.contains("ioctl ok"), "unexpected stdout: {out}");
}

/// Stage 5: the mutating file surface — chmod/chown/truncate/rename/symlink/
/// fsync through the Gofer (9P Tsetattr/Trename/Tsymlink/Tfsync extensions),
/// plus statx, statfs/fstatfs, and native `readlink` EINVAL for regular
/// files. The sandbox writes into a --root the host can then verify.
#[test]
fn stage5_mutating_file_surface() {
    use std::os::unix::fs::PermissionsExt;
    let Some(bin) = build_fixture("fs_mut") else {
        return;
    };
    let root = std::env::temp_dir().join(format!("mv-fsmut-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let bin = stage_in_root(&root, &bin);
    let (_, err, code) = run_mv(&bin, Some(&root), &[]);
    assert_eq!(code, 0, "fs_mut failed: {err}");

    // Same root from the host side: every mutation must be real.
    let h = root.join("h");
    assert!(h.exists(), "h missing after rename chain");
    let md = std::fs::symlink_metadata(&h).unwrap();
    assert_eq!(md.len(), 5, "truncate chain wrong");
    assert_eq!(md.permissions().mode() & 0o777, 0o600, "fchmod chain wrong");
    let lnk = std::fs::symlink_metadata(root.join("lnk")).unwrap();
    assert!(lnk.file_type().is_symlink(), "lnk is not a symlink");
    assert_eq!(
        std::fs::read_link(root.join("lnk"))
            .unwrap()
            .to_str()
            .unwrap(),
        "target",
    );
    assert!(!root.join("f").exists(), "f survived rename");
    std::fs::remove_dir_all(&root).ok();
}

/// Stage 5: the misc sweep — virtual uname/sysinfo, stored rlimits, prctl,
/// sched/capability/priority stubs, credential rules, select, readv,
/// pread/pwrite, mremap, memfd, /dev/null + /dev/zero, and the by-design
/// EPERM/ENOSYS refusals.
#[test]
fn stage5_misc_sweep() {
    let Some(bin) = build_fixture("misc") else {
        return;
    };
    // A scratch root: the fixture creates files in its cwd.
    let root = std::env::temp_dir().join(format!("mv-misc-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let bin = stage_in_root(&root, &bin);
    let (out, err, code) = run_mv(&bin, Some(&root), &[]);
    std::fs::remove_dir_all(&root).ok();
    assert_eq!(code, 0, "misc fixture failed: {err}");
    assert!(out.contains("misc ok"), "unexpected stdout: {out}");
}

/// Stage 5 regression: a large `MREMAP_MAYMOVE` relocation must execute in
/// the guest address space so contents, protections, and the new tail remain
/// valid. This matches the mapping growth used while APT parses its caches.
#[test]
fn stage5_mremap_relocates_large_mapping() {
    let Some(binary) = build_fixture("mremap_move") else {
        return;
    };
    assert_eq!(run_in_sandbox(&binary), run_natively(&binary));
}

/// Stage 5 regression: when the virtual arena tail is free, mremap growth
/// must retain the source address while preserving data and zero-filling the
/// extension. This is the path APT uses for its package-cache mapping.
#[test]
fn stage5_mremap_grows_in_place() {
    let Some(binary) = build_fixture("mremap_in_place") else {
        return;
    };
    let (output, code) = run_in_sandbox(&binary);
    assert_eq!(code, 0, "in-place mremap fixture failed: {output}");
    assert_eq!(output, "mremap in place ok\n");
}

/// Locate a statically linked busybox for the smoke suite:
/// `$AVISOR_BUSYBOX` must point at one (e.g. extracted from the
/// `busybox-static` Debian package: `apt-get download busybox-static &&
/// dpkg -x busybox-static_*.deb /tmp/bb && cp /tmp/bb/bin/busybox /tmp/`).
/// Returns None (test skips) when unset or missing.
fn busybox() -> Option<PathBuf> {
    let path = PathBuf::from(std::env::var("AVISOR_BUSYBOX").ok()?);
    path.exists().then_some(path)
}

/// Build a busybox sandbox root: /bin/busybox plus relative applet symlinks
/// (an absolute target would escape the root and fail confinement). The dir
/// is unique per call — smoke and net tests share the process pid and may
/// run in parallel.
fn busybox_root(bb: &Path) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("mv-bb-{}-{seq}", std::process::id()));
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::copy(bb, bin.join("busybox")).unwrap();
    for applet in [
        "sh", "cat", "echo", "ls", "mkdir", "rm", "rmdir", "ln", "mv", "chmod", "uname", "pwd",
        "true", "false", "sleep", "kill", "test", "wc", "tr", "head", "sync", "date", "cp",
        "touch", "jobs", "wait", "grep", "cut", "seq", "printf", "nc", "mount", "umount",
    ] {
        std::os::unix::fs::symlink("busybox", bin.join(applet)).unwrap();
    }
    root
}

/// Run the sandbox with PATH pointing at the in-root /bin (busybox sh finds
/// its applets there); returns (stdout, stderr, exit code).
fn run_mv_path(binary: &Path, root: &Path, args: &[&str]) -> (String, String, i32) {
    let avisor = env!("CARGO_BIN_EXE_avisor");
    let mut cmd = Command::new(avisor);
    cmd.arg("run")
        .arg("--root")
        .arg(root)
        .arg(binary)
        .args(args)
        .env("PATH", "/bin")
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = cmd.spawn().expect("spawn avisor");
    collect_sandbox(child, Duration::from_secs(20))
}

/// Stage 5 milestone: a statically linked busybox sh passes a scripted smoke
/// suite — file ops, pipes, signals, and job-control basics.
#[test]
fn stage5_busybox_smoke() {
    let Some(bb) = busybox() else {
        eprintln!("AVISOR_BUSYBOX not set; skipping busybox smoke");
        return;
    };
    let root = busybox_root(&bb);
    let script = r#"
set -e
mkdir -p /t/d
echo hello > /t/d/f
[ "$(cat /t/d/f)" = "hello" ]
ln -s d/f /t/l
[ "$(cat /t/l)" = "hello" ]
ln /t/d/f /t/h
mv /t/d/f /t/d/g
chmod 600 /t/d/g
[ "$(ls -l /t/d/g | cut -c1-10)" = "-rw-------" ]
[ "$(echo hello world | tr a-z A-Z | wc -c)" = "12" ]
uname -s | grep -q avisor
sleep 0.1
sleep 5 & kill -TERM $!; wait $! || [ $? = 143 ]
sleep 0.2 & jobs | grep -q Running; wait
rm -rf /t
echo SMOKE-OK
"#;
    let (out, err, code) = run_mv_path(Path::new("/bin/busybox"), &root, &["sh", "-c", script]);
    assert_eq!(
        code, 0,
        "busybox smoke failed; stderr:\n{err}\nstdout:\n{out}"
    );
    assert!(out.contains("SMOKE-OK"), "script did not complete: {out}");
    std::fs::remove_dir_all(&root).ok();
}

/// Stage 5 milestone, network leg: busybox `nc` as a client through the
/// netstack — the sandbox connects to a host TCP server over the veth pair,
/// sends a line, and prints the reply. Skips without busybox or sudo.
#[test]
fn stage5_busybox_net_client() {
    let Some(bb) = busybox() else {
        eprintln!("AVISOR_BUSYBOX not set; skipping busybox net client");
        return;
    };
    let Some(pair) = VethPair::setup("b", "10.200.9") else {
        return;
    };
    let root = busybox_root(&bb);
    // Host-side one-shot server: read a line, reply "pong:<line>", close.
    let listener = std::net::TcpListener::bind("10.200.9.1:19077").expect("bind host server");
    let server = std::thread::spawn(move || {
        let (mut conn, _) = listener.accept().expect("accept");
        let mut buf = [0u8; 128];
        let n = conn.read(&mut buf).expect("read");
        conn.write_all(b"pong:").expect("write prefix");
        conn.write_all(&buf[..n]).expect("write body");
    });
    let port_arg = "19077".to_string();
    let host_arg = "10.200.9.1".to_string();
    let (out, err, code) = run_mv_net_root(
        Path::new("/bin/busybox"),
        &pair.net_spec(),
        &[
            "sh",
            "-c",
            &format!("echo ping | /bin/nc {host_arg} {port_arg}"),
        ],
        true,
        Some(&root),
    );
    // Assert before joining: if nc never connected, the server thread is
    // still parked in accept() and joining first would hang the test.
    assert_eq!(code, 0, "busybox nc failed; stderr:\n{err}");
    assert!(out.contains("pong:ping"), "unexpected reply: {out}");
    server.join().ok();
    std::fs::remove_dir_all(&root).ok();
}

/// Stage 7: threads share the process's virtual state — a thread-created
/// pipe and mmap are visible to the main thread (CLONE_THREAD snapshot
/// claiming matches by shared thread group), futex-backed mutex/condvar
/// synchronization works, and dead threads are swept so the sandbox exits
/// cleanly.
#[test]
fn stage7_threads_share_virtual_state() {
    let Some(bin) = build_fixture("threads") else {
        return;
    };
    let root = std::env::temp_dir().join(format!("mv-thr-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let bin = stage_in_root(&root, &bin);
    let (out, err, code) = run_mv(&bin, Some(&root), &[]);
    std::fs::remove_dir_all(&root).ok();
    assert_eq!(code, 0, "threads fixture failed: {err}");
    assert!(out.contains("threads ok"), "unexpected stdout: {out}");
}

/// Stage 8: component-wise VFS resolution matches native Linux — `link/..`
/// resolves against the link's target, symlink chains work, self-loops are
/// ELOOP. The fixture runs natively (cwd = tree) and in the sandbox
/// (--root = tree); outputs must match.
#[test]
fn stage8_vfs_symlink_semantics() {
    let Some(bin) = build_fixture("vfs") else {
        return;
    };
    let root = std::env::temp_dir().join(format!("mv-vfs-{}", std::process::id()));
    std::fs::create_dir_all(root.join("dir/sub")).unwrap();
    std::fs::create_dir_all(root.join("other")).unwrap();
    std::fs::write(root.join("dir/marker"), "in-dir\n").unwrap();
    std::fs::write(root.join("file"), "chained\n").unwrap();
    std::fs::write(root.join("other/marker2"), "other\n").unwrap();
    std::os::unix::fs::symlink("dir/sub", root.join("link")).unwrap();
    std::os::unix::fs::symlink("b", root.join("a")).unwrap();
    std::os::unix::fs::symlink("c", root.join("b")).unwrap();
    std::os::unix::fs::symlink("file", root.join("c")).unwrap();
    std::os::unix::fs::symlink("selfloop", root.join("selfloop")).unwrap();
    std::os::unix::fs::symlink("../other", root.join("dir/link2")).unwrap();

    let native = Command::new(&bin)
        .current_dir(&root)
        .output()
        .expect("run vfs fixture natively");
    let native_out = String::from_utf8_lossy(&native.stdout).into_owned();

    let bin = stage_in_root(&root, &bin);
    let (out, err, code) = run_mv(&bin, Some(&root), &[]);
    std::fs::remove_dir_all(&root).ok();
    assert_eq!(code, 0, "vfs fixture failed: {err}");
    assert_eq!(out, native_out, "sandbox vs native resolution differ");
    assert!(out.contains("vfs ok"), "unexpected stdout: {out}");
}

/// Stage 11: coherent MAP_SHARED file mappings — the shared arena gives one
/// physical copy across fork, msync/munmap write back to the file, and
/// MAP_SHARED|ANONYMOUS is coherent across fork.
#[test]
fn stage11_shared_mmap_coherence() {
    let Some(bin) = build_fixture("shared_mmap") else {
        return;
    };
    let root = std::env::temp_dir().join(format!("mv-shm-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let bin = stage_in_root(&root, &bin);
    let (out, err, code) = run_mv(&bin, Some(&root), &[]);
    std::fs::remove_dir_all(&root).ok();
    assert_eq!(code, 0, "shared_mmap fixture failed: {err}");
    assert!(out.contains("shared ok"), "unexpected stdout: {out}");
}

/// Stage 8 milestone: a Sentry-side tmpfs mounted by busybox — mount, write,
/// read, enumerate, unmount — plus enumerable /proc and /dev.
#[test]
fn stage8_busybox_tmpfs_and_enumerable_synth() {
    let Some(bb) = busybox() else {
        eprintln!("AVISOR_BUSYBOX not set; skipping stage8 busybox test");
        return;
    };
    let root = busybox_root(&bb);
    let script = r#"
set -e
mkdir -p /mnt
mount -t tmpfs none /mnt
echo hello > /mnt/f
[ "$(cat /mnt/f)" = "hello" ]
mkdir /mnt/sub
ln -s f /mnt/l
[ "$(cat /mnt/l)" = "hello" ]
ls /mnt | grep -q f
ls /mnt | grep -q sub
umount /mnt
! test -f /mnt/f
ls /proc | grep -q cpuinfo
ls /dev | grep -q null
echo STAGE8-OK
"#;
    let (out, err, code) = run_mv_path(Path::new("/bin/busybox"), &root, &["sh", "-c", script]);
    assert_eq!(
        code, 0,
        "stage8 busybox failed; stderr:\n{err}\nstdout:\n{out}"
    );
    assert!(out.contains("STAGE8-OK"), "script did not complete: {out}");
    std::fs::remove_dir_all(&root).ok();
}

/// Stage 7 stretch: Python 3.11's `threading` module under full supervision
/// (dynamic loading from Stage 6 + threads from Stage 7). Skips without a
/// host python3.
#[test]
fn stage7_python_threading() {
    let python = ["/usr/bin/python3.11", "/usr/bin/python3"]
        .iter()
        .find(|p| Path::new(p).exists());
    let Some(python) = python else {
        eprintln!("no host python3; skipping");
        return;
    };
    let script = "import threading\n\
                  def w(n):\n\
                  \x20   global c\n\
                  \x20   for _ in range(1000):\n\
                  \x20       with lock: c += 1\n\
                  c = 0\n\
                  lock = threading.Lock()\n\
                  ts = [threading.Thread(target=w, args=(i,)) for i in range(4)]\n\
                  [t.start() for t in ts]\n\
                  [t.join() for t in ts]\n\
                  print('python-threads', c)\n";
    let (out, err, code) = run_mv(Path::new(python), None, &["-c", script]);
    assert_eq!(code, 0, "python threading failed: {err}");
    assert!(
        out.contains("python-threads 4000"),
        "unexpected stdout: {out}"
    );
}

/// Stage 13 stretch: a host Node.js binary initializes V8's large virtual
/// address subspaces and JIT code range under full supervision.
#[test]
fn stage13_node_v8_initializes() {
    let node = std::env::var_os("AVISOR_NODE").map(PathBuf::from);
    let Some(node) = node else {
        eprintln!("AVISOR_NODE is not set; skipping optional Node.js test");
        return;
    };
    let (out, err, code) = run_mv(&node, None, &["-e", "console.log('node-v8-ok')"]);
    assert_eq!(code, 0, "Node.js startup failed: {err}");
    assert!(out.contains("node-v8-ok"), "unexpected stdout: {out}");
}

/// Stage 13 stretch: a shell can replace itself with a large Node.js ELF.
///
/// Direct launch reads the executable before the sandbox starts, whereas
/// this path exercises the virtual `execve(2)` staging-size checks.
#[test]
fn stage13_shell_execs_node_v8() {
    let node = std::env::var_os("AVISOR_NODE").map(PathBuf::from);
    let Some(node) = node else {
        eprintln!("AVISOR_NODE is not set; skipping optional Node.js exec test");
        return;
    };
    let command = format!("exec {} -e \"console.log('node-exec-ok')\"", node.display());
    let (out, err, code) = run_mv(Path::new("/bin/sh"), None, &["-c", &command]);
    assert_eq!(code, 0, "shell-to-Node exec failed: {err}");
    assert!(out.contains("node-exec-ok"), "unexpected stdout: {out}");
}

/// Stage 13: inherited pipe-backed stdout must surface `EPOLLOUT` through
/// epoll, matching the libuv sequence Node.js uses before writing output.
#[test]
fn stage13_epoll_reports_pipe_backed_stdout_writable() {
    let Some(binary) = build_fixture("epoll_stdout") else {
        return;
    };
    let (out, err, code) = run_mv(&binary, None, &[]);
    assert_eq!(code, 0, "epoll stdout fixture failed: {err}");
    assert_eq!(out, "epoll-stdout-ok\n");
}

/// Stage 5 tty support: an interactive busybox sh on a pty (as its
/// controlling terminal) gets job control — no "can't access tty", `jobs`
/// reports background jobs, Ctrl-C kills the foreground job while the shell
/// survives, and `exit` shuts the sandbox down cleanly. The pty master side
/// answers the shell's cursor-position queries like a real terminal.
#[test]
fn stage5_busybox_interactive_job_control() {
    let Some(bb) = busybox() else {
        eprintln!("AVISOR_BUSYBOX not set; skipping interactive tty test");
        return;
    };
    let root = busybox_root(&bb);
    let mut master: libc::c_int = -1;
    let mut slave: libc::c_int = -1;
    // SAFETY: openpty fills both fds; null name/termios/winsize are allowed.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert!(rc == 0, "openpty: {}", std::io::Error::last_os_error());
    let slave = unsafe { std::os::unix::io::OwnedFd::from_raw_fd(slave) };
    // All three stdio fds are the pty slave, like a real terminal session
    // (the shell's job-control message goes to stderr, its UI to stdout).
    let slave_out = slave.try_clone().expect("dup pty slave");
    let slave_err = slave.try_clone().expect("dup pty slave");

    let avisor = env!("CARGO_BIN_EXE_avisor");
    let mut cmd = Command::new(avisor);
    cmd.arg("run")
        .arg("--root")
        .arg(&root)
        .arg("/bin/busybox")
        .arg("sh")
        .env("PATH", "/bin")
        .stdin(Stdio::from(slave))
        .stdout(Stdio::from(slave_out))
        .stderr(Stdio::from(slave_err));
    // The sandbox must have the pty as its CONTROLLING terminal: start the
    // CLI in a new session and adopt the pty (TIOCSCTTY on stdin).
    // SAFETY: pre_exec runs in the child after fork; setsid and the ioctl
    // touch no shared state.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        })
    };
    let mut child = cmd.spawn().expect("spawn avisor");

    // Pump the pty: collect output, answer ESC[6n cursor queries.
    let pump = |master: libc::c_int, secs: f64| -> String {
        let deadline = Instant::now() + Duration::from_secs_f64(secs);
        let mut out = Vec::new();
        while Instant::now() < deadline {
            let mut pfd = libc::pollfd {
                fd: master,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: valid pollfd; 100ms slices keep the deadline honest.
            let n = unsafe { libc::poll(&mut pfd, 1, 100) };
            if n > 0 && pfd.revents & libc::POLLIN != 0 {
                let mut buf = [0u8; 4096];
                // SAFETY: buf is writable; master is a live pty fd.
                let r = unsafe { libc::read(master, buf.as_mut_ptr().cast(), buf.len()) };
                if r <= 0 {
                    break;
                }
                out.extend_from_slice(&buf[..r as usize]);
                // Answer a cursor-position query only when THIS chunk carries
                // one — unsolicited CPR replies would be read as keystrokes.
                if buf[..r as usize].windows(4).any(|w| w == b"\x1b[6n") {
                    // SAFETY: answering the terminal's cursor query.
                    unsafe { libc::write(master, b"\x1b[24;1R".as_ptr().cast(), 6) };
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    let send = |master: libc::c_int, s: &str| {
        // SAFETY: master is a live pty fd; s outlives the call.
        unsafe { libc::write(master, s.as_ptr().cast(), s.len()) };
    };

    let banner = pump(master, 2.5);
    assert!(
        !banner.contains("can't access tty"),
        "job control off: {banner}"
    );

    send(master, "sleep 30 &\r");
    pump(master, 0.6);
    send(master, "jobs\r");
    let jobs = pump(master, 1.5);
    assert!(jobs.contains("Running"), "jobs output wrong: {jobs}");

    send(master, "kill %1\r");
    pump(master, 0.5);
    send(master, "sleep 30\r");
    pump(master, 1.2);
    send(master, "\x03"); // Ctrl-C: SIGINT to the foreground job
    pump(master, 1.0);
    send(master, "echo ALIVE-$((2+2))\r");
    let after = pump(master, 2.0);
    assert!(after.contains("ALIVE-4"), "shell died on Ctrl-C: {after}");

    send(master, "exit\r");
    let deadline = Instant::now() + Duration::from_secs(8);
    let status = loop {
        match child.try_wait().expect("try_wait") {
            Some(st) => break st,
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            None => {
                let _ = child.kill();
                panic!("sandbox did not exit after `exit`");
            }
        }
    };
    // SAFETY: master is ours; close exactly once.
    unsafe { libc::close(master) };
    assert_eq!(
        status.code(),
        Some(0),
        "interactive session exit: {status:?}"
    );
    std::fs::remove_dir_all(&root).ok();
}

// ---------------------------------------------------------------------------
// Stage 16: the systematic container module
// ---------------------------------------------------------------------------

/// A private rootfs for Stage 16 tests. The shared build_rootfs has exact
/// `ls /` assertions in older tests, so container tests (which create
/// workdirs and mask files) must use their own roots.
fn stage16_root(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("mv-s16-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::create_dir_all(root.join("bin")).unwrap();
    std::fs::write(root.join("etc/motd"), "welcome\n").unwrap();
    root
}

/// Stage 16: the container identity — --hostname/--domainname flow into
/// uname, the injected /etc/hostname, /proc/sys/kernel/hostname and
/// /sys/kernel/hostname; sethostname mutates every live view but not the
/// injected file (exactly like a native UTS namespace).
#[test]
fn stage16_container_identity() {
    let Some(bin) = build_fixture("container_env") else {
        return;
    };
    let root = stage16_root("ident");
    let bin = stage_in_root(&root, &bin);
    let (out, err, code) = run_mv_flags(
        &bin,
        Some(&root),
        &[
            "--hostname",
            "testbox",
            "--domainname",
            "example.test",
            "--workdir",
            "/work",
        ],
        &[],
    );
    assert_eq!(code, 0, "container_env failed: {err}\n{out}");
    for want in [
        "nodename=testbox",
        "domainname=example.test",
        "cwd=/work",
        "etc_hostname=testbox",
        "after=mutated",
        "proc_hostname=mutated",
        "sys_hostname=mutated",
    ] {
        assert!(
            out.lines().any(|l| l == want),
            "missing {want:?} in:\n{out}"
        );
    }
    std::fs::remove_dir_all(&root).ok();
}

/// Stage 16: --read-only makes every mutation outside tmpfs fail with EROFS
/// (Sentry-side and Gofer-side), --tmpfs provides writable scratch space,
/// and --mask gives a file runc's /dev/null semantics.
#[test]
fn stage16_read_only_tmpfs_and_masks() {
    let Some(bin) = build_fixture("ro_fs") else {
        return;
    };
    let root = stage16_root("rofs");
    let bin = stage_in_root(&root, &bin);
    let (out, err, code) = run_mv_flags(
        &bin,
        Some(&root),
        &["--read-only", "--tmpfs", "/tmp", "--mask", "/etc/motd"],
        &[],
    );
    assert_eq!(code, 0, "ro_fs failed: {err}\n{out}");
    assert!(out.contains("ro ok"), "unexpected stdout: {out}");
    std::fs::remove_dir_all(&root).ok();
}

/// Stage 16: /proc/mounts is generated from the real virtual mount table —
/// the read-only root, the user tmpfs, and the injected /etc bind files all
/// show up with their policies.
#[test]
fn stage16_proc_mounts_lists_the_virtual_table() {
    let Some(cat) = build_fixture("cat") else {
        return;
    };
    let root = stage16_root("mounts");
    let cat = stage_in_root(&root, &cat);
    let (out, _err, code) = run_mv_flags(
        &cat,
        Some(&root),
        &["--tmpfs", "/scratch", "--read-only"],
        &["/proc/mounts"],
    );
    assert_eq!(code, 0);
    for want in [
        "rootfs / 9p ro 0 0",
        "tmpfs /scratch tmpfs rw 0 0",
        "container /etc/hostname bind ro 0 0",
        "container /etc/hosts bind ro 0 0",
        "proc /proc proc ro 0 0",
    ] {
        assert!(out.contains(want), "missing {want:?} in:\n{out}");
    }
    std::fs::remove_dir_all(&root).ok();
}

/// Stage 16: a missing --workdir is created in a writable root (kiri-init's
/// `-w` courtesy); on a read-only root it is a start failure, reported
/// before the guest runs.
#[test]
fn stage16_workdir_creation_and_read_only_failure() {
    let Some(bin) = build_fixture("container_env") else {
        return;
    };
    let root = stage16_root("workdir");
    let bin = stage_in_root(&root, &bin);

    let (out, err, code) = run_mv_flags(&bin, Some(&root), &["--workdir", "/made/up"], &[]);
    assert_eq!(code, 0, "run failed: {err}");
    assert!(out.contains("cwd=/made/up"), "unexpected stdout: {out}");
    assert!(
        root.join("made/up").is_dir(),
        "workdir not created on the host side"
    );

    let (_out, err, code) = run_mv_flags(
        &bin,
        Some(&root),
        &["--read-only", "--workdir", "/absent"],
        &[],
    );
    assert_ne!(
        code, 0,
        "a missing workdir on a read-only root must fail the start"
    );
    assert!(
        err.contains("workdir"),
        "expected a workdir start error, got: {err}"
    );
    std::fs::remove_dir_all(&root).ok();
}

// ---------------------------------------------------------------------------
// Stage 17: rootless container — virtual credentials
// ---------------------------------------------------------------------------

/// Stage 17: the guest is root. get*id report 0, getpwuid(0) resolves via
/// the rootfs /etc/passwd (the "I have no name!" fix), file ownership
/// translates to 0:0, chown follows the rootless mapping, and the set*id
/// family implements the man-2 semantics including the one-way drop.
#[test]
fn stage17_virtual_root_credentials() {
    let Some(bin) = build_fixture("creds") else {
        return;
    };
    let root = stage16_root("creds");
    // getpwuid(0) must find root: the rootfs needs a passwd entry (every
    // real image has one; our synthetic test root gets a minimal one).
    std::fs::write(root.join("etc/passwd"), "root:x:0:0:root:/root:/bin/sh\n").unwrap();
    let bin = stage_in_root(&root, &bin);
    let (out, err, code) = run_mv_flags(&bin, Some(&root), &[], &[]);
    assert_eq!(code, 0, "creds fixture failed: {err}\n{out}");
    assert!(out.contains("creds ok"), "unexpected stdout: {out}");
    std::fs::remove_dir_all(&root).ok();
}

/// Stage 17: `--user UID:GID` overrides the initial virtual identity; a uid
/// with no passwd entry gets HOME=/ (Docker's fallback).
#[test]
fn stage17_user_flag_sets_initial_credentials() {
    let Some(bin) = build_fixture("creds") else {
        return;
    };
    let root = stage16_root("user");
    let bin = stage_in_root(&root, &bin);
    let (out, err, code) =
        run_mv_flags(&bin, Some(&root), &["--user", "1234:5678"], &["print-uid"]);
    assert_eq!(code, 0, "print-uid failed: {err}");
    assert!(
        out.contains("uid=1234 gid=5678 home=/"),
        "unexpected stdout: {out}"
    );

    // An explicit --env HOME=... wins over the derived value.
    let (out, err, code) = run_mv_flags(
        &bin,
        Some(&root),
        &["--env", "HOME=/custom"],
        &["print-uid"],
    );
    assert_eq!(code, 0, "print-uid failed: {err}");
    assert!(out.contains("home=/custom"), "unexpected stdout: {out}");
    std::fs::remove_dir_all(&root).ok();
}

/// Stage 17: file ownership as the guest sees it — files the host user
/// owns list as root:root, and /proc/self/status carries the virtual
/// Uid/Gid/Groups lines.
#[test]
fn stage17_ownership_and_proc_status() {
    let Some(cat) = build_fixture("cat") else {
        return;
    };
    let root = stage16_root("own");
    let cat = stage_in_root(&root, &cat);
    // /etc/motd exists (stage16_root); cat /proc/self/status through the
    // sandbox and check the credential lines.
    let (out, _err, code) = run_mv_flags(&cat, Some(&root), &[], &["/proc/self/status"]);
    assert_eq!(code, 0);
    assert!(
        out.contains("Uid:\t0\t0\t0\t0"),
        "status Uid line wrong:\n{out}"
    );
    assert!(
        out.contains("Gid:\t0\t0\t0\t0"),
        "status Gid line wrong:\n{out}"
    );
    assert!(
        out.contains("Groups:\t0"),
        "status Groups line wrong:\n{out}"
    );
    std::fs::remove_dir_all(&root).ok();
}

// ---------------------------------------------------------------------------
// Stage 18: the vDSO
// ---------------------------------------------------------------------------

/// Stage 18: glibc clock reads go through the sandbox vDSO — the values
/// agree with the trapped syscall path (one shared boot epoch), every
/// served clock works through glibc, and 1000 vDSO reads produce no
/// clock_gettime traps in the trace (the direct-syscall cross-check in the
/// fixture is the only one allowed).
#[test]
fn stage18_vdso_serves_clock_reads_without_trapping() {
    let Some(bin) = build_fixture("vdso_clock") else {
        return;
    };
    let trace = std::env::temp_dir().join(format!("mv-vdso-{}.trace", std::process::id()));
    let (out, err, code) = run_mv_flags(&bin, None, &["--trace-log", trace.to_str().unwrap()], &[]);
    assert_eq!(code, 0, "vdso_clock failed: {err}\n{out}");
    assert!(out.contains("vdso ok"), "unexpected stdout: {out}");

    // The fixture makes ONE deliberate syscall(SYS_clock_gettime); glibc's
    // own reads (1000+ of them) must be served by the vDSO. A generous
    // bound of 5 tolerates libc-internal reads without masking a
    // regression that would show ~1000.
    let log = std::fs::read_to_string(&trace).expect("trace log");
    let trapped = log.matches("syscall clock_gettime").count();
    assert!(
        trapped <= 5,
        "expected the vDSO to absorb clock reads; {trapped} trapped clock_gettime calls:\n{}",
        log.lines()
            .filter(|l| l.contains("clock_gettime"))
            .take(10)
            .collect::<Vec<_>>()
            .join("\n")
    );
    std::fs::remove_file(&trace).ok();
}

/// Stage 26: the HTTPS egress gateway injects the upstream credential for an
/// approved route (and only there), while the default-deny egress policy
/// blocks every path around the gateway. No real provider account is
/// involved: the upstream is a local python TLS server with a synthetic test
/// token, per the design doc's verification plan.
#[test]
fn stage26_egress_gateway_injects_and_denies() {
    if !run_ok("sudo", &["-n", "true"])
        || !run_ok("ip", &["-V"])
        || !run_ok("curl", &["--version"])
        || !run_ok("python3", &["--version"])
        || !run_ok("openssl", &["version"])
    {
        eprintln!("SKIP: stage26 needs passwordless sudo, iproute2, curl, python3, openssl");
        return;
    }
    let Some(veth) = VethPair::setup("e", "10.203.0") else {
        return;
    };
    let dir = fixture_dir().join("egress");
    std::fs::create_dir_all(&dir).unwrap();
    let path_of = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let (ca, ca_key) = (path_of("ca.pem"), path_of("ca-key.pem"));
    let (up_cert, up_key, csr) = (path_of("upstream.pem"), path_of("upstream-key.pem"), path_of("upstream.csr"));
    // A throwaway test CA and an upstream certificate for upstream.test.
    let ok = run_ok("openssl", &["req", "-x509", "-newkey", "rsa:2048", "-keyout", &ca_key, "-out", &ca, "-days", "1", "-nodes", "-subj", "/CN=avisor egress test CA"])
        && run_ok("openssl", &["req", "-newkey", "rsa:2048", "-keyout", &up_key, "-out", &csr, "-nodes", "-subj", "/CN=upstream.test", "-addext", "subjectAltName=DNS:upstream.test"])
        && run_ok("openssl", &["x509", "-req", "-in", &csr, "-CA", &ca, "-CAkey", &ca_key, "-CAcreateserial", "-out", &up_cert, "-days", "1", "-copy_extensions", "copy"]);
    assert!(ok, "openssl certificate generation failed");

    // The synthetic upstream token lives only in this host-side file.
    let token = "stage26-synthetic-token-7f3d9a";
    let token_file = path_of("token");
    std::fs::write(&token_file, format!("{token}\n")).unwrap();

    // The gateway config: an inject route and a replace route, both dialing
    // the local upstream with its own verification name.
    let config = path_of("gateway.conf");
    std::fs::write(
        &config,
        format!(
            "listen = 10.203.0.1:8443\n\n[[route]]\nhost = upstream.test\nport = 9443\nupstream = 127.0.0.1:9443\nupstream_name = upstream.test\nupstream_ca = {ca}\nheader = X-Api-Key\nmode = inject\ntoken_file = {token_file}\nallow_addr = 127.0.0.0/8\n\n[[route]]\nhost = replace.test\nport = 9443\nupstream = 127.0.0.1:9443\nupstream_name = upstream.test\nupstream_ca = {ca}\nheader = X-Api-Key\nmode = replace\nplaceholder = __TOKEN__\ntoken_file = {token_file}\nallow_addr = 127.0.0.0/8\n"
        ),
    )
    .unwrap();

    // The upstream: a TLS server logging one line per request (path, number
    // of X-Api-Key copies, whether they equal the token exactly once).
    let upstream_log = path_of("upstream.log");
    let upstream_py = path_of("upstream.py");
    std::fs::write(
        &upstream_py,
        r#"import http.server, ssl, sys
LOG, TOKEN, CERT, KEY = sys.argv[1:5]
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        keys = self.headers.get_all("X-Api-Key") or []
        with open(LOG, "a") as f:
            f.write("PATH %s COUNT %d TOKEN %d\n" % (self.path, len(keys), int(keys == [TOKEN])))
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/v1/data")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"replace-marker\n" if self.path == "/v1/replace" else b"upstream-marker\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
server = http.server.HTTPServer(("127.0.0.1", 9443), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
server.serve_forever()
"#,
    )
    .unwrap();
    let server = Command::new("python3")
        .arg(&upstream_py)
        .arg(&upstream_log)
        .arg(token)
        .arg(&up_cert)
        .arg(&up_key)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn upstream");
    let _server = ServerGuard(server);
    assert!(wait_for_port("127.0.0.1", 9443), "upstream did not start");

    // Run one guest command with the egress gateway and a configurable
    // environment. Explicit CONNECT coverage uses curl's command-line proxy
    // option; Avisor never configures a proxy through the guest environment.
    let run_gateway = |net: &str, envs: &[&str], args: &[&str]| -> (String, String, i32) {
        let avisor = env!("CARGO_BIN_EXE_avisor");
        // AF_PACKET needs privileges. TAP was configured for the invoking
        // user; launch the gateway and sandbox directly on that path.
        let mut cmd = if net.starts_with("tap:") {
            Command::new(avisor)
        } else {
            let mut sudo = Command::new("sudo");
            sudo.arg("-n").arg(avisor);
            sudo
        };
        cmd.arg("run")
            .arg("--net")
            .arg(net)
            .arg("--egress")
            .arg(&config);
        for env in envs {
            cmd.arg("--env").arg(env);
        }
        cmd.arg(args[0]);
        if !net.starts_with("tap:") && args[0] == "/usr/bin/curl" {
            cmd.args(["--proxy", "http://10.203.0.1:8443"]);
        }
        cmd.args(&args[1..]);
        let child = cmd
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn avisor");
        collect_sandbox(child, Duration::from_secs(30))
    };
    let run_egress = |envs: &[&str], args: &[&str]| run_gateway(&veth.net_spec(), envs, args);
    let proxy_env = ["https_proxy=http://192.0.2.1:9999", "ALL_PROXY=http://192.0.2.1:9999"];

    // 1. An upstream redirect is relayed, never followed: the client sees
    //    the 302 and the upstream log shows exactly one request (with the
    //    route's credential, as every request on the route carries) and no
    //    credential-bearing follow-up to the redirect's target.
    let (out, err, code) = run_egress(
        &proxy_env,
        &["/usr/bin/curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "https://upstream.test:9443/redirect"],
    );
    assert_eq!(code, 0, "redirect run failed; stderr:\n{err}");
    assert_eq!(out.trim(), "302", "redirect status; stderr:\n{err}");
    let log = std::fs::read_to_string(&upstream_log).unwrap();
    assert_eq!(
        log, "PATH /redirect COUNT 1 TOKEN 1\n",
        "exactly one credentialed request; the redirect must not be followed"
    );

    // 2. Inject mode: the upstream sees exactly one credential header even
    //    though the client sent two, and the body comes back.
    let (out, err, code) = run_egress(
        &proxy_env,
        &["/usr/bin/curl", "-sS", "-H", "X-Api-Key: client-a", "-H", "X-Api-Key: client-b", "https://upstream.test:9443/v1/data"],
    );
    assert_eq!(code, 0, "inject run failed; stderr:\n{err}");
    assert!(out.contains("upstream-marker"), "unexpected body: {out}");
    let log = std::fs::read_to_string(&upstream_log).unwrap();
    assert!(
        log.contains("PATH /v1/data COUNT 1 TOKEN 1"),
        "upstream must see exactly one injected header: {log}"
    );

    // 3. Replace mode: a wrong placeholder is refused (no upstream request);
    //    the known placeholder is substituted.
    let (out, err, code) = run_egress(
        &proxy_env,
        &["/usr/bin/curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "-H", "X-Api-Key: wrong", "https://replace.test:9443/v1/replace"],
    );
    assert_eq!(code, 0, "replace-reject run failed; stderr:\n{err}");
    assert_eq!(out.trim(), "403", "wrong placeholder must be refused");
    let (out, err, code) = run_egress(
        &proxy_env,
        &["/usr/bin/curl", "-sS", "-H", "X-Api-Key: __TOKEN__", "https://replace.test:9443/v1/replace"],
    );
    assert_eq!(code, 0, "replace run failed; stderr:\n{err}");
    assert!(out.contains("replace-marker"), "unexpected body: {out}");

    // 4. A CONNECT to an unconfigured authority is refused with 403 and
    //    produces no upstream request.
    let (_out, err, code) = run_egress(
        &proxy_env,
        &["/usr/bin/curl", "-sS", "https://other.test:9443/"],
    );
    assert_ne!(code, 0, "unconfigured authority must fail");
    assert!(err.contains("403"), "expected a proxy 403; stderr:\n{err}");
    let log = std::fs::read_to_string(&upstream_log).unwrap();
    assert!(!log.contains("other.test"), "no upstream request for other.test: {log}");

    // 5. Direct egress is denied by policy: the connect to the upstream's
    //    address fails with EPERM (asserted via python for the precise
    //    errno; curl prints only a generic connect failure for it).
    let (_out, err, code) = run_egress(
        &[],
        &["/usr/bin/python3", "-c", "import socket; socket.socket().connect(('10.203.0.1', 9443))"],
    );
    assert_ne!(code, 0, "direct egress must fail");
    assert!(
        err.contains("PermissionError") || err.contains("Errno 1"),
        "expected EPERM; stderr:\n{err}"
    );

    // 6. Hygiene: inherited and user-supplied proxy variables are removed,
    //    and the token appears neither in the guest's environment nor in
    //    the gateway's log output.
    let (out, err, code) = run_egress(&proxy_env, &["/usr/bin/env"]);
    assert_eq!(code, 0, "env run failed; stderr:\n{err}");
    assert!(
        !out.lines().any(|line| {
            line.split_once('=').is_some_and(|(key, _)| {
                ["http_proxy", "https_proxy", "all_proxy", "no_proxy"]
                    .iter()
                    .any(|proxy| key.eq_ignore_ascii_case(proxy))
            })
        }),
        "proxy variables must be absent under egress mediation: {out}"
    );
    assert!(!out.contains(token), "token leaked into the guest environment");
    assert!(!err.contains(token), "token leaked into the gateway log");

    // Reuse the mock upstream to verify the same injection path without
    // CONNECT. The guest URL still uses standard port 443 even though the
    // host-side gateway and upstream listen on high ports.
    let Some(tap) = TapGuard::setup("eg", "10.203.1") else {
        eprintln!("SKIP: transparent egress requires a dedicated TAP");
        return;
    };
    std::fs::write(
        &config,
        format!(
            "listen = 10.203.1.1:8443\nsynthetic_ip = 198.18.0.1\n\n[[route]]\nhost = upstream.test\nport = 443\nupstream = 127.0.0.1:9443\nupstream_ca = {ca}\nheader = X-Api-Key\nmode = inject\ntoken_file = {token_file}\npath_prefix = /v1/\n"
        ),
    )
    .unwrap();
    let tap_spec = format!("tap:{}=10.203.1.2/30", tap.name);
    let (out, err, code) = run_gateway(
        &tap_spec,
        &proxy_env,
        &["/usr/bin/curl", "-fsS", "https://upstream.test/v1/transparent"],
    );
    assert_eq!(code, 0, "transparent request failed; stderr:\n{err}");
    assert!(out.contains("upstream-marker"), "{out}");
    assert!(!out.contains(token) && !err.contains(token));
    let forwarded = std::fs::read_to_string(&upstream_log).unwrap();
    assert!(forwarded.ends_with("PATH /v1/transparent COUNT 1 TOKEN 1\n"));

    let (out, err, code) = run_gateway(
        &tap_spec,
        &[],
        &["/usr/bin/curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "https://upstream.test/denied"],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.trim(), "403");

    let (out, err, code) = run_gateway(
        &tap_spec,
        &[],
        &["/usr/bin/python3", "-c", r#"
import errno, fcntl, os, select, socket, ssl, struct
assert all(key.lower() not in ('http_proxy', 'https_proxy', 'all_proxy', 'no_proxy') for key in os.environ)
assert socket.gethostbyname('upstream.test') == '198.18.0.1'
try:
    socket.gethostbyname('denied.test')
except socket.gaierror as error:
    assert error.errno == socket.EAI_NONAME, error
else:
    raise AssertionError('unexpected DNS answer')
# Any UDP/53 destination is answered as policy DNS and no resolver override
# is injected, so query a made-up external resolver address (TEST-NET-1).
resolver = ('192.0.2.53', 53)
question = bytes.fromhex('123401000001000000000000') + b'\x08upstream\x04test\x00\x00\x01\x00\x01'
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
    conn.settimeout(5)
    poll = select.poll()
    poll.register(conn, select.POLLIN)
    assert not poll.poll(0)
    assert conn.sendto(question, resolver) == len(question)
    assert poll.poll(1000)
    expected_size = len(question) + 16
    assert struct.unpack('i', fcntl.ioctl(conn, 0x541b, bytes(4)))[0] == expected_size
    reply, source = conn.recvfrom(512)
    assert source == resolver
    assert len(reply) == expected_size and reply[-4:] == socket.inet_aton('198.18.0.1')
    assert not poll.poll(0)
    conn.connect(resolver)
    assert os.write(conn.fileno(), question) == len(question)
    assert os.read(conn.fileno(), 512) == reply
    assert conn.send(b'malformed') == len(b'malformed')
    assert not poll.poll(0)
with socket.create_connection(('198.18.0.1', 443), timeout=5) as conn:
    assert conn.getpeername() == ('198.18.0.1', 443), conn.getpeername()
with socket.create_connection(('198.18.0.1', 443), timeout=5) as conn:
    try:
        ssl.create_default_context().wrap_socket(conn, server_hostname='denied.test')
    except ssl.SSLError:
        pass
    else:
        raise AssertionError('wrong TLS name was accepted')
for peer, kind in [
    (('10.203.1.1', 8443), socket.SOCK_STREAM),
    (('192.0.2.1', 443), socket.SOCK_STREAM),
    (('198.18.0.1', 444), socket.SOCK_STREAM),
    (('10.203.1.1', 443), socket.SOCK_DGRAM),
]:
    with socket.socket(socket.AF_INET, kind) as conn:
        try:
            conn.connect(peer)
        except PermissionError as error:
            assert error.errno == errno.EPERM, error
        else:
            raise AssertionError(peer)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
    try:
        conn.sendto(b'test', ('10.203.1.1', 443))
    except PermissionError as error:
        assert error.errno == errno.EPERM, error
    else:
        raise AssertionError('unconnected UDP send was not denied')
print('transparent policy ok')
"#],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.trim(), "transparent policy ok");
    assert_eq!(std::fs::read_to_string(&upstream_log).unwrap(), forwarded);
}

/// Stage 27: scripted egress policies (docs/design/egress-scripting.md). A
/// per-route Lua hook gates requests (method and path switches) and rewrites
/// headers (credential from `secrets`, added and deleted headers), and a
/// broken script fails closed with 502 — all without the token ever entering
/// the sandbox. Same local-upstream discipline as stage26: no real provider.
#[test]
fn stage27_scripted_egress_policy_gates_and_rewrites() {
    if !run_ok("sudo", &["-n", "true"])
        || !run_ok("ip", &["-V"])
        || !run_ok("curl", &["--version"])
        || !run_ok("python3", &["--version"])
        || !run_ok("openssl", &["version"])
    {
        eprintln!("SKIP: stage27 needs passwordless sudo, iproute2, curl, python3, openssl");
        return;
    }
    // Own subnet/tag/ports so this test can run in parallel with stage26.
    let Some(veth) = VethPair::setup("s", "10.204.0") else {
        return;
    };
    let dir = fixture_dir().join("egress27");
    std::fs::create_dir_all(&dir).unwrap();
    let path_of = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let (ca, ca_key) = (path_of("ca.pem"), path_of("ca-key.pem"));
    let (up_cert, up_key, csr) = (path_of("upstream.pem"), path_of("upstream-key.pem"), path_of("upstream.csr"));
    let ok = run_ok("openssl", &["req", "-x509", "-newkey", "rsa:2048", "-keyout", &ca_key, "-out", &ca, "-days", "1", "-nodes", "-subj", "/CN=avisor egress27 test CA"])
        && run_ok("openssl", &["req", "-newkey", "rsa:2048", "-keyout", &up_key, "-out", &csr, "-nodes", "-subj", "/CN=upstream.test", "-addext", "subjectAltName=DNS:upstream.test"])
        && run_ok("openssl", &["x509", "-req", "-in", &csr, "-CA", &ca, "-CAkey", &ca_key, "-CAcreateserial", "-out", &up_cert, "-days", "1", "-copy_extensions", "copy"]);
    assert!(ok, "openssl certificate generation failed");

    // The synthetic credential lives only in this host-side file; the script
    // reads it through the read-only `secrets` table.
    let token = "stage27-synthetic-token-b41c8e";
    let token_file = path_of("token");
    std::fs::write(&token_file, format!("{token}\n")).unwrap();

    // The business policy: GET under /v1/ only; inject the credential, add a
    // tenant header, strip a tracking header.
    let policy_lua = path_of("policy.lua");
    std::fs::write(
        &policy_lua,
        r#"function on_request(req)
  if req.method ~= "GET" then
    return { action = "deny", status = 405 }
  end
  if not req.path:match("^/v1/") then
    return { action = "deny", status = 403, body = "path not allowed" }
  end
  req.headers["x-api-key"] = secrets.token
  req.headers["x-tenant"] = "stage27"
  req.headers["x-remove-me"] = nil
  return { action = "allow" }
end
"#,
    )
    .unwrap();
    // A policy that reaches for the sandboxed `io` library: must fail closed.
    let broken_lua = path_of("broken.lua");
    std::fs::write(
        &broken_lua,
        "function on_request(req)\n  io.open(\"/etc/passwd\")\n  return { action = \"allow\" }\nend\n",
    )
    .unwrap();

    let config = path_of("gateway.conf");
    std::fs::write(
        &config,
        format!(
            "listen = 10.204.0.1:8443\n\n[[route]]\nhost = script.test\nport = 9444\nupstream = 127.0.0.1:9444\nupstream_name = upstream.test\nupstream_ca = {ca}\nmode = script\nscript = {policy_lua}\nsecret token = {token_file}\nallow_addr = 127.0.0.0/8\n\n[[route]]\nhost = broken.test\nport = 9444\nupstream = 127.0.0.1:9444\nupstream_name = upstream.test\nupstream_ca = {ca}\nmode = script\nscript = {broken_lua}\nallow_addr = 127.0.0.0/8\n"
        ),
    )
    .unwrap();

    // The upstream logs one line per request: path, X-Api-Key count, exact
    // token match, the X-Tenant value, and how many X-Remove-Me copies
    // survived. do_POST aliases do_GET so a method-gate leak would show up
    // as an unexpected log line rather than an error page.
    let upstream_log = path_of("upstream.log");
    let upstream_py = path_of("upstream.py");
    std::fs::write(
        &upstream_py,
        r#"import http.server, ssl, sys
LOG, TOKEN, CERT, KEY = sys.argv[1:5]
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        keys = self.headers.get_all("X-Api-Key") or []
        removed = self.headers.get_all("X-Remove-Me") or []
        tenant = self.headers.get("X-Tenant") or "-"
        with open(LOG, "a") as f:
            f.write("PATH %s COUNT %d TOKEN %d TENANT %s REMOVE %d\n" % (
                self.path, len(keys), int(keys == [TOKEN]), tenant, len(removed)))
        body = b"scripted-marker\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_POST = do_GET
    def log_message(self, *args):
        pass
server = http.server.HTTPServer(("127.0.0.1", 9444), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
server.serve_forever()
"#,
    )
    .unwrap();
    let server = Command::new("python3")
        .arg(&upstream_py)
        .arg(&upstream_log)
        .arg(token)
        .arg(&up_cert)
        .arg(&up_key)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn upstream");
    let _server = ServerGuard(server);
    assert!(wait_for_port("127.0.0.1", 9444), "upstream did not start");

    let run_egress = |args: &[&str]| -> (String, String, i32) {
        let avisor = env!("CARGO_BIN_EXE_avisor");
        let mut cmd = Command::new("sudo");
        cmd.arg("-n").arg(avisor);
        cmd.arg("run")
            .arg("--net")
            .arg(veth.net_spec())
            .arg("--egress")
            .arg(&config);
        cmd.arg(args[0]);
        if args[0] == "/usr/bin/curl" {
            cmd.args(["--proxy", "http://10.204.0.1:8443"]);
        }
        cmd.args(&args[1..]);
        let child = cmd
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn avisor");
        collect_sandbox(child, Duration::from_secs(30))
    };

    // 1. The script rewrites the request: the upstream sees exactly one
    //    credential header (equal to the token), the tenant header, and no
    //    trace of the deleted header — even though the client sent junk
    //    credentials and the tracking header.
    let (out, err, code) = run_egress(&[
        "/usr/bin/curl", "-sS",
        "-H", "X-Api-Key: client-junk-a",
        "-H", "X-Api-Key: client-junk-b",
        "-H", "X-Remove-Me: tracker",
        "https://script.test:9444/v1/data",
    ]);
    assert_eq!(code, 0, "scripted run failed; stderr:\n{err}");
    assert!(out.contains("scripted-marker"), "unexpected body: {out}");
    let log = std::fs::read_to_string(&upstream_log).unwrap();
    assert_eq!(
        log, "PATH /v1/data COUNT 1 TOKEN 1 TENANT stage27 REMOVE 0\n",
        "upstream must see the scripted rewrite exactly once"
    );

    // 2. The path switch denies /admin with the script's status and body,
    //    and no upstream request is made.
    let (out, err, code) = run_egress(&[
        "/usr/bin/curl", "-sS", "-w", "\\n%{http_code}", "https://script.test:9444/admin/status",
    ]);
    assert_eq!(code, 0, "deny run failed; stderr:\n{err}");
    assert!(
        out.contains("path not allowed") && out.trim_end().ends_with("403"),
        "expected the scripted 403 with its body: {out}"
    );
    assert_eq!(
        std::fs::read_to_string(&upstream_log).unwrap(),
        log,
        "a denied request must not reach the upstream"
    );

    // 3. The method switch denies POST with 405.
    let (out, err, code) = run_egress(&[
        "/usr/bin/curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
        "-X", "POST", "https://script.test:9444/v1/data",
    ]);
    assert_eq!(code, 0, "method-gate run failed; stderr:\n{err}");
    assert_eq!(out.trim(), "405", "POST must be denied by the method gate");
    assert_eq!(std::fs::read_to_string(&upstream_log).unwrap(), log);

    // 4. A policy that touches the sandboxed `io` library fails closed: the
    //    client gets a 502 and the upstream sees nothing.
    let (out, err, code) = run_egress(&[
        "/usr/bin/curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "https://broken.test:9444/v1/data",
    ]);
    assert_eq!(code, 0, "broken-script run failed; stderr:\n{err}");
    assert_eq!(out.trim(), "502", "a broken policy must fail closed");
    assert_eq!(std::fs::read_to_string(&upstream_log).unwrap(), log);
    assert!(
        err.contains("script on broken.test"),
        "the gateway log must name the failing route: {err}"
    );

    // 5. Hygiene: the token is in neither the guest environment nor the
    //    gateway log (the script reads it through `secrets` only).
    let (out, err, code) = run_egress(&["/usr/bin/env"]);
    assert_eq!(code, 0, "env run failed; stderr:\n{err}");
    assert!(!out.contains(token), "token leaked into the guest environment");
    assert!(
        !out.lines().any(|line| {
            line.split_once('=').is_some_and(|(key, _)| {
                ["http_proxy", "https_proxy", "all_proxy", "no_proxy"]
                    .iter()
                    .any(|proxy| key.eq_ignore_ascii_case(proxy))
            })
        }),
        "proxy variables must be absent under egress mediation: {out}"
    );
    assert!(!err.contains(token), "token leaked into the gateway log");
}

/// Stage 28: multi-route transparent egress (design doc Milestone 3). Two
/// approved hostnames share one transparent gateway: policy DNS allocates a
/// distinct synthetic address per name from the pool, each mapped connection
/// carries its route identity to the gateway as the Sentry-written
/// `AVISOR-DST` prefix, and each route injects its own credential — with no
/// proxy configuration and no `synthetic_ip` key (the pool base is the
/// default). Same synthetic-token, local-upstream discipline as stage26/27.
#[test]
fn stage28_multi_route_transparent_egress() {
    if !run_ok("sudo", &["-n", "true"])
        || !run_ok("ip", &["-V"])
        || !run_ok("curl", &["--version"])
        || !run_ok("python3", &["--version"])
        || !run_ok("openssl", &["version"])
    {
        eprintln!("SKIP: stage28 needs passwordless sudo, iproute2, curl, python3, openssl");
        return;
    }
    let Some(tap) = TapGuard::setup("m", "10.205.0") else {
        return;
    };
    let dir = fixture_dir().join("egress28");
    std::fs::create_dir_all(&dir).unwrap();
    let path_of = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let (ca, ca_key) = (path_of("ca.pem"), path_of("ca-key.pem"));
    let (up_cert, up_key, csr) = (path_of("upstream.pem"), path_of("upstream-key.pem"), path_of("upstream.csr"));
    let ok = run_ok("openssl", &["req", "-x509", "-newkey", "rsa:2048", "-keyout", &ca_key, "-out", &ca, "-days", "1", "-nodes", "-subj", "/CN=avisor egress28 test CA"])
        && run_ok("openssl", &["req", "-newkey", "rsa:2048", "-keyout", &up_key, "-out", &csr, "-nodes", "-subj", "/CN=upstream.test", "-addext", "subjectAltName=DNS:upstream.test"])
        && run_ok("openssl", &["x509", "-req", "-in", &csr, "-CA", &ca, "-CAkey", &ca_key, "-CAcreateserial", "-out", &up_cert, "-days", "1", "-copy_extensions", "copy"]);
    assert!(ok, "openssl certificate generation failed");

    // One synthetic credential per route: cross-route leakage is observable.
    let (token_a, token_b) = ("stage28-alpha-token-aa11", "stage28-beta-token-bb22");
    let (token_a_file, token_b_file) = (path_of("token-a"), path_of("token-b"));
    std::fs::write(&token_a_file, format!("{token_a}\n")).unwrap();
    std::fs::write(&token_b_file, format!("{token_b}\n")).unwrap();

    // Transparent mode via the new switch alone: the pool base defaults to
    // 198.18.0.1 (no synthetic_ip key anywhere).
    let config = path_of("gateway.conf");
    std::fs::write(
        &config,
        format!(
            "listen = 10.205.0.1:8443\ntransparent = true\n\n[[route]]\nhost = alpha.test\nport = 443\nupstream = 127.0.0.1:9448\nupstream_name = upstream.test\nupstream_ca = {ca}\nheader = X-Api-Key\nmode = inject\ntoken_file = {token_a_file}\nallow_addr = 127.0.0.0/8\n\n[[route]]\nhost = beta.test\nport = 443\nupstream = 127.0.0.1:9448\nupstream_name = upstream.test\nupstream_ca = {ca}\nheader = X-Api-Key\nmode = inject\ntoken_file = {token_b_file}\nallow_addr = 127.0.0.0/8\n"
        ),
    )
    .unwrap();

    // One upstream for both routes; the log line records the Host header so
    // the test can prove each route's credential reached only its own name.
    let upstream_log = path_of("upstream.log");
    let upstream_py = path_of("upstream.py");
    std::fs::write(
        &upstream_py,
        r#"import http.server, ssl, sys
LOG, TOKEN_A, TOKEN_B, CERT, KEY = sys.argv[1:6]
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        keys = self.headers.get_all("X-Api-Key") or []
        which = "A" if keys == [TOKEN_A] else "B" if keys == [TOKEN_B] else "-"
        with open(LOG, "a") as f:
            f.write("HOST %s PATH %s TOKEN %s COUNT %d\n" % (
                self.headers.get("Host"), self.path, which, len(keys)))
        body = b"multi-marker\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
server = http.server.HTTPServer(("127.0.0.1", 9448), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
server.serve_forever()
"#,
    )
    .unwrap();
    let server = Command::new("python3")
        .arg(&upstream_py)
        .arg(&upstream_log)
        .arg(token_a)
        .arg(token_b)
        .arg(&up_cert)
        .arg(&up_key)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn upstream");
    let _server = ServerGuard(server);
    assert!(wait_for_port("127.0.0.1", 9448), "upstream did not start");

    let tap_spec = format!("tap:{}=10.205.0.2/30", tap.name);
    let run_tap = |args: &[&str]| -> (String, String, i32) {
        // A user-owned TAP needs no sudo (the Milestone-2 launch rule).
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_avisor"));
        cmd.arg("run")
            .arg("--net")
            .arg(&tap_spec)
            .arg("--egress")
            .arg(&config);
        cmd.arg(args[0]).args(&args[1..]);
        let child = cmd
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn avisor");
        collect_sandbox(child, Duration::from_secs(30))
    };

    // 1. The pool: each approved name gets its own stable synthetic address,
    //    unknown names stay NXDOMAIN, mapped connects keep the synthetic
    //    peer, unapproved ports and the gateway listener itself are EPERM,
    //    and no proxy variables are seeded.
    let (out, err, code) = run_tap(&["/usr/bin/python3", "-c", r#"
import errno, os, socket
assert all(key.lower() not in ('http_proxy', 'https_proxy', 'all_proxy', 'no_proxy') for key in os.environ), os.environ
alpha = socket.gethostbyname('alpha.test')
beta = socket.gethostbyname('beta.test')
assert alpha != beta, (alpha, beta)
for ip in (alpha, beta):
    assert ip.startswith('198.18.') or ip.startswith('198.19.'), ip
assert socket.gethostbyname('alpha.test') == alpha, 'allocation must be stable'
try:
    socket.gethostbyname('other.test')
except socket.gaierror as error:
    assert error.errno == socket.EAI_NONAME, error
else:
    raise AssertionError('unapproved name resolved')
# Policy DNS owns any UDP/53 destination and no resolver override is
# injected: ask a made-up resolver address for beta and expect the pool
# answer, sourced from the address we queried.
q = bytes.fromhex('123401000001000000000000') + b'\x04beta\x04test\x00\x00\x01\x00\x01'
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(5)
    s.sendto(q, ('203.0.113.53', 53))
    reply, source = s.recvfrom(512)
    assert source == ('203.0.113.53', 53), source
    assert reply[-4:] == socket.inet_aton(beta), reply
with socket.create_connection((alpha, 443), timeout=5) as conn:
    assert conn.getpeername() == (alpha, 443), conn.getpeername()
for peer in [(alpha, 444), ('10.205.0.1', 8443)]:
    try:
        socket.create_connection(peer, timeout=5)
    except PermissionError as error:
        assert error.errno == errno.EPERM, error
    else:
        raise AssertionError('%s was reachable' % (peer,))
print('pool ok')
"#]);
    assert_eq!(code, 0, "pool checks failed; stderr:\n{err}");
    assert_eq!(out.trim(), "pool ok");

    // 2. Both routes work end to end, each with its own credential: the
    //    upstream log shows alpha's token on alpha's Host and beta's on
    //    beta's — the trusted prefix picked the route, never guest bytes.
    let (out, err, code) = run_tap(&["/usr/bin/curl", "-sS", "https://alpha.test/v1/data"]);
    assert_eq!(code, 0, "alpha run failed; stderr:\n{err}");
    assert!(out.contains("multi-marker"), "{out}");
    let (out, err, code) = run_tap(&["/usr/bin/curl", "-sS", "https://beta.test/v1/data"]);
    assert_eq!(code, 0, "beta run failed; stderr:\n{err}");
    assert!(out.contains("multi-marker"), "{out}");
    let log = std::fs::read_to_string(&upstream_log).unwrap();
    assert!(
        log.contains("HOST alpha.test PATH /v1/data TOKEN A COUNT 1"),
        "alpha must carry exactly token A: {log}"
    );
    assert!(
        log.contains("HOST beta.test PATH /v1/data TOKEN B COUNT 1"),
        "beta must carry exactly token B: {log}"
    );

    // 3. Hygiene: neither token appears in the guest environment or the
    //    gateway log.
    let (out, err, code) = run_tap(&["/usr/bin/env"]);
    assert_eq!(code, 0, "env run failed; stderr:\n{err}");
    assert!(!out.contains(token_a) && !out.contains(token_b), "token in guest env: {out}");
    assert!(!err.contains(token_a) && !err.contains(token_b), "token in gateway log: {err}");
}
