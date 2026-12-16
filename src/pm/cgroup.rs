//! Minimal cgroup-v2 helpers: process launching, cgroup membership, resource limits
//! and kill/wait primitives.
//!
//! This module owns the privilege drop for every supervised process (see
//! `build_command`), so changes here are security-sensitive.

#![allow(dead_code)]

use crate::pm::config::MasterConfig;
use anyhow::Context as _;
use nix::errno::Errno;
use nix::sys::signal::{kill as kill_pid, Signal};
use nix::unistd::Pid;
use nix::unistd::setsid;
use serde::Serialize;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::io::Write;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::os::unix::process::CommandExt;
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::fs as tokio_fs;
use tokio::task;

/// Write `content` to a cgroup control file.
///
/// The `io::Error` is attached as the error *source* rather than being formatted into
/// a string, so callers can still recover the errno with
/// `downcast_ref::<io::Error>()` — several fail-safe branches depend on distinguishing
/// `NotFound` (cgroup already gone) from a real failure.
/// `<cgroup_root>/<cgroup_name>`: the parent of every cgroup processmaster manages.
/// `cgroup_name` is checked by `config::validate_cgroup_name` when the config is loaded.
/// The leading '/' is stripped because `join` with an absolute path would *replace* the
/// root, putting app cgroups on the root filesystem.
pub(crate) fn master_dir(cfg: &MasterConfig) -> PathBuf {
    PathBuf::from(&cfg.cgroup_root).join(cfg.cgroup_name.trim().trim_start_matches('/'))
}

/// A service's cgroup. Prefixed so app names cannot collide with reserved or system cgroup
/// names (e.g. "failure"); the caller is responsible for `app` being a valid service name.
pub(crate) fn app_dir(cfg: &MasterConfig, app: &str) -> PathBuf {
    master_dir(cfg).join(format!("pm-{app}"))
}

/// Parent of the per-service cgroups that container helpers (podman pull/stop/rm) run in.
/// Kept outside the service cgroup so a helper never counts as the service running.
pub(crate) fn container_ctl_dir(cfg: &MasterConfig, app: &str) -> PathBuf {
    master_dir(cfg).join("container_ctl").join(format!("pm-{app}"))
}

/// Return a launch leaf (`<app>/run`) to a state a new process can join.
///
/// `podman run --cgroups=split` creates `runtime/` and `libpod-payload-*/` under the
/// leaf it starts in and enables controllers in the leaf's `cgroup.subtree_control`.
/// Both survive the container, and cgroup v2 then refuses (EBUSY) to put a process in
/// the leaf ("no internal processes"), so the next start would fail. Fails if any
/// child cgroup still has processes.
pub(crate) fn reset_leaf(leaf: &Path) -> anyhow::Result<()> {
    if !leaf.exists() {
        return Ok(());
    }
    fn remove_children(dir: &Path) -> anyhow::Result<()> {
        for ent in fs::read_dir(dir).with_context(|| format!("read_dir {}", dir.display()))? {
            let ent = ent?;
            if ent.file_type()?.is_dir() {
                let child = ent.path();
                remove_children(&child)?;
                fs::remove_dir(&child).with_context(|| {
                    format!("remove leftover cgroup {} (still has processes?)", child.display())
                })?;
            }
        }
        Ok(())
    }
    remove_children(leaf)?;
    let subtree = leaf.join("cgroup.subtree_control");
    let enabled = fs::read_to_string(&subtree).with_context(|| format!("read {}", subtree.display()))?;
    let disable: Vec<String> = enabled.split_whitespace().map(|c| format!("-{c}")).collect();
    if !disable.is_empty() {
        write_file(&subtree, &format!("{}\n", disable.join(" ")))
            .with_context(|| format!("disable controllers in {}", subtree.display()))?;
    }
    Ok(())
}

/// Parent of the per-action cgroups that admin actions run in.
pub(crate) fn admin_actions_dir(cfg: &MasterConfig) -> PathBuf {
    master_dir(cfg).join("admin_actions")
}

fn write_file(path: &Path, content: &str) -> anyhow::Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .with_context(|| format!("open for write {} failed", path.display()))?;
    f.write_all(content.as_bytes())
        .with_context(|| format!("write {} failed", path.display()))?;
    Ok(())
}

/// True if any error in the chain is an `io::Error` with kind `NotFound`.
///
/// Walks the whole chain rather than downcasting the outermost error, so it keeps
/// working no matter how many layers of `.context()` a caller adds.
pub(crate) fn is_io_not_found(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<io::Error>()
            .is_some_and(|ioe| ioe.kind() == io::ErrorKind::NotFound)
    })
}

fn ensure_dir(path: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(path).with_context(|| format!("create_dir_all {}", path.display()))?;
    Ok(())
}

/// List pids in a cgroup by reading `cgroup.procs` (this cgroup only; not recursive).
pub(crate) fn list_pids_self_only(cgroup_dir: &Path) -> anyhow::Result<Vec<u32>> {
    let procs = cgroup_dir.join("cgroup.procs");
    let s = match fs::read_to_string(&procs) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // Fail-safe: if the cgroup doesn't exist yet, treat it as empty.
            return Ok(vec![]);
        }
        Err(e) => return Err(e).with_context(|| format!("read {}", procs.display())),
    };
    let mut out = Vec::new();
    for (idx, line) in s.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let pid: u32 = line
            .parse()
            .with_context(|| format!("parse pid from {} line {}: {line}", procs.display(), idx + 1))?;
        out.push(pid);
    }
    Ok(out)
}

/// List pids in a cgroup **recursively**, including all descendant cgroups.
///
/// This walks the cgroup directory tree and unions all `cgroup.procs` contents.
pub(crate) fn list_pids(cgroup_dir: &Path) -> anyhow::Result<Vec<u32>> {
    // A missing cgroup is treated as empty.
    if !cgroup_dir.exists() {
        return Ok(vec![]);
    }

    // Iterative DFS to avoid deep recursion.
    let mut stack: Vec<PathBuf> = vec![cgroup_dir.to_path_buf()];
    let mut pids: Vec<u32> = Vec::new();

    // Safety guard: avoid pathological trees.
    const MAX_DIRS: usize = 50_000;
    let mut dirs_seen = 0usize;

    while let Some(dir) = stack.pop() {
        dirs_seen += 1;
        if dirs_seen > MAX_DIRS {
            anyhow::bail!(
                "cgroup tree too large under {} (>{MAX_DIRS} dirs)",
                cgroup_dir.display()
            );
        }

        pids.extend(list_pids_self_only(&dir)?);

        let rd = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("read_dir {}", dir.display())),
        };
        for ent in rd {
            let ent = ent.with_context(|| format!("read_dir entry under {}", dir.display()))?;
            let ft = ent
                .file_type()
                .with_context(|| format!("file_type {}", ent.path().display()))?;
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(ent.path());
            }
        }
    }

    // Keep stable output.
    pids.sort_unstable();
    pids.dedup();
    Ok(pids)
}

/// Async list pids in a cgroup (recursive).
pub(crate) async fn list_pids_async(cgroup_dir: &Path) -> anyhow::Result<Vec<u32>> {
    let dir = cgroup_dir.to_path_buf();
    task::spawn_blocking(move || list_pids(&dir))
        .await
        .map_err(|e| anyhow::anyhow!("list_pids_async join error: {e}"))?
}

/// Async list pids in a cgroup by reading `cgroup.procs` (this cgroup only; not recursive).
pub(crate) async fn list_pids_self_only_async(cgroup_dir: &Path) -> anyhow::Result<Vec<u32>> {
    let procs = cgroup_dir.join("cgroup.procs");
    let s = match tokio_fs::read_to_string(&procs).await {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // Fail-safe: if the cgroup doesn't exist yet, treat it as empty.
            return Ok(vec![]);
        }
        Err(e) => return Err(e).with_context(|| format!("read {}", procs.display())),
    };
    let mut out = Vec::new();
    for (idx, line) in s.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let pid: u32 = line
            .parse()
            .with_context(|| format!("parse pid from {} line {}: {line}", procs.display(), idx + 1))?;
        out.push(pid);
    }
    Ok(out)
}

/// Kill all pids in the cgroup using the kernel's `cgroup.kill` interface.
///
/// This is the fastest/least-racy option when available.
pub(crate) fn kill_all_pids(cgroup_dir: &Path) -> anyhow::Result<()> {
    let killf = cgroup_dir.join("cgroup.kill");
    // Kernel expects "1". Newline is commonly tolerated; keep it explicit.
    match write_file(&killf, "1\n") {
        Ok(()) => {}
        Err(e) => {
            // Fail-safe: if the cgroup doesn't exist, there is nothing to kill.
            if is_io_not_found(&e) {
                return Ok(());
            }
            return Err(e).with_context(|| format!("kill all via {}", killf.display()));
        }
    }
    Ok(())
}

/// Kill all pids in the cgroup by enumerating `cgroup.procs` and sending a signal.
///
/// Returns the number of pids we attempted to signal.
pub(crate) fn kill_with_signal(cgroup_dir: &Path, signal: Option<Signal>) -> anyhow::Result<usize> {
    let sig = signal.unwrap_or(Signal::SIGTERM);
    let pids = list_pids(cgroup_dir)?;
    let mut signalled = 0usize;
    for pid in &pids {
        // Re-check cgroup membership immediately before signalling. Enumerating a large
        // subtree takes time, and a pid that exits in that window can be recycled by the
        // kernel for an unrelated process. This runs as root and kill(2) has no cgroup
        // scoping, so a stale entry would deliver the stop signal to an innocent victim.
        if !pid_is_in_cgroup(*pid, cgroup_dir) {
            continue;
        }
        // Best-effort: ignore ESRCH races (process already exited).
        let _ = kill_pid(Pid::from_raw(*pid as i32), sig);
        signalled += 1;
    }
    Ok(signalled)
}

/// True if `/proc/<pid>/cgroup` still places the process under `cgroup_dir`.
///
/// Reads the v2 unified line (`0::/path`) and checks it against the target's path
/// relative to the cgroup mount root. Fails closed: if anything cannot be determined,
/// the caller skips the signal rather than risking an unrelated process.
fn pid_is_in_cgroup(pid: u32, cgroup_dir: &Path) -> bool {
    pid_cgroup_membership(pid, cgroup_dir).unwrap_or(false)
}

/// Is `pid` in `cgroup_dir` or below it? `None` when that cannot be determined (a
/// non-standard cgroup mount point); `Some(false)` also covers "the pid is gone".
fn pid_cgroup_membership(pid: u32, cgroup_dir: &Path) -> Option<bool> {
    const MOUNT_ROOT: &str = "/sys/fs/cgroup";
    // Non-standard mount point: we cannot compare reliably, so do not guess.
    let target_rel = cgroup_dir.strip_prefix(MOUNT_ROOT).ok()?;
    let want = format!("/{}", target_rel.to_string_lossy());
    let text = match fs::read_to_string(format!("/proc/{pid}/cgroup")) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Some(false), // gone
        // Unreadable for another reason (e.g. a different pid namespace or /proc
        // mount): we cannot tell. Saying "not a member" here would make the waiters
        // skip the pid forever and spin.
        Err(_) => return None,
    };
    Some(
        text.lines()
            .filter_map(|l| l.strip_prefix("0::"))
            .any(|path| path == want || path.starts_with(&format!("{want}/"))),
    )
}

/// After `pidfd_open(pid)`, confirm the pid still belongs to the cgroup. The pid was
/// read from `cgroup.procs` earlier; if it exited and was reused by an unrelated
/// process in between, the waiter would otherwise block on that process indefinitely
/// and miss the service's exit. The pidfd pins the process, so the answer is stable.
fn pidfd_still_in_cgroup(pid: u32, cgroup_dir: &Path) -> bool {
    pid_cgroup_membership(pid, cgroup_dir) != Some(false)
}

#[cfg(target_os = "linux")]
fn pidfd_open(pid: u32) -> io::Result<RawFd> {
    // SAFETY: syscall invocation; returns -1 and sets errno on failure.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        let errno = Errno::last();
        // Racy case: PID already exited between reading cgroup.procs and opening pidfd.
        // Kernel typically reports ESRCH here; normalize to NotFound so callers can just retry.
        if errno == Errno::ESRCH {
            let inner = io::Error::from_raw_os_error(errno as i32);
            return Err(io::Error::new(io::ErrorKind::NotFound, inner));
        }
        return Err(io::Error::from_raw_os_error(errno as i32));
    }
    Ok(fd as RawFd)
}

#[cfg(target_os = "linux")]
fn wait_pidfd(fd: RawFd, timeout_ms: i32) -> io::Result<bool> {
    // A pidfd becomes pollable/readable when the process exits.
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: pfd points to a valid pollfd; nfds=1; timeout=-1 blocks.
        let rc = unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, timeout_ms) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if rc == 0 {
            return Ok(false);
        }
        // Any readiness is sufficient for our use: process is gone or fd is errored/hung up.
        return Ok(true);
    }
}

/// Synchronously wait until the cgroup becomes empty.
///
/// Algorithm:
/// - loop:
///   - read pids from `cgroup.procs`
///   - if empty -> done
///   - pick one pid and block on its pidfd (poll) until it dies
///   - repeat
///
/// This is intentionally simple and robust against PID churn.
#[cfg(target_os = "linux")]
pub(crate) fn wait_all(cgroup_dir: &Path) -> anyhow::Result<()> {
    loop {
        let pids = list_pids(cgroup_dir)?;
        if pids.is_empty() {
            return Ok(());
        }

        // "Random" isn't required for correctness; picking the first is fine.
        let pid = pids[0];
        let fd = match pidfd_open(pid) {
            Ok(fd) => fd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // PID raced away between reading cgroup.procs and pidfd_open; retry.
                continue;
            }
            Err(e) => {
                return Err(anyhow::anyhow!("pidfd_open pid={pid} failed: {e}"));
            }
        };
        if !pidfd_still_in_cgroup(pid, cgroup_dir) {
            // SAFETY: fd came from pidfd_open.
            unsafe {
                let _ = libc::close(fd);
            }
            continue;
        }

        let r = wait_pidfd(fd, -1);
        // SAFETY: fd came from pidfd_open.
        unsafe {
            let _ = libc::close(fd);
        }
        let _exited = r.with_context(|| format!("wait on pidfd for pid={pid}"))?;
    }
}

/// Like `wait_all`, but can be cancelled (to avoid leaking waiter threads across generations).
///
/// Returns:
/// - `Ok(true)` when the cgroup became empty
/// - `Ok(false)` when cancelled
#[cfg(target_os = "linux")]
pub(crate) fn wait_all_cancellable(cgroup_dir: &Path, cancel: &AtomicBool) -> anyhow::Result<bool> {
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let pids = list_pids(cgroup_dir)?;
        if pids.is_empty() {
            return Ok(true);
        }

        let pid = pids[0];
        let fd = match pidfd_open(pid) {
            // Owned so the descriptor is closed on every exit path, including the
            // `?` below — otherwise a poll() failure leaks one fd per stop attempt
            // and eventually exhausts the daemon's table.
            Ok(fd) => OwnedPidFd(fd),
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(anyhow::anyhow!("pidfd_open pid={pid} failed: {e}")),
        };
        if !pidfd_still_in_cgroup(pid, cgroup_dir) {
            continue; // reused pid: `fd` is closed on drop
        }

        // Poll in intervals so we can observe cancellation without burning CPU.
        // Note: we don't have an eventfd to interrupt poll; cancellation is cooperative on timeout.
        // Keep this reasonably small, but not 1s (which adds up with many services).
        const CANCEL_POLL_MS: i32 = 5_000;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Ok(false);
            }
            let ready = wait_pidfd(fd.0, CANCEL_POLL_MS)
                .with_context(|| format!("wait on pidfd for pid={pid}"))?;
            if ready {
                break;
            }
        }
        // `fd` closes here via Drop.
    }
}

/// Watches a cgroup's `cgroup.events` for its `populated` flag dropping to 0, which the
/// kernel sets once no process is left anywhere in the cgroup's subtree.
///
/// The kernel signals every change to that file as a priority event on the open file,
/// so this waits in the async runtime without a thread per service and without
/// rescanning the tree each time one of the service's processes exits.
pub(crate) struct PopulatedWatch {
    fd: tokio::io::unix::AsyncFd<std::fs::File>,
}

impl PopulatedWatch {
    /// Opens the watch. `NotFound` means the cgroup does not exist (nothing to wait for).
    /// Must be called inside the Tokio runtime.
    pub(crate) fn open(cgroup_dir: &Path) -> io::Result<Self> {
        let f = std::fs::File::open(cgroup_dir.join("cgroup.events"))?;
        // Registering before the first read means a change between that read and the
        // wait still leaves the fd ready: no exit can slip through unobserved.
        let fd = tokio::io::unix::AsyncFd::with_interest(f, tokio::io::Interest::PRIORITY)?;
        Ok(PopulatedWatch { fd })
    }

    /// Resolves once the cgroup is empty (or removed).
    pub(crate) async fn wait_empty(&self) -> anyhow::Result<()> {
        // Belt and braces: re-read now and then even without an event.
        const RECHECK: std::time::Duration = std::time::Duration::from_secs(30);
        loop {
            if !self.populated()? {
                return Ok(());
            }
            tokio::select! {
                ready = self.fd.ready(tokio::io::Interest::PRIORITY) => ready?.clear_ready(),
                _ = tokio::time::sleep(RECHECK) => {}
            }
        }
    }

    /// Reads `populated` afresh (rereading also re-arms the kernel's change notification).
    fn populated(&self) -> anyhow::Result<bool> {
        use std::io::{Read as _, Seek as _};
        let mut f = self.fd.get_ref();
        let mut buf = String::new();
        match f.seek(io::SeekFrom::Start(0)).and_then(|_| f.read_to_string(&mut buf)) {
            Ok(_) => {}
            // The cgroup was removed while we watched it: nothing can be left in it.
            Err(e) if e.raw_os_error() == Some(libc::ENODEV) || e.kind() == io::ErrorKind::NotFound => {
                return Ok(false);
            }
            Err(e) => return Err(e).context("read cgroup.events"),
        }
        parse_populated(&buf).ok_or_else(|| anyhow::anyhow!("cgroup.events has no populated line: {buf:?}"))
    }
}

fn parse_populated(events: &str) -> Option<bool> {
    events.lines().find_map(|l| match l.trim().strip_prefix("populated ")? {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    })
}

/// Owning wrapper for a `pidfd`, so it is closed on every path out of a scope.
struct OwnedPidFd(RawFd);

impl Drop for OwnedPidFd {
    fn drop(&mut self) {
        // SAFETY: self.0 came from pidfd_open and is owned exclusively by this value.
        unsafe {
            let _ = libc::close(self.0);
        }
    }
}

#[derive(Debug, Clone)]
#[derive(Default)]
pub(crate) struct Resources {
    /// cgroup v2 `cpu.max` payload, e.g. `"max 100000"` or `"20000 100000"`.
    pub(crate) cpu_max: Option<String>,
    /// cgroup v2 `memory.max` payload, e.g. `"max"` or `"268435456"`.
    pub(crate) memory_max: Option<String>,
    /// cgroup v2 `memory.swap.max` payload, e.g. `"max"` or `"0"`.
    pub(crate) swap_max: Option<String>,
    /// cgroup v2 `pids.max`; `None` means unlimited.
    pub(crate) pids_max: Option<u64>,
    /// cgroup v2 `cpu.weight` (1..=10000).
    pub(crate) cpu_weight: Option<u16>,
    /// cgroup v2 `io.weight` default weight (1..=10000). Written as `default <n>`.
    pub(crate) io_weight: Option<u16>,
    /// cgroup v2 `io.max` lines (one per block device), e.g. `"8:0 rbps=1048576 wbps=1048576"`.
    pub(crate) io_max: Vec<String>,
}


#[derive(Debug, Clone)]
pub(crate) struct LaunchParams {
    /// argv vector. Must be non-empty (argv[0] is the program).
    pub(crate) argv: Vec<OsString>,
    pub(crate) working_directory: PathBuf,
    /// Absolute path to the *app* cgroup directory (not the master processmaster cgroup).
    pub(crate) cgroup_dir: PathBuf,
    /// If set, decorate argv[0] as `<basename>[<group>]` (e.g. `sleep[logger]`).
    pub(crate) argv0_decoration_group: Option<String>,
    /// Linux user to run as (name).
    pub(crate) user: Option<String>,
    /// Linux group to run as (name).
    pub(crate) group: Option<String>,
    pub(crate) environment: Vec<(OsString, OsString)>,
    /// Opt back in to inheriting the daemon's environment.
    ///
    /// Off by default: see the `env_clear` call in `build_command`. Provided because a
    /// few services legitimately depend on something the operator exports globally, and
    /// forcing those to re-declare every variable would be worse than letting them say so.
    pub(crate) inherit_environment: bool,
    pub(crate) resources: Resources,
    /// Child of `cgroup_dir` the process joins (default `run`).
    pub(crate) leaf: String,
    /// Run inside a jail (a new one, or the running one of the service).
    pub(crate) jail: Option<std::sync::Arc<crate::pm::jail::Launch>>,
    /// Keep `CAP_NET_BIND_SERVICE` through the switch to `user` and pass it on through
    /// exec as an ambient capability.
    pub(crate) net_bind_service: bool,
    /// setrlimit (soft = hard) before dropping privileges.
    pub(crate) limits: crate::pm::app::ProcessLimits,
}

impl LaunchParams {
    pub(crate) fn new(argv: Vec<impl Into<OsString>>, working_directory: PathBuf, cgroup_dir: PathBuf) -> Self {
        Self {
            argv: argv.into_iter().map(Into::into).collect(),
            working_directory,
            cgroup_dir,
            argv0_decoration_group: None,
            user: None,
            group: None,
            environment: Vec::new(),
            inherit_environment: false,
            resources: Resources::default(),
            leaf: "run".to_string(),
            jail: None,
            net_bind_service: false,
            limits: Default::default(),
        }
    }
}

fn apply_resources(cgroup_dir: &Path, res: &Resources) -> anyhow::Result<()> {
    ensure_dir(cgroup_dir)?;

    if let Some(v) = &res.cpu_max {
        write_file(&cgroup_dir.join("cpu.max"), &format!("{v}\n"))
            .with_context(|| format!("set cpu.max for {}", cgroup_dir.display()))?;
    }
    if let Some(v) = &res.memory_max {
        write_file(&cgroup_dir.join("memory.max"), &format!("{v}\n"))
            .with_context(|| format!("set memory.max for {}", cgroup_dir.display()))?;
    }
    if let Some(v) = &res.swap_max {
        write_file(&cgroup_dir.join("memory.swap.max"), &format!("{v}\n"))
            .with_context(|| format!("set memory.swap.max for {}", cgroup_dir.display()))?;
    }
    let pids_max = cgroup_dir.join("pids.max");
    match res.pids_max {
        Some(v) => write_file(&pids_max, &format!("{v}\n"))
            .with_context(|| format!("set pids.max for {}", cgroup_dir.display()))?,
        // The cgroup outlives a definition change: lift a limit that was removed. Best
        // effort, since the pids controller may not be delegated where none is wanted.
        None if pids_max.exists() => {
            let _ = write_file(&pids_max, "max\n");
        }
        None => {}
    }
    if let Some(v) = res.cpu_weight {
        write_file(&cgroup_dir.join("cpu.weight"), &format!("{v}\n"))
            .with_context(|| format!("set cpu.weight for {}", cgroup_dir.display()))?;
    }
    if let Some(v) = res.io_weight {
        // cgroup v2 expects "default <weight>" for the default weight.
        write_file(&cgroup_dir.join("io.weight"), &format!("default {v}\n"))
            .with_context(|| format!("set io.weight for {}", cgroup_dir.display()))?;
    }
    if !res.io_max.is_empty() {
        let mut body = res.io_max.join("\n");
        body.push('\n');
        // NOTE: io.max is device-specific and kernel validation can fail with EINVAL/ENODEV.
        // Include the exact payload in the error chain so operators can reproduce with `echo ... > io.max`.
        let payload = body.trim_end().to_string();
        write_file(&cgroup_dir.join("io.max"), &body).with_context(|| {
            format!(
                "set io.max for {} (payload={payload:?}). Hint: ensure the device MAJ:MIN exists in io.stat; some kernels/devices may reject riops/wiops with EINVAL.",
                cgroup_dir.display()
            )
        })?;
    }
    Ok(())
}

/// Resolve a block-device identifier (major:minor) from a path.
///
/// - If `path` is a block device node (e.g. `/dev/sda`), uses `st_rdev`.
/// - Otherwise (directory/file/mountpoint), uses the filesystem device `st_dev`.
pub(crate) fn resolve_device_major_minor(path: &Path) -> anyhow::Result<(u32, u32)> {
    let md = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    let dev: u64 = if md.file_type().is_block_device() {
        md.rdev()
    } else {
        md.dev()
    };
    let maj = libc::major(dev) as u32;
    let min = libc::minor(dev) as u32;
    Ok((maj, min))
}

/// Look up a user's home directory from the passwd database.
///
/// Goes through `users` (getpwnam_r into an owned buffer), not bare getpwnam: services
/// are spawned concurrently, and getpwnam's static result buffer is process-wide under
/// musl, so one spawn could read another's half-overwritten entry (seen as HOME with an
/// interior NUL, failing the spawn). Called in the parent only — never between fork and exec.
fn home_dir_of(user: &str) -> Option<PathBuf> {
    use users::os::unix::UserExt as _;
    let u = users::get_user_by_name(user)?;
    let dir = u.home_dir();
    if dir.as_os_str().is_empty() {
        return None;
    }
    Some(dir.to_path_buf())
}

/// The minimal, explicit environment a supervised service starts with.
///
/// Mirrors what systemd gives a unit: enough for a normal program to function, and
/// nothing inherited from whoever happened to start the daemon. Anything else must be
/// declared in the service's own `environment:` block, which is the point.
fn default_service_environment(user: &str) -> Vec<(OsString, OsString)> {
    let home = home_dir_of(user).unwrap_or_else(|| PathBuf::from("/"));
    vec![
        (
            OsString::from("PATH"),
            OsString::from("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        ),
        (OsString::from("HOME"), home.into_os_string()),
        (OsString::from("USER"), OsString::from(user)),
        (OsString::from("LOGNAME"), OsString::from(user)),
        (OsString::from("SHELL"), OsString::from("/bin/sh")),
    ]
}

/// Target credentials for a spawned service, fully resolved in the parent so the
/// child's `pre_exec` only has to make bare syscalls.
#[derive(Debug, Clone)]
struct ResolvedCreds {
    uid: libc::uid_t,
    gid: libc::gid_t,
    /// Supplementary groups to install with `setgroups(2)`.
    groups: Vec<libc::gid_t>,
}

/// Resolve `user`/`group` names to numeric ids plus the supplementary group list.
///
/// Accepts either a name or a numeric id, matching what the provisioning code accepts.
/// If only `user` is given, the group defaults to that user's primary gid — running as
/// a named user while retaining gid 0 is never what the operator meant.
fn resolve_credentials(
    user: Option<&str>,
    group: Option<&str>,
) -> anyhow::Result<Option<ResolvedCreds>> {
    // Normalize before deciding whether anything was requested: an empty or
    // whitespace-only value in YAML means "unset", not "a user named ''".
    let user = user.map(str::trim).filter(|s| !s.is_empty());
    let group = group.map(str::trim).filter(|s| !s.is_empty());
    if user.is_none() && group.is_none() {
        return Ok(None);
    }

    let (uid, primary_gid, uname) = match user {
        None => (None, None, None),
        Some(u) => {
            if let Ok(raw) = u.parse::<libc::uid_t>() {
                let name = users::get_user_by_uid(raw).map(|e| e.name().to_string_lossy().to_string());
                let gid = users::get_user_by_uid(raw).map(|e| e.primary_group_id());
                (Some(raw), gid, name)
            } else {
                let e = users::get_user_by_name(u)
                    .ok_or_else(|| anyhow::anyhow!("user not found: {u}"))?;
                (Some(e.uid()), Some(e.primary_group_id()), Some(u.to_string()))
            }
        }
    };

    let gid = match group {
        Some(g) => {
            if let Ok(raw) = g.parse::<libc::gid_t>() {
                Some(raw)
            } else {
                Some(
                    users::get_group_by_name(g)
                        .ok_or_else(|| anyhow::anyhow!("group not found: {g}"))?
                        .gid(),
                )
            }
        }
        // No explicit group: fall back to the user's primary group rather than
        // leaving the child with the daemon's gid (root).
        None => primary_gid,
    };

    let (Some(uid), Some(gid)) = (uid, gid) else {
        anyhow::bail!(
            "process.group is set without process.user; specify both (or neither) so the \
             privilege drop is unambiguous"
        );
    };

    // Supplementary groups the target user legitimately belongs to. Anything not in
    // this list is dropped, which is the entire point of calling setgroups.
    //
    // Deliberately NOT users::get_user_groups: that crate (0.11, unmaintained) returns
    // a trailing bogus entry — on this host it reports `nobody` as belonging to
    // gid 0 — which would hand every "unprivileged" service the root group and quietly
    // undo the privilege drop. Ask libc directly.
    let mut groups: Vec<libc::gid_t> = match uname.as_deref() {
        Some(n) => supplementary_groups(n, gid)?,
        None => Vec::new(),
    };
    if !groups.contains(&gid) {
        groups.push(gid);
    }
    groups.sort_unstable();
    groups.dedup();

    Ok(Some(ResolvedCreds { uid, gid, groups }))
}

/// The group list `getgrouplist(3)` reports for `username`, seeded with `gid`.
fn supplementary_groups(username: &str, gid: libc::gid_t) -> anyhow::Result<Vec<libc::gid_t>> {
    let cname = std::ffi::CString::new(username)
        .map_err(|_| anyhow::anyhow!("user name contains an interior NUL byte"))?;

    // getgrouplist returns -1 when the buffer is too small, writing the required
    // length back through `ngroups`. Retry once at the reported size; the bound stops
    // a misbehaving libc from looping forever.
    let mut ngroups: libc::c_int = 32;
    for _ in 0..3 {
        let mut buf: Vec<libc::gid_t> = vec![0; ngroups.max(1) as usize];
        // SAFETY: cname is NUL-terminated; buf has room for `ngroups` gid_t; ngroups is
        // a valid out-param. getgrouplist writes at most `ngroups` entries.
        let rc = unsafe {
            libc::getgrouplist(cname.as_ptr(), gid, buf.as_mut_ptr(), &mut ngroups)
        };
        if rc >= 0 {
            let n = (rc as usize).min(buf.len());
            buf.truncate(n);
            return Ok(buf);
        }
        anyhow::ensure!(
            ngroups > 0 && ngroups <= 65_536,
            "getgrouplist reported an implausible group count ({ngroups}) for {username:?}"
        );
    }
    anyhow::bail!("could not determine supplementary groups for {username:?}")
}

fn decorate_argv0(program: &OsString, group: &str) -> OsString {
    let base = program.to_string_lossy();
    let basename = base.rsplit('/').next().unwrap_or(&base);
    OsString::from(format!("{basename}[{group}]"))
}

/// Launch a process, attaching it to the provided cgroup in `pre_exec` (child side) by writing
/// `"0\n"` into `cgroup.procs`.
///
/// Resource knobs are applied in the parent (best-effort; requires permissions).
pub(crate) fn build_command(p: &LaunchParams) -> anyhow::Result<Command> {
    anyhow::ensure!(!p.argv.is_empty(), "LaunchParams.argv must not be empty");

    // `p.cgroup_dir` is treated as the app's *parent* cgroup. Services may create sub-cgroups under it.
    // In cgroup v2, a cgroup with child cgroups must not host processes ("no internal processes"),
    // otherwise attaching a process can fail with EBUSY. To avoid that, we always attach the process
    // into a dedicated leaf child cgroup `${p.cgroup_dir}/run`.
    apply_resources(&p.cgroup_dir, &p.resources)?;
    let attach_cgroup_dir = p.cgroup_dir.join(&p.leaf);
    ensure_dir(&attach_cgroup_dir)?;
    if p.jail.is_some() {
        // A jail sees only its own cgroup (the leaf, see crate::pm::jail): repeat the
        // limits there so runtimes in it can read them. Equivalent, since every process
        // of the service is in the leaf. Best effort: without the controllers enabled
        // for the leaf the files are missing, and the limits still apply from above.
        let _ = apply_resources(&attach_cgroup_dir, &p.resources);
    }

    // Identity used for the minimal environment below. With no user configured the
    // service runs as the daemon's own identity (root).
    let service_user = p
        .user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("root")
        .to_string();

    let program = p.argv[0].clone();
    let mut cmd = Command::new(&program);
    if p.argv.len() > 1 {
        cmd.args(&p.argv[1..]);
    }
    cmd.current_dir(&p.working_directory);
    if !p.inherit_environment {
        // std::process::Command starts from the *parent's* environment and .env() only
        // adds to it, so without this every service inherited the root daemon's
        // environment: systemd `Environment=` secrets, an operator shell's
        // AWS_SECRET_ACCESS_KEY / VAULT_TOKEN / KUBECONFIG, and -- in the other
        // direction -- any LD_PRELOAD or PATH poisoning present when the daemon was
        // started, which matters because argv[0] is resolved via PATH when it is not
        // absolute. Start from nothing and supply a documented minimal base instead.
        cmd.env_clear();
        for (k, v) in default_service_environment(&service_user) {
            cmd.env(k, v);
        }
    }
    if p.jail.is_some() {
        // The user's home is not in the jail: point HOME at the jail's root (the working
        // directory), where programs that keep state under ~ (caches, certificates,
        // keys) can write. An explicit `environment:` HOME still wins.
        cmd.env("HOME", "/");
    }
    for (k, v) in &p.environment {
        cmd.env(k, v);
    }

    if let Some(group) = &p.argv0_decoration_group {
        cmd.arg0(decorate_argv0(&program, group));
    }

    let cgroup_procs = attach_cgroup_dir.join("cgroup.procs");

    // Resolve credentials HERE, in the parent. getpwnam/getgrnam allocate, take glibc
    // locks and may dlopen NSS modules — none of which is async-signal-safe, so doing
    // it between fork and exec in a multi-threaded process can deadlock the child
    // forever on a lock held by a thread that does not exist post-fork.
    let creds = resolve_credentials(p.user.as_deref(), p.group.as_deref())?;
    // A jail is only a boundary for an unprivileged process (load-time validation
    // refuses root by name; this also catches a uid-0 alias).
    if p.jail.is_some() {
        anyhow::ensure!(nix::unistd::geteuid().is_root(), "a jail needs processmaster to run as root");
        anyhow::ensure!(
            creds.as_ref().is_some_and(|c| c.uid != 0 && c.gid != 0 && !c.groups.contains(&0)),
            "a jailed service must run as a non-root user and group, and not be in group root"
        );
    }
    let jail = p.jail.clone();
    let net_bind_service = p.net_bind_service;
    let limits = p.limits;
    if net_bind_service {
        anyhow::ensure!(nix::unistd::geteuid().is_root(), "net_bind_service needs processmaster to run as root");
        anyhow::ensure!(
            creds.as_ref().is_some_and(|c| c.uid != 0),
            "net_bind_service needs a non-root service user"
        );
        anyhow::ensure!(
            own_capability(CAP_NET_BIND_SERVICE),
            "net_bind_service: processmaster itself does not have CAP_NET_BIND_SERVICE (permitted and bounding set), so it cannot pass it on; check the unit's CapabilityBoundingSet"
        );
    }

    // Preflight in parent: ensure we can at least open cgroup.procs for write.
    // This does NOT move the parent into the cgroup (only writing a pid would).
    if let Err(e) = std::fs::OpenOptions::new().write(true).open(&cgroup_procs) {
        return Err(anyhow::anyhow!(
            "cannot open cgroup.procs for write: {}: {e}",
            cgroup_procs.display()
        ));
    }

    // Child-side setup order:
    // - detach from processmaster's controlling terminal (setsid)
    // - attach to cgroup (requires only write access to cgroup.procs)
    // - jailed: enter the jail (namespaces, mounts, pivot_root; see crate::pm::jail)
    // - optionally drop gid/uid
    // - jailed: no_new_privs
    // - then exec
    unsafe {
        cmd.pre_exec(move || {
            let _ = setsid();

            // Attach child to cgroup.
            // "0" means "self" when written to cgroup.procs.
            // NOTE: do not wrap these io::Errors with `io::Error::new(...)` because that loses
            // the raw OS error code. The parent only reliably receives errno from pre_exec failures.
            let mut f = std::fs::OpenOptions::new().write(true).open(&cgroup_procs)?;
            f.write_all(b"0\n")?;
            drop(f);

            // While still root: raising a hard limit needs CAP_SYS_RESOURCE, which the
            // service will not have (and in a jail could never get).
            set_limit(libc::RLIMIT_NOFILE, limits.open_files)?;
            set_limit(libc::RLIMIT_MEMLOCK, limits.locked_memory)?;

            // Returns only in the process that execs the service, inside the jail.
            if let Some(j) = jail.as_deref() {
                j.enter()?;
                // A fresh, empty session keyring instead of the daemon's (whose keys
                // the service would otherwise possess). Made while still root, so it
                // is not charged to the service user's key quota, which the service
                // could fill to make every later start fail.
                const KEYCTL_JOIN_SESSION_KEYRING: libc::c_long = 1;
                if libc::syscall(libc::SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, std::ptr::null::<libc::c_char>()) < 0
                    && *libc::__errno_location() != libc::ENOSYS
                {
                    return Err(std::io::Error::last_os_error());
                }
            }

            // Drop privileges if requested. Everything below is a bare syscall: no
            // allocation, no locks, no NSS. Errors return the raw errno so the parent
            // receives something meaningful from pre_exec.
            if let Some(c) = creds.as_ref() {
                // Order matters and is not optional:
                //   setgroups -> setgid -> setuid
                // setuid() drops the ability to do the other two, and neither setgid()
                // nor setuid() clears the supplementary group list. Skipping setgroups
                // leaves the child in root's groups (docker, disk, adm, ...), which
                // defeats the whole point of running the service as another user.
                if libc::setgroups(c.groups.len(), c.groups.as_ptr()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setgid(c.gid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // Keep the permitted set through setuid, to pick one capability from it.
                if net_bind_service && libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setuid(c.uid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // Verify the drop actually happened rather than trusting the return
                // codes; a silent failure here would run the service as root.
                if libc::getuid() != c.uid
                    || libc::geteuid() != c.uid
                    || libc::getgid() != c.gid
                    || libc::getegid() != c.gid
                {
                    return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
                }
                if net_bind_service {
                    keep_only_net_bind_service()?;
                }
            }
            if jail.is_some() {
                // setuid binaries inside the jail must not regain privileges.
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // No descriptor of the daemon's may reach the service: one on a host
                // directory is a way out of the jail (cf. runc CVE-2024-21626). Our own
                // opens are all O_CLOEXEC, but the daemon may have inherited others.
                // Mark, not close: std's exec-error pipe must stay open until exec.
                crate::pm::jail::cloexec_from(3);
            }
            Ok(())
        });
    }

    Ok(cmd)
}

/// setrlimit(resource, value) for soft and hard; `u64::MAX` is unlimited.
#[cfg(target_env = "gnu")]
type RlimitResource = libc::__rlimit_resource_t;
#[cfg(not(target_env = "gnu"))]
type RlimitResource = libc::c_int;

fn set_limit(resource: RlimitResource, value: Option<u64>) -> std::io::Result<()> {
    let Some(v) = value else { return Ok(()) };
    let v = if v == u64::MAX { libc::RLIM_INFINITY } else { v as libc::rlim_t };
    let lim = libc::rlimit { rlim_cur: v, rlim_max: v };
    // SAFETY: valid pointer to a local; async-signal-safe.
    if unsafe { libc::setrlimit(resource, &lim) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

const CAP_NET_BIND_SERVICE: u32 = 10;

/// Is capability `cap` in this process's permitted and bounding sets?
fn own_capability(cap: u32) -> bool {
    let Ok(status) = fs::read_to_string("/proc/self/status") else { return false };
    let set = |k: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
            .unwrap_or(0)
    };
    let bit = 1u64 << cap;
    set("CapPrm:") & bit != 0 && set("CapBnd:") & bit != 0
}

/// After setuid with keep-caps: reduce the permitted set to `CAP_NET_BIND_SERVICE` and
/// make it ambient, so the service gets it at exec (an ordinary binary's capabilities
/// come from the ambient set; `no_new_privs` does not block this, nothing is gained).
/// Checked by reading back: if anything else were left permitted, the service could
/// raise it. Async-signal-safe (bare syscalls).
///
/// # Safety
/// Only call from a `pre_exec` hook, after setuid.
unsafe fn keep_only_net_bind_service() -> std::io::Result<()> {
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    #[repr(C)]
    struct Header {
        version: u32,
        pid: libc::c_int,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default, PartialEq)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let bit = 1u32 << CAP_NET_BIND_SERVICE;
    let want = [Data { effective: 0, permitted: bit, inheritable: bit }, Data::default()];
    let mut hdr = Header { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
    unsafe {
        if libc::syscall(libc::SYS_capset, &mut hdr as *mut Header, want.as_ptr()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut got = [Data::default(); 2];
        let mut hdr = Header { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
        if libc::syscall(libc::SYS_capget, &mut hdr as *mut Header, got.as_mut_ptr()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if got != want {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        }
        if libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_RAISE, CAP_NET_BIND_SERVICE as libc::c_ulong, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::prctl(libc::PR_SET_KEEPCAPS, 0, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// The numeric uid/gid a service runs as (`process.user` / `process.group`).
pub(crate) fn service_ids(user: Option<&str>, group: Option<&str>) -> anyhow::Result<Option<(u32, u32)>> {
    Ok(resolve_credentials(user, group)?.map(|c| (c.uid, c.gid)))
}

/// Convenience wrapper over [`build_command`] + `spawn()`.
pub(crate) fn launch_process(p: &LaunchParams) -> anyhow::Result<Child> {
    let mut cmd = build_command(p)?;
    let program = p.argv[0].clone();
    cmd.spawn()
        .with_context(|| format!("spawn program={}", program.to_string_lossy()))
}

fn read_to_string_opt(path: &Path) -> anyhow::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

fn read_trimmed_opt(path: &Path) -> anyhow::Result<Option<String>> {
    Ok(read_to_string_opt(path)?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty()))
}

fn read_u64_opt(path: &Path) -> anyhow::Result<Option<u64>> {
    let Some(s) = read_trimmed_opt(path)? else {
        return Ok(None);
    };
    let v: u64 = s
        .trim()
        .parse()
        .with_context(|| format!("parse u64 from {}: {s}", path.display()))?;
    Ok(Some(v))
}

fn parse_kv_u64_lines(s: &str) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for line in s.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let mut it = t.split_whitespace();
        let Some(k) = it.next() else { continue };
        let Some(vs) = it.next() else { continue };
        if let Ok(v) = vs.parse::<u64>() {
            out.insert(k.to_string(), v);
        }
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct CgroupPressureLine {
    pub avg10: Option<f64>,
    pub avg60: Option<f64>,
    pub avg300: Option<f64>,
    pub total: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct CgroupPressure {
    /// `some ...` line, if present (PSI).
    pub some: Option<CgroupPressureLine>,
    /// `full ...` line, if present (PSI).
    pub full: Option<CgroupPressureLine>,
    /// Raw file contents (trimmed), for debugging.
    pub raw: Option<String>,
}

fn parse_pressure_opt(s: Option<String>) -> Option<CgroupPressure> {
    let raw = s.map(|x| x.trim().to_string()).filter(|x| !x.is_empty())?;
    let mut some: Option<CgroupPressureLine> = None;
    let mut full: Option<CgroupPressureLine> = None;

    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let mut parts = t.split_whitespace();
        let Some(kind) = parts.next() else { continue };
        let mut pl = CgroupPressureLine {
            avg10: None,
            avg60: None,
            avg300: None,
            total: None,
        };
        for p in parts {
            let Some((k, v)) = p.split_once('=') else { continue };
            match k {
                "avg10" => pl.avg10 = v.parse::<f64>().ok(),
                "avg60" => pl.avg60 = v.parse::<f64>().ok(),
                "avg300" => pl.avg300 = v.parse::<f64>().ok(),
                "total" => pl.total = v.parse::<u64>().ok(),
                _ => {}
            }
        }
        match kind {
            "some" => some = Some(pl),
            "full" => full = Some(pl),
            _ => {}
        }
    }

    Some(CgroupPressure {
        some,
        full,
        raw: Some(raw),
    })
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct CgroupResourceSnapshot {
    pub cgroup_dir: String,

    /// `memory.max` raw (e.g. "max" or bytes).
    pub memory_max: Option<String>,
    /// `memory.current` bytes.
    pub memory_current: Option<u64>,

    /// `memory.swap.max` raw (e.g. "max" or bytes). May be missing if swap controller isn't enabled.
    pub swap_max: Option<String>,
    /// `memory.swap.current` bytes. May be missing if swap controller isn't enabled.
    pub swap_current: Option<u64>,

    /// `cpu.max` raw (e.g. "max 100000" or "20000 100000").
    pub cpu_max: Option<String>,
    /// `cpu.stat` parsed key/value map.
    pub cpu_stat: Option<BTreeMap<String, u64>>,
    /// `cpu.pressure` PSI (if available).
    pub cpu_pressure: Option<CgroupPressure>,
    /// `memory.pressure` PSI (if available).
    pub memory_pressure: Option<CgroupPressure>,

    /// `io.max` raw (if available). This reflects the current I/O caps for this cgroup.
    pub io_max: Option<String>,
    /// `io.stat` raw (if available). Per-device cumulative I/O counters.
    pub io_stat: Option<String>,
    /// `io.pressure` PSI (if available).
    pub io_pressure: Option<CgroupPressure>,
}

/// Read a lightweight snapshot of resource-related cgroup v2 files for display/debugging.
///
/// The values are taken from the provided cgroup directory. For processmaster apps, this should
/// typically be the *parent* app cgroup (e.g. `.../pm-<app>`), so the stats cover the whole subtree.
pub(crate) fn read_resource_snapshot(cgroup_dir: &Path) -> anyhow::Result<CgroupResourceSnapshot> {
    let memory_max = read_trimmed_opt(&cgroup_dir.join("memory.max"))?;
    let memory_current = read_u64_opt(&cgroup_dir.join("memory.current"))?;

    let swap_max = read_trimmed_opt(&cgroup_dir.join("memory.swap.max"))?;
    let swap_current = read_u64_opt(&cgroup_dir.join("memory.swap.current"))?;

    let cpu_max = read_trimmed_opt(&cgroup_dir.join("cpu.max"))?;
    let cpu_stat = read_to_string_opt(&cgroup_dir.join("cpu.stat"))?
        .map(|s| parse_kv_u64_lines(&s))
        .or(None);

    let cpu_pressure = parse_pressure_opt(read_to_string_opt(&cgroup_dir.join("cpu.pressure"))?);
    let memory_pressure =
        parse_pressure_opt(read_to_string_opt(&cgroup_dir.join("memory.pressure"))?);

    let io_max = read_to_string_opt(&cgroup_dir.join("io.max"))?
        .map(|s| s.trim_end().to_string())
        .filter(|s| !s.trim().is_empty());
    let io_stat = read_to_string_opt(&cgroup_dir.join("io.stat"))?
        .map(|s| s.trim_end().to_string())
        .filter(|s| !s.trim().is_empty());
    let io_pressure = parse_pressure_opt(read_to_string_opt(&cgroup_dir.join("io.pressure"))?);

    Ok(CgroupResourceSnapshot {
        cgroup_dir: cgroup_dir.display().to_string(),
        memory_max,
        memory_current,
        swap_max,
        swap_current,
        cpu_max,
        cpu_stat: Some(cpu_stat.unwrap_or_default()),
        cpu_pressure,
        memory_pressure,
        io_max,
        io_stat,
        io_pressure,
    })
}



#[cfg(test)]
mod tests {
    use super::*;

    // A cgroup outlives a definition change, so dropping `max_pids` from a service must
    // lift the old cap; where the pids controller is absent nothing is written at all.
    #[test]
    fn removing_max_pids_lifts_the_limit() {
        let dir = std::env::temp_dir().join(format!("pm-cg-pids-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("pids.max");
        fs::write(&file, "16\n").unwrap();

        apply_resources(&dir, &Resources { pids_max: Some(32), ..Default::default() }).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "32\n");
        apply_resources(&dir, &Resources::default()).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "max\n");

        fs::remove_file(&file).unwrap();
        apply_resources(&dir, &Resources::default()).unwrap();
        assert!(!file.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn populated_is_read_from_cgroup_events() {
        assert_eq!(parse_populated("populated 1\nfrozen 0\n"), Some(true));
        assert_eq!(parse_populated("populated 0\nfrozen 0\n"), Some(false));
        assert_eq!(parse_populated("frozen 0\npopulated 0\n"), Some(false));
        assert_eq!(parse_populated("frozen 0\n"), None);
        assert_eq!(parse_populated("populated x\n"), None);
    }

    #[test]
    fn io_not_found_is_detected_through_context_layers() {
        // kill_all_pids treats "cgroup is already gone" as success. That branch was
        // dead for a long time because the io::Error had been formatted into a string,
        // so it could no longer be downcast. Keep it recoverable however deeply the
        // error gets wrapped.
        let base = io::Error::from(io::ErrorKind::NotFound);
        let e = anyhow::Error::new(base).context("open for write /x failed");
        assert!(is_io_not_found(&e));

        let deep = e.context("kill all via /x").context("stopping service");
        assert!(is_io_not_found(&deep));
    }

    #[test]
    fn other_io_errors_are_not_mistaken_for_not_found() {
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::InvalidInput,
            io::ErrorKind::Other,
        ] {
            let e = anyhow::Error::new(io::Error::from(kind)).context("ctx");
            assert!(!is_io_not_found(&e), "{kind:?} must not read as NotFound");
        }
        assert!(!is_io_not_found(&anyhow::anyhow!("a plain string error")));
    }

    #[test]
    fn write_file_preserves_the_underlying_errno() {
        // The whole point of the change above: callers must still be able to tell
        // ENOENT from EACCES after write_file has added its context.
        let missing = Path::new("/definitely/not/a/real/cgroup/path/cgroup.kill");
        let err = write_file(missing, "1\n").expect_err("must fail");
        assert!(
            is_io_not_found(&err),
            "expected a recoverable NotFound, got: {err:#}"
        );
    }

    #[test]
    fn home_dir_lookup_is_safe_across_concurrent_spawns() {
        // Regression: bare getpwnam shares one static buffer process-wide under musl, so
        // concurrent spawns at boot read each other's entries (a HOME with an interior
        // NUL failed a spawn). Every thread must always see its own user's home.
        let Some(root_home) = home_dir_of("root") else { return };
        let other = ["nobody", "daemon", "bin"]
            .into_iter()
            .find_map(|u| home_dir_of(u).map(|h| (u, h)));
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let root_home = root_home.clone();
                let other = other.clone();
                std::thread::spawn(move || {
                    for _ in 0..2000 {
                        match (&other, i % 2) {
                            (Some((u, h)), 1) => assert_eq!(home_dir_of(u).as_ref(), Some(h)),
                            _ => assert_eq!(home_dir_of("root").as_ref(), Some(&root_home)),
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("home_dir_of returned another user's entry");
        }
    }

    #[test]
    fn default_service_environment_is_minimal_and_explicit() {
        // Services must not inherit the root daemon's environment, so the base we hand
        // them has to be complete enough to be usable on its own.
        let env = default_service_environment("root");
        let keys: Vec<String> = env
            .iter()
            .map(|(k, _)| k.to_string_lossy().to_string())
            .collect();
        for expected in ["PATH", "HOME", "USER", "LOGNAME", "SHELL"] {
            assert!(keys.contains(&expected.to_string()), "missing {expected}");
        }
        // Nothing inherited: no secrets, no proxy vars, no LD_PRELOAD.
        assert!(!keys.iter().any(|k| k.starts_with("LD_")));
        assert_eq!(keys.len(), 5, "base env should stay minimal, got {keys:?}");
    }

    #[test]
    fn launch_params_do_not_inherit_the_environment_by_default() {
        let lp = LaunchParams::new(
            vec!["/bin/true"],
            PathBuf::from("/tmp"),
            PathBuf::from("/sys/fs/cgroup/pm-test"),
        );
        assert!(
            !lp.inherit_environment,
            "inheriting the daemon environment must be opt-in"
        );
    }

    #[test]
    fn pid_cgroup_membership_check_fails_closed() {
        // A pid that does not exist, and a non-standard mount root, must both read as
        // "not a member" so callers skip the signal rather than risk an innocent process.
        assert!(!pid_is_in_cgroup(u32::MAX, Path::new("/sys/fs/cgroup/nope")));
        assert!(!pid_is_in_cgroup(std::process::id(), Path::new("/not/cgroupfs/x")));
    }

    #[test]
    fn pid_cgroup_membership_recognises_our_own_cgroup() {
        // Whatever cgroup this test process is in, the check must agree.
        let Ok(text) = std::fs::read_to_string(format!("/proc/{}/cgroup", std::process::id()))
        else {
            return;
        };
        let Some(rel) = text.lines().find_map(|l| l.strip_prefix("0::")) else {
            return;
        };
        if rel == "/" {
            return; // cgroup root; nothing meaningful to assert
        }
        let dir = PathBuf::from("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
        assert!(
            pid_is_in_cgroup(std::process::id(), &dir),
            "our own pid should be reported as a member of {}",
            dir.display()
        );
    }

    #[test]
    fn resolving_no_credentials_is_a_no_op() {
        // Neither user nor group configured: the child keeps the daemon's identity and
        // no setgroups/setgid/setuid is attempted.
        assert!(resolve_credentials(None, None).unwrap().is_none());
        assert!(resolve_credentials(Some(""), None).unwrap().is_none());
    }

    #[test]
    fn resolving_root_yields_a_complete_credential_set() {
        // root exists everywhere this daemon runs.
        let c = resolve_credentials(Some("root"), None)
            .expect("root resolves")
            .expect("some credentials");
        assert_eq!(c.uid, 0);
        // A group must always be derived, even when only `user` was configured --
        // otherwise the child would setuid() while retaining gid 0.
        assert!(
            c.groups.contains(&c.gid),
            "supplementary list must include the primary gid"
        );
        assert!(!c.groups.is_empty(), "setgroups() needs an explicit list");
    }

    #[test]
    fn supplementary_groups_do_not_include_root_for_an_unprivileged_user() {
        // Security regression, and a real one: users-0.11's get_user_groups reports a
        // trailing gid 0 for `nobody`, so feeding its output to setgroups() left every
        // "unprivileged" service in the root group. getgrouplist(3) must not.
        let gid = match users::get_user_by_name("nobody") {
            Some(u) => u.primary_group_id(),
            None => return, // no `nobody` on this host; nothing to assert
        };
        let groups = supplementary_groups("nobody", gid).expect("getgrouplist works");
        assert!(
            !groups.contains(&0),
            "nobody must not be placed in the root group; got {groups:?}"
        );
        assert!(groups.contains(&gid), "the primary gid should be present");
    }

    #[test]
    fn resolved_credentials_for_nobody_exclude_root() {
        if users::get_user_by_name("nobody").is_none() {
            return;
        }
        let c = resolve_credentials(Some("nobody"), None)
            .expect("resolves")
            .expect("some credentials");
        assert_ne!(c.uid, 0);
        assert_ne!(c.gid, 0);
        assert!(
            !c.groups.contains(&0),
            "root group leaked into the drop list: {:?}",
            c.groups
        );
    }

    #[test]
    fn resolving_accepts_numeric_ids() {
        let c = resolve_credentials(Some("0"), Some("0"))
            .expect("numeric ids resolve")
            .expect("some credentials");
        assert_eq!((c.uid, c.gid), (0, 0));
    }

    #[test]
    fn resolving_reports_unknown_names() {
        assert!(resolve_credentials(Some("no-such-user-here-9c1f"), None).is_err());
        assert!(resolve_credentials(Some("root"), Some("no-such-group-9c1f")).is_err());
        // A group without a user is ambiguous and must be refused rather than
        // silently running as the daemon's uid.
        assert!(resolve_credentials(None, Some("root")).is_err());
    }
}
