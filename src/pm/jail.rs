//! Jailed services (`process.jail: true`).
//!
//! The service's working directory becomes its `/`: the launcher enters a private mount
//! namespace and a private PID namespace, mounts what the service asked for, then
//! `pivot_root`s into the working directory. The service always runs as a non-root
//! user with `no_new_privs`.
//!
//! What the jail sees:
//! - the working directory, as `/` (writable as far as file permissions allow);
//! - `jail_mounts`: host paths, read-only unless `writable: true`; the built-in alias
//!   `$essential` is `/usr /bin /sbin /lib /lib64 /etc`, read-only;
//! - `/proc` of its own PID namespace, a minimal read-only `/dev`, and `/tmp`, which is
//!   `<working_directory>/tmp`, emptied before every start.
//!
//! Process layout of one jailed run (all inside the service's cgroup):
//!
//! ```text
//! pm-jail        host PID namespace; waits for pm-jail-init, passes on its exit code
//!  └ pm-jail-init  PID 1 of the jail; sets up the mounts, reaps, exits when empty
//!     └ service   the start_command, as the service user
//! ```
//!
//! Everything between fork and exec runs in [`ChildPlan::enter`] /
//! [`EnterPlan::enter`]: raw syscalls only, on data prepared beforehand, because the
//! daemon is multi-threaded and nothing that allocates or locks is safe there.

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};

use crate::pm::safefs;

/// The built-in `$essential` alias: what ordinary dynamically linked programs, shells
/// and interpreters expect. Paths missing on the host are skipped.
pub const ESSENTIAL: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"];

/// Targets the jail manages itself; `jail_mounts` may not use them.
const RESERVED: &[&str] = &["/proc", "/dev", "/tmp"];

/// Prefix of the renamed-away `/tmp` of a previous run, deleted in the background.
const OLD_TMP_PREFIX: &str = ".pm-tmp-old-";

// ---- configuration ---------------------------------------------------------------------

/// `process.jail_mounts` as written: one entry, or a list.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum JailMountsYaml {
    // Order matters for untagged: a list must not be tried as a single entry.
    Many(Vec<JailMountEntryYaml>),
    One(JailMountEntryYaml),
}

/// One `jail_mounts` entry: `$alias`, `/host/path`, or `{source, target, writable}`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum JailMountEntryYaml {
    Path(String),
    /// Only a real mapping: serde would also fill a struct from a sequence by position.
    Full(serde_yaml::Mapping),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JailMountFullYaml {
    source: PathBuf,
    #[serde(default)]
    target: Option<PathBuf>,
    #[serde(default)]
    writable: bool,
}

/// One resolved mount.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JailMount {
    pub source: PathBuf,
    pub target: PathBuf,
    pub writable: bool,
    /// From a built-in alias: skipped (not an error) when the host does not have it or
    /// the working directory already has something of its own at the target.
    pub builtin: bool,
}

/// A validated jail: the mounts in the order they are applied (parents first).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct JailSpec {
    pub mounts: Vec<JailMount>,
}

/// Validate `jail` / `jail_mounts` / `user` from a service definition.
pub fn lower(
    application: &str,
    jail: bool,
    mounts: Option<JailMountsYaml>,
    user: Option<&str>,
) -> anyhow::Result<Option<JailSpec>> {
    let ctx = |msg: String| anyhow::anyhow!("service {application}: {msg}");
    if !jail {
        anyhow::ensure!(mounts.is_none(), ctx("process.jail_mounts requires process.jail: true".into()));
        return Ok(None);
    }
    match user.map(str::trim).filter(|u| !u.is_empty()) {
        None => return Err(ctx("process.jail requires process.user (a non-root user)".into())),
        Some("root") | Some("0") => return Err(ctx("process.jail cannot run as root; set a non-root process.user".into())),
        Some(_) => {}
    }

    let entries = match mounts {
        None => vec![],
        Some(JailMountsYaml::One(e)) => vec![e],
        Some(JailMountsYaml::Many(v)) => v,
    };
    let mut out: Vec<JailMount> = vec![];
    let add = |m: JailMount, out: &mut Vec<JailMount>| -> anyhow::Result<()> {
        if let Some(i) = out.iter().position(|x| x.target == m.target) {
            match (out[i].builtin, m.builtin) {
                // An explicit entry replaces the alias's (e.g. to make it writable).
                (true, false) => out[i] = m,
                (_, true) => {} // an alias never overrides
                (false, false) => {
                    return Err(ctx(format!(
                        "process.jail_mounts: target {} is listed twice",
                        m.target.display()
                    )));
                }
            }
        } else {
            out.push(m);
        }
        Ok(())
    };
    for e in entries {
        match e {
            JailMountEntryYaml::Path(s) if s.starts_with('$') => match s.as_str() {
                "$essential" => {
                    for p in ESSENTIAL {
                        add(
                            JailMount { source: p.into(), target: p.into(), writable: false, builtin: true },
                            &mut out,
                        )?;
                    }
                }
                other => {
                    return Err(ctx(format!(
                        "process.jail_mounts: unknown alias {other:?} (built-in: $essential)"
                    )));
                }
            },
            JailMountEntryYaml::Path(s) => {
                let p = PathBuf::from(&s);
                add(JailMount { source: p.clone(), target: p, writable: false, builtin: false }, &mut out)?;
            }
            JailMountEntryYaml::Full(m) => {
                let f: JailMountFullYaml = serde_yaml::from_value(serde_yaml::Value::Mapping(m))
                    .map_err(|e| ctx(format!("process.jail_mounts entry: {e}")))?;
                let target = f.target.unwrap_or_else(|| f.source.clone());
                add(JailMount { source: f.source, target, writable: f.writable, builtin: false }, &mut out)?;
            }
        }
    }
    for m in &out {
        check_abs_path(&m.source).map_err(|e| ctx(format!("process.jail_mounts source: {e}")))?;
        check_abs_path(&m.target).map_err(|e| ctx(format!("process.jail_mounts target: {e}")))?;
        anyhow::ensure!(
            m.target != Path::new("/"),
            ctx("process.jail_mounts: target / is the working directory itself".into())
        );
        for r in RESERVED {
            anyhow::ensure!(
                !m.target.starts_with(r),
                ctx(format!(
                    "process.jail_mounts: target {} is managed by the jail ({r} is provided automatically)",
                    m.target.display()
                ))
            );
        }
        if !m.builtin {
            // A typo should show up at `pmctl update`, not as a failed start.
            anyhow::ensure!(
                std::fs::metadata(&m.source).is_ok(),
                ctx(format!("process.jail_mounts: source {} does not exist", m.source.display()))
            );
        }
    }
    // Parents before children, so /etc is mounted before a mount inside it.
    out.sort_by_key(|m| m.target.components().count());
    Ok(Some(JailSpec { mounts: out }))
}

fn check_abs_path(p: &Path) -> Result<(), String> {
    let mut comps = p.components();
    if comps.next() != Some(Component::RootDir) {
        return Err(format!("{} must be absolute", p.display()));
    }
    for c in comps {
        if !matches!(c, Component::Normal(_)) {
            return Err(format!("{} must not contain '.' or '..'", p.display()));
        }
    }
    Ok(())
}

// ---- host-side preparation --------------------------------------------------------------

/// One bind mount, ready for the child.
struct BindOp {
    source: CString,
    /// Target relative to the working directory (no leading '/').
    rel: CString,
    writable: bool,
    dir: bool,
}

/// Everything the launching child needs, prepared in the parent.
pub(crate) struct ChildPlan {
    workdir: CString,
    binds: Vec<BindOp>,
}

/// Enter the namespaces of a running jail (for `stop_command`).
pub(crate) struct EnterPlan {
    pidfd: OwnedFd,
    root: OwnedFd,
}

pub(crate) enum Launch {
    New(ChildPlan),
    Enter(EnterPlan),
}

impl std::fmt::Debug for Launch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Launch::New(p) => write!(f, "Launch::New({:?}, {} binds)", p.workdir, p.binds.len()),
            Launch::Enter(_) => write!(f, "Launch::Enter"),
        }
    }
}

fn cstr(b: &[u8]) -> anyhow::Result<CString> {
    CString::new(b).map_err(|_| anyhow::anyhow!("path contains a NUL byte"))
}

/// Prepare `workdir` as a jail root for a new run: create mount points and the
/// symlinks `$essential` mirrors, reset `tmp`, and build the child's plan. Runs as root
/// on a directory the service user can write to, so nothing here follows a symlink.
///
/// Returns the plan and human-readable notes about skipped built-in mounts.
pub(crate) fn prepare(workdir: &Path, spec: &JailSpec) -> anyhow::Result<(ChildPlan, Vec<String>)> {
    let wd = safefs::open_dir_safely(workdir, false)
        .with_context(|| format!("jail: open working directory {}", workdir.display()))?;
    let mut notes = vec![];
    let mut binds = vec![];
    // (target, source) of the mounts planned so far, to place nested ones.
    let mut planned: Vec<(&Path, &Path)> = vec![];

    for m in &spec.mounts {
        let rel = m.target.strip_prefix("/").expect("validated absolute");
        let src_l = match std::fs::symlink_metadata(&m.source) {
            Ok(md) => md,
            Err(e) if e.kind() == io::ErrorKind::NotFound && m.builtin => continue,
            Err(e) => return Err(e).with_context(|| format!("jail: mount source {}", m.source.display())),
        };

        // A top-level built-in that is a symlink on the host (/lib -> usr/lib):
        // recreate the symlink; it resolves inside the jail through the /usr mount.
        if m.builtin && src_l.file_type().is_symlink() && rel.components().count() == 1 {
            let link = std::fs::read_link(&m.source)?;
            let name = rel.as_os_str();
            match safefs::lstat_at(&wd, name)? {
                None => symlinkat(&link, &wd, name)
                    .with_context(|| format!("jail: create symlink {} -> {}", m.target.display(), link.display()))?,
                Some(st) if safefs::is_lnk_mode(st.st_mode) && readlinkat(&wd, name)? == link => {}
                Some(_) => notes.push(format!(
                    "jail: $essential {} skipped: the working directory has its own {}",
                    m.target.display(),
                    m.target.display()
                )),
            }
            continue;
        }

        let src = match std::fs::metadata(&m.source) {
            Ok(md) => md,
            Err(e) if m.builtin => {
                notes.push(format!("jail: $essential {} skipped: {e}", m.source.display()));
                continue;
            }
            Err(e) => return Err(e).with_context(|| format!("jail: mount source {}", m.source.display())),
        };
        let dir = src.is_dir();
        if !dir && !src.is_file() {
            anyhow::ensure!(m.builtin, "jail: mount source {} is not a file or directory", m.source.display());
            continue;
        }
        // Inside an earlier mount (e.g. /etc/hosts inside /etc): the mount point is in
        // that mount's source, which we do not create things in. It must exist.
        if let Some((pt, ps)) = planned.iter().filter(|(t, _)| m.target.starts_with(t)).max_by_key(|(t, _)| t.as_os_str().len()) {
            let inner = ps.join(m.target.strip_prefix(pt).expect("prefix"));
            let ok = std::fs::symlink_metadata(&inner).is_ok_and(|md| if dir { md.is_dir() } else { md.is_file() });
            if !ok {
                anyhow::ensure!(
                    m.builtin,
                    "jail: mount point {} is inside the {} mount, so {} must already exist as a {}",
                    m.target.display(),
                    pt.display(),
                    inner.display(),
                    if dir { "directory" } else { "regular file (not a symlink)" }
                );
                continue;
            }
            binds.push(BindOp {
                source: cstr(m.source.as_os_str().as_bytes())?,
                rel: cstr(rel.as_os_str().as_bytes())?,
                writable: m.writable,
                dir,
            });
            planned.push((&m.target, &m.source));
            continue;
        }
        match make_mount_point(&wd, rel, dir, m.builtin) {
            Ok(true) => {
                planned.push((&m.target, &m.source));
                binds.push(BindOp {
                source: cstr(m.source.as_os_str().as_bytes())?,
                rel: cstr(rel.as_os_str().as_bytes())?,
                writable: m.writable,
                dir,
            })
            }
            Ok(false) => notes.push(format!(
                "jail: $essential {} skipped: the working directory has its own {}",
                m.target.display(),
                m.target.display()
            )),
            Err(e) => return Err(e).with_context(|| format!("jail: mount point {}", m.target.display())),
        }
    }

    for d in ["proc", "dev"] {
        make_mount_point(&wd, Path::new(d), true, false).with_context(|| format!("jail: mount point /{d}"))?;
    }
    reset_tmp(workdir, &wd).context("jail: reset /tmp")?;

    Ok((ChildPlan { workdir: cstr(workdir.as_os_str().as_bytes())?, binds }, notes))
}

/// Create the mount point `rel` under `wd`, refusing symlinks anywhere on the way.
/// `Ok(false)`: a built-in would hide content the working directory has there.
fn make_mount_point(wd: &OwnedFd, rel: &Path, dir: bool, builtin: bool) -> anyhow::Result<bool> {
    let comps: Vec<&OsStr> = rel.iter().collect();
    let (last, parents) = comps.split_last().expect("non-empty target");
    let mut cur: OwnedFd = safefs::openat(wd, OsStr::new("."), libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
    for c in parents {
        match safefs::lstat_at(&cur, c)? {
            None => safefs::mkdirat(&cur, c, 0o755)?,
            Some(st) if safefs::is_dir_mode(st.st_mode) => {}
            Some(_) if builtin => return Ok(false),
            Some(_) => anyhow::bail!("{} is a symlink or not a directory", c.to_string_lossy()),
        }
        cur = safefs::open_subdir_nofollow(&cur, c)?;
    }
    match safefs::lstat_at(&cur, last)? {
        None if dir => safefs::mkdirat(&cur, last, 0o755)?,
        None => {
            safefs::openat(&cur, last, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW, 0o644)?;
        }
        Some(st) if dir && safefs::is_dir_mode(st.st_mode) => {
            if builtin {
                let d = safefs::open_subdir_nofollow(&cur, last)?;
                if !safefs::list_dir(&d)?.is_empty() {
                    return Ok(false);
                }
            }
        }
        Some(st) if !dir && safefs::is_reg_mode(st.st_mode) => {}
        Some(_) if builtin => return Ok(false),
        Some(_) => anyhow::bail!(
            "{} exists and is a symlink or not a {}",
            last.to_string_lossy(),
            if dir { "directory" } else { "regular file" }
        ),
    }
    Ok(true)
}

/// Give the run an empty `tmp`: the old one is renamed away and deleted in the
/// background (a large /tmp must not delay the start). Symlinks are removed, never
/// followed.
fn reset_tmp(workdir: &Path, wd: &OwnedFd) -> anyhow::Result<()> {
    let tmp = OsStr::new("tmp");
    if let Some(st) = safefs::lstat_at(wd, tmp)? {
        if safefs::is_dir_mode(st.st_mode) {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let old = OsString::from(format!("{OLD_TMP_PREFIX}{nanos}"));
            renameat(wd, tmp, &old)?;
        } else {
            unlinkat(wd, tmp, false)?;
        }
    }
    safefs::mkdirat(wd, tmp, 0o1777)?;
    let t = safefs::open_subdir_nofollow(wd, tmp)?;
    safefs::chmod_fd(&t, 0o1777)?; // mkdir is subject to the umask

    // Delete every renamed-away tmp, including ones a crash left behind.
    let leftovers: Vec<OsString> = safefs::list_dir(wd)?
        .into_iter()
        .filter(|n| n.as_bytes().starts_with(OLD_TMP_PREFIX.as_bytes()))
        .collect();
    if !leftovers.is_empty() {
        let base = workdir.to_path_buf();
        std::thread::spawn(move || {
            for n in leftovers {
                // remove_dir_all removes a symlink itself, never what it points to.
                let _ = std::fs::remove_dir_all(base.join(&n));
            }
        });
    }
    Ok(())
}

fn symlinkat(link: &Path, dir: &OwnedFd, name: &OsStr) -> io::Result<()> {
    let l = CString::new(link.as_os_str().as_bytes())?;
    let n = CString::new(name.as_bytes())?;
    if unsafe { libc::symlinkat(l.as_ptr(), dir.as_raw_fd(), n.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn readlinkat(dir: &OwnedFd, name: &OsStr) -> io::Result<PathBuf> {
    let n = CString::new(name.as_bytes())?;
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    let r = unsafe { libc::readlinkat(dir.as_raw_fd(), n.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(r as usize);
    use std::os::unix::ffi::OsStringExt as _;
    Ok(PathBuf::from(OsString::from_vec(buf)))
}

fn renameat(dir: &OwnedFd, from: &OsStr, to: &OsStr) -> io::Result<()> {
    let f = CString::new(from.as_bytes())?;
    let t = CString::new(to.as_bytes())?;
    if unsafe { libc::renameat(dir.as_raw_fd(), f.as_ptr(), dir.as_raw_fd(), t.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn unlinkat(dir: &OwnedFd, name: &OsStr, is_dir: bool) -> io::Result<()> {
    let n = CString::new(name.as_bytes())?;
    let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
    if unsafe { libc::unlinkat(dir.as_raw_fd(), n.as_ptr(), flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Plan to join the jail of a running service: its PID 1 is the process in the
/// service's cgroup that is PID 1 one namespace level below the daemon's.
pub(crate) fn enter_plan(cgroup_dir: &Path) -> anyhow::Result<EnterPlan> {
    let my_level = ns_pids(std::process::id())
        .map(|v| v.len())
        .context("jail: read own NSpid")?;
    let pids = crate::pm::cgroup::list_pids(cgroup_dir)?;
    let init = pids
        .into_iter()
        .find(|&p| ns_pids(p).is_some_and(|v| v.len() == my_level + 1 && v.last() == Some(&1)))
        .ok_or_else(|| anyhow::anyhow!("jail: the service's jail is not running"))?;
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, init as libc::pid_t, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error()).context("jail: pidfd_open");
    }
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    let root = std::fs::File::open(format!("/proc/{init}/root")).context("jail: open the jail's root")?;
    // Same process still? The pidfd pins it; re-check its NSpid after opening.
    anyhow::ensure!(
        ns_pids(init).is_some_and(|v| v.last() == Some(&1)),
        "jail: the service's jail exited"
    );
    Ok(EnterPlan { pidfd, root: root.into() })
}

/// `NSpid:` of /proc/<pid>/status (outermost first).
fn ns_pids(pid: u32) -> Option<Vec<u32>> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = s.lines().find_map(|l| l.strip_prefix("NSpid:"))?;
    line.split_whitespace().map(|x| x.parse().ok()).collect()
}

// ---- child side: between fork and exec ---------------------------------------------------
//
// Only raw syscalls on prepared data from here on. Errors are returned as the raw
// errno so std reports them to the parent as the spawn error.

fn err() -> io::Error {
    io::Error::last_os_error()
}

fn chk(rc: libc::c_int) -> io::Result<()> {
    if rc != 0 { Err(err()) } else { Ok(()) }
}

/// "/proc/self/fd/<fd>" without allocating.
struct FdPath([u8; 32]);

impl FdPath {
    fn new(fd: libc::c_int) -> Self {
        let mut b = [0u8; 32];
        let prefix = b"/proc/self/fd/";
        b[..prefix.len()].copy_from_slice(prefix);
        let mut digits = [0u8; 12];
        let mut n = fd as u32;
        let mut len = 0;
        loop {
            digits[len] = b'0' + (n % 10) as u8;
            len += 1;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        for i in 0..len {
            b[prefix.len() + i] = digits[len - 1 - i];
        }
        FdPath(b) // NUL-terminated: the buffer is zeroed
    }
    fn ptr(&self) -> *const libc::c_char {
        self.0.as_ptr().cast()
    }
}

/// Open `rel` beneath `dir` without following any symlink (O_PATH).
unsafe fn open_beneath(dir: libc::c_int, rel: *const libc::c_char, directory: bool) -> io::Result<libc::c_int> {
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW | if directory { libc::O_DIRECTORY } else { 0 }) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
    let fd = unsafe {
        libc::syscall(libc::SYS_openat2, dir, rel, &how as *const libc::open_how, std::mem::size_of::<libc::open_how>())
    };
    if fd < 0 { Err(err()) } else { Ok(fd as libc::c_int) }
}

unsafe fn remount(fd: libc::c_int, flags: libc::c_ulong) -> io::Result<()> {
    let p = FdPath::new(fd);
    chk(unsafe {
        libc::mount(std::ptr::null(), p.ptr(), std::ptr::null(), libc::MS_BIND | libc::MS_REMOUNT | flags, std::ptr::null())
    })
}

unsafe fn close_from(fd: libc::c_uint) {
    if unsafe { libc::syscall(libc::SYS_close_range, fd, libc::c_uint::MAX, 0) } != 0 {
        for f in fd..1024 {
            unsafe { libc::close(f as libc::c_int) };
        }
    }
}

unsafe fn set_name(name: &[u8]) {
    unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr() as libc::c_ulong, 0, 0, 0) };
}

fn exit_code(status: libc::c_int) -> libc::c_int {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

/// The host-side process: holds the PID the daemon spawned, ignores stop signals (the
/// daemon signals every process in the cgroup; the service itself gets them), and exits
/// with the jail's exit code.
unsafe fn outer_wait(child: libc::pid_t) -> ! {
    unsafe {
        set_name(b"pm-jail\0");
        close_from(3);
        for s in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT, libc::SIGUSR1, libc::SIGUSR2, libc::SIGPIPE] {
            libc::signal(s, libc::SIG_IGN);
        }
        let mut status = 0;
        loop {
            let r = libc::waitpid(child, &mut status, 0);
            if r == child {
                libc::_exit(exit_code(status));
            }
            if r < 0 && *libc::__errno_location() != libc::EINTR {
                libc::_exit(1);
            }
        }
    }
}

/// PID 1 of the jail: reap everything; exit with the service's code once the jail is
/// empty (a service that daemonizes keeps running, as outside a jail). Signals without
/// a handler are not delivered to a namespace's PID 1, so stop signals pass it by.
unsafe fn init_loop(main: libc::pid_t) -> ! {
    unsafe {
        close_from(3);
        let mut code = 0;
        loop {
            let mut status = 0;
            let r = libc::waitpid(-1, &mut status, 0);
            if r < 0 {
                if *libc::__errno_location() == libc::EINTR {
                    continue;
                }
                libc::_exit(code);
            }
            if r == main {
                code = exit_code(status);
            }
        }
    }
}

impl Launch {
    /// Run in the child between fork and exec. Returns only in the process that goes
    /// on to exec the service (inside the jail, still root: the caller drops privileges).
    ///
    /// # Safety
    /// Only call from a `pre_exec` hook.
    pub(crate) unsafe fn enter(&self) -> io::Result<()> {
        match self {
            Launch::New(p) => unsafe { p.enter() },
            Launch::Enter(e) => unsafe { e.enter() },
        }
    }
}

impl ChildPlan {
    unsafe fn enter(&self) -> io::Result<()> {
        unsafe {
            chk(libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWPID))?;
            let pid = libc::fork();
            if pid < 0 {
                return Err(err());
            }
            if pid > 0 {
                outer_wait(pid);
            }
            // PID 1 of the new namespace.
            set_name(b"pm-jail-init\0");
            self.setup_root()?;
            let main = libc::fork();
            if main < 0 {
                return Err(err());
            }
            if main > 0 {
                init_loop(main);
            }
            Ok(())
        }
    }

    /// Mounts and pivot_root, in PID 1 of the jail (so /proc is the jail's).
    unsafe fn setup_root(&self) -> io::Result<()> {
        unsafe {
            let null = std::ptr::null::<libc::c_char>();
            // Nothing we mount may propagate back to the host.
            chk(libc::mount(null, c"/".as_ptr(), null, libc::MS_REC | libc::MS_PRIVATE, std::ptr::null()))?;
            // pivot_root needs the new root to be a mount point.
            chk(libc::mount(self.workdir.as_ptr(), self.workdir.as_ptr(), null, libc::MS_BIND, std::ptr::null()))?;
            let wd = libc::open(self.workdir.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC);
            if wd < 0 {
                return Err(err());
            }
            remount(wd, libc::MS_NOSUID | libc::MS_NODEV)?;

            for b in &self.binds {
                let t = open_beneath(wd, b.rel.as_ptr(), b.dir)?;
                let p = FdPath::new(t);
                let r = libc::mount(b.source.as_ptr(), p.ptr(), null, libc::MS_BIND, std::ptr::null());
                libc::close(t);
                chk(r)?;
                // Re-open: the new fd is on the bind mount, which is what we remount.
                let t = open_beneath(wd, b.rel.as_ptr(), b.dir)?;
                let ro = if b.writable { 0 } else { libc::MS_RDONLY };
                let r = remount(t, libc::MS_NOSUID | libc::MS_NODEV | ro);
                libc::close(t);
                r?;
            }

            let t = open_beneath(wd, c"proc".as_ptr(), true)?;
            let p = FdPath::new(t);
            let r = libc::mount(
                c"proc".as_ptr(),
                p.ptr(),
                c"proc".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                std::ptr::null(),
            );
            libc::close(t);
            chk(r)?;

            self.setup_dev(wd)?;

            chk(libc::fchdir(wd))?;
            libc::close(wd);
            chk(libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) as libc::c_int)?;
            // The old root is stacked on top of the new one; detach it.
            chk(libc::umount2(c".".as_ptr(), libc::MNT_DETACH))?;
            chk(libc::chdir(c"/".as_ptr()))?;
            Ok(())
        }
    }

    /// A tmpfs /dev with null, zero, full, random, urandom and the fd symlinks, then
    /// read-only.
    unsafe fn setup_dev(&self, wd: libc::c_int) -> io::Result<()> {
        unsafe {
            let t = open_beneath(wd, c"dev".as_ptr(), true)?;
            let p = FdPath::new(t);
            let r = libc::mount(
                c"tmpfs".as_ptr(),
                p.ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NOSUID | libc::MS_NOEXEC,
                c"mode=755,size=64k".as_ptr().cast(),
            );
            libc::close(t);
            chk(r)?;
            let d = open_beneath(wd, c"dev".as_ptr(), true)?;
            // O_PATH fds cannot be used for *at creation calls; reopen as a real dir fd.
            let p = FdPath::new(d);
            let dir = libc::open(p.ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC);
            if dir < 0 {
                libc::close(d);
                return Err(err());
            }
            let old_mask = libc::umask(0);
            let nodes: [(&std::ffi::CStr, u32); 5] =
                [(c"null", 3), (c"zero", 5), (c"full", 7), (c"random", 8), (c"urandom", 9)];
            let mut res = Ok(());
            for (name, minor) in nodes {
                if libc::mknodat(dir, name.as_ptr(), libc::S_IFCHR | 0o666, libc::makedev(1, minor)) != 0 {
                    res = Err(err());
                    break;
                }
            }
            if res.is_ok() {
                for (name, target) in [
                    (c"fd", c"/proc/self/fd"),
                    (c"stdin", c"/proc/self/fd/0"),
                    (c"stdout", c"/proc/self/fd/1"),
                    (c"stderr", c"/proc/self/fd/2"),
                ] {
                    if libc::symlinkat(target.as_ptr(), dir, name.as_ptr()) != 0 {
                        res = Err(err());
                        break;
                    }
                }
            }
            libc::umask(old_mask);
            libc::close(dir);
            let r = res.and_then(|_| remount(d, libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NOEXEC));
            libc::close(d);
            r
        }
    }
}

impl EnterPlan {
    unsafe fn enter(&self) -> io::Result<()> {
        unsafe {
            chk(libc::setns(self.pidfd.as_raw_fd(), libc::CLONE_NEWNS | libc::CLONE_NEWPID))?;
            chk(libc::fchdir(self.root.as_raw_fd()))?;
            chk(libc::chroot(c".".as_ptr()))?;
            chk(libc::chdir(c"/".as_ptr()))?;
            // Joining a PID namespace applies to children only.
            let pid = libc::fork();
            if pid < 0 {
                return Err(err());
            }
            if pid > 0 {
                outer_wait(pid);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn yaml(s: &str) -> JailMountsYaml {
        serde_yaml::from_str(s).unwrap()
    }

    fn targets(spec: &JailSpec) -> Vec<String> {
        spec.mounts.iter().map(|m| m.target.display().to_string()).collect()
    }

    #[test]
    fn jail_requires_a_non_root_user() {
        for u in [None, Some(""), Some("root"), Some("0"), Some(" root ")] {
            let e = lower("a", true, None, u).unwrap_err();
            assert!(format!("{e:#}").contains("process.user") || format!("{e:#}").contains("root"), "{u:?}: {e:#}");
        }
        assert_eq!(lower("a", true, None, Some("nobody")).unwrap(), Some(JailSpec::default()));
    }

    #[test]
    fn jail_mounts_without_jail_is_rejected() {
        let e = lower("a", false, Some(yaml("$essential")), Some("nobody")).unwrap_err();
        assert!(format!("{e:#}").contains("requires process.jail"), "{e:#}");
        assert_eq!(lower("a", false, None, None).unwrap(), None);
    }

    #[test]
    fn essential_alias_expands_read_only() {
        let s = lower("a", true, Some(yaml("$essential")), Some("nobody")).unwrap().unwrap();
        let mut t = targets(&s);
        t.sort();
        assert_eq!(t, ["/bin", "/etc", "/lib", "/lib64", "/sbin", "/usr"]);
        assert!(s.mounts.iter().all(|m| !m.writable && m.builtin));
    }

    #[test]
    fn unknown_alias_is_rejected() {
        let e = lower("a", true, Some(yaml("[$esential]")), Some("nobody")).unwrap_err();
        assert!(format!("{e:#}").contains("unknown alias"), "{e:#}");
    }

    #[test]
    fn plain_path_is_read_only_at_the_same_path_and_map_form_can_remap() {
        let s = lower(
            "a",
            true,
            Some(yaml("[/usr/share, {source: /var/tmp, target: /mydata, writable: true}]")),
            Some("nobody"),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            s.mounts,
            [
                JailMount { source: "/mydata".into(), target: "/mydata".into(), writable: true, builtin: false }
                    .with_source("/var/tmp"),
                JailMount { source: "/usr/share".into(), target: "/usr/share".into(), writable: false, builtin: false },
            ]
        );
    }

    impl JailMount {
        fn with_source(mut self, s: &str) -> Self {
            self.source = s.into();
            self
        }
    }

    #[test]
    fn explicit_entry_overrides_the_alias_and_parents_come_first() {
        let s = lower(
            "a",
            true,
            Some(yaml("[/etc/hosts, $essential, {source: /usr, writable: true}]")),
            Some("nobody"),
        )
        .unwrap()
        .unwrap();
        let usr = s.mounts.iter().find(|m| m.target == Path::new("/usr")).unwrap();
        assert!(usr.writable && !usr.builtin);
        let pos = |t: &str| s.mounts.iter().position(|m| m.target == Path::new(t)).unwrap();
        assert!(pos("/etc") < pos("/etc/hosts"));
    }

    #[test]
    fn bad_paths_are_rejected() {
        for (y, want) in [
            ("[usr]", "absolute"),
            ("[/usr/../etc]", "'..'"),
            ("[{source: /usr, target: /}]", "working directory itself"),
            ("[/proc]", "managed by the jail"),
            ("[{source: /usr, target: /tmp/x}]", "managed by the jail"),
            ("[/definitely/not/here]", "does not exist"),
            ("[/usr, /usr]", "listed twice"),
        ] {
            let e = match lower("a", true, Some(yaml(y)), Some("nobody")) {
                Ok(v) => panic!("{y}: accepted: {v:?}"),
                Err(e) => e,
            };
            assert!(format!("{e:#}").contains(want), "{y}: {e:#}");
        }
    }

    #[test]
    fn map_entries_reject_unknown_keys() {
        let e = lower("a", true, Some(yaml("[{source: /usr, writeable: true}]")), Some("nobody")).unwrap_err();
        assert!(format!("{e:#}").contains("writeable"), "{e:#}");
    }

    fn scratch(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("pm-jail-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(p.join("work")).unwrap();
        p
    }

    fn mount(source: &Path, target: &str, builtin: bool) -> JailMount {
        JailMount { source: source.into(), target: target.into(), writable: false, builtin }
    }

    #[test]
    fn prepare_creates_mount_points_and_runtime_dirs() {
        let d = scratch("points");
        std::fs::create_dir_all(d.join("src/sub")).unwrap();
        std::fs::write(d.join("one.conf"), "x").unwrap();
        let spec = JailSpec {
            mounts: vec![mount(&d.join("src"), "/data/deep", false), mount(&d.join("one.conf"), "/one.conf", false)],
        };
        let (plan, notes) = prepare(&d.join("work"), &spec).unwrap();
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(plan.binds.len(), 2);
        let w = d.join("work");
        assert!(w.join("data/deep").is_dir() && w.join("one.conf").is_file());
        for r in ["proc", "dev", "tmp"] {
            assert!(w.join(r).is_dir(), "{r}");
        }
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(std::fs::metadata(w.join("tmp")).unwrap().permissions().mode() & 0o7777, 0o1777);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn prepare_refuses_symlinked_mount_points() {
        let d = scratch("symlink");
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::create_dir_all(d.join("victim")).unwrap();
        std::os::unix::fs::symlink(d.join("victim"), d.join("work/data")).unwrap();
        let spec = JailSpec { mounts: vec![mount(&d.join("src"), "/data/x", false)] };
        let e = prepare(&d.join("work"), &spec).err().expect("must refuse");
        assert!(format!("{e:#}").contains("symlink"), "{e:#}");
        assert_eq!(std::fs::read_dir(d.join("victim")).unwrap().count(), 0, "nothing created through the link");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn prepare_needs_nested_mount_points_to_exist_in_the_outer_source() {
        let d = scratch("nested");
        std::fs::create_dir_all(d.join("outer")).unwrap();
        std::fs::write(d.join("outer/present.conf"), "x").unwrap();
        std::fs::write(d.join("file"), "y").unwrap();
        let ok = JailSpec {
            mounts: vec![mount(&d.join("outer"), "/cfg", false), mount(&d.join("file"), "/cfg/present.conf", false)],
        };
        let (plan, _) = prepare(&d.join("work"), &ok).unwrap();
        assert_eq!(plan.binds.len(), 2);
        assert!(!d.join("outer/missing.conf").exists());

        let missing = JailSpec {
            mounts: vec![mount(&d.join("outer"), "/cfg", false), mount(&d.join("file"), "/cfg/missing.conf", false)],
        };
        let e = prepare(&d.join("work"), &missing).err().expect("must refuse");
        assert!(format!("{e:#}").contains("must already exist"), "{e:#}");
        assert!(!d.join("outer/missing.conf").exists(), "nothing is created in a mount source");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn prepare_mirrors_symlinked_builtins_and_never_hides_the_apps_own_files() {
        let d = scratch("builtin");
        std::fs::create_dir_all(d.join("host/usr/bin")).unwrap();
        std::os::unix::fs::symlink("usr/bin", d.join("host/bin")).unwrap();
        std::fs::create_dir_all(d.join("host/etc")).unwrap();
        // The app has its own etc/ with content: $essential must not cover it.
        std::fs::create_dir_all(d.join("work/etc")).unwrap();
        std::fs::write(d.join("work/etc/app.conf"), "mine").unwrap();
        let spec = JailSpec {
            mounts: vec![
                mount(&d.join("host/usr"), "/usr", true),
                mount(&d.join("host/bin"), "/bin", true),
                mount(&d.join("host/etc"), "/etc", true),
                mount(&d.join("host/missing"), "/lib64", true),
            ],
        };
        let (plan, notes) = prepare(&d.join("work"), &spec).unwrap();
        assert_eq!(plan.binds.len(), 1, "only /usr is bind mounted");
        assert_eq!(std::fs::read_link(d.join("work/bin")).unwrap(), Path::new("usr/bin"));
        assert!(notes.iter().any(|n| n.contains("/etc skipped")), "{notes:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn prepare_empties_tmp_without_following_links() {
        let d = scratch("tmp");
        std::fs::create_dir_all(d.join("victim")).unwrap();
        std::fs::write(d.join("victim/keep"), "k").unwrap();
        std::fs::create_dir_all(d.join("work/tmp")).unwrap();
        std::fs::write(d.join("work/tmp/old"), "o").unwrap();
        std::os::unix::fs::symlink(d.join("victim"), d.join("work/tmp/link")).unwrap();
        prepare(&d.join("work"), &JailSpec::default()).unwrap();
        assert_eq!(std::fs::read_dir(d.join("work/tmp")).unwrap().count(), 0);
        for _ in 0..100 {
            let left = std::fs::read_dir(d.join("work")).unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with(OLD_TMP_PREFIX));
            if !left {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(d.join("victim/keep").exists());

        // tmp replaced by a symlink: removed, recreated as a directory.
        std::fs::remove_dir_all(d.join("work/tmp")).unwrap();
        std::os::unix::fs::symlink(d.join("victim"), d.join("work/tmp")).unwrap();
        prepare(&d.join("work"), &JailSpec::default()).unwrap();
        assert!(std::fs::symlink_metadata(d.join("work/tmp")).unwrap().is_dir());
        assert!(d.join("victim/keep").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn fd_path_renders_numbers() {
        let p = FdPath::new(1234);
        let s = unsafe { std::ffi::CStr::from_ptr(p.ptr()) };
        assert_eq!(s.to_str().unwrap(), "/proc/self/fd/1234");
        let p = FdPath::new(0);
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(p.ptr()) }.to_str().unwrap(), "/proc/self/fd/0");
    }
}
