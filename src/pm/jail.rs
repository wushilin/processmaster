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
//!   `$essential` is `/usr /bin /sbin /lib /lib64 /lib32 /libx32 /etc`, read-only;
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
/// (`/lib32`, `/libx32`: 32-bit and x32 libraries on Debian/Ubuntu multilib hosts.)
pub const ESSENTIAL: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32", "/etc"];

/// Targets the jail manages itself; `jail_mounts` may not use them.
const RESERVED: &[&str] = &["/proc", "/dev", "/tmp", "/sys"];

/// Prefix of the renamed-away `/tmp` of a previous run, deleted in the background.
const OLD_TMP_PREFIX: &str = ".pm-tmp-old-";
/// A `tmp` the jail did not create (no [`TMP_MARK`]) is renamed to this and kept.
const KEPT_TMP_PREFIX: &str = "tmp.pm-kept-";
/// Set by the jail's init on the `tmp` it creates. A `trusted.*` attribute: only root
/// can set, change or remove it (or even see it), so the service cannot forge it.
const TMP_MARK: &std::ffi::CStr = c"trusted.pm-jail-tmp";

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
        if let Some(why) = forbidden_source(&m.source) {
            return Err(ctx(format!("process.jail_mounts: source {} is not allowed: {why}", m.source.display())));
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

/// Host paths that must never be mounted into a jail, by name (checked again by inode
/// and filesystem type when the jail is built, see [`check_source_fd`]).
fn forbidden_source(p: &Path) -> Option<&'static str> {
    if p == Path::new("/") {
        return Some("that is the whole host filesystem");
    }
    for k in ["/proc", "/sys", "/dev"] {
        if p.starts_with(k) {
            return Some("kernel and device filesystems would undo the jail (the jail has its own /proc and /dev)");
        }
    }
    if p == Path::new("/run") || p == Path::new("/var/run") {
        return Some("it holds every daemon's control socket; mount the one directory you need");
    }
    None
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
    /// What `source` was when the daemon opened it safely. The child mounts by path (a
    /// descriptor from the daemon's mount namespace cannot be a bind source after
    /// `unshare`), then checks the new mount is this inode: a source swapped for a
    /// symlink in between fails the start instead of mounting what the link points to.
    id: FileId,
}

/// Device and inode: identifies a file across opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileId {
    dev: u64,
    ino: u64,
}

impl FileId {
    fn of(st: &libc::stat) -> Self {
        FileId { dev: st.st_dev, ino: st.st_ino }
    }
}

/// Everything the launching child needs, prepared in the parent.
pub(crate) struct ChildPlan {
    workdir: CString,
    /// The working directory as opened safely by the daemon; checked like [`BindOp::id`].
    workdir_id: FileId,
    binds: Vec<BindOp>,
    /// The working directory and every source, held open until the plan is dropped
    /// (after spawn): an inode that stays open cannot be freed and its number reused
    /// by another file between the daemon's check and the child's comparison.
    _pins: Vec<OwnedFd>,
    /// The service's uid/gid: owner of the jail's fresh `/tmp`.
    owner: (u32, u32),
    /// `flock`ed working directory: one jail per working directory at a time. Kept
    /// open by `pm-jail` for the life of the jail.
    lock: OwnedFd,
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
///
/// `owner` is the service's uid/gid: the previous run's `/tmp` is deleted as that user.
pub(crate) fn prepare(workdir: &Path, spec: &JailSpec, owner: (u32, u32)) -> anyhow::Result<(ChildPlan, Vec<String>)> {
    // Before anything runs as `owner` (the old-tmp cleaner).
    anyhow::ensure!(owner.0 != 0 && owner.1 != 0, "jail: the service must run as a non-root user and group");
    kernel_supported()?;
    let wd = safefs::open_dir_safely(workdir, false)
        .with_context(|| format!("jail: open working directory {}", workdir.display()))?;
    let wd_st = safefs::fstat(&wd)?;
    let wd_id = FileId::of(&wd_st);
    let forbidden = Forbidden::new(&wd)?;
    let system = forbidden.ancestors.contains(&wd_id)
        || forbidden.ids.contains(&wd_id)
        || forbidden.check(&wd, &wd_st, true).is_err();
    anyhow::ensure!(
        !system && !is_host_directory(wd_id),
        "jail: working directory {} is a system directory (/, /proc, /sys, /dev, /run, a top-level host directory such as /var or /home, or a kernel filesystem); use a dedicated directory",
        workdir.display()
    );
    // Before changing anything: another jail on this working directory (two services
    // sharing it) would have its live /tmp moved away and deleted by this start.
    let lock = safefs::openat(&wd, OsStr::new("."), libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
    // SAFETY: valid fd.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = io::Error::last_os_error();
        anyhow::ensure!(
            e.raw_os_error() != Some(libc::EWOULDBLOCK),
            "jail: working directory {} is in use by another running jail (two jailed services cannot share a working directory), or locked by a process of the service user",
            workdir.display()
        );
        return Err(e).context("jail: lock the working directory");
    }
    let mut notes = vec![];
    let mut binds = vec![];
    let mut pins: Vec<OwnedFd> = vec![];
    // (target, source) of the mounts planned so far, to place nested ones.
    let mut planned: Vec<(&Path, &Path)> = vec![];

    let resolver = resolver_mount(spec);
    for m in spec.mounts.iter().chain(resolver.iter()) {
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

        // Opened without following any symlink a non-root user could have placed, and
        // identified by inode: the child verifies it mounted exactly this.
        let src = match safefs::open_path_safely(&m.source).and_then(|fd| {
            let st = safefs::fstat(&fd)?;
            forbidden.check(&fd, &st, m.builtin).with_context(|| format!("mount source {}", m.source.display()))?;
            Ok((st, fd))
        }) {
            Ok((st, fd)) => {
                pins.push(fd);
                st
            }
            Err(e) if m.builtin => {
                notes.push(format!("jail: $essential {} skipped: {e:#}", m.source.display()));
                continue;
            }
            Err(e) => return Err(e).with_context(|| format!("jail: mount source {}", m.source.display())),
        };
        let id = FileId::of(&src);
        let dir = safefs::is_dir_mode(src.st_mode);
        if !dir && !safefs::is_reg_mode(src.st_mode) {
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
                id,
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
                    id,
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

    for d in ["proc", "dev", "sys/fs/cgroup"] {
        make_mount_point(&wd, Path::new(d), true, false).with_context(|| format!("jail: mount point /{d}"))?;
    }
    notes.extend(reset_tmp(workdir, &wd, owner).context("jail: reset /tmp")?);

    pins.push(wd);
    Ok((ChildPlan { workdir: cstr(workdir.as_os_str().as_bytes())?, workdir_id: wd_id, binds, _pins: pins, owner, lock }, notes))
}

/// Top-level host directories (and the usual tmp directories): the jail's start would
/// move their `tmp` away and delete it, and create `proc/` and `dev/` in them.
const HOST_DIRS: &[&str] = &[
    "/bin", "/boot", "/etc", "/home", "/lib", "/lib32", "/lib64", "/media", "/mnt", "/opt", "/root", "/sbin", "/srv",
    "/tmp", "/usr", "/usr/local", "/var", "/var/tmp", "/var/lib", "/var/log",
];

fn is_host_directory(id: FileId) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    HOST_DIRS.iter().any(|p| std::fs::metadata(p).is_ok_and(|md| FileId { dev: md.dev(), ino: md.ino() } == id))
}

/// What may never be mounted into a jail, nor be its root: `/`, `/proc`, `/sys`,
/// `/dev`, `/run` by inode, kernel filesystems by type, and the working directory's own
/// ancestors (they contain the jail, other services and more).
struct Forbidden {
    ids: Vec<FileId>,
    ancestors: Vec<FileId>,
}

impl Forbidden {
    fn new(wd: &OwnedFd) -> anyhow::Result<Self> {
        let mut ids = vec![];
        for p in ["/", "/proc", "/sys", "/dev", "/run"] {
            if let Ok(md) = std::fs::metadata(p) {
                use std::os::unix::fs::MetadataExt as _;
                ids.push(FileId { dev: md.dev(), ino: md.ino() });
            }
        }
        let root = ids[0];
        // Walk up with "..": fd-relative, so nothing the service renames changes it.
        let mut ancestors = vec![];
        let mut cur = safefs::openat(wd, OsStr::new(".."), libc::O_PATH | libc::O_DIRECTORY, 0)?;
        for _ in 0..256 {
            let id = FileId::of(&safefs::fstat(&cur)?);
            ancestors.push(id);
            if id == root {
                break;
            }
            cur = safefs::openat(&cur, OsStr::new(".."), libc::O_PATH | libc::O_DIRECTORY, 0)?;
        }
        Ok(Forbidden { ids, ancestors })
    }

    /// `builtin`: `$essential` entries may be ancestors (a working directory under
    /// /usr/local is fine with /usr mounted read-only); explicit entries may not.
    fn check(&self, fd: &OwnedFd, st: &libc::stat, builtin: bool) -> anyhow::Result<()> {
        let id = FileId::of(st);
        anyhow::ensure!(!self.ids.contains(&id), "/, /proc, /sys, /dev and /run cannot be mounted into a jail");
        anyhow::ensure!(
            builtin || !self.ancestors.contains(&id),
            "it contains the working directory (and with it the jail itself)"
        );
        let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: valid fd and out-pointer.
        if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut sfs) } != 0 {
            return Err(io::Error::last_os_error()).context("fstatfs");
        }
        {
            // proc, sysfs, devpts, cgroup2, debugfs, securityfs, bpf, tracefs, configfs,
            // cgroup v1, binfmt_misc, efivarfs, selinuxfs, pstore, fusectl (not FUSE itself), hugetlbfs, mqueue
            const KERNEL_FS: &[i64] = &[
                0x9fa0, 0x6265_6572, 0x1cd1, 0x6367_7270, 0x6462_6720, 0x7363_6673, 0xcafe_4a11, 0x7472_6163, 0x6265_6570,
                0x0027_e0eb, 0x4249_4e4d, 0xde5e_81e4u32 as i64, 0xf97c_ff8cu32 as i64, 0x6165_676c, 0x6573_5543,
                0x9584_58f6u32 as i64, 0x1980_0202,
            ];
            anyhow::ensure!(
                !KERNEL_FS.contains(&(sfs.f_type as i64 & 0xffff_ffff)),
                "kernel filesystems (proc, sysfs, cgroup, ...) cannot be mounted into a jail"
            );
        }
        Ok(())
    }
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
                if safefs::dir_has_entries(&d)? {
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

/// Move the previous run's `tmp` out of the way (the jail's init creates a fresh one,
/// see [`ChildPlan::setup_root`]) and start deleting old copies in the background.
/// Nothing is created here: creating `tmp` by name and then opening it to chmod it
/// would let the service swap in another directory between the two steps.
///
/// The deletion runs as the service user (`rm -rf` in its own process), not in the
/// daemon: the tree is whatever the service left, so it can be arbitrarily deep (a
/// recursive delete in the daemon overflows its stack) or keep changing while it is
/// deleted. As the service user, the worst it can make `rm` do is delete what it could
/// delete itself. The empty top directory (root-owned) is removed by the daemon after.
///
/// Only a `tmp` the jail created (it carries [`TMP_MARK`]) is deleted. Anything else
/// there (the first start in a directory that already had a `tmp/`, or a regular file)
/// is renamed to `tmp.pm-kept-<number>` and kept; a symlink is removed (not followed).
fn reset_tmp(workdir: &Path, wd: &OwnedFd, owner: (u32, u32)) -> anyhow::Result<Option<String>> {
    let tmp = OsStr::new("tmp");
    let mut note = None;
    if let Some(st) = safefs::lstat_at(wd, tmp)? {
        if safefs::is_lnk_mode(st.st_mode) {
            unlinkat(wd, tmp, false)?;
        } else if safefs::is_dir_mode(st.st_mode) && is_jail_tmp(wd)? {
            let old = OsString::from(format!("{OLD_TMP_PREFIX}{}", unique_suffix()));
            renameat(wd, tmp, &old)?;
        } else {
            let kept = OsString::from(format!("{KEPT_TMP_PREFIX}{}", unique_suffix()));
            renameat(wd, tmp, &kept)?;
            note = Some(format!(
                "jail: {}/tmp was not created by a jail; kept as {} (the jail's /tmp starts empty)",
                workdir.display(),
                kept.to_string_lossy()
            ));
        }
    }
    start_tmp_cleaner(workdir, wd, owner)?;
    Ok(note)
}

/// Does the directory `tmp` in `wd` carry [`TMP_MARK`]? On a filesystem without extended
/// attributes the jail cannot mark it, so every `tmp` there counts as the jail's.
fn is_jail_tmp(wd: &OwnedFd) -> io::Result<bool> {
    let d = safefs::openat(wd, OsStr::new("tmp"), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW, 0)?;
    let mut v = [0u8; 4];
    // SAFETY: valid fd, NUL-terminated name, buffer of the given size.
    let r = unsafe { libc::fgetxattr(d.as_raw_fd(), TMP_MARK.as_ptr(), v.as_mut_ptr().cast(), v.len()) };
    if r >= 0 {
        return Ok(true);
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(libc::ENOTSUP) => Ok(true),
        Some(libc::ENODATA) | Some(libc::ERANGE) => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

fn unique_suffix() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
}

/// A name `reset_tmp` generated: the prefix and up to 40 digits. Anything else the
/// service may have named `.pm-tmp-old-*` is not ours and is left alone.
fn is_old_tmp_name(n: &OsStr) -> bool {
    n.as_bytes()
        .strip_prefix(OLD_TMP_PREFIX.as_bytes())
        .is_some_and(|d| !d.is_empty() && d.len() <= 40 && d.iter().all(u8::is_ascii_digit))
}

/// Working directories with a cleaner running: at most one per service at a time, so a
/// crash-looping service that keeps refilling what is being deleted cannot pile up
/// threads and processes.
static CLEANING: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// Old copies handed to one `rm`, and its runtime, are bounded; the cleaner then
/// re-scans (at most 64 rounds) until nothing it generated is left.
const CLEAN_BATCH: usize = 16;
const CLEAN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);

/// Removes the working directory from [`CLEANING`] when the cleaner ends, however it ends
/// (including a failed start).
struct CleaningGuard(PathBuf);

impl Drop for CleaningGuard {
    fn drop(&mut self) {
        CLEANING.lock().unwrap_or_else(|e| e.into_inner()).retain(|p| p != &self.0);
    }
}

fn start_tmp_cleaner(workdir: &Path, wd: &OwnedFd, owner: (u32, u32)) -> anyhow::Result<()> {
    if safefs::find_entries(wd, 1, is_old_tmp_name)?.is_empty() {
        return Ok(());
    }
    let wd = wd.try_clone()?;
    let guard = {
        let mut busy = CLEANING.lock().unwrap_or_else(|e| e.into_inner());
        if busy.iter().any(|p| p == workdir) {
            return Ok(()); // the running cleaner re-scans when its batch is done
        }
        busy.push(workdir.to_path_buf());
        CleaningGuard(workdir.to_path_buf())
    };
    // If the thread cannot start, `guard` is dropped with the closure: no stuck entry.
    std::thread::Builder::new()
        .name("pm-jail-tmp-clean".into())
        .spawn(move || {
            let left = clean_old_tmps(&guard.0, &wd, owner);
            if left > 0 {
                crate::pm::daemon::events::pm_event(
                    "jail",
                    None,
                    format!(
                        "jail: {left} old tmp copies under {} could not be deleted (files the service made undeletable?); remove them by hand",
                        guard.0.display()
                    ),
                );
            }
        })
        .context("start the old-tmp cleaner")?;
    Ok(())
}

/// Delete old tmp copies in batches until none is left or none can be deleted. Returns
/// how many could not be deleted. A copy that survives its `rm` is not tried again by
/// this cleaner, so a few undeletable ones cannot hide the deletable ones behind them.
fn clean_old_tmps(workdir: &Path, wd: &OwnedFd, owner: (u32, u32)) -> usize {
    let mut failed: std::collections::HashSet<OsString> = Default::default();
    for _ in 0..64 {
        let batch = match safefs::find_entries(wd, CLEAN_BATCH, |n| is_old_tmp_name(n) && !failed.contains(n)) {
            Ok(b) if !b.is_empty() => b,
            _ => break, // done or unreadable
        };
        let ran = remove_as(workdir, &batch, owner);
        for n in batch {
            // Empty now unless `rm` failed or the service refilled it.
            if unlinkat(wd, &n, true).is_err() && safefs::lstat_at(wd, &n).ok().flatten().is_some() {
                failed.insert(n);
            }
        }
        if !ran {
            break;
        }
    }
    failed.len()
}

/// Caps for the cleanup `rm`, which runs outside the service's cgroup (a process there
/// would count as the service running): its memory, and lowest CPU and I/O priority.
const CLEAN_MEMORY: libc::rlim_t = 512 << 20;

/// `rm -rf` the `names` in `workdir` as `owner`; false if it could not run or timed out.
fn remove_as(workdir: &Path, names: &[OsString], owner: (u32, u32)) -> bool {
    use std::os::unix::process::CommandExt as _;
    let mut rm = std::process::Command::new("rm");
    rm.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args(["-rf", "--one-file-system", "--"])
        .args(names.iter().map(|n| workdir.join(n)))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: plain syscalls. First, still root: a fresh session keyring instead of the
    // daemon's (made as root, so the service user's key quota cannot make it fail), then
    // the switch to the service user, done here rather than with Command::uid, which
    // would switch before this runs. A huge tree can take minutes of kernel time and
    // I/O, and `rm` holds a whole directory's entries in memory: bound all three. None
    // of the daemon's inherited descriptors.
    unsafe {
        rm.pre_exec(move || {
            if libc::syscall(libc::SYS_keyctl, 1 as libc::c_long, std::ptr::null::<libc::c_char>()) < 0
                && *libc::__errno_location() != libc::ENOSYS
            {
                return Err(io::Error::last_os_error());
            }
            // (Not as a non-root caller, e.g. the unit tests: setgroups needs root.)
            if (libc::getuid() == 0 && libc::setgroups(0, std::ptr::null()) != 0)
                || libc::setgid(owner.1) != 0
                || libc::setuid(owner.0) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::getuid() != owner.0 || libc::geteuid() != owner.0 || libc::getgid() != owner.1 || libc::getegid() != owner.1 {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            libc::setpriority(libc::PRIO_PROCESS, 0, 19);
            const IOPRIO_WHO_PROCESS: libc::c_long = 1;
            const IOPRIO_CLASS_IDLE: libc::c_long = 3;
            libc::syscall(libc::SYS_ioprio_set, IOPRIO_WHO_PROCESS, 0 as libc::c_long, IOPRIO_CLASS_IDLE << 13);
            let lim = libc::rlimit { rlim_cur: CLEAN_MEMORY, rlim_max: CLEAN_MEMORY };
            libc::setrlimit(libc::RLIMIT_AS, &lim);
            cloexec_from(3);
            Ok(())
        });
    }
    let deadline = std::time::Instant::now() + CLEAN_TIMEOUT;
    let Ok(mut child) = rm.spawn() else { return false };
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(200)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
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
    let is_init = |p: u32| ns_pids(p).is_some_and(|v| v.len() == my_level + 1 && v.last() == Some(&1)) && runs_as_host_root(p);
    let init = pids
        .into_iter()
        .find(|&p| is_init(p))
        .ok_or_else(|| anyhow::anyhow!("jail: the service's jail is not running"))?;
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, init as libc::pid_t, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error()).context("jail: pidfd_open");
    }
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    let root = std::fs::File::open(format!("/proc/{init}/root")).context("jail: open the jail's root")?;
    // An init that has not reached pivot_root yet still has the host's root: joining
    // it would put the stop command in the host filesystem.
    let host_root = FileId::of(&safefs::fstat(&std::fs::File::open("/")?)?);
    let jail_root = FileId::of(&safefs::fstat(&root)?);
    anyhow::ensure!(jail_root != host_root, "jail: the service's jail is still being set up");
    // Same process still? The pidfd pins it from here on; re-check everything the
    // selection checked, so a PID reused in between (by another jail's init) is caught.
    let still = is_init(init)
        && crate::pm::cgroup::list_pids(cgroup_dir)?.contains(&init);
    anyhow::ensure!(still, "jail: the service's jail exited");
    // And still alive now that the root is open (a pidfd signal 0 fails once it exited).
    // SAFETY: valid pidfd, null siginfo.
    let alive = unsafe { libc::syscall(libc::SYS_pidfd_send_signal, pidfd.as_raw_fd(), 0, std::ptr::null::<u8>(), 0) } == 0;
    anyhow::ensure!(alive, "jail: the service's jail exited");
    Ok(EnterPlan { pidfd, root: root.into() })
}

/// `NSpid:` of /proc/<pid>/status (outermost first).
/// With `$essential`'s `/etc`, the directory under `/run` that the host's
/// `/etc/resolv.conf` links into (systemd-resolved: `/run/systemd/resolve`;
/// NetworkManager, resolvconf, netconfig: their own), read-only. Without it the link
/// dangles in the jail and no name resolves. Decided at every start, like the link.
fn resolver_mount(spec: &JailSpec) -> Option<JailMount> {
    let link = Path::new("/etc/resolv.conf");
    if !std::fs::symlink_metadata(link).ok()?.file_type().is_symlink() {
        return None;
    }
    resolver_mount_for(spec, std::fs::canonicalize(link).ok()?.parent()?.to_path_buf())
}

fn resolver_mount_for(spec: &JailSpec, dir: PathBuf) -> Option<JailMount> {
    if !spec.mounts.iter().any(|m| m.builtin && m.target == Path::new("/etc")) {
        return None;
    }
    let under_run = dir.starts_with("/run") && dir != Path::new("/run");
    // Already covered by a mount of its own (or of an ancestor).
    let covered = spec.mounts.iter().any(|m| dir.starts_with(&m.target));
    (under_run && !covered).then(|| JailMount { source: dir.clone(), target: dir, writable: false, builtin: true })
}

/// Root in the daemon's own user namespace. The jail's init is; a look-alike the
/// service builds itself (a user + PID namespace, after the config turned the jail on
/// while the old, un-jailed service still runs) is not.
fn runs_as_host_root(pid: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let same_userns = match (std::fs::metadata(format!("/proc/{pid}/ns/user")), std::fs::metadata("/proc/self/ns/user")) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    };
    let root = std::fs::read_to_string(format!("/proc/{pid}/status")).is_ok_and(|s| {
        s.lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .is_some_and(|ids| ids.split_whitespace().all(|x| x == "0"))
    });
    same_userns && root
}

/// The jail needs openat2 (5.6) and setns on a pidfd (5.8).
fn kernel_supported() -> anyhow::Result<()> {
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: valid out pointer.
    anyhow::ensure!(unsafe { libc::uname(&mut u) } == 0, "jail: uname failed");
    let release = unsafe { std::ffi::CStr::from_ptr(u.release.as_ptr()) }.to_string_lossy().into_owned();
    let mut parts = release.split(|c: char| !c.is_ascii_digit()).filter_map(|x| x.parse::<u32>().ok());
    let version = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
    anyhow::ensure!(version >= (5, 8), "jail: needs Linux 5.8 or later (this kernel is {release})");
    Ok(())
}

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

/// Remount the bind mount `fd` is on with `add` on top of the flags it already has. A
/// bind remount *sets* the per-mount flags, so without this a host `ro` or `noexec` on
/// the source would be dropped inside the jail.
unsafe fn remount(fd: libc::c_int, add: libc::c_ulong) -> io::Result<()> {
    let p = FdPath::new(fd);
    // glibc's fstatvfs is fstatfs plus a field copy on any kernel that reports
    // f_flags (2.6.36+): no allocation, fine between fork and exec.
    let mut sv: libc::statvfs = unsafe { std::mem::zeroed() };
    chk(unsafe { libc::fstatvfs(fd, &mut sv) })?;
    let flags = kept_mount_flags(sv.f_flag as u64) | add;
    chk(unsafe {
        libc::mount(std::ptr::null(), p.ptr(), std::ptr::null(), libc::MS_BIND | libc::MS_REMOUNT | flags, std::ptr::null())
    })
}

/// statfs `f_flags` (ST_*) -> the MS_* flags a bind remount must keep.
fn kept_mount_flags(st: u64) -> libc::c_ulong {
    const MAP: &[(u64, libc::c_ulong)] = &[
        (1, libc::MS_RDONLY),        // ST_RDONLY
        (2, libc::MS_NOSUID),        // ST_NOSUID
        (4, libc::MS_NODEV),         // ST_NODEV
        (8, libc::MS_NOEXEC),        // ST_NOEXEC
        (1024, libc::MS_NOATIME),    // ST_NOATIME
        (2048, libc::MS_NODIRATIME), // ST_NODIRATIME
        (4096, libc::MS_RELATIME),   // ST_RELATIME
        (0x2000, 256),               // ST_NOSYMFOLLOW -> MS_NOSYMFOLLOW
    ];
    MAP.iter().filter(|(s, _)| st & s != 0).fold(0, |acc, (_, m)| acc | m)
}

/// Is `fd` the file `want`? (fstat works on O_PATH descriptors.)
unsafe fn is_file(fd: libc::c_int, want: FileId) -> bool {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    unsafe { libc::fstat(fd, &mut st) == 0 && FileId::of(&st) == want }
}

/// The working directory or a mount source was not what the daemon checked (swapped
/// between the daemon's check and the mount). Reported as the spawn error.
fn swapped() -> io::Error {
    io::Error::from_raw_os_error(libc::ESTALE)
}

/// Close descriptors `from..to` (exclusive).
unsafe fn close_between(from: libc::c_uint, to: libc::c_uint) {
    if from >= to {
        return;
    }
    if unsafe { libc::syscall(libc::SYS_close_range, from, to - 1, 0) } != 0 {
        for f in from..to {
            unsafe { libc::close(f as libc::c_int) };
        }
    }
}

unsafe fn close_from(fd: libc::c_uint) {
    if unsafe { libc::syscall(libc::SYS_close_range, fd, libc::c_uint::MAX, 0) } != 0 {
        // Kernels before 5.9.
        for f in fd as libc::c_int..open_max() {
            unsafe { libc::close(f) };
        }
    }
}

/// Highest descriptor number + 1 to scan when close_range is missing.
fn open_max() -> libc::c_int {
    // SAFETY: sysconf is async-signal-safe for this name in practice (a getrlimit).
    match unsafe { libc::sysconf(libc::_SC_OPEN_MAX) } {
        n if n > 0 => n.min(1 << 20) as libc::c_int,
        _ => 1024,
    }
}

/// Set close-on-exec on every descriptor from `fd` up. Async-signal-safe.
pub(crate) fn cloexec_from(fd: libc::c_uint) {
    const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
    // SAFETY: plain syscalls on descriptor numbers.
    unsafe {
        if libc::syscall(libc::SYS_close_range, fd, libc::c_uint::MAX, CLOSE_RANGE_CLOEXEC) != 0 {
            // Kernels before 5.11.
            for f in fd as libc::c_int..open_max() {
                let fl = libc::fcntl(f, libc::F_GETFD);
                if fl >= 0 {
                    libc::fcntl(f, libc::F_SETFD, fl | libc::FD_CLOEXEC);
                }
            }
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
unsafe fn outer_wait(child: libc::pid_t, keep: Option<libc::c_int>) -> ! {
    unsafe {
        set_name(b"pm-jail\0");
        // waitpid needs SIGCHLD not ignored (a daemon started with it ignored).
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
        match keep {
            // The working-directory lock lives as long as this process.
            Some(k) if k >= 3 => {
                close_between(3, k as libc::c_uint);
                close_from(k as libc::c_uint + 1);
            }
            _ => close_from(3),
        }
        // Every signal a stop_signal can name (and more), but not SIGCHLD (waitpid needs
        // it), SIGKILL/SIGSTOP (cannot) or the synchronous fault signals.
        for s in 1..32 {
            if ![libc::SIGCHLD, libc::SIGKILL, libc::SIGSTOP, libc::SIGSEGV, libc::SIGBUS, libc::SIGFPE, libc::SIGILL, libc::SIGTRAP]
                .contains(&s)
            {
                libc::signal(s, libc::SIG_IGN);
            }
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
/// empty (a service that daemonizes keeps running, as outside a jail). Its handlers are
/// reset to default right after the fork, and signals without a handler are not
/// delivered to a namespace's PID 1, so stop signals pass it by.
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
            // Mounts, PIDs, SysV/POSIX IPC (host shared memory, semaphores and message
            // queues), hostname, and the cgroup view (rooted at the service's cgroup,
            // which this process already joined). Not the network: that stays the host's.
            chk(libc::unshare(
                libc::CLONE_NEWNS | libc::CLONE_NEWPID | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS | libc::CLONE_NEWCGROUP,
            ))?;
            let pid = libc::fork();
            if pid < 0 {
                return Err(err());
            }
            if pid > 0 {
                outer_wait(pid, Some(self.lock.as_raw_fd()));
            }
            // PID 1 of the new namespace. Drop the daemon's signal handlers (inherited
            // through fork): with none, stop signals are not delivered to it at all.
            set_name(b"pm-jail-init\0");
            for s in 1..32 {
                if s != libc::SIGKILL && s != libc::SIGSTOP {
                    libc::signal(s, libc::SIG_DFL);
                }
            }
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
            // Mounted and re-opened by path: make sure both landed on the directory the
            // daemon opened safely (if not, pivot_root below would fail anyway unless
            // the path now leads to another mount point, e.g. a symlink to /).
            if !is_file(wd, self.workdir_id) {
                libc::close(wd);
                return Err(swapped());
            }
            remount(wd, libc::MS_NOSUID | libc::MS_NODEV)?;
            self.make_tmp(wd)?;

            for b in &self.binds {
                let t = open_beneath(wd, b.rel.as_ptr(), b.dir)?;
                let p = FdPath::new(t);
                let r = libc::mount(b.source.as_ptr(), p.ptr(), null, libc::MS_BIND, std::ptr::null());
                libc::close(t);
                chk(r)?;
                // Re-open: the new fd is on the bind mount, which is what we remount.
                let t = open_beneath(wd, b.rel.as_ptr(), b.dir)?;
                // The mount's root must be the source the daemon checked: a source
                // swapped for a symlink in the meantime fails here.
                if !is_file(t, b.id) {
                    libc::close(t);
                    return Err(swapped());
                }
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

            // The service's own cgroup, read-only, at /sys/fs/cgroup: runtimes (JVM, .NET,
            // Go, Node, databases) read their memory and CPU limits there. Mounted from
            // inside the cgroup namespace, it shows nothing above the service's cgroup.
            let t = open_beneath(wd, c"sys/fs/cgroup".as_ptr(), true)?;
            let p = FdPath::new(t);
            let r = libc::mount(
                c"cgroup2".as_ptr(),
                p.ptr(),
                c"cgroup2".as_ptr(),
                libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                std::ptr::null(),
            );
            libc::close(t);
            chk(r)?;

            chk(libc::fchdir(wd))?;
            libc::close(wd);
            chk(libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) as libc::c_int)?;
            // The old root is stacked on top of the new one; detach it.
            chk(libc::umount2(c".".as_ptr(), libc::MNT_DETACH))?;
            chk(libc::chdir(c"/".as_ptr()))?;
            Ok(())
        }
    }

    /// A fresh `tmp` in the jail root, mode 0700 and owned by the service user: the
    /// daemon renamed the old one away. Not world-writable, so other host users cannot
    /// put files there (which the service user could then not delete). Created and
    /// opened without following links, checked to be the directory just created (root's,
    /// mode 0700, on the working directory's filesystem), then chowned by descriptor.
    /// If anyone got a `tmp` in there meanwhile, the start fails.
    unsafe fn make_tmp(&self, wd: libc::c_int) -> io::Result<()> {
        unsafe {
            let p = FdPath::new(wd);
            let dir = libc::open(p.ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC);
            if dir < 0 {
                return Err(err());
            }
            let old_mask = libc::umask(0);
            let r = libc::mkdirat(dir, c"tmp".as_ptr(), 0o700);
            let e = err();
            libc::umask(old_mask);
            if r != 0 {
                libc::close(dir);
                return Err(e);
            }
            let t = libc::openat(dir, c"tmp".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
            if t < 0 {
                let e = err();
                libc::close(dir);
                return Err(e);
            }
            let mut st: libc::stat = std::mem::zeroed();
            // Empty, too: a root-owned 0700 directory swapped in by rename must not be
            // handed over with its contents. Mode bits ignore setgid (inherited from a
            // setgid working directory), which is then cleared.
            let ours = libc::fstat(t, &mut st) == 0
                && st.st_uid == 0
                && st.st_mode & 0o5777 == 0o700
                && st.st_dev == self.workdir_id.dev
                && dir_is_empty(t);
            let r = if !ours {
                Err(swapped())
            } else if let Err(e) = mark_tmp(t) {
                // Not marked, the next start would keep it as tmp.pm-kept-N forever:
                // remove the (still empty) directory now.
                libc::unlinkat(dir, c"tmp".as_ptr(), libc::AT_REMOVEDIR);
                Err(e)
            } else {
                chk(libc::fchmod(t, 0o700)).and_then(|_| chk(libc::fchown(t, self.owner.0, self.owner.1)))
            };
            libc::close(t);
            libc::close(dir);
            r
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
            // Re-opened by name: it must be the tmpfs just mounted, not another mount
            // point renamed to `dev` from outside the jail (a writable bind would then
            // get these nodes on the host). A fresh tmpfs: tmpfs, empty, and not on the
            // working directory's or any source's filesystem.
            if !self.is_fresh_tmpfs(dir) {
                libc::close(dir);
                libc::close(d);
                return Err(swapped());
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
            // A private /dev/shm (POSIX shared memory, semaphores: Python
            // multiprocessing, PostgreSQL, browsers). Its pages count against the
            // service's cgroup memory. Reached through `dir`, the verified tmpfs that
            // only this mount namespace can see.
            if res.is_ok() {
                res = Self::mount_shm(dir);
            }
            libc::umask(old_mask);
            libc::close(dir);
            let r = res.and_then(|_| remount(d, libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NOEXEC));
            libc::close(d);
            r
        }
    }
}

impl ChildPlan {
    unsafe fn mount_shm(dev: libc::c_int) -> io::Result<()> {
        unsafe {
            chk(libc::mkdirat(dev, c"shm".as_ptr(), 0o1777))?;
            let shm = libc::openat(dev, c"shm".as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
            if shm < 0 {
                return Err(err());
            }
            let p = FdPath::new(shm);
            let r = chk(libc::mount(
                c"tmpfs".as_ptr(),
                p.ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                c"mode=1777".as_ptr().cast(),
            ));
            libc::close(shm);
            r
        }
    }

    unsafe fn is_fresh_tmpfs(&self, dir: libc::c_int) -> bool {
        const TMPFS_MAGIC: i64 = 0x0102_1994;
        unsafe {
            let mut sfs: libc::statfs = std::mem::zeroed();
            let mut st: libc::stat = std::mem::zeroed();
            if libc::fstatfs(dir, &mut sfs) != 0 || sfs.f_type as i64 != TMPFS_MAGIC || libc::fstat(dir, &mut st) != 0 {
                return false;
            }
            if st.st_dev == self.workdir_id.dev || self.binds.iter().any(|b| b.id.dev == st.st_dev) {
                return false;
            }
            dir_is_empty(dir)
        }
    }
}

/// Mark the jail's fresh `tmp` as the jail's (see [`reset_tmp`]); a filesystem without
/// extended attributes is fine (nothing is marked there).
unsafe fn mark_tmp(t: libc::c_int) -> io::Result<()> {
    unsafe {
        if libc::fsetxattr(t, TMP_MARK.as_ptr(), b"1".as_ptr().cast(), 1, 0) != 0 {
            let e = err();
            if e.raw_os_error() != Some(libc::ENOTSUP) {
                return Err(e);
            }
        }
    }
    Ok(())
}

/// Only "." and ".." in the directory `dir` (read with a stack buffer: no allocation).
unsafe fn dir_is_empty(dir: libc::c_int) -> bool {
    let mut buf = [0u8; 1024];
    let mut entries = 0;
    loop {
        let n = unsafe { libc::syscall(libc::SYS_getdents64, dir, buf.as_mut_ptr(), buf.len()) };
        if n < 0 {
            return false;
        }
        if n == 0 {
            return entries <= 2;
        }
        let mut off = 0usize;
        while off < n as usize {
            // linux_dirent64: d_ino u64, d_off i64, d_reclen u16, d_type u8, d_name.
            let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
            entries += 1;
            if entries > 2 || reclen == 0 {
                return false;
            }
            off += reclen;
        }
    }
}

impl EnterPlan {
    unsafe fn enter(&self) -> io::Result<()> {
        unsafe {
            chk(libc::setns(
                self.pidfd.as_raw_fd(),
                libc::CLONE_NEWNS | libc::CLONE_NEWPID | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS | libc::CLONE_NEWCGROUP,
            ))?;
            chk(libc::fchdir(self.root.as_raw_fd()))?;
            chk(libc::chroot(c".".as_ptr()))?;
            chk(libc::chdir(c"/".as_ptr()))?;
            // Joining a PID namespace applies to children only.
            let pid = libc::fork();
            if pid < 0 {
                return Err(err());
            }
            if pid > 0 {
                outer_wait(pid, None);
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
    fn essential_follows_resolv_conf_into_run() {
        let spec = |y: &str| lower("a", true, Some(yaml(y)), Some("nobody")).unwrap().unwrap();
        let ess = spec("$essential");
        let m = resolver_mount_for(&ess, "/run/systemd/resolve".into()).unwrap();
        assert_eq!((m.source.as_path(), m.target.as_path()), (Path::new("/run/systemd/resolve"), Path::new("/run/systemd/resolve")));
        assert!(!m.writable && m.builtin);
        // Not outside /run, not /run itself, not without $essential's /etc, not twice.
        assert!(resolver_mount_for(&ess, "/var/lib/x".into()).is_none());
        assert!(resolver_mount_for(&ess, "/run".into()).is_none());
        assert!(resolver_mount_for(&spec("/etc/hosts"), "/run/systemd/resolve".into()).is_none());
        assert!(resolver_mount_for(&spec("[$essential, /run/systemd]"), "/run/systemd/resolve".into()).is_none());
    }

    #[test]
    fn essential_alias_expands_read_only() {
        let s = lower("a", true, Some(yaml("$essential")), Some("nobody")).unwrap().unwrap();
        let mut t = targets(&s);
        t.sort();
        assert_eq!(t, ["/bin", "/etc", "/lib", "/lib32", "/lib64", "/libx32", "/sbin", "/usr"]);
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
            ("[{source: /usr, target: /sys/fs/cgroup}]", "managed by the jail"),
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

    fn me() -> (u32, u32) {
        (nix::unistd::getuid().as_raw(), nix::unistd::getgid().as_raw())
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
        let (plan, notes) = prepare(&d.join("work"), &spec, me()).unwrap();
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(plan.binds.len(), 2);
        let w = d.join("work");
        assert!(w.join("data/deep").is_dir() && w.join("one.conf").is_file());
        for r in ["proc", "dev"] {
            assert!(w.join(r).is_dir(), "{r}");
        }
        assert!(!w.join("tmp").exists(), "tmp is created inside the jail, not by the daemon");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn prepare_refuses_symlinked_mount_points() {
        let d = scratch("symlink");
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::create_dir_all(d.join("victim")).unwrap();
        std::os::unix::fs::symlink(d.join("victim"), d.join("work/data")).unwrap();
        let spec = JailSpec { mounts: vec![mount(&d.join("src"), "/data/x", false)] };
        let e = prepare(&d.join("work"), &spec, me()).err().expect("must refuse");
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
        let (plan, _) = prepare(&d.join("work"), &ok, me()).unwrap();
        assert_eq!(plan.binds.len(), 2);
        assert!(!d.join("outer/missing.conf").exists());
        drop(plan); // releases the working-directory lock

        let missing = JailSpec {
            mounts: vec![mount(&d.join("outer"), "/cfg", false), mount(&d.join("file"), "/cfg/missing.conf", false)],
        };
        let e = prepare(&d.join("work"), &missing, me()).err().expect("must refuse");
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
        let (plan, notes) = prepare(&d.join("work"), &spec, me()).unwrap();
        // (Plus the host's resolver directory under /run, on systemd-resolved hosts.)
        let binds = plan.binds.iter().filter(|b| !b.rel.as_bytes().starts_with(b"run/")).count();
        assert_eq!(binds, 1, "only /usr is bind mounted");
        assert_eq!(std::fs::read_link(d.join("work/bin")).unwrap(), Path::new("usr/bin"));
        assert!(notes.iter().any(|n| n.contains("/etc skipped")), "{notes:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn prepare_keeps_a_tmp_it_did_not_create_and_never_follows_links() {
        let d = scratch("tmp");
        std::fs::create_dir_all(d.join("victim")).unwrap();
        std::fs::write(d.join("victim/keep"), "k").unwrap();
        // A tmp/ the jail did not create (no mark; a non-root test cannot set one).
        std::fs::create_dir_all(d.join("work/tmp")).unwrap();
        std::fs::write(d.join("work/tmp/old"), "o").unwrap();
        let (_, notes) = prepare(&d.join("work"), &JailSpec::default(), me()).unwrap();
        assert!(!d.join("work/tmp").exists(), "moved away; the jail creates a fresh one");
        let kept: Vec<_> = std::fs::read_dir(d.join("work"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(KEPT_TMP_PREFIX))
            .collect();
        assert_eq!(kept.len(), 1);
        assert!(kept[0].path().join("old").exists(), "kept with its contents");
        assert!(notes.iter().any(|n| n.contains("kept as")), "{notes:?}");

        // tmp replaced by a symlink: the link is removed, its target untouched.
        std::os::unix::fs::symlink(d.join("victim"), d.join("work/tmp")).unwrap();
        prepare(&d.join("work"), &JailSpec::default(), me()).unwrap();
        assert!(std::fs::symlink_metadata(d.join("work/tmp")).is_err());
        assert!(d.join("victim/keep").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// While one jail's plan (later: its pm-jail) holds the working directory, a second
    /// jail on it is refused before it changes anything.
    #[test]
    fn one_jail_per_working_directory() {
        let d = scratch("lock");
        let first = prepare(&d.join("work"), &JailSpec::default(), me()).unwrap();
        std::fs::create_dir(d.join("work/tmp")).unwrap();
        let e = prepare(&d.join("work"), &JailSpec::default(), me()).err().expect("second jail must be refused");
        assert!(format!("{e:#}").contains("in use by another running jail"), "{e:#}");
        assert!(d.join("work/tmp").exists(), "the refused start must not touch tmp");
        drop(first);
        prepare(&d.join("work"), &JailSpec::default(), me()).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn system_paths_cannot_be_mount_sources() {
        for src in ["/", "/proc", "/proc/self", "/sys", "/sys/fs/cgroup", "/dev", "/dev/shm", "/run", "/var/run"] {
            let e = lower("a", true, Some(yaml(&format!("[{{source: {src}, target: /x}}]"))), Some("nobody")).unwrap_err();
            assert!(format!("{e:#}").contains("not allowed"), "{src}: {e:#}");
        }
    }

    #[test]
    fn prepare_refuses_a_system_directory_as_the_jail_root() {
        let e = prepare(Path::new("/"), &JailSpec::default(), me()).err().expect("must refuse /");
        assert!(format!("{e:#}").contains("system directory"), "{e:#}");
    }

    #[test]
    fn prepare_refuses_top_level_host_directories_as_the_jail_root() {
        // /usr: not writable for a non-root test run, so nothing changes even if the
        // check were missing.
        let e = prepare(Path::new("/usr"), &JailSpec::default(), me()).err().expect("must refuse /usr");
        assert!(format!("{e:#}").contains("system directory"), "{e:#}");
        use std::os::unix::fs::MetadataExt as _;
        let id = |p: &str| std::fs::metadata(p).map(|m| FileId { dev: m.dev(), ino: m.ino() }).unwrap();
        assert!(is_host_directory(id("/var")));
        assert!(!is_host_directory(id(scratch("hostdir").join("work").to_str().unwrap())));
    }

    #[test]
    fn prepare_refuses_an_ancestor_of_the_working_directory_as_a_source() {
        let d = scratch("ancestor");
        let spec = JailSpec { mounts: vec![mount(&d, "/up", false)] };
        let e = prepare(&d.join("work"), &spec, me()).err().expect("must refuse");
        assert!(format!("{e:#}").contains("contains the working directory"), "{e:#}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The source lives in a directory a non-root user controls (here /tmp/...): a
    /// symlink there is refused, not followed to wherever it points.
    #[test]
    fn prepare_refuses_a_symlinked_mount_source() {
        let d = scratch("srclink");
        std::fs::create_dir_all(d.join("real")).unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("data")).unwrap();
        let spec = JailSpec { mounts: vec![mount(&d.join("data"), "/data", false)] };
        let e = prepare(&d.join("work"), &spec, me()).err().expect("must refuse");
        assert!(format!("{e:#}").contains("symlink"), "{e:#}");
        assert!(!d.join("work/data").exists(), "no mount point made for a refused source");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A deep /tmp tree (the service controls what it leaves there) is deleted by a
    /// separate `rm` process, not by a recursive delete in the daemon, whose stack a deep
    /// enough tree (about 60k levels) overflows.
    #[test]
    fn prepare_deletes_an_arbitrarily_deep_old_tmp() {
        let d = scratch("deep");
        let old = d.join(format!("work/{OLD_TMP_PREFIX}1"));
        std::fs::create_dir_all(&old).unwrap();
        let mut cur = safefs::open_dir_safely(&old, false).unwrap();
        for _ in 0..10_000 {
            safefs::mkdirat(&cur, OsStr::new("d"), 0o755).unwrap();
            cur = safefs::open_subdir_nofollow(&cur, OsStr::new("d")).unwrap();
        }
        drop(cur);
        prepare(&d.join("work"), &JailSpec::default(), me()).unwrap();
        let gone = (0..600).any(|_| {
            let left = std::fs::read_dir(d.join("work")).unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with(OLD_TMP_PREFIX));
            if left {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            !left
        });
        assert!(gone, "the old tmp was not deleted");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn only_generated_old_tmp_names_are_cleaned() {
        assert!(is_old_tmp_name(OsStr::new(".pm-tmp-old-1765790000123456789")));
        for n in [".pm-tmp-old-", ".pm-tmp-old-12x", ".pm-tmp-old-1/2", "tmp", ".pm-tmp-old-123456789012345678901234567890123456789012"] {
            assert!(!is_old_tmp_name(OsStr::new(n)), "{n}");
        }
    }

    /// Thousands of look-alike names with long suffixes (which once pushed the `rm`
    /// command line past ARG_MAX, silently disabling all cleanup) are ignored; the real
    /// leftover is still deleted.
    #[test]
    fn cleanup_ignores_look_alike_names() {
        let d = scratch("lookalike");
        let w = d.join("work");
        for i in 0..3000 {
            std::fs::create_dir(w.join(format!("{OLD_TMP_PREFIX}{i}{}", "a".repeat(200)))).unwrap();
        }
        std::fs::create_dir_all(w.join(format!("{OLD_TMP_PREFIX}1/sub"))).unwrap();
        prepare(&w, &JailSpec::default(), me()).unwrap();
        let real_left = || std::fs::read_dir(&w).unwrap().flatten().any(|e| is_old_tmp_name(&e.file_name()));
        let gone = (0..200).any(|_| {
            let l = real_left();
            if l {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            !l
        });
        assert!(gone, "the real old tmp was not deleted");
        let lookalikes = std::fs::read_dir(&w).unwrap().flatten().filter(|e| e.file_name().len() > 100).count();
        assert_eq!(lookalikes, 3000, "names the daemon did not generate are left alone");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// More undeletable copies than one batch (a directory the service made unreadable)
    /// do not keep the cleaner from the deletable ones; they are counted for the log.
    #[test]
    fn undeletable_old_tmps_do_not_starve_the_cleaner() {
        use std::os::unix::fs::PermissionsExt as _;
        if nix::unistd::geteuid().is_root() {
            return; // chmod 000 does not stop root
        }
        let d = scratch("starve");
        let w = d.join("work");
        let stuck = |i: usize| w.join(format!("{OLD_TMP_PREFIX}{i}/locked"));
        for i in 0..CLEAN_BATCH + 4 {
            std::fs::create_dir_all(stuck(i)).unwrap();
            std::fs::write(stuck(i).join("f"), "").unwrap();
            std::fs::set_permissions(stuck(i), std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        for i in 1000..1005 {
            std::fs::create_dir_all(w.join(format!("{OLD_TMP_PREFIX}{i}/sub"))).unwrap();
        }
        let wd = safefs::open_dir_safely(&w, false).unwrap();
        assert_eq!(clean_old_tmps(&w, &wd, me()), CLEAN_BATCH + 4);
        for i in 1000..1005 {
            assert!(!w.join(format!("{OLD_TMP_PREFIX}{i}")).exists(), "deletable copy {i} left behind");
        }
        for i in 0..CLEAN_BATCH + 4 {
            std::fs::set_permissions(stuck(i), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn dir_is_empty_reads_past_one_buffer() {
        let d = scratch("empty");
        let open = |p: &Path| std::fs::File::open(p).unwrap();
        let w = d.join("work");
        assert!(unsafe { dir_is_empty(open(&w).as_raw_fd()) });
        for i in 0..100 {
            std::fs::write(w.join(format!("f{i}")), "").unwrap();
        }
        assert!(!unsafe { dir_is_empty(open(&w).as_raw_fd()) });
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn find_entries_stops_at_the_cap() {
        let d = scratch("cap");
        for i in 0..50 {
            std::fs::write(d.join(format!("work/f{i}")), "").unwrap();
        }
        let wd = safefs::open_dir_safely(&d.join("work"), false).unwrap();
        assert_eq!(safefs::find_entries(&wd, 7, |_| true).unwrap().len(), 7);
        assert!(safefs::dir_has_entries(&wd).unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn prepare_refuses_a_root_owner() {
        let d = scratch("rootowner");
        let e = prepare(&d.join("work"), &JailSpec::default(), (0, 0)).err().expect("must refuse");
        assert!(format!("{e:#}").contains("non-root"), "{e:#}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn remount_keeps_the_hosts_mount_flags() {
        assert_eq!(kept_mount_flags(0x2000), 256, "nosymfollow");
        // ST_RDONLY | ST_NOEXEC | ST_VALID(0x20, ignored)
        assert_eq!(kept_mount_flags(1 | 8 | 0x20), libc::MS_RDONLY | libc::MS_NOEXEC);
        assert_eq!(kept_mount_flags(2 | 4 | 4096), libc::MS_NOSUID | libc::MS_NODEV | libc::MS_RELATIME);
        assert_eq!(kept_mount_flags(0), 0);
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
