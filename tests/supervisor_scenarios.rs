//! End-to-end supervision scenarios against a real daemon.
//!
//! Each test is self-contained: it writes its master config and service definition
//! from code into a private temp directory, starts its own `processmaster` daemon on
//! its own socket and cgroup (`pmtest-<pid>-<n>`), drives it over the real RPC, and
//! tears everything down (daemon, cgroups, files) when it finishes, even on failure.
//!
//! The service scripts cover the temperaments a supervisor meets in practice: quick
//! failure, clean exit under `never`, daemonizing (fork to background and exit),
//! background children that die later, SIGTERM-immune processes, graceful shutdown
//! handlers, process fan-out, and chatty output.
//!
//! They need root and cgroup v2, so they are `#[ignore]`d in a normal `cargo test`.
//! Run them with:
//!
//! ```sh
//! cargo test --test supervisor_scenarios --no-run
//! sudo "$(ls -t target/debug/deps/supervisor_scenarios-* | grep -v '\.d$' | head -1)" --ignored
//! ```

use processmaster::pm::rpc::{self, Request, Response, StatusEntry};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const APP: &str = "svc";

static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

type SetupFn = Box<dyn Fn(&Path)>;

/// Knobs for the one service each scenario runs.
struct Service {
    script: &'static str,
    policy: &'static str,
    max_restarts: usize,
    stop_grace_period_ms: u64,
    max_pids: Option<u64>,
    auto_start: bool,
    /// Replaces `["/bin/sh", "-c", script]` (a YAML flow list).
    start_command: Option<String>,
    /// Extra lines for the `process:` section, each indented two spaces. `%DIR%` is
    /// replaced by the harness directory.
    process_extra: String,
    /// Runs before the daemon starts, with the harness directory (work is `<dir>/work`).
    setup: Option<SetupFn>,
    /// Start the daemon with an inherited (non-CLOEXEC) descriptor on the host's `/`
    /// at this fd number, as a careless parent process might leave it.
    leak_root_fd: Option<i32>,
}

impl Service {
    fn new(script: &'static str) -> Self {
        Service {
            script,
            policy: "always",
            max_restarts: 50,
            stop_grace_period_ms: 2_000,
            max_pids: None,
            auto_start: true,
            start_command: None,
            process_extra: String::new(),
            setup: None,
            leak_root_fd: None,
        }
    }
    fn policy(mut self, p: &'static str) -> Self {
        self.policy = p;
        self
    }
    fn max_restarts(mut self, n: usize) -> Self {
        self.max_restarts = n;
        self
    }
    fn grace_ms(mut self, ms: u64) -> Self {
        self.stop_grace_period_ms = ms;
        self
    }
    fn max_pids(mut self, n: u64) -> Self {
        self.max_pids = Some(n);
        self
    }
    fn auto_start(mut self, on: bool) -> Self {
        self.auto_start = on;
        self
    }
    /// A jailed service running the static probe with `ops` (see tests/support/jail_probe.rs).
    fn jailed_probe(ops: &[&str], mounts_yaml: &str) -> Self {
        let argv: Vec<String> = std::iter::once("./jail_probe".to_string()).chain(ops.iter().map(|s| s.to_string())).collect();
        let mut s = Service::new("unused").policy("never");
        s.start_command = Some(serde_json::to_string(&argv).unwrap());
        s.process_extra = format!("  user: nobody\n  jail: true\n{mounts_yaml}");
        s
    }
    fn process_extra(mut self, yaml: &str) -> Self {
        self.process_extra.push_str(yaml);
        self
    }
    fn setup(mut self, f: impl Fn(&Path) + 'static) -> Self {
        self.setup = Some(Box::new(f));
        self
    }
}

/// A private daemon with one service. Dropping it stops the daemon and removes its
/// cgroups and files.
struct Harness {
    dir: PathBuf,
    sock: PathBuf,
    cgroup: PathBuf,
    daemon: Option<Child>,
    /// See `Service::leak_root_fd`; applied to every daemon this harness spawns.
    leak_root_fd: Option<i32>,
}

impl Harness {
    fn start(svc: Service) -> Harness {
        assert!(
            nix::unistd::geteuid().is_root(),
            "supervisor scenarios need root and cgroup v2; see the module docs for how to run them"
        );
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let name = format!("pmtest-{}-{id}", std::process::id());
        // Short path: unix socket paths are limited to ~108 bytes.
        let dir = PathBuf::from(format!("/tmp/{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        let work = dir.join("work");
        std::fs::create_dir_all(dir.join("conf.d")).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        let sock = dir.join("pm.sock");

        write_trusted(
            &dir.join("config.yaml"),
            &format!(
                "cgroup: {{root: /sys/fs/cgroup, name: {name}}}\n\
                 unix_socket: {{path: {}, owner: root, group: root, mode: \"0600\"}}\n\
                 global: {{config_directory: ./conf.d}}\n\
                 web_console: {{enabled: false}}\n",
                sock.display()
            ),
        );
        // JSON strings are valid YAML scalars, so this quotes the script safely.
        let script = serde_json::to_string(svc.script).unwrap();
        let tolerance = if svc.policy == "always" {
            format!(
                "  restart_backoff_ms: 100\n  tolerance: {{max_restarts: {}, duration: 60s}}\n",
                svc.max_restarts
            )
        } else {
            String::new()
        };
        let resources = svc.max_pids.map(|n| format!("resources:\n  max_pids: {n}\n")).unwrap_or_default();
        let start_command = svc.start_command.clone().unwrap_or_else(|| format!("[\"/bin/sh\", \"-c\", {script}]"));
        if let Some(f) = &svc.setup {
            f(&dir);
        }
        write_trusted(
            &dir.join("conf.d").join(format!("{APP}.yaml")),
            &format!(
                "application: {APP}\n\
                 global:\n  auto_start: {}\n\
                 process:\n  working_directory: {}\n  start_command: {start_command}\n  \
                 stop_grace_period_ms: {}\n{}\
                 restart_policy:\n  policy: {}\n{tolerance}{resources}",
                svc.auto_start,
                work.display(),
                svc.stop_grace_period_ms,
                svc.process_extra.replace("%DIR%", &dir.display().to_string()),
                svc.policy,
            ),
        );

        let mut h = Harness {
            dir,
            sock,
            cgroup: PathBuf::from("/sys/fs/cgroup").join(&name),
            daemon: None,
            leak_root_fd: svc.leak_root_fd,
        };
        h.spawn_daemon();
        h
    }

    fn spawn_daemon(&mut self) {
        assert!(self.daemon.is_none(), "daemon already running");
        // Appends, so output from an earlier daemon in the same test is kept.
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("daemon.out"))
            .unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_processmaster"));
        cmd.arg("-c")
            .arg(self.dir.join("config.yaml"))
            .current_dir(&self.dir)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log);
        let host_root = std::fs::File::open("/").unwrap();
        if let Some(n) = self.leak_root_fd {
            use std::os::fd::AsRawFd as _;
            use std::os::unix::process::CommandExt as _;
            let fd = host_root.as_raw_fd();
            // SAFETY: dup2 is async-signal-safe; the copy is not close-on-exec.
            unsafe {
                cmd.pre_exec(move || {
                    if libc::dup2(fd, n) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let daemon = cmd.spawn().expect("spawn processmaster");
        drop(host_root);
        self.daemon = Some(daemon);
        self.wait_for("the daemon to answer", Duration::from_secs(15), || {
            rpc::client_call(&self.sock, Request::ServerVersion).map(|r| r.ok).unwrap_or(false)
        });
    }

    /// Stop the daemon. `graceful` sends SIGTERM (it stops every service first, like
    /// a host shutdown); otherwise SIGKILL, a crash that leaves services running.
    fn stop_daemon(&mut self, graceful: bool) {
        let Some(mut d) = self.daemon.take() else { return };
        let pid = nix::unistd::Pid::from_raw(d.id() as i32);
        let sig = if graceful { nix::sys::signal::Signal::SIGTERM } else { nix::sys::signal::Signal::SIGKILL };
        let _ = nix::sys::signal::kill(pid, sig);
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline && matches!(d.try_wait(), Ok(None)) {
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = d.kill();
        let _ = d.wait();
        // A killed daemon leaves its socket file behind; the next one replaces it.
    }

    fn update(&self) {
        let r = self.call(Request::Update);
        assert!(r.ok, "update: {}", r.message);
    }

    /// Rewrite the service definition with a new mtime, as an operator edit would.
    fn touch_definition(&self) {
        let p = self.dir.join("conf.d").join(format!("{APP}.yaml"));
        let body = std::fs::read_to_string(&p).unwrap();
        // mtime granularity: make sure the edit is seen as a change.
        std::thread::sleep(Duration::from_millis(1100));
        write_trusted(&p, &format!("{body}# edited\n"));
    }

    fn start_service(&self) {
        // A start reports an error if the process exits right away; these scenarios
        // only check what happens afterwards.
        let _ = rpc::client_call(&self.sock, Request::Start { name: APP.to_string(), force: false });
    }

    fn work(&self) -> PathBuf {
        self.dir.join("work")
    }

    fn call(&self, req: Request) -> Response {
        rpc::client_call(&self.sock, req).expect("rpc")
    }

    fn status(&self) -> StatusEntry {
        let mut r = self.call(Request::Status { name: Some(APP.to_string()) });
        assert_eq!(r.statuses.len(), 1, "status: {}", r.message);
        r.statuses.remove(0)
    }

    fn stop(&self) {
        let r = self.call(Request::Stop { name: APP.to_string() });
        assert!(r.ok, "stop: {}", r.message);
    }

    /// Number of lines the service appended to `work/<file>` (one per start, etc.).
    fn count_lines(&self, file: &str) -> usize {
        std::fs::read_to_string(self.work().join(file)).map(|s| s.lines().count()).unwrap_or(0)
    }

    /// Poll `cond` until true; on timeout, fail with the daemon's recent events.
    fn wait_for(&self, what: &str, timeout: Duration, mut cond: impl FnMut() -> bool) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if cond() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("timed out after {timeout:?} waiting for {what}\n--- daemon output ---\n{}", self.daemon_output());
    }

    fn daemon_output(&self) -> String {
        let s = std::fs::read_to_string(self.dir.join("daemon.out")).unwrap_or_default();
        let lines: Vec<&str> = s.lines().collect();
        lines[lines.len().saturating_sub(40)..].join("\n")
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        // SIGTERM runs the daemon's graceful shutdown (stop all, drain cgroups).
        self.stop_daemon(true);
        // Anything left behind in our cgroup tree is killed, then the tree is removed.
        let _ = std::fs::write(self.cgroup.join("cgroup.kill"), "1");
        for _ in 0..50 {
            if remove_cgroup_tree(&self.cgroup) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Root-owned, 0644, as the daemon requires for anything it trusts.
fn write_trusted(path: &Path, contents: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(path, contents).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

/// rmdir the cgroup tree depth-first; true when it is gone.
fn remove_cgroup_tree(dir: &Path) -> bool {
    if !dir.exists() {
        return true;
    }
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                remove_cgroup_tree(&e.path());
            }
        }
    }
    std::fs::remove_dir(dir).is_ok() || !dir.exists()
}

fn pid_alive(pid: i32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

fn has_flag(s: &StatusEntry, flag: &str) -> bool {
    s.system_flags.iter().any(|f| f.eq_ignore_ascii_case(flag))
}

// ---------------------------------------------------------------------------------

/// Crashes immediately, every time. The supervisor restarts it until the tolerance
/// (2 restarts) is used up, then marks it FAILED and stops trying.
#[test]
#[ignore = "needs root + cgroup v2"]
fn quick_failing_service_is_restarted_then_marked_failed() {
    let h = Harness::start(Service::new("echo start >> starts; exit 3").max_restarts(2));
    h.wait_for("FAILED", Duration::from_secs(20), || h.status().phase == "FAILED");

    let s = h.status();
    assert!(has_flag(&s, "failed"), "flags: {:?}", s.system_flags);
    assert!(!s.running && s.pids.is_empty());
    // The first start plus max_restarts restarts, and no more.
    assert_eq!(h.count_lines("starts"), 3, "--- daemon output ---\n{}", h.daemon_output());
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(h.count_lines("starts"), 3, "FAILED must stop the restart loop");
}

/// With `policy: never`, a single exit -- even a clean one -- is final.
#[test]
#[ignore = "needs root + cgroup v2"]
fn never_policy_is_not_restarted_after_a_clean_exit() {
    let h = Harness::start(Service::new("echo start >> starts; exit 0").policy("never"));
    h.wait_for("FAILED", Duration::from_secs(15), || h.status().phase == "FAILED");
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(h.count_lines("starts"), 1);
}

/// A classic daemon: forks into the background (new session, stdio detached) and the
/// launching process exits at once. Liveness comes from the cgroup, not the process
/// tree, so the service stays RUNNING, is not restarted, and stop still finds and
/// kills the detached child.
#[test]
#[ignore = "needs root + cgroup v2"]
fn daemonizing_service_is_tracked_through_its_cgroup() {
    let h = Harness::start(Service::new(
        "echo start >> starts; setsid sleep 300 </dev/null >/dev/null 2>&1 & echo $! > bg.pid; exit 0",
    ));
    h.wait_for("the background pid", Duration::from_secs(10), || h.count_lines("bg.pid") == 1);
    std::thread::sleep(Duration::from_secs(2)); // give a wrong "exited" verdict time to show

    let bg: i32 = std::fs::read_to_string(h.work().join("bg.pid")).unwrap().trim().parse().unwrap();
    let s = h.status();
    assert_eq!(s.actual, "RUNNING", "{s:?}");
    assert_eq!(s.pids, vec![bg], "only the detached child should remain");
    assert_eq!(h.count_lines("starts"), 1, "the launcher exiting must not count as a crash");

    h.stop();
    h.wait_for("the detached child to be killed", Duration::from_secs(15), || !pid_alive(bg));
    h.wait_for("STOPPED", Duration::from_secs(5), || h.status().pids.is_empty());
}

/// The launcher exits and leaves a background worker that dies a second later. The
/// service is only considered exited when its cgroup empties -- and then it is
/// restarted like any other crash.
#[test]
#[ignore = "needs root + cgroup v2"]
fn background_worker_dying_later_triggers_a_restart() {
    let h = Harness::start(Service::new("echo start >> starts; (sleep 1; exit 1) & exit 0"));
    h.wait_for("a restart", Duration::from_secs(15), || h.count_lines("starts") >= 2);
    assert!(h.status().restarts_10m >= 1);
}

/// Ignores SIGTERM. Stop must escalate to killing the cgroup once the grace period
/// runs out -- not hang, and not give up early.
#[test]
#[ignore = "needs root + cgroup v2"]
fn sigterm_immune_service_is_killed_after_the_grace_period() {
    let h = Harness::start(
        Service::new("trap '' TERM; echo $$ > main.pid; while :; do sleep 0.2; done").grace_ms(1_500),
    );
    h.wait_for("the service to start", Duration::from_secs(10), || h.count_lines("main.pid") == 1);
    let main: i32 = std::fs::read_to_string(h.work().join("main.pid")).unwrap().trim().parse().unwrap();

    let t0 = Instant::now();
    h.stop();
    h.wait_for("the SIGTERM-immune process to die", Duration::from_secs(15), || !pid_alive(main));
    let took = t0.elapsed();
    assert!(took >= Duration::from_millis(1_000), "killed before the grace period ran out ({took:?})");
    h.wait_for("an empty cgroup", Duration::from_secs(5), || h.status().pids.is_empty());
    assert!(!has_flag(&h.status(), "failed"), "a user stop is not a failure");
}

/// Handles SIGTERM by cleaning up and exiting. It must get the signal (its handler
/// runs) and stop long before the generous grace period would force a kill.
#[test]
#[ignore = "needs root + cgroup v2"]
fn graceful_service_runs_its_term_handler_and_stops_promptly() {
    let h = Harness::start(
        Service::new("trap 'echo bye >> out; exit 0' TERM; echo up > ready; while :; do sleep 0.2; done")
            .grace_ms(30_000),
    );
    h.wait_for("the service to start", Duration::from_secs(10), || h.count_lines("ready") == 1);

    let t0 = Instant::now();
    h.stop();
    h.wait_for("the service to stop", Duration::from_secs(10), || h.status().pids.is_empty());
    assert!(t0.elapsed() < Duration::from_secs(10), "should not wait for the 30s grace");
    assert_eq!(h.count_lines("out"), 1, "the TERM handler should have run exactly once");
    assert_eq!(h.status().phase, "STOPPED");
}

/// Fans out into many children. All of them live in the service's cgroup, so status
/// sees every one and stop reaps the whole tree.
#[test]
#[ignore = "needs root + cgroup v2"]
fn fan_out_children_are_all_tracked_and_all_killed() {
    let h = Harness::start(Service::new(
        "for i in $(seq 1 20); do sleep 300 & echo $! >> kids; done; wait",
    ));
    h.wait_for("20 children", Duration::from_secs(10), || h.count_lines("kids") == 20);
    h.wait_for("status to list them", Duration::from_secs(5), || h.status().pids.len() >= 21);
    let kids: Vec<i32> = std::fs::read_to_string(h.work().join("kids"))
        .unwrap()
        .lines()
        .map(|l| l.trim().parse().unwrap())
        .collect();

    h.stop();
    h.wait_for("every child to die", Duration::from_secs(15), || kids.iter().all(|&p| !pid_alive(p)));
    h.wait_for("an empty cgroup", Duration::from_secs(5), || h.status().pids.is_empty());
}

/// `max_pids` holds a fork bomb to its own cgroup: forks past the cap fail inside the
/// service, the daemon is unaffected, and the service still stops cleanly.
#[test]
#[ignore = "needs root + cgroup v2"]
fn max_pids_contains_a_fork_bomb() {
    // The shell may give up once fork starts failing; the sleepers it did start remain.
    let h = Harness::start(Service::new("for i in $(seq 1 64); do sleep 300 & done; wait").max_pids(16));
    let limit = std::fs::read_to_string(h.cgroup.join(format!("pm-{APP}")).join("pids.max")).unwrap();
    assert_eq!(limit.trim(), "16");
    h.wait_for("the service to reach its cap", Duration::from_secs(10), || h.status().pids.len() >= 12);
    std::thread::sleep(Duration::from_millis(500));
    let pids = h.status().pids.len();
    assert!(pids <= 16, "expected the cap to hold, got {pids} pids");

    h.stop();
    h.wait_for("an empty cgroup", Duration::from_secs(10), || h.status().pids.is_empty());
}

/// A full log filesystem must not kill the service. The log pump used to give up on the
/// first failed write and close the pipe, so the service died of SIGPIPE on its next
/// write; on a shared disk one chatty service took every service down with it.
#[test]
#[ignore = "needs root + cgroup v2"]
fn full_log_disk_does_not_kill_the_service() {
    let h = Harness::start(Service::new("exec yes processmaster-fills-the-disk"));
    // A tiny filesystem over the log directory. Restart so the new pump opens its log
    // there; the guard unmounts before the harness removes the directory.
    let logs = h.work().join("logs");
    std::fs::create_dir_all(&logs).unwrap();
    let ok = Command::new("mount").args(["-t", "tmpfs", "-o", "size=256k", "tmpfs"]).arg(&logs).status().unwrap();
    assert!(ok.success(), "mount tmpfs");
    struct Unmount(PathBuf);
    impl Drop for Unmount {
        fn drop(&mut self) {
            let _ = Command::new("umount").arg("-l").arg(&self.0).status();
        }
    }
    let _unmount = Unmount(logs.clone());
    let r = h.call(Request::Restart { name: APP.to_string(), force: false });
    assert!(r.ok, "restart: {}", r.message);

    h.wait_for("the log filesystem to fill up", Duration::from_secs(10), || {
        std::fs::metadata(logs.join("stdout.log")).map(|m| m.len() >= 200 * 1024).unwrap_or(false)
    });
    let pid = h.status().pids.first().copied().expect("service running");
    std::thread::sleep(Duration::from_secs(2));
    let st = h.status();
    assert_eq!(st.actual, "RUNNING");
    assert_eq!(st.pids.first().copied(), Some(pid), "the service was restarted: {st:?}");
    assert_eq!(st.restarts_10m, 0, "the service crashed: {st:?}");
}

/// Output on both streams is captured by the log pumps and served by `logs`.
#[test]
#[ignore = "needs root + cgroup v2"]
fn chatty_service_output_is_captured_on_both_streams() {
    let h = Harness::start(Service::new(
        "i=0; while [ $i -lt 50 ]; do echo out-$i; echo err-$i >&2; i=$((i+1)); done; exec sleep 300",
    ));
    h.wait_for("the logs to be captured", Duration::from_secs(10), || {
        let r = h.call(Request::Logs { name: APP.to_string(), n: 100 });
        r.message.contains("out-49") && r.message.contains("err-49")
    });
    assert_eq!(h.status().actual, "RUNNING");
}

/// A FAILED service stays down until an operator starts it; a manual start clears
/// the failure and the service gets a fresh restart budget (2 more attempts here).
#[test]
#[ignore = "needs root + cgroup v2"]
fn manual_start_recovers_a_failed_service() {
    let h = Harness::start(Service::new("echo start >> starts; exit 1").max_restarts(1));
    h.wait_for("FAILED", Duration::from_secs(15), || h.status().phase == "FAILED");
    let before = h.count_lines("starts");

    // The start itself reports that the process exited right away (it always does);
    // what matters is that the policy takes over again with a fresh budget.
    let r = rpc::client_call(&h.sock, Request::Start { name: APP.to_string(), force: false });
    if let Err(e) = &r {
        assert!(format!("{e:#}").contains("exited right after start"), "{e:#}");
    }
    // A fresh budget: the manual attempt plus max_restarts (1) automatic retry.
    h.wait_for("new attempts after the manual start", Duration::from_secs(15), || {
        h.count_lines("starts") >= before + 2
    });
    h.wait_for("FAILED again", Duration::from_secs(15), || h.status().phase == "FAILED");
}

// ---- auto_start: false ------------------------------------------------------------

/// Not started when the daemon boots, nor by `update` (reconcile), nor by an edit to
/// its definition, but shown as enabled and startable without `--force`.
#[test]
#[ignore = "needs root + cgroup v2"]
fn auto_start_false_service_stays_down_until_started() {
    let h = Harness::start(Service::new("echo start >> starts; exec sleep 300").auto_start(false));
    std::thread::sleep(Duration::from_secs(2));
    let s = h.status();
    assert!(s.enabled && !s.auto_start, "{s:?}");
    assert!(!s.running, "{s:?}");
    assert_eq!(h.count_lines("starts"), 0, "--- daemon output ---\n{}", h.daemon_output());

    h.update();
    h.touch_definition();
    h.update();
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(h.count_lines("starts"), 0, "update must not start it\n{}", h.daemon_output());

    let r = h.call(Request::Start { name: APP.to_string(), force: false });
    assert!(r.ok, "a plain start must work: {}", r.message);
    h.wait_for("RUNNING", Duration::from_secs(10), || h.status().actual == "RUNNING");
    assert_eq!(h.count_lines("starts"), 1);
}

/// Once an operator starts it, it is supervised like any service: a crash is
/// restarted under its restart_policy.
#[test]
#[ignore = "needs root + cgroup v2"]
fn auto_start_false_service_is_supervised_once_started() {
    let h = Harness::start(Service::new("echo start >> starts; sleep 1; exit 1").auto_start(false));
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(h.count_lines("starts"), 0);
    h.start_service();
    h.wait_for("crash restarts", Duration::from_secs(15), || h.count_lines("starts") >= 3);
}

/// A modified definition restarts a running `auto_start: false` service (it picks
/// up the change) and keeps it running.
#[test]
#[ignore = "needs root + cgroup v2"]
fn auto_start_false_running_service_picks_up_definition_changes() {
    let h = Harness::start(Service::new("echo start >> starts; exec sleep 300").auto_start(false));
    h.start_service();
    h.wait_for("RUNNING", Duration::from_secs(10), || h.status().actual == "RUNNING");
    h.touch_definition();
    h.update();
    h.wait_for("a restart under the new definition", Duration::from_secs(15), || h.count_lines("starts") == 2);
    h.wait_for("RUNNING again", Duration::from_secs(10), || h.status().actual == "RUNNING");
}

/// A host reboot / clean daemon restart (SIGTERM stops every service) leaves it
/// down: the new daemon does not start it.
#[test]
#[ignore = "needs root + cgroup v2"]
fn auto_start_false_service_is_not_started_after_a_clean_daemon_restart() {
    let mut h = Harness::start(Service::new("echo start >> starts; exec sleep 300").auto_start(false));
    h.start_service();
    h.wait_for("RUNNING", Duration::from_secs(10), || h.status().actual == "RUNNING");

    h.stop_daemon(true);
    h.spawn_daemon();
    std::thread::sleep(Duration::from_secs(2));
    assert!(!h.status().running, "--- daemon output ---\n{}", h.daemon_output());
    assert_eq!(h.count_lines("starts"), 1);
}

/// The daemon crashes (or is upgraded with SIGKILL) while the service runs: the
/// operator's start is honored, so the new daemon re-adopts it (restarting it to
/// reattach its logs) instead of stopping it.
#[test]
#[ignore = "needs root + cgroup v2"]
fn auto_start_false_running_service_survives_a_daemon_crash() {
    let mut h = Harness::start(Service::new("echo start >> starts; exec sleep 300").auto_start(false));
    h.start_service();
    h.wait_for("RUNNING", Duration::from_secs(10), || h.status().actual == "RUNNING");

    h.stop_daemon(false);
    h.spawn_daemon();
    h.wait_for("the service to be re-adopted", Duration::from_secs(15), || {
        h.count_lines("starts") == 2 && h.status().actual == "RUNNING"
    });
    // Still supervised afterwards.
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(h.status().actual, "RUNNING");
}

// ---- jails ---------------------------------------------------------------------------
//
// The jailed service runs tests/support/jail_probe.rs, built statically for musl so it
// needs nothing from the host: it lists directories and tries reads and writes, one
// line of output per operation, into the service's stdout log.

/// Build the static probe once per test process.
fn probe_binary() -> PathBuf {
    static PROBE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    PROBE
        .get_or_init(|| {
            let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("jail_probe");
            // The toolchain's own rustc (next to the cargo that built this test), so it
            // also works under sudo, where rustup's proxies have no HOME to go by.
            let rustc = Path::new(env!("CARGO")).with_file_name("rustc");
            let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/jail_probe.rs");
            let target = format!("{}-unknown-linux-musl", std::env::consts::ARCH);
            let st = Command::new(&rustc)
                .args(["--edition", "2024", "-O", "--target", &target, "-o"])
                .arg(&out)
                .arg(&src)
                .status()
                .unwrap_or_else(|e| panic!("run {}: {e}", rustc.display()));
            assert!(st.success(), "building the jail probe failed (is the {target} target installed?)");
            out
        })
        .clone()
}

fn nobody() -> (nix::unistd::Uid, nix::unistd::Gid) {
    let u = nix::unistd::User::from_name("nobody").unwrap().expect("user nobody");
    (u.uid, u.gid)
}

/// The usual jail setup: probe installed, working directory owned by the service user.
fn install_probe(dir: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let work = dir.join("work");
    let dst = work.join("jail_probe");
    std::fs::copy(probe_binary(), &dst).unwrap();
    std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (uid, gid) = nobody();
    nix::unistd::chown(&work, Some(uid), Some(gid)).unwrap();
}

impl Harness {
    fn stdout_log(&self) -> String {
        std::fs::read_to_string(self.work().join("logs/stdout.log")).unwrap_or_default()
    }

    /// Wait for the probe's final `echo:END`, then return its output.
    fn probe_output(&self) -> String {
        self.wait_for("the probe to finish", Duration::from_secs(15), || self.stdout_log().contains("END"));
        self.stdout_log()
    }
}

/// `ls` output without `logs`: the daemon creates that directory on the service's
/// first output line, so whether `ls /` sees it is a race.
fn without_logs(ls: &str) -> String {
    ls.split(' ').filter(|e| *e != "logs").collect::<Vec<_>>().join(" ")
}

/// The result the probe printed for `op` (e.g. "ls /"), panicking with the whole
/// output when it is missing.
fn result<'a>(out: &'a str, op: &str) -> &'a str {
    out.lines()
        .find_map(|l| l.strip_prefix(op).and_then(|r| r.strip_prefix(" -> ")))
        .unwrap_or_else(|| panic!("no result for {op:?} in probe output:\n{out}"))
}

/// No `jail_mounts`: `/` is the working directory plus /dev, /proc and /tmp, and
/// nothing of the host is visible.
#[test]
#[ignore = "needs root + cgroup v2"]
fn jail_without_mounts_sees_only_its_working_directory() {
    let h = Harness::start(
        Service::jailed_probe(
            &[
                "id", "ls:/", "ls:/dev", "ls:/proc", "read:/etc/passwd", "ls:/usr", "ls:/home",
                "read:/jail_probe", "write:/newfile", "write:/tmp/t", "write:/dev/null", "mkdir:/dev/x",
                "write:/jail_probe", "echo:END",
            ],
            "",
        )
        .setup(install_probe),
    );
    let out = h.probe_output();
    let (uid, _) = nobody();

    // Runs as the service user, as PID 2 of its own PID namespace (1 is the jail init).
    assert!(out.contains(&format!("id uid={uid} gid=")), "{out}");
    assert!(out.contains(" pid=2"), "{out}");
    assert_eq!(without_logs(result(&out, "ls /")), "dev jail_probe proc sys tmp", "{out}");
    assert_eq!(result(&out, "ls /dev"), "fd full null random shm stderr stdin stdout urandom zero");
    let pids: Vec<&str> = result(&out, "ls /proc").split(' ').filter(|e| e.parse::<u32>().is_ok()).collect();
    assert_eq!(pids, ["1", "2"], "only the jail's own processes are visible:\n{out}");

    assert_eq!(result(&out, "read /etc/passwd"), "ENOENT");
    assert_eq!(result(&out, "ls /usr"), "ENOENT");
    assert_eq!(result(&out, "ls /home"), "ENOENT");

    assert!(result(&out, "read /jail_probe").starts_with("ok "));
    assert_eq!(result(&out, "write /newfile"), "ok");
    assert!(h.work().join("newfile").exists(), "/ is the working directory");
    assert_eq!(result(&out, "write /tmp/t"), "ok");
    assert_eq!(result(&out, "write /dev/null"), "ok");
    assert_eq!(result(&out, "mkdir /dev/x"), "EROFS");
    // Root-owned file in the user's working directory: permissions still apply.
    assert_eq!(result(&out, "write /jail_probe"), "EACCES");
}

/// `$essential` plus explicit mounts: exactly those appear; read-only is enforced
/// (also for a writable-by-permissions directory), `writable: true` allows writes only
/// where permissions do, and a file can be mounted over a file inside /etc.
#[test]
#[ignore = "needs root + cgroup v2"]
fn jail_with_essential_and_explicit_mounts_enforces_read_only() {
    let (uid, gid) = nobody();
    let mounts = "  jail_mounts:\n    - $essential\n    - {source: %DIR%/ro, target: /ro}\n    \
                  - {source: %DIR%/rw, target: /data, writable: true}\n    \
                  - {source: %DIR%/rw_root, target: /locked, writable: true}\n    \
                  - {source: %DIR%/hosts, target: /etc/hosts}\n";
    let svc = Service::jailed_probe(
        &[
            "ls:/", "read:/etc/passwd", "read:/etc/shadow", "read:/usr/bin/sh", "ls:/lib64", "read:/etc/hosts",
            "write:/usr/x", "write:/etc/x", "mkdir:/usr/lib/x", "write:/etc/hosts", "write:/bin/x",
            "read:/ro/hello", "write:/ro/x", "write:/data/x", "write:/locked/x", "write:/newfile",
            "ls:/home", "ls:/root", "ls:/var", "ls:/run", "ls:/opt", "echo:END",
        ],
        mounts,
    )
    .setup(move |dir| {
        install_probe(dir);
        for d in ["ro", "rw", "rw_root"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        std::fs::write(dir.join("ro/hello"), "hello").unwrap();
        // Writable by the user by permissions -- but mounted read-only.
        nix::unistd::chown(&dir.join("ro"), Some(uid), Some(gid)).unwrap();
        nix::unistd::chown(&dir.join("rw"), Some(uid), Some(gid)).unwrap();
        std::fs::write(dir.join("hosts"), "127.0.0.1 jailed\n").unwrap();
    });
    let h = Harness::start(svc);
    let out = h.probe_output();

    let mut want: Vec<&str> = vec!["data", "dev", "jail_probe", "locked", "proc", "ro", "sys", "tmp"];
    for p in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32", "/etc"] {
        if std::fs::symlink_metadata(p).is_ok() {
            want.push(&p[1..]);
        }
    }
    // systemd-resolved & co.: /etc/resolv.conf links into /run, which $essential mounts.
    if std::fs::canonicalize("/etc/resolv.conf").is_ok_and(|p| p.starts_with("/run/")) {
        want.push("run");
    }
    want.sort();
    assert_eq!(without_logs(result(&out, "ls /")), want.join(" "), "{out}");

    // $essential: readable, never writable.
    assert!(result(&out, "read /etc/passwd").starts_with("ok "));
    assert_eq!(result(&out, "read /etc/shadow"), "EACCES");
    assert!(result(&out, "read /usr/bin/sh").starts_with("ok "));
    assert_ne!(result(&out, "ls /lib64"), "ENOENT", "/lib64 resolves (symlink into the /usr mount)");
    assert_eq!(result(&out, "write /usr/x"), "EROFS");
    assert_eq!(result(&out, "write /etc/x"), "EROFS");
    assert_eq!(result(&out, "mkdir /usr/lib/x"), "EROFS");
    assert_eq!(result(&out, "write /bin/x"), "EROFS");
    // A file mounted over /etc/hosts, read-only.
    assert_eq!(result(&out, "read /etc/hosts"), "ok 17 bytes");
    assert_eq!(result(&out, "write /etc/hosts"), "EROFS");

    // Explicit read-only mount of a directory the user owns: still read-only.
    assert_eq!(result(&out, "read /ro/hello"), "ok 5 bytes");
    assert_eq!(result(&out, "write /ro/x"), "EROFS");
    // writable: true, and the user owns it.
    assert_eq!(result(&out, "write /data/x"), "ok");
    assert!(h.dir.join("rw/x").exists(), "the write lands in the host directory");
    // writable: true, but root-owned 0755: permissions still say no.
    assert_eq!(result(&out, "write /locked/x"), "EACCES");
    assert_eq!(result(&out, "write /newfile"), "ok");

    for p in ["/home", "/root", "/var", "/opt"] {
        assert_eq!(result(&out, &format!("ls {p}")), "ENOENT", "{p} must not be visible");
    }
    // /run only holds the path to the resolver's directory, when the host's
    // /etc/resolv.conf links into it (systemd-resolved & co.).
    let resolver = std::fs::canonicalize("/etc/resolv.conf")
        .ok()
        .and_then(|p| p.strip_prefix("/run/").ok().and_then(|r| r.iter().next()).map(|c| c.to_string_lossy().into_owned()));
    assert_eq!(result(&out, "ls /run"), resolver.as_deref().unwrap_or("ENOENT"), "only the resolver directory in /run");
}

/// A dynamically linked program (the host's /bin/sh) runs with `$essential`.
#[test]
#[ignore = "needs root + cgroup v2"]
fn jail_with_essential_runs_dynamically_linked_programs() {
    let mut svc = Service::new("unused").policy("never").setup(install_probe);
    svc.start_command = Some(r#"["/bin/sh", "-c", "echo shell-ok; id -u; cat /etc/hosts >/dev/null && echo etc-ok; echo END"]"#.into());
    let svc = svc.process_extra("  user: nobody\n  jail: true\n  jail_mounts: $essential\n");
    let h = Harness::start(svc);
    let out = h.probe_output();
    let (uid, _) = nobody();
    assert!(out.contains("shell-ok") && out.contains("etc-ok"), "{out}");
    assert!(out.lines().any(|l| l == uid.to_string()), "{out}");
}

/// /tmp is `<working_directory>/tmp`, emptied before every start. A `tmp/` the jail did
/// not create is kept aside, not deleted; a symlink the service left in /tmp is not
/// followed when the old one is deleted.
#[test]
#[ignore = "needs root + cgroup v2"]
fn jail_tmp_is_emptied_on_every_start_without_following_symlinks() {
    let h = Harness::start(
        Service::jailed_probe(&["ls:/tmp", "write:/tmp/marker", "echo:END"], "").setup(|dir| {
            install_probe(dir);
            let v2 = dir.join("victim");
            std::fs::create_dir_all(&v2).unwrap();
            std::fs::write(v2.join("keep.txt"), "keep").unwrap();
            let tmp = dir.join("work/tmp");
            std::fs::create_dir_all(&tmp).unwrap();
            std::fs::write(tmp.join("old.txt"), "old").unwrap();
            std::os::unix::fs::symlink(&v2, tmp.join("link")).unwrap();
            // As the service would have left them: owned by the service user.
            let (uid, gid) = nobody();
            for p in [tmp.clone(), tmp.join("old.txt"), tmp.join("link")] {
                nix::unistd::fchownat(None, &p, Some(uid), Some(gid), nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW).unwrap();
            }
        }),
    );
    let out = h.probe_output();
    assert_eq!(result(&out, "ls /tmp"), "", "{out}");
    assert_eq!(result(&out, "write /tmp/marker"), "ok");
    // The tmp/ from before the first jailed start was not the jail's: kept, not deleted.
    let kept: Vec<_> = std::fs::read_dir(h.work())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("tmp.pm-kept-"))
        .collect();
    assert_eq!(kept.len(), 1, "{:?}", std::fs::read_dir(h.work()).unwrap().flatten().map(|e| e.file_name()).collect::<Vec<_>>());
    assert!(kept[0].path().join("old.txt").exists());

    // Second run: the marker from the first is gone.
    std::fs::remove_file(h.work().join("logs/stdout.log")).unwrap();
    h.start_service();
    let out = h.probe_output();
    assert_eq!(result(&out, "ls /tmp"), "", "{out}");

    assert!(h.dir.join("victim/keep.txt").exists(), "clearing /tmp followed a symlink");
    h.wait_for("the old /tmp copies to be deleted", Duration::from_secs(10), || {
        std::fs::read_dir(h.work()).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().starts_with(".pm-tmp-old-"))
    });
}

/// A mount point the service replaced with a symlink (here /dev -> a host directory)
/// is refused; nothing is created in the symlink's target.
#[test]
#[ignore = "needs root + cgroup v2"]
fn jail_refuses_a_symlinked_mount_point() {
    let h = Harness::start(Service::jailed_probe(&["echo:END"], "").setup(|dir| {
        install_probe(dir);
        let v2 = dir.join("victim");
        std::fs::create_dir_all(&v2).unwrap();
        std::os::unix::fs::symlink(&v2, dir.join("work/dev")).unwrap();
    }));
    std::thread::sleep(Duration::from_secs(2));
    assert!(!h.stdout_log().contains("END"), "the service must not have started");
    assert!(!h.status().running);
    assert_eq!(std::fs::read_dir(h.dir.join("victim")).unwrap().count(), 0, "nothing may be created through the symlink");
    assert!(h.daemon_output().contains("jail"), "{}", h.daemon_output());
}

/// stop_command runs inside the running jail: same root, same PID namespace, so it
/// can signal the service by its in-jail PID.
#[test]
#[ignore = "needs root + cgroup v2"]
fn jail_stop_command_runs_inside_the_running_jail() {
    let h = Harness::start(
        Service::jailed_probe(&["echo:END", "sleep:300"], "")
            .grace_ms(10_000)
            .process_extra("  stop_command: [\"./jail_probe\", \"id\", \"ls:/\", \"kill:2:15\"]\n")
            .setup(install_probe),
    );
    h.probe_output();
    let t0 = Instant::now();
    h.stop();
    h.wait_for("the jail to empty", Duration::from_secs(8), || h.status().pids.is_empty());
    assert!(t0.elapsed() < Duration::from_secs(5), "stopped by the grace timeout, not the stop_command");

    let log = std::fs::read_to_string(h.work().join("logs/stop_command_stdout.log")).unwrap_or_default();
    let (uid, _) = nobody();
    assert!(log.contains(&format!("id uid={uid}")), "{log}");
    assert!(result(&log, "ls /").contains("jail_probe"), "{log}");
    assert_eq!(result(&log, "kill 2 15"), "ok", "{log}");
}

/// A jailed service is supervised like any other: crashes are restarted.
#[test]
#[ignore = "needs root + cgroup v2"]
fn jailed_service_crash_is_restarted() {
    let mut svc = Service::jailed_probe(&["append:/starts:x", "exit:7"], "").setup(install_probe);
    svc.policy = "always";
    let h = Harness::start(svc);
    h.wait_for("restarts", Duration::from_secs(15), || h.count_lines("starts") >= 3);
}

// ---- jails: real workloads -------------------------------------------------------------
//
// What a static binary actually needs from the host. Answers for the README table.

/// GET `path` from 127.0.0.1:`port` (the jail shares the host network); returns the
/// status code and body. The path is sent as is, so `..` reaches the server.
fn http_local(port: u16, path: &str) -> (u16, String) {
    use std::io::{Read as _, Write as _};
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(s, "GET {path} HTTP/1.0\r\n\r\n").unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let resp = String::from_utf8_lossy(&raw);
    let code = resp.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    let body = resp.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (code, body)
}

impl Harness {
    /// Wait for the probe's `serve` to print its port.
    fn served_port(&self) -> u16 {
        let mut port = 0;
        self.wait_for("the server to listen", Duration::from_secs(15), || {
            port = self.stdout_log().lines().find_map(|l| l.strip_prefix("listening ")?.parse().ok()).unwrap_or(0);
            port != 0
        });
        port
    }
}

/// A static web/file server needs no mounts: it listens, the host reaches it, and it
/// serves its own files and a read-only data mount. It is deliberately naive about
/// `..`, and still nothing of the host leaks -- unless `$essential` puts it there.
#[test]
#[ignore = "needs root + cgroup v2"]
fn jail_static_file_server_needs_no_mounts_and_leaks_nothing() {
    let h = Harness::start(
        Service::jailed_probe(&["serve:/"], "  jail_mounts:\n    - {source: %DIR%/site, target: /site}\n").setup(|dir| {
            install_probe(dir);
            std::fs::create_dir_all(dir.join("site")).unwrap();
            std::fs::write(dir.join("site/index.html"), "<h1>hi</h1>").unwrap();
        }),
    );
    let port = h.served_port();
    assert_eq!(http_local(port, "/site/index.html"), (200, "<h1>hi</h1>".into()));
    assert_eq!(http_local(port, "/jail_probe").0, 200, "its own working directory");
    assert_eq!(http_local(port, "/etc/passwd"), (404, "ENOENT".into()));
    assert_eq!(http_local(port, "/../../../../etc/passwd"), (404, "ENOENT".into()), "`..` stops at the jail's /");
    assert_eq!(http_local(port, "/site/../../../etc/shadow"), (404, "ENOENT".into()));
    drop(h);

    // The same server with $essential: the path-traversal bug now serves host files.
    let h = Harness::start(Service::jailed_probe(&["serve:/"], "  jail_mounts: $essential\n").setup(install_probe));
    let port = h.served_port();
    let (code, body) = http_local(port, "/../../etc/passwd");
    assert_eq!(code, 200);
    assert!(body.contains("root:"), "{body}");
    assert_eq!(http_local(port, "/etc/shadow"), (404, "EACCES".into()), "permissions still apply");
}

/// Skip (with a note) when the host itself cannot reach www.google.com:80.
fn internet_ipv4() -> Option<std::net::IpAddr> {
    use std::net::ToSocketAddrs as _;
    let addr = ("www.google.com", 80).to_socket_addrs().ok()?.find(|a| a.is_ipv4())?;
    std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(5)).ok()?;
    Some(addr.ip())
}

/// A static HTTP client: the network works with no mounts (an IP address connects),
/// but names do not resolve until /etc/resolv.conf is mounted. Needs internet.
#[test]
#[ignore = "needs root + cgroup v2 + internet"]
fn jail_static_web_client_needs_resolv_conf_for_names() {
    let Some(ip) = internet_ipv4() else {
        eprintln!("SKIP: the host cannot reach www.google.com:80");
        return;
    };
    let by_ip = format!("http:{ip}:80:/");
    let ops = ["http:www.google.com:80:/", &by_ip, "http:localhost:9:/", "echo:END"];

    let h = Harness::start(Service::jailed_probe(&ops, "").setup(install_probe));
    let out = h.probe_output();
    assert_eq!(result(&out, "http www.google.com:80/"), "EDNS", "{out}");
    assert_ne!(result(&out, &format!("http {ip}:80/")).parse::<u16>().ok(), None, "the network itself works: {out}");
    assert_eq!(result(&out, "http localhost:9/"), "EDNS", "without /etc/hosts not even localhost resolves: {out}");
    drop(h);

    let h = Harness::start(
        Service::jailed_probe(&ops, "  jail_mounts:\n    - /etc/resolv.conf\n    - /etc/hosts\n").setup(install_probe),
    );
    let out = h.probe_output();
    let code: u16 = result(&out, "http www.google.com:80/").parse().unwrap_or_else(|_| panic!("{out}"));
    assert!((200..400).contains(&code), "{out}");
    assert_eq!(result(&out, "http localhost:9/"), "ECONNREFUSED", "localhost resolves now: {out}");
}

/// HTTPS needs the CA bundle. curl (dynamic, so $essential) succeeds; with /etc/pki
/// hidden it fails certificate verification. And on EL-style hosts, mounting only
/// /etc/pki/tls/certs is not enough: its bundle is a symlink into /etc/pki/ca-trust.
#[test]
#[ignore = "needs root + cgroup v2 + internet"]
fn jail_https_client_needs_the_ca_bundle() {
    if internet_ipv4().is_none() {
        eprintln!("SKIP: the host cannot reach www.google.com:80");
        return;
    }
    // On systemd-resolved hosts (the Ubuntu CI runner) this also checks that
    // $essential mounts the /run directory /etc/resolv.conf links into.
    let curl = |mounts: &str| {
        let mut svc = Service::new("unused").policy("never").setup(|dir| {
            install_probe(dir);
            std::fs::create_dir_all(dir.join("empty")).unwrap();
        });
        svc.start_command = Some(
            r#"["/bin/sh", "-c", "curl -sS -o /dev/null --max-time 15 -w 'code=%{http_code}\\n' https://www.google.com/; echo exit=$?; echo END"]"#.into(),
        );
        svc.process_extra(&format!("  user: nobody\n  jail: true\n{mounts}"))
    };

    let h = Harness::start(curl("  jail_mounts:\n    - $essential\n"));
    let out = h.probe_output();
    assert!(out.contains("exit=0") && out.contains("code=200"), "{out}");
    drop(h);

    let h = Harness::start(curl("  jail_mounts:\n    - $essential\n    - {source: %DIR%/empty, target: /etc/pki}\n    - {source: %DIR%/empty, target: /etc/ssl}\n"));
    let out = h.probe_output();
    assert!(!out.contains("exit=0"), "TLS must fail without CA certificates: {out}");
    drop(h);

    let bundle = Path::new("/etc/pki/tls/certs/ca-bundle.crt");
    let el_layout = std::fs::read_link(bundle).is_ok_and(|t| t.starts_with("/etc/pki/ca-trust"));
    if !el_layout {
        return;
    }
    let read = "read:/etc/pki/tls/certs/ca-bundle.crt";
    let h = Harness::start(Service::jailed_probe(&[read, "echo:END"], "  jail_mounts:\n    - /etc/pki/tls/certs\n").setup(install_probe));
    assert_eq!(result(&h.probe_output(), "read /etc/pki/tls/certs/ca-bundle.crt"), "ENOENT", "dangling symlink");
    drop(h);
    let h = Harness::start(Service::jailed_probe(&[read, "echo:END"], "  jail_mounts:\n    - /etc/pki\n").setup(install_probe));
    assert!(result(&h.probe_output(), "read /etc/pki/tls/certs/ca-bundle.crt").starts_with("ok "));
}

// ---- jails: review fixes ---------------------------------------------------------------

/// A descriptor the daemon inherited (here one on the host's `/`, at fd 9) must not
/// reach the service: through it, `/proc/self/fd/9/etc/shadow` is outside the jail
/// (cf. runc CVE-2024-21626).
#[test]
#[ignore = "needs root + cgroup v2"]
fn jail_does_not_pass_on_descriptors_the_daemon_inherited() {
    let mut svc = Service::jailed_probe(&["ls:/proc/self/fd", "ls:/proc/self/fd/9/", "echo:END"], "").setup(install_probe);
    svc.leak_root_fd = Some(9);
    let h = Harness::start(svc);
    let daemon_fds = std::fs::read_dir(format!("/proc/{}/fd", h.daemon.as_ref().unwrap().id())).unwrap();
    assert!(daemon_fds.flatten().any(|e| e.file_name() == "9"), "the test must really leak fd 9 into the daemon");
    let out = h.probe_output();
    // 0-2 and the descriptor `ls` itself has open.
    assert_eq!(result(&out, "ls /proc/self/fd"), "0 1 2 3", "{out}");
    assert_eq!(result(&out, "ls /proc/self/fd/9/"), "ENOENT", "{out}");
}

/// Host mount flags survive the read-only remount: a `noexec,ro` source stays both,
/// even with `writable: true`.
#[test]
#[ignore = "needs root + cgroup v2"]
fn jail_keeps_the_hosts_mount_flags() {
    let h = Harness::start(
        Service::jailed_probe(&["mountopts:/ne", "write:/ne/x", "mountopts:/", "echo:END"], "  jail_mounts:\n    - {source: %DIR%/ne, target: /ne, writable: true}\n")
            .setup(|dir| {
                install_probe(dir);
                let ne = dir.join("ne");
                std::fs::create_dir_all(&ne).unwrap();
                let st = Command::new("mount").args(["-t", "tmpfs", "-o", "ro,noexec,size=1m", "tmpfs"]).arg(&ne).status().unwrap();
                assert!(st.success(), "mount tmpfs");
            }),
    );
    let out = h.probe_output();
    let _ = Command::new("umount").arg("-l").arg(h.dir.join("ne")).status();
    let opts: Vec<&str> = result(&out, "mountopts /ne").split(',').collect();
    assert!(opts.contains(&"ro") && opts.contains(&"noexec") && opts.contains(&"nosuid"), "{out}");
    assert_eq!(result(&out, "write /ne/x"), "EROFS", "{out}");
    let root: Vec<&str> = result(&out, "mountopts /").split(',').collect();
    assert!(root.contains(&"nosuid") && root.contains(&"nodev"), "{out}");
}

/// A service leaves a very deep tree in /tmp and is restarted: the daemon survives,
/// the new run gets an empty /tmp, and the old tree is deleted (as the service user).
#[test]
#[ignore = "needs root + cgroup v2"]
fn jail_survives_a_deep_tmp_tree() {
    let h = Harness::start(Service::jailed_probe(&["ls:/tmp", "deep:/tmp/x:10000", "echo:END"], "").setup(install_probe));
    let out = h.probe_output();
    assert_eq!(result(&out, "deep /tmp/x"), "ok", "{out}");
    std::fs::remove_file(h.work().join("logs/stdout.log")).unwrap();
    h.start_service();
    let out = h.probe_output();
    assert_eq!(result(&out, "ls /tmp"), "", "{out}");
    h.wait_for("the old /tmp to be deleted", Duration::from_secs(60), || {
        std::fs::read_dir(h.work()).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().starts_with(".pm-tmp-old-"))
    });
    assert!(h.status().pids.is_empty() || h.status().running, "daemon still answers");
}

/// The jail has its own IPC namespace (host SysV shared memory, semaphores and POSIX
/// message queues are out of reach) and UTS namespace; the network is the host's.
#[test]
#[ignore = "needs root + cgroup v2"]
fn jail_has_its_own_ipc_and_uts_namespaces() {
    let ops = ["readlink:/proc/self/ns/ipc", "readlink:/proc/self/ns/uts", "readlink:/proc/self/ns/net", "env:HOME", "echo:END"];
    let h = Harness::start(Service::jailed_probe(&ops, "").setup(install_probe));
    let out = h.probe_output();
    let host = |ns: &str| std::fs::read_link(format!("/proc/self/ns/{ns}")).unwrap().display().to_string();
    assert_ne!(result(&out, "readlink /proc/self/ns/ipc"), host("ipc"), "{out}");
    assert_ne!(result(&out, "readlink /proc/self/ns/uts"), host("uts"), "{out}");
    assert_eq!(result(&out, "readlink /proc/self/ns/net"), host("net"), "{out}");
    // The user's home is not in the jail; HOME is the jail's root.
    assert_eq!(result(&out, "env HOME"), "/", "{out}");
}

/// The jail sees its own cgroup, read-only, at /sys/fs/cgroup (so runtimes find their
/// limits) and nothing above it: its cgroup namespace is rooted at the service's cgroup.
#[test]
#[ignore = "needs root + cgroup v2"]
fn jail_sees_only_its_own_cgroup_and_its_limits() {
    let ops = ["cat:/proc/self/cgroup", "cat:/sys/fs/cgroup/pids.max", "write:/sys/fs/cgroup/pids.max", "ls:/sys/fs/cgroup", "mountopts:/sys/fs/cgroup", "echo:END"];
    let h = Harness::start(Service::jailed_probe(&ops, "").max_pids(77).setup(install_probe));
    let out = h.probe_output();
    assert_eq!(result(&out, "cat /proc/self/cgroup"), "0::/", "{out}");
    assert_eq!(result(&out, "cat /sys/fs/cgroup/pids.max"), "77", "{out}");
    assert_eq!(result(&out, "write /sys/fs/cgroup/pids.max"), "EROFS", "{out}");
    assert!(result(&out, "mountopts /sys/fs/cgroup").split(',').any(|o| o == "ro"), "{out}");
    // Only interface files: no child cgroups, and nothing of the host's tree.
    let ls = result(&out, "ls /sys/fs/cgroup");
    assert!(ls.split(' ').all(|e| e.contains('.')), "only the service's own cgroup files: {out}");
}

/// `process.limits` sets soft and hard limits, above the daemon's own hard limit if need
/// be (raised while still root), and they hold inside a jail.
#[test]
#[ignore = "needs root + cgroup v2"]
fn process_limits_apply_in_a_jail() {
    let h = Harness::start(
        Service::jailed_probe(&["cat:/proc/self/limits", "echo:END"], "")
            .process_extra("  limits: {open_files: 1048000, locked_memory: 64MiB}\n")
            .setup(install_probe),
    );
    let out = h.probe_output();
    let limits = result(&out, "cat /proc/self/limits");
    let row = |name: &str| {
        let r = limits.split(" | ").find(|l| l.starts_with(name)).unwrap_or_else(|| panic!("{name}: {out}"));
        r[name.len()..].split_whitespace().take(2).collect::<Vec<_>>().join(" ")
    };
    assert_eq!(row("Max open files"), "1048000 1048000", "{out}");
    assert_eq!(row("Max locked memory"), "67108864 67108864", "{out}");
}

/// The jail has a private, writable /dev/shm (POSIX shared memory) while the rest of
/// /dev stays read-only, and nothing written there reaches the host's /dev/shm.
#[test]
#[ignore = "needs root + cgroup v2"]
fn jail_has_a_private_dev_shm() {
    let name = format!("pm-jail-shm-{}", std::process::id());
    let shm = format!("write:/dev/shm/{name}");
    let ops = [shm.as_str(), "write:/dev/x", "mode:/dev/shm", "mountopts:/dev/shm", "echo:END"];
    let h = Harness::start(Service::jailed_probe(&ops, "").setup(install_probe));
    let out = h.probe_output();
    assert_eq!(result(&out, &format!("write /dev/shm/{name}")), "ok", "{out}");
    assert_eq!(result(&out, "write /dev/x"), "EROFS", "{out}");
    assert_eq!(result(&out, "mode /dev/shm"), "1777 uid=0", "{out}");
    let opts = result(&out, "mountopts /dev/shm");
    for o in ["rw", "nosuid", "nodev", "noexec"] {
        assert!(opts.split(',').any(|x| x == o), "{o} missing: {out}");
    }
    assert!(!Path::new("/dev/shm").join(&name).exists(), "leaked to the host's /dev/shm");
}

/// The jail's /tmp belongs to the service user, mode 0700, and a setgid working
/// directory (whose new subdirectories inherit setgid) does not stop the start.
#[test]
#[ignore = "needs root + cgroup v2"]
fn jail_tmp_is_private_to_the_service_user_even_in_a_setgid_workdir() {
    let ops = ["mode:/tmp", "echo:END"];
    let h = Harness::start(Service::jailed_probe(&ops, "").setup(|dir| {
        use std::os::unix::fs::PermissionsExt as _;
        install_probe(dir);
        std::fs::set_permissions(dir.join("work"), std::fs::Permissions::from_mode(0o2755)).unwrap();
    }));
    let out = h.probe_output();
    assert_eq!(result(&out, "mode /tmp"), format!("700 uid={}", nobody().0), "{out}");
}

/// A running jail holds its working directory (so a second jailed service on the same
/// directory is refused instead of deleting this one's /tmp), and lets go when it stops.
#[test]
#[ignore = "needs root + cgroup v2"]
fn jail_holds_its_working_directory_while_it_runs() {
    use std::os::fd::AsRawFd as _;
    let h = Harness::start(Service::jailed_probe(&["echo:END", "sleep:60"], "").setup(install_probe));
    h.probe_output();
    let try_lock = || {
        let f = std::fs::File::open(h.work()).unwrap();
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
    };
    assert!(!try_lock(), "the running jail must hold the working directory");
    let _ = rpc::client_call(&h.sock, Request::Stop { name: APP.to_string() });
    h.wait_for("the jail to stop", Duration::from_secs(20), || h.status().pids.is_empty());
    assert!(try_lock(), "released once the jail is gone");
}

/// A free port below 1024 (bound and released by the test, as root).
fn free_privileged_port() -> u16 {
    (600..1000)
        .find(|&p| std::net::TcpListener::bind(("0.0.0.0", p)).is_ok())
        .expect("a free port below 1024")
}

/// `net_bind_service: true` lets a jailed non-root service bind a port below 1024
/// (file capabilities cannot: `no_new_privs`), with that one capability and nothing
/// else; without it the bind is refused.
#[test]
#[ignore = "needs root + cgroup v2"]
fn jail_net_bind_service_allows_privileged_ports_and_nothing_else() {
    let port = free_privileged_port();
    let bind = format!("bind:{port}");
    let ops = [bind.as_str(), "caps", "echo:END"];
    {
        let h = Harness::start(
            Service::jailed_probe(&ops, "").process_extra("  net_bind_service: true\n").setup(install_probe),
        );
        let out = h.probe_output();
        assert_eq!(result(&out, &format!("bind {port}")), "ok", "{out}");
        assert_eq!(
            result(&out, "caps"),
            "prm=0000000000000400 eff=0000000000000400 amb=0000000000000400",
            "{out}"
        );
    }
    let h = Harness::start(Service::jailed_probe(&ops, "").setup(install_probe));
    let out = h.probe_output();
    assert_eq!(result(&out, &format!("bind {port}")), "EACCES", "{out}");
    assert_eq!(result(&out, "caps"), "prm=0000000000000000 eff=0000000000000000 amb=0000000000000000", "{out}");
}

/// A service that SIGSTOPs everything it can reach (including the stop_command, which
/// joins its jail) must still be stopped by the deadline.
///
/// Note: the narrow window this guards in particular -- the stop_command process frozen
/// between its switch to the service user and exec, when `spawn()` itself blocks and
/// only the deadline watchdog in `run_stop_command_in_context` gets it out -- is a few
/// syscalls wide; this test does not reliably hit it, and passes without the watchdog.
#[test]
#[ignore = "needs root + cgroup v2"]
fn stop_finishes_even_if_the_service_freezes_the_stop_command() {
    let h = Harness::start(
        Service::jailed_probe(&["echo:END", "stopall"], "")
            .grace_ms(2_000)
            .process_extra("  stop_command: [\"./jail_probe\", \"echo:stop\"]\n")
            .setup(install_probe),
    );
    h.probe_output();
    let t0 = Instant::now();
    let sock = h.sock.clone();
    let stopper = std::thread::spawn(move || rpc::client_call(&sock, Request::Stop { name: APP.to_string() }));
    h.wait_for("the jail to empty", Duration::from_secs(20), || h.status().pids.is_empty());
    assert!(t0.elapsed() < Duration::from_secs(15), "took {:?}", t0.elapsed());
    let _ = stopper.join();
}
