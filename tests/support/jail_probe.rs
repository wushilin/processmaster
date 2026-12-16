//! A static probe for the jail scenarios (built for the musl target by the tests, so it
//! runs in a jail with nothing mounted). Each argument is one operation; results go to
//! stdout, one line each:
//!
//!   id                    uid/gid/pid as seen inside
//!   ls:/dir               sorted entries, or the errno
//!   walk:/dir:depth       every path below /dir up to depth (does not enter /proc)
//!   read:/file            read it
//!   write:/file           create/truncate and write it
//!   mkdir:/dir            create a directory
//!   append:/file:text     append a line
//!   kill:pid:sig          send a signal (PIDs as seen inside)
//!   serve:/dir            HTTP file server on 127.0.0.1 (prints `listening PORT`, then
//!                         serves forever). Deliberately naive: the request path is
//!                         joined to /dir as is, `..` and all -- the jail is the guard.
//!   http:host:port:/path  HTTP GET; prints the status code, `EDNS` if the name does not
//!                         resolve, or the errno
//!   deep:/dir:levels      create /dir/d/d/d/... `levels` deep
//!   mountopts:/path       the mount options of the mount at /path (from mountinfo)
//!   readlink:/path        the link's target
//!   stopall               forever: SIGSTOP every process it can (kill(-1)), every ms
//!   echo:text             print text
//!   sleep:secs            sleep
//!   exit:code             exit now
//!
//! Std only, no dependencies.

use std::io::Write as _;
use std::path::Path;

fn errno_name(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(1) => "EPERM".into(),
        Some(2) => "ENOENT".into(),
        Some(13) => "EACCES".into(),
        Some(17) => "EEXIST".into(),
        Some(20) => "ENOTDIR".into(),
        Some(30) => "EROFS".into(),
        Some(40) => "ELOOP".into(),
        Some(111) => "ECONNREFUSED".into(),
        Some(n) => format!("errno{n}"),
        None => e.to_string(),
    }
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<String>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut names: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    names.sort();
    for p in names {
        let meta = std::fs::symlink_metadata(&p);
        let kind = match &meta {
            Ok(m) if m.file_type().is_symlink() => {
                format!(" -> {}", std::fs::read_link(&p).map(|l| l.display().to_string()).unwrap_or_default())
            }
            Ok(m) if m.is_dir() => "/".into(),
            _ => String::new(),
        };
        out.push(format!("{}{kind}", p.display()));
        if depth > 1 && kind == "/" && p != Path::new("/proc") {
            walk(&p, depth - 1, out);
        }
    }
}

fn serve(root: &str) -> ! {
    use std::io::{BufRead as _, BufReader};
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    println!("listening {}", l.local_addr().unwrap().port());
    let _ = std::io::stdout().flush();
    for conn in l.incoming().flatten() {
        let root = root.to_string();
        std::thread::spawn(move || {
            let mut line = String::new();
            let mut r = BufReader::new(&conn);
            if r.read_line(&mut line).is_err() {
                return;
            }
            let path = line.split_whitespace().nth(1).unwrap_or("/");
            let full = format!("{}/{}", root.trim_end_matches('/'), path.trim_start_matches('/'));
            let (status, body) = match std::fs::read(&full) {
                Ok(b) => ("200 OK", b),
                Err(e) => ("404 Not Found", errno_name(&e).into_bytes()),
            };
            let mut w = &conn;
            let _ = write!(w, "HTTP/1.0 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            let _ = w.write_all(&body);
        });
    }
    std::process::exit(1)
}

fn http_get(host: &str, port: &str, path: &str) -> String {
    use std::io::Read as _;
    use std::net::ToSocketAddrs as _;
    let addrs: Vec<_> = match format!("{host}:{port}").to_socket_addrs() {
        Ok(a) => a.collect(),
        Err(_) => return "EDNS".into(),
    };
    let mut last = "no address".to_string();
    // IPv4 first: the test host may not route IPv6.
    let mut sorted = addrs.clone();
    sorted.sort_by_key(|a| !a.is_ipv4());
    for a in sorted {
        match std::net::TcpStream::connect_timeout(&a, std::time::Duration::from_secs(5)) {
            Ok(mut s) => {
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(10)));
                let req = format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: jail-probe\r\n\r\n");
                if let Err(e) = s.write_all(req.as_bytes()) {
                    return errno_name(&e);
                }
                let mut buf = [0u8; 64];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                return head.split_whitespace().nth(1).unwrap_or("no response").to_string();
            }
            Err(e) => last = errno_name(&e),
        }
    }
    last
}

fn main() {
    let out = std::io::stdout();
    let mut out = out.lock();
    for arg in std::env::args().skip(1) {
        let (op, rest) = arg.split_once(':').unwrap_or((arg.as_str(), ""));
        let line = match op {
            "id" => {
                let (uid, gid) = std::fs::read_to_string("/proc/self/status")
                    .map(|s| {
                        let field = |k: &str| {
                            s.lines()
                                .find_map(|l| l.strip_prefix(k))
                                .and_then(|v| v.split_whitespace().next().map(str::to_string))
                                .unwrap_or_default()
                        };
                        (field("Uid:"), field("Gid:"))
                    })
                    .unwrap_or_default();
                format!("id uid={uid} gid={gid} pid={}", std::process::id())
            }
            "ls" => match std::fs::read_dir(rest) {
                Ok(rd) => {
                    let mut v: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
                    v.sort();
                    format!("ls {rest} -> {}", v.join(" "))
                }
                Err(e) => format!("ls {rest} -> {}", errno_name(&e)),
            },
            "walk" => {
                let (dir, depth) = rest.rsplit_once(':').unwrap_or((rest, "1"));
                let mut v = vec![];
                walk(Path::new(dir), depth.parse().unwrap_or(1), &mut v);
                v.iter().map(|p| format!("walk {p}")).collect::<Vec<_>>().join("\n")
            }
            "read" => match std::fs::read(rest) {
                Ok(b) => format!("read {rest} -> ok {} bytes", b.len()),
                Err(e) => format!("read {rest} -> {}", errno_name(&e)),
            },
            "write" => match std::fs::write(rest, b"x") {
                Ok(()) => format!("write {rest} -> ok"),
                Err(e) => format!("write {rest} -> {}", errno_name(&e)),
            },
            "mkdir" => match std::fs::create_dir(rest) {
                Ok(()) => format!("mkdir {rest} -> ok"),
                Err(e) => format!("mkdir {rest} -> {}", errno_name(&e)),
            },
            "append" => {
                let (path, text) = rest.split_once(':').unwrap_or((rest, ""));
                let r = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .and_then(|mut f| writeln!(f, "{text}"));
                match r {
                    Ok(()) => format!("append {path} -> ok"),
                    Err(e) => format!("append {path} -> {}", errno_name(&e)),
                }
            }
            "kill" => {
                let (pid, sig) = rest.split_once(':').unwrap_or((rest, "15"));
                let r = unsafe { kill(pid.parse().unwrap_or(0), sig.parse().unwrap_or(15)) };
                format!("kill {pid} {sig} -> {}", if r == 0 { "ok".to_string() } else { errno_name(&std::io::Error::last_os_error()) })
            }
            "serve" => {
                let _ = out.flush();
                serve(rest);
            }
            "bind" => {
                let port: u16 = rest.parse().unwrap_or(0);
                match std::net::TcpListener::bind(("0.0.0.0", port)) {
                    Ok(_) => format!("bind {port} -> ok"),
                    Err(e) => format!("bind {port} -> {}", errno_name(&e)),
                }
            }
            "mode" => match std::fs::metadata(rest) {
                Ok(m) => {
                    use std::os::unix::fs::MetadataExt as _;
                    format!("mode {rest} -> {:o} uid={}", m.mode() & 0o7777, m.uid())
                }
                Err(e) => format!("mode {rest} -> {}", errno_name(&e)),
            },
            "cat" => match std::fs::read_to_string(rest) {
                Ok(t) => format!("cat {rest} -> {}", t.trim().replace('\n', " | ")),
                Err(e) => format!("cat {rest} -> {}", errno_name(&e)),
            },
            "env" => format!("env {rest} -> {}", std::env::var(rest).unwrap_or_else(|_| "unset".into())),
            "caps" => {
                let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
                let f = |k: &str| s.lines().find_map(|l| l.strip_prefix(k)).map(str::trim).unwrap_or("?").to_string();
                format!("caps -> prm={} eff={} amb={}", f("CapPrm:"), f("CapEff:"), f("CapAmb:"))
            }
            "http" => {
                let mut it = rest.splitn(3, ':');
                let (host, port, path) = (it.next().unwrap_or(""), it.next().unwrap_or("80"), it.next().unwrap_or("/"));
                format!("http {host}:{port}{path} -> {}", http_get(host, port, path))
            }
            "deep" => {
                let (dir, n) = rest.rsplit_once(':').unwrap_or((rest, "1000"));
                let n: usize = n.parse().unwrap_or(1000);
                let r = std::fs::create_dir_all(dir).and_then(|_| std::env::set_current_dir(dir)).and_then(|_| {
                    for _ in 0..n {
                        std::fs::create_dir("d")?;
                        std::env::set_current_dir("d")?;
                    }
                    std::env::set_current_dir("/")
                });
                match r {
                    Ok(()) => format!("deep {dir} -> ok"),
                    Err(e) => format!("deep {dir} -> {}", errno_name(&e)),
                }
            }
            "mountopts" => {
                let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
                // Fields: id parent major:minor root mount-point options ...; last match wins.
                let opts = info
                    .lines()
                    .filter_map(|l| {
                        let f: Vec<&str> = l.split(' ').collect();
                        (f.get(4) == Some(&rest)).then(|| f.get(5).unwrap_or(&"").to_string())
                    })
                    .last()
                    .unwrap_or_else(|| "not a mount".into());
                format!("mountopts {rest} -> {opts}")
            }
            "readlink" => match std::fs::read_link(rest) {
                Ok(t) => format!("readlink {rest} -> {}", t.display()),
                Err(e) => format!("readlink {rest} -> {}", errno_name(&e)),
            },
            "stopall" => {
                let _ = out.flush();
                loop {
                    unsafe { kill(-1, 19) };
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
            "echo" => rest.to_string(),
            "sleep" => {
                std::thread::sleep(std::time::Duration::from_secs(rest.parse().unwrap_or(1)));
                continue;
            }
            "exit" => {
                let _ = out.flush();
                std::process::exit(rest.parse().unwrap_or(0));
            }
            other => format!("unknown op {other}"),
        };
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }
}

unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}
