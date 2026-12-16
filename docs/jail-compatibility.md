# Running popular services in a jail

This page lists about 100 common services and what each one needs to run as a jailed
processmaster service (`jail: true`). For each service it gives a verdict, the host paths it
needs beyond `$essential`, the configuration it needs, and what is lost.

**How it was made.** Each service was researched against the jail model described below.
That covers its default paths, privilege model and runtime behaviour, as found in a typical
distro package or official tarball. A handful of things were then checked by actually running
them in a jail; those are marked **verified**. Everything else is *researched, not run*.
`(?)` marks points the survey was unsure about.

**Verdicts**

- **works**: runs with `$essential` (plus data mounts) and at most trivial config (paths, ports).
- **works with config**: needs non-default config (pid file, temp dirs, log paths, dropping
  `user`/`chroot` directives and so on) but is fine afterwards.
- **partial**: the core runs but a notable feature is lost (named in the row).
- **not suitable**: fundamentally needs root, extra capabilities, devices or host process
  visibility. See [Not suitable: what to use instead](#not-suitable-what-to-use-instead).

## The jail in brief

- The `working_directory` becomes `/`, writable as normal file permissions allow. The service
  gets `HOME=/` (the working directory) unless `environment:` sets `HOME`. Anything that keeps
  state under `~` therefore lands in the working directory without extra config.
- The service runs as a non-root `user` with all capabilities dropped and `no_new_privs` set.
  setuid binaries, file capabilities, `sudo`/`su`, chroot(2) and switching users all fail.
  `net_bind_service: true` grants only `CAP_NET_BIND_SERVICE`, for ports below 1024.
- It has its own mount, PID, IPC, UTS and cgroup namespaces. The network is the host's.
- `$essential` mounts these paths read-only: `/usr /bin /sbin /lib /lib64 /lib32 /libx32 /etc`.
  When `/etc/resolv.conf` links into `/run` (systemd-resolved and similar), that `/run`
  directory is mounted too, so DNS works. Binaries, libraries, CA certificates, zoneinfo and
  `/etc` config are readable but not writable.
- `jail_mounts` adds host paths, read-only by default or with `writable: true`. Writes still
  need file permissions for the service user (there is no uid mapping). `/sys` is reserved
  and cannot be a `jail_mounts` target.
- These paths are absent unless mounted: `/var` (`/var/lib`, `/var/log`, `/var/cache`,
  `/var/tmp`, `/var/spool`), `/run` (apart from the resolver directory), `/home`, `/root`,
  `/opt`, `/srv`, `/nix` and `/snap`.
- `/tmp` is private and wiped on every start. It is a directory on the working directory's
  filesystem, mounted `nosuid,nodev` but **not** `noexec`, so code extracted there can run.
- `/dev` is read-only and holds only `null zero full random urandom`, the
  `fd`/`stdin`/`stdout`/`stderr` links and a private writable `/dev/shm`. There is no `/dev/log`,
  no tty or pts, no `/dev/net/tun`, `/dev/fuse`, GPU or `/dev/kvm`.
- `/proc` is the jail's own and shows only its own processes. `/proc/self/cgroup` shows `0::/`.
- `/sys/fs/cgroup` is read-only and shows the service's own cgroup with its limits
  (`memory.max`, `cpu.max`, `pids.max`). The rest of `/sys` is absent: no THP, NUMA, hwmon,
  block devices, netclass or cpufreq.
- Resource limits apply through the cgroup.
- File and locked-memory limits are set per service with `process.limits` (`open_files`,
  `locked_memory`), applied before the switch to the service user. Without it a service
  inherits the daemon's limits (under systemd, the unit's `LimitNOFILE`: soft 1024, hard 524288
  by default) and can raise its soft limit only up to that hard limit.
- Local users in the host's `/etc/passwd` resolve; LDAP and SSSD lookups do not.

### Runtimes now size themselves from the cgroup

Since the cgroup namespace was added, cgroup-v2-aware runtimes read the jail's limits
themselves:

- **JVM** 11.0.16+ and 17+: heap and CPU count follow the cgroup limits, so `-Xmx` and
  `-XX:ActiveProcessorCount` are optional.
- **.NET** 5+: GC heap and processor count follow the cgroup limits.
- **Go**: 1.25+ sets `GOMAXPROCS` from `cpu.max`. `GOMEMLIMIT` is **not** set automatically,
  so set it when there is a memory limit.
- **Node.js**: set `--max-old-space-size` only if you are unsure whether your version respects
  the cgroup memory limit (?).
- **Python**: `os.cpu_count()` still reports host CPUs, so size worker pools explicitly.
- **Databases that size caches from RAM** (MongoDB, ClickHouse, CockroachDB, Neo4j and others):
  check that the version reads cgroup v2 limits, else set the cache size explicitly.

## Verified by running

These ran in a jail as part of processmaster's testing:

- **OpenJDK `jwebserver`** on port 880 with `net_bind_service: true`.
- **JVM cgroup detection.** With `max_memory` 512MiB and `max_cpu` 1.5, OpenJDK 25 reports
  "Provider: cgroupv2, Memory Limit 512M, Effective CPU Count 2" and sizes its heap from that.
- **Python `http.server`.**
- **Python multiprocessing** using `/dev/shm`.
- **Python DNS resolution, HTTPS** with the system CA store, **time zone** handling and
  `getpass` **user lookup**.
- **dnsmasq** as a DNS forwarder:
  `dnsmasq -k -p PORT --conf-file=/dev/null --pid-file= --log-facility=-`.

## Common changes

1. **Run in the foreground, and remove root-only directives.** Use `daemon off;`, `-F`, `-f`,
   `-g`, `-n`, `-DFOREGROUND`, `start-foreground` and the like. Run the real binary instead of
   distro wrapper scripts (`mysqld_safe`, `pg_ctlcluster`, `start-memcached`, `zkServer.sh start`).
   Remove `user`/`group`/`-u`/`chroot` directives: almost every "start as root, drop privileges"
   daemon runs fine as non-root from the start.
2. **Move pid files, sockets, logs and state off `/run` and `/var/*`.** Distro packages hard-wire
   `/run/X`, `/var/lib/X`, `/var/log/X` and `/var/cache/X`. Point them into the working
   directory, or mount a writable directory with `jail_mounts`.
3. **Log to stdout/stderr.** There is no `/dev/log` and no journald socket, so every syslog
   option (`log /dev/log`, `ErrorLog syslog:`, `use-syslog`, `log_dest syslog`) must become
   stderr or a file under the working directory. processmaster captures stdout and stderr.
4. **Never keep data in `/tmp`.** It is wiped on every start. Several sample configs put data
   there: ZooKeeper (`/tmp/zookeeper`), Kafka (`/tmp/kraft-combined-logs`), Loki (`/tmp/loki`)
   and NATS JetStream (OS temp directory).
5. **Give services that write their own config a writable config directory.** `/etc` is
   read-only. Copy the config into the working directory, or mount that directory writable,
   for Elasticsearch/OpenSearch (keystore, auto-TLS), slapd `cn=config`, RabbitMQ
   `enabled_plugins`, WildFly `standalone.xml`, Mattermost `config.json`, Pi-hole v6 and
   FreeRADIUS/unbound cert bootstrap.
6. **Ports below 1024 need `net_bind_service: true`.** This covers 53, 80, 443, 389, 88, 25 and
   similar. It is the only privilege most DNS, web, LDAP, KDC and mail daemons need.
7. **Replace sendmail and setuid helpers.** Local `sendmail` (PHP `mail()`, Vaultwarden
   `USE_SENDMAIL`) needs setgid `postdrop`, which `no_new_privs` blocks, so use SMTP instead.
   suexec, PAM/shadow authentication, `auth_pam_tool` and Squid's pinger fail the same way.
8. **Set file and memory-lock limits in processmaster.** Services cannot raise nofile or
   memlock past the inherited hard limit themselves. For Elasticsearch bootstrap checks, MySQL
   `open_files_limit`, Cassandra, Kafka, HAProxy and nginx `worker_rlimit_nofile`, set
   `process.limits.open_files` (e.g. 65536). For `mlock` (Vault, Elasticsearch
   `bootstrap.memory_lock`, memcached `-k`), set `process.limits.locked_memory` (it counts
   against `max_memory`); no capability is needed. Large pages stay unavailable.
9. **Some things are never possible in a jail:**
   - other users: impersonation, setuid, per-user delivery or file access
   - `CAP_NET_ADMIN` / `CAP_NET_RAW`: VPNs, VRRP, DHCP, transparent proxying, raw ICMP
   - devices: GPUs, serial/USB, TUN, DAHDI
   - `CAP_SYS_TIME` (clock discipline)
   - PTYs (web terminals, interactive logins)
   - host `/sys` and host process visibility

## Summary

| Verdict | Web & runtimes | Data | Infra | Apps | Total |
|---|---|---|---|---|---|
| works | 13 | 6 | 1 | 6 | 26 |
| works with config | 13 | 18 | 11 | 10 | 52 |
| partial | 0 | 0 | 6 | 5 | 11 |
| not suitable | 0 | 1 | 7 | 4 | 12 |
| **Total** | 26 | 25 | 25 | 25 | 101 |

Verdicts marked `(?)` in the tables (ScyllaDB, Exim, ProFTPD, Pi-hole FTL) are counted under
their stated verdict.

## Web servers, proxies and runtimes

| Service | Verdict | Mounts beyond $essential (ro / rw) | Must change in config / flags | Blockers & caveats |
|---|---|---|---|---|
| nginx | works with config | ro: cert dirs not under /etc (if any) | `daemon off;`; `pid` to workdir; `error_log stderr`, `access_log /dev/stdout`; `-e stderr` (1.19.5+) so the compiled-in /var/log/nginx/error.log isn't opened; `client_body_temp_path`, `proxy_temp_path`, `fastcgi_temp_path`, `uwsgi_temp_path`, `scgi_temp_path` to workdir; drop `user` | 80/443 need `net_bind_service`; `worker_rlimit_nofile` capped by the hard limit (set `process.limits.open_files`); TLS keys must be readable by the service user (/etc/letsencrypt/archive is root 0700) |
| Apache httpd | works with config | ro: DocumentRoot outside workdir (/var/www) | `httpd -DFOREGROUND` / `apache2 -DFOREGROUND` (Debian: export APACHE_RUN_DIR, APACHE_LOCK_DIR, APACHE_LOG_DIR, APACHE_PID_FILE etc. from /etc/apache2/envvars); `PidFile`, `DefaultRuntimeDir`, `Mutex` dir, `ErrorLog`/`CustomLog`, `SSLSessionCache shmcb:` path, mod_cgid `ScriptSock` to workdir; `Listen 8080` or `net_bind_service` | suexec (setuid), mpm-itk / mod_ruid2 per-vhost users lost; `ErrorLog syslog:` fails (no /dev/log) |
| Caddy | works | none (state lands in workdir via HOME=/) | `caddy run` (foreground) | Auto-HTTPS needs 80/443 -> `net_bind_service`; `tls internal` trust-store install uses sudo -> use `skip_install_trust`; set `GOMEMLIMIT` if memory-limited |
| HAProxy | works with config | none | Remove `chroot`, `user`, `group`; `log /dev/log local0` -> `log stdout format raw local0` (2.0+); `stats socket` and `pidfile` from /run/haproxy to workdir; run `-W`/`-Ws` or `-db` | Transparent proxy (`usesrc clientip`) needs CAP_NET_ADMIN: lost; maxconn-derived `ulimit-n` above the hard limit fails: set `process.limits.open_files`; 80/443 need `net_bind_service` |
| Traefik | works | rw: /var/run/docker.sock only for the Docker provider | ACME `storage` (acme.json) to a workdir path; logs default to stdout | 80/443 need `net_bind_service`; the Docker provider gives the jail control of the host Docker daemon, defeating the jail |
| Envoy | works | none | `admin` address; access logs to `/dev/stdout`; `--base-id` for several instances | Hot restart uses /dev/shm and abstract sockets (OK); original_dst / transparent listeners need CAP_NET_ADMIN: lost; concurrency defaults to host CPUs (pass `--concurrency`) |
| Varnish | works with config | none (workdir) | `-F`; `-n <workdir>/varnish` (default under /var/lib/varnish); `-j none` (unix jail needs root); `-s malloc,...` or `-s file,<workdir path>`; `-a :8080` or `net_bind_service`; varnishlog/varnishncsa need the same `-n` | VCL compile execs `cc` (gcc must be installed; /usr is mounted); VSM mlock may warn (no CAP_IPC_LOCK) (?) |
| Squid | works with config | rw: cache_dir under workdir | `squid -N`; `pid_filename`, `cache_dir`, `coredump_dir`, `cache_log`, `access_log stdio:/dev/stdout`; `pinger_enable off`; drop `cache_effective_user`; `squid -z` once | pinger (setuid / cap_net_raw): ICMP measurements lost; TPROXY needs CAP_NET_ADMIN: lost (NAT `intercept` works); basic_pam_auth / shadow helpers fail |
| lighttpd | works with config | ro: docroot outside workdir | `server.pid-file`, `server.errorlog` (or omit -> stderr), `accesslog.filename`, `server.upload-dirs` (default /var/tmp) to workdir, compress cache dir; remove `server.username`/`groupname`/`server.chroot`; run `-D` | Port 80 needs `net_bind_service`; mod_fastcgi `bin-path` children must be in mounted paths |
| OpenResty | works with config | none (/usr/local/openresty is under /usr) | Same as nginx, plus `-p <workdir>` (default prefix /usr/local/openresty/nginx is read-only); `daemon off;` | Same as nginx; Lua code that writes must use the workdir |
| Apache Tomcat | works with config | ro: /opt/tomcat and JDK if in /opt (/usr/lib/jvm OK) | `CATALINA_BASE` = workdir with conf/, logs/, temp/, work/, webapps/ (distro base symlinks into /var); `catalina.sh run` | JVM sizes heap/CPUs from the cgroup (verified with OpenJDK 25); jsvc root start not needed (`net_bind_service`); hsperfdata in private /tmp, so host jps/jcmd won't see it |
| Jetty | works with config | ro: jetty-home (/opt) and JDK if not in /usr | Separate `jetty.base` in workdir (logs, work, webapps); `java -jar $JETTY_HOME/start.jar jetty.base=...` | Debian jetty9 paths (/var/lib, /var/log, /var/cache/jetty9) must be relocated |
| WildFly | works with config | ro: /opt/wildfly and JDK | `-Djboss.server.base.dir=<workdir copy of standalone/>`; bind addresses | Writes data/, log/, tmp/ and rewrites standalone.xml, so the base dir must be writable; domain-mode child JVMs fine |
| Netty-based Java app | works | ro: app jar dir / JDK if outside /usr | `-XX:MaxDirectMemorySize` if needed | Native epoll/io_uring .so extracted to /tmp and dlopened: works (/tmp allows exec) |
| Spring Boot (fat jar) | works | ro: JDK if outside /usr | Log to stdout (default); `server.tomcat.basedir` optional (default under /tmp, fine) | Port 8080 default |
| Node.js (Express) | works | ro: node install if from nvm or /opt | `--max-old-space-size` only if unsure the version respects the cgroup limit (?); run `npm ci` at build time | Port 3000 default; PM2/cluster unnecessary; native addons must be prebuilt |
| Deno | works | ro: binary if outside /usr | Pre-cache deps (`deno cache`) or `deno compile` | DENO_DIR defaults to ~/.cache/deno, now in the workdir |
| Bun | works | ro: binary if outside /usr | Install deps at build time | Install cache (~/.bun) now lands in the workdir |
| Python gunicorn / uvicorn | works | ro: venv if outside workdir (e.g. /opt) | Drop `--user`/`--group`; `--access-logfile -`, `--error-logfile -`; `--pid` (if any) to workdir; `PYTHONDONTWRITEBYTECODE=1` if code is ro; set worker count explicitly | `os.cpu_count()` reports host CPUs; `--log-syslog` fails; multiprocessing over /dev/shm works (verified) |
| PHP-FPM | works with config | ro: app code (/var/www); rw: session dir if shared | `php-fpm -F`; `pid` and `error_log` to workdir or `/proc/self/fd/2`; `listen` to a workdir socket or `127.0.0.1:9000`; remove `user`/`group`/`listen.owner`/`listen.group`; `session.save_path` (default /var/lib/php/session(s)) to workdir | `mail()` via sendmail fails (setgid postdrop) -> SMTP; negative `process.priority` fails; `error_log = syslog` fails; the web server must reach the socket |
| uWSGI | works with config | ro: venv/app if outside workdir | Drop `uid`/`gid`/`chroot`/`cap`/`cgroup`; `socket`, `pidfile`, `logto` to workdir or stdout; run one app directly, not the Debian emperor setup | Emperor tyrant mode and per-vassal uid switching need root |
| Puma (Ruby/Rails) | works | ro: Ruby if via rbenv/rvm or /opt | App dir = workdir, writable (tmp/, log/); `RAILS_LOG_TO_STDOUT=1`; `BUNDLE_PATH` in app | Native-extension gems built beforehand; assets precompiled |
| ASP.NET Kestrel (.NET) | works | ro: dotnet runtime if in /opt (/usr/lib/dotnet, /usr/share/dotnet OK) | `ASPNETCORE_URLS` | GC and processor count follow the cgroup (.NET 5+); DataProtection keys persist under ~ = workdir; diagnostics socket in private /tmp (host dotnet-trace won't find it); libicu from /usr or `InvariantGlobalization` |
| Static Go net/http binary | works | ro: binary if outside workdir/usr | Set `GOMEMLIMIT` if memory-limited | Go 1.25+ takes GOMAXPROCS from the cgroup (older: set `GOMAXPROCS`); resolver, CA certs, zoneinfo from /etc and /usr |
| Grafana | works with config | none (data in workdir) | `GF_PATHS_DATA`, `GF_PATHS_LOGS`, `GF_PATHS_PLUGINS` to workdir; `GF_LOG_MODE=console`; `--homepath /usr/share/grafana` | /etc/grafana/grafana.ini is root:grafana 0640: service user needs the grafana group; image-renderer (Chromium) needs `--no-sandbox` and is fragile |
| Prometheus | works | none (data in workdir) | `--storage.tsdb.path` (default `data/` OK; Debian /var/lib/prometheus/metrics2); `--config.file` | Prometheus 3 auto GOMAXPROCS/GOMEMLIMIT now see the cgroup; file_sd files must be mounted |

## Databases, caches and queues

| Service | Verdict | Mounts beyond $essential (ro / rw) | Must change in config / flags | Blockers & caveats |
|---|---|---|---|---|
| PostgreSQL | works with config | rw: data dir (or under workdir); ro: TLS key dir if outside /etc | `postgres -D <datadir>` directly (not `pg_ctlcluster`); `unix_socket_directories` off /var/run/postgresql; `stats_temp_directory` (<=14) off /run; log to stderr or data dir; `initdb` once as the service user | DSM uses /dev/shm (OK); `huge_pages=try` falls back; `archive_command`/`COPY ... PROGRAM` exec host tools (must be visible); no syslog; /etc/ssl/private key needs `ssl-cert` group |
| MySQL | works with config | rw: datadir; rw: secure_file_priv dir (or a workdir path) | Run `mysqld` directly; `datadir`, `socket`, `pid-file`, `log-error` (or stderr); `mysqld --initialize-insecure` once | `open_files_limit`/`max_connections` capped by inherited nofile: set `process.limits.open_files`; `memlock`, `large-pages` fail; no syslog |
| MariaDB | works with config | rw: datadir | Run `mariadbd` directly; `datadir`, `socket` (default /run/mysqld/mysqld.sock), `pid-file`, `log-error`; `mariadb-install-db --user=<svc>` | `unix_socket` auth only for the service's OS user; `auth_pam` v2 (setuid `auth_pam_tool`) fails; `memlock`, `large-pages` fail; same nofile caveat as MySQL |
| Redis | works with config | rw: `dir` (RDB/AOF) | Own config: `daemonize no`, `pidfile` off /run/redis (or omit), `logfile ""`, `dir`, `unixsocket` off /run/redis | Startup warnings: THP (rest of /sys absent), `overcommit_memory`; `maxclients` lowered if nofile low; no syslog |
| Valkey | works with config | rw: `dir` | Same as Redis | Same as Redis |
| Memcached | works | none | Omit `-u`; `-p`/`-l`; `-v` to stdout; skip Debian `start-memcached` | `-k` (mlockall) needs `process.limits.locked_memory`; `-L` large pages fall back; `-c` capped by nofile |
| MongoDB | works with config | rw: `storage.dbPath` | `storage.dbPath` (default /var/lib/mongodb or /data/db); `systemLog` to stdout or workdir file; no `pidFilePath` under /var/run; `fork: false` | WiredTiger cache: check the version reads cgroup v2 limits, else set `cacheSizeGB`; warnings for THP, NUMA, `vm.max_map_count`; FTDC /sys metrics missing; no syslog |
| Elasticsearch | works with config | rw: `path.data`, `path.logs`; rw: config dir (`ES_PATH_CONF`) | `ES_PATH_CONF` = writable copy of /etc/elasticsearch (keystore, 8.x auto-security writes certs and edits elasticsearch.yml); `path.data`, `path.logs`; `bootstrap.memory_lock: false` | Bootstrap checks: nofile >= 65535 and threads >= 4096 (set `process.limits.open_files`), host `vm.max_map_count >= 262144`; auto heap follows the JVM's cgroup view; plugins install outside the jail (/usr/share ro) |
| OpenSearch | works with config | rw: `path.data`, `path.logs`; rw: config dir (`OPENSEARCH_PATH_CONF`) | Same as Elasticsearch: writable config dir (keystore, security demo config), `path.data`, `path.logs`, `bootstrap.memory_lock: false` | Same bootstrap checks; Performance Analyzer reads /sys and /proc: partial data (?); plugins install outside the jail |
| Apache Cassandra | works with config | rw: data, commitlog, saved_caches, hints dirs; rw: log dir | `data_file_directories`, `commitlog_directory`, `saved_caches_directory`, `hints_directory`; `CASSANDRA_LOG_DIR`; `MAX_HEAP_SIZE`/`HEAP_NEWSIZE` (cassandra-env.sh computes from host /proc/meminfo); `cassandra -f` without `-p` | JNA `mlockall` fails (warning); startup checks warn on swap, `max_map_count`, nofile; JMX 7199 on host network |
| ClickHouse | works with config | rw: `path` (default /var/lib/clickhouse/), rw: log dir | `<path>`, `<tmp_path>`, `<user_files_path>`, `<format_schema_path>` on the data mount; `<logger>` to console or workdir; `--pid-file` off /run | Memory limit: check the version reads cgroup v2, else set `max_server_memory_usage`; taskstats (NET_ADMIN), `os_thread_priority` (SYS_NICE), mlock (IPC_LOCK) disabled with warnings; hwmon/EDAC/block-device metrics missing; executable UDFs exec host programs |
| InfluxDB | works with config | rw: data dir | v2: default ~/.influxdbv2 now lands in workdir; deb config paths (/var/lib/influxdb) via `--bolt-path`, `--engine-path`; v1: `[meta] dir`, `[data] dir`, `wal-dir`; v3 Core: `--object-store file --data-dir <path>` | Logs to stdout; set `GOMEMLIMIT` if memory-limited |
| etcd | works | rw: `--data-dir` (default `<name>.etcd` in workdir) | `--data-dir` if using distro /var/lib/etcd; listen/advertise URLs | fsync-heavy: data on real disk; set `GOMEMLIMIT` if memory-limited |
| Consul | works | rw: `data_dir` | `data_dir` (package config uses /opt/consul) | DNS on 8600 (:53 needs `net_bind_service`); script checks exec host programs; docker checks need the socket; transparent proxy (iptables) impossible; `enable_syslog` impossible |
| ZooKeeper | works with config | rw: `dataDir` (+ `dataLogDir`); rw: log dir | `dataDir` (sample `/tmp/zookeeper` is wiped every start, MUST change); `ZOO_LOG_DIR`; `zkServer.sh start-foreground` | AdminServer binds 8080 on host network (`admin.serverPort` or `admin.enableServer=false`) |
| Apache Kafka (KRaft) | works with config | rw: `log.dirs`; rw: `LOG_DIR` | `log.dirs` (sample `/tmp/kraft-combined-logs` is wiped every start, MUST change); `LOG_DIR` if Kafka home is ro; `kafka-storage.sh format` once | Needs high nofile (set `process.limits.open_files`) and host `vm.max_map_count` for many partitions |
| RabbitMQ | works with config | rw: mnesia base dir; rw: log dir | `RABBITMQ_MNESIA_BASE`, `RABBITMQ_LOG_BASE` (or `log.console = true`); `RABBITMQ_ENABLED_PLUGINS_FILE` to a writable path (default /etc/rabbitmq/enabled_plugins) | `~/.erlang.cookie` now in workdir (CLI tools need the same cookie); starts `epmd`, which may reuse a host epmd on 4369 (?); memory watermark: check it reads cgroup v2 limits, else set `vm_memory_high_watermark.absolute` (?) |
| NATS | works | rw: JetStream `store_dir` | `jetstream { store_dir: ... }` (default under the OS temp dir = /tmp, wiped every start) | JetStream `max_mem` default from RAM (?): set explicitly; set `GOMEMLIMIT` if memory-limited |
| Eclipse Mosquitto | works with config | rw: `persistence_location` | Debian config: `pid_file` (/run/mosquitto), `persistence_location` (/var/lib/mosquitto/), `log_dest stdout`/`stderr` | `log_dest syslog` impossible; TLS keys must be readable by the service user |
| MinIO | works | rw: data drive path(s) | `minio server <path>` | `--certs-dir` default (~/.minio/certs) now in workdir; O_DIRECT: data on a real filesystem, not tmpfs; memory sizing should now see the cgroup limit (?) |
| CockroachDB | works | rw: `--store` (default `cockroach-data` in workdir) | `--certs-dir` (default ~/.cockroach-certs, now in workdir) or `--insecure` | `--cache`/`--max-sql-memory` percentages: check the version reads cgroup v2 limits, else give absolute sizes; warns on low nofile |
| Neo4j | works with config | rw: data, logs, run, plugins, import dirs (package /var/lib/neo4j, /var/log/neo4j) | `NEO4J_CONF` if config must be edited; `server.directories.data`, `.logs`, `.run`, `.plugins`, `.import` (5.x); `neo4j console` | Warns on nofile < 40000; page cache: check it reads cgroup v2 limits, else set `server.memory.pagecache.size` |
| Apache Solr | works with config | rw: `SOLR_HOME` (/var/solr), `SOLR_LOGS_DIR`; ro: install (/opt/solr) | Copy of `solr.in.sh`: `SOLR_HOME`, `SOLR_PID_DIR`, `SOLR_LOGS_DIR`, `SOLR_HEAP`; `bin/solr start -f`; `SOLR_ULIMIT_CHECKS=false` if rlimits low | bin/solr execs bash, ps/lsof (?); embedded ZK writes under SOLR_HOME |
| Apache Pulsar | works with config | rw: data (standalone `data/` or BookKeeper journal/ledger dirs, metadata dirs); rw: `PULSAR_LOG_DIR`; ro: install | Data dirs in `conf/standalone.conf`/`bookkeeper.conf`; `PULSAR_LOG_DIR`; one jail service per component | Functions "process" runtime execs java/python (must be visible); Kubernetes runtime N/A |
| ScyllaDB | not suitable (?) | rw: data/commitlog; ro: /etc/scylla.d | Would need `--developer-mode 1`, explicit `--smp`/`--memory`, `--lock-memory 0` (?) | Seastar expects /sys (hwloc topology, /sys/block), large `fs.aio-max-nr`, memlock, high nofile, XFS; `scylla_setup`/`perftune.py` need root; dev mode loses the tuning that is the point |

## Network and infrastructure

| Service | Verdict | Mounts beyond $essential (ro / rw) | Must change in config / flags | Blockers & caveats |
|---|---|---|---|---|
| BIND named | works with config | rw: zone/journal dir (or workdir); ro: keys outside /etc | No `-u`; `-g` (foreground, stderr) or `-f` + a stderr/file logging channel; `options { directory` (default /var/cache/bind, /var/named) to workdir; `pid-file`, `session-keyfile` (default /run/named) to workdir; `net_bind_service` for :53 | Dynamic zones / DNSSEC signing / `rndc addzone` write next to zone files -> rw; default syslog logging lost |
| Unbound | works with config | rw: workdir only | `chroot: ""`; `username: ""`; `do-daemonize: no`; `pidfile:` workdir; `use-syslog: no` (+ `logfile: ""`); `auto-trust-anchor-file:` copy of root.key in workdir; `net_bind_service` for :53 | `unbound-control-setup` writes into /etc/unbound -> generate into workdir and set `server-key-file` etc.; `so-rcvbuf` above rmem_max warns (needs NET_ADMIN) |
| dnsmasq | partial | rw: workdir (leases) | `-k`; no `--user`/`--group`; `--pid-file=` (empty or workdir); `--log-facility=-`; `--dhcp-leasefile=` workdir; `net_bind_service` for :53/:69 | DNS forwarder **verified** (`-k -p PORT --conf-file=/dev/null --pid-file= --log-facility=-`); TFTP works; **DHCP/RA lost** (NET_ADMIN/NET_RAW, port 67) |
| CoreDNS | works | ro: zone files / Corefile outside workdir | `-conf` path; `net_bind_service` for :53 (or high port) | Go 1.25+ builds take GOMAXPROCS from the cgroup; `kubernetes` plugin only with in-cluster creds mounted |
| PowerDNS Authoritative | works with config | rw: sqlite DB dir (gsqlite3); ro: zone/bind backend files | `--guardian=no --daemon=no --disable-syslog --write-pid=no`; no `setuid`/`setgid`/`chroot`; `socket-dir=` workdir (default /run/pdns); `net_bind_service` for :53 | gsqlite3 needs rw on the DB dir |
| chrony | not suitable | rw: driftfile/NTS dir | Server-only would need `-x` + `-U` + `-d`; `pidfile`, `driftfile`, `ntsdumpdir`, `bindcmdaddress` to workdir; `net_bind_service` for :123 | Clock discipline needs CAP_SYS_TIME; refclocks need devices/PPS; HW timestamping needs NET_ADMIN (a pure NTP server via `-x -U` is possible, value ?) |
| OpenSSH sshd | not suitable | - | - | Privilege separation, setuid to login user, PAM/shadow, `ChrootDirectory`; no /dev/pts -> no PTYs; no utmp/wtmp |
| Postfix | not suitable | - | - | `master` must start as root; chroot'd services, setgid `postdrop`, `local(8)` setuid per recipient, fixed-owner queue in /var/spool/postfix |
| Exim | partial (?) | rw: spool dir (or set `spool_directory`) | Service user must be `exim_user` so `-bd` is allowed; `-bdf -q30m`; `log_file_path` to a workdir file; `spool_directory`; `deliver_drop_privilege = true`; `net_bind_service` for :25 | setuid-root ignored -> no delivery to other users' mailboxes, no `.forward`; OK as relay/smarthost or single-uid virtual mailboxes |
| Dovecot | works with config | rw: mail storage (single uid), `state_dir`; ro: TLS certs | `default_login_user` / `default_internal_user` = service user; `base_dir`, `state_dir` to workdir; `log_path = /dev/stderr`; no `chroot`; `net_bind_service` for 143/993/110/995; `dovecot -F` | Only virtual users on one uid; PAM/shadow auth and system-user mailboxes impossible |
| OpenVPN | not suitable | - | - | Needs /dev/net/tun and CAP_NET_ADMIN |
| WireGuard (wg-quick) / wireguard-go | not suitable | - | - | CAP_NET_ADMIN (netlink, routes); wireguard-go needs /dev/net/tun; wg-quick writes /etc |
| Keepalived | not suitable | - | - | VRRP needs CAP_NET_RAW + CAP_NET_ADMIN (VIPs, IPVS) |
| Samba smbd | not suitable | - | - | Impersonates each user (setuid/setgroups); root-owned tdbs in /var/lib/samba |
| vsftpd | partial | rw/ro: FTP root; rw: log dir (or workdir) | `run_as_launching_user=YES`; `listen=YES`; `background=NO`; `isolate=NO`, `isolate_network=NO`; `seccomp_sandbox=NO` (?); `syslog_enable=NO`, `vsftpd_log_file`/`xferlog_file` to workdir; `pasv_min_port`/`pasv_max_port`; `net_bind_service` for :21 | No chroot, no per-user login (PAM/shadow): effectively serves the launching user's files only; active-mode port 20 needs `net_bind_service` |
| ProFTPD | partial (?) | rw: FTP root; rw: scoreboard/log dir (workdir) | No `User`/`Group`; `ServerType standalone`; `-n`; `ScoreboardFile`, `PidFile`, `DelayTable`, `SystemLog`/`TransferLog` to workdir; `WtmpLog off`; `AuthOrder mod_auth_file.c` + `AuthUserFile`; `net_bind_service` for :21 | System-user auth and per-user uid switching lost; `DefaultRoot` cannot chroot |
| Tor relay | works with config | rw: DataDirectory (can be workdir) | Skip distro `--defaults-torrc` or override: `DataDirectory`, `PidFile`, `ControlSocket`/`CookieAuthFile` to workdir; no `User`; `RunAsDaemon 0`; `Log notice stdout`; ORPort 9001 or `net_bind_service` for 443 | `Sandbox 1` fine; identity keys need a persistent workdir; `ConnLimit` warnings if nofile low (set `process.limits.open_files`) |
| coturn (TURN) | works with config | rw: userdb dir (or workdir); ro: TLS certs | `--log-file stdout`, `--simple-log`; `--pidfile` workdir; `--userdb` in workdir; no `--proc-user`/`--proc-group`; `min-port`/`max-port` | NOFILE raise capped by the hard limit; `--no-cli` or bind CLI locally |
| Asterisk | works with config | rw: spool/lib/log/run dirs (or all in workdir); ro or rw: /etc/asterisk | `asterisk -f` (no `-c`, `-U`/`-G`, `-p`); asterisk.conf `astrundir`, `astspooldir`, `astlogdir`, `astdbdir`, `astvarlibdir` to workdir; rw `astetcdir` copy if GUI/AMI writes config | DAHDI/analog/PRI cards unavailable; realtime priority (`-p`) needs SYS_NICE; attach `asterisk -r` from the host via the control socket; AGI scripts must be mounted |
| FreeRADIUS | works with config | rw: logdir/db_dir/run_dir (workdir) | Comment out `user`/`group`; `radiusd -f -l stdout`; `logdir`, `run_dir`, `db_dir` to workdir; pre-generate EAP certs | /etc/raddb typically 640 root:radiusd -> service user needs that group; `unix`/PAM auth lost; `ntlm_auth` needs the winbind pipe mounted (?) |
| OpenLDAP slapd | works with config | rw: DB dir or workdir; rw: copy of cn=config dir for `-F` | No `-u`/`-g`; `-d <level>`; `-F` workdir/slapd.d (slapd rewrites cn=config) or `-f slapd.conf`; `olcPidFile`/`olcArgsFile` to workdir; `-h "ldap:/// ldapi://<urlencoded workdir path>"`; `net_bind_service` for 389/636 | Default ldapi socket in /run/slapd unavailable -> relocate |
| MIT Kerberos KDC | works with config | rw: KDC DB dir (incl. stash) | `krb5kdc -n`; kdc.conf `database_name`, `key_stash_file`, `acl_file`; `[logging] kdc = STDERR`; `net_bind_service` for :88 (kadmind :464/:749 likewise) | DB is written (lockout, lock files) -> rw; kadmind is a separate service; non-root KDC fine if DB files owned by the service user (?) |
| rsyslog | partial | rw: output log dir (or workdir) | `rsyslogd -n -i <workdir>/rsyslogd.pid`; `global(workDirectory=...)` to workdir; drop `imklog`, `imuxsock`, `imjournal`; no `$PrivDropToUser`; `net_bind_service` for 514 | Works as a **network** collector (imtcp/imudp/imrelp). Lost: host-local collection (/dev/log, kernel log, journal) |
| HashiCorp Vault | works with config | rw: storage path (workdir fine); ro: TLS certs, `plugin_directory` | `process.limits.locked_memory: unlimited` (or `disable_mlock = true`); `storage "raft" { path = ... }` in workdir; `listener` on 8200; audit `file` to workdir or `stdout` | Without mlock secrets may hit swap: set `process.limits.locked_memory` (e.g. `unlimited`) and drop `disable_mlock`, or disable swap; plugins must be mounted |
| Pi-hole FTL | partial (?) | rw: /etc/pihole via a writable `jail_mounts` target; rw: log dir; ro: /opt/pihole for CLI/gravity | `pihole-FTL no-daemon` (?); move `files.pid`, `files.log.ftl`, `files.database` to workdir/rw mounts; disable DHCP; `net_bind_service` for 53/80/443 | DNS blocking + API/web work; DHCP lost; ICMP, nice, chown features fail; run `pihole -g` / updater outside the jail |

## Applications, observability and CI

| Service | Verdict | Mounts beyond $essential (ro / rw) | Must change in config / flags | Blockers & caveats |
|---|---|---|---|---|
| Grafana Loki | works | ro: binary if under /opt; rw: data dir (or workdir) | `-config.file`; `common.path_prefix`, `compactor.working_directory`, `ruler.rule_path` to workdir | Example/package configs use /tmp/loki, wiped every start: move them; Go 1.25+ builds take GOMAXPROCS from the cgroup; set `GOMEMLIMIT` if memory-limited |
| Prometheus Alertmanager | works | rw: storage dir or workdir | `--storage.path` (default `data/` OK); `--cluster.listen-address=""` if single node | Silences/nflog lost if storage is under /tmp |
| node_exporter | not suitable | - | - | Host metrics are its purpose. /sys cannot be mounted into a jail (reserved), so hwmon, thermal, cpufreq, netclass, power are lost; filesystem collector sees jail mounts, process counts cover only the jail, no D-Bus for systemd. Run it unjailed |
| Telegraf | partial | rw: /var/run/docker.sock for docker input | `[agent] logfile = ""`; `inputs.ping` `method = "native"` | Outputs and network inputs fine; system inputs that need /sys lost (cannot be mounted); `disk`/`diskio`/`procstat`/`processes` see only the jail; `smart`/`ipmi` need root; native ICMP needs host `ping_group_range` (?). Host metrics: run unjailed |
| Jenkins | works with config | rw: JENKINS_HOME (e.g. /var/lib/jenkins); ro: JDK if in /opt; tool dirs used by builds | `JENKINS_HOME`; `--webroot=<workdir>/war`; `--httpPort` | Builds on the built-in node run in the jail: no sudo, package installs or Docker (unless socket mounted); prefer external agents |
| GitLab (Omnibus) | not suitable | - | - | `gitlab-ctl reconfigure` runs as root, writes /etc/gitlab, /opt/gitlab, /var/opt/gitlab, sysctls; runit under several users; bundled sshd |
| Gitea / Forgejo | works with config | rw: work path (repos, data, app.ini); ro: binary dir; rw: /var/run/postgresql if local DB socket | `--work-path`, `--config` to writable app.ini; `[server] APP_DATA_PATH`; `[repository] ROOT`; `[log] MODE = console`; `[server] START_SSH_SERVER = true`, `SSH_LISTEN_PORT` (2222, or 22 with `net_bind_service`) | Refuses root anyway; host OpenSSH + `gitea serv` would bake jail paths into hooks: use the built-in SSH |
| Nextcloud (PHP-FPM) | works with config | ro/rw: app root (`config/`, `apps/` rw for installer/app store); rw: data dir; rw: socket dir shared with web server | `php-fpm -F -y <conf> -c <php.ini>`; `pid` to workdir; `error_log = /proc/self/fd/2`; `listen` to workdir socket or 127.0.0.1:9000; drop `user`/`group`; `session.save_path`, `upload_tmp_dir`; config.php `datadirectory`, `tempdirectory`; mail mode smtp | Web server runs outside; `cron.php` needs a separate jailed timer service; `mail()` via sendmail fails |
| WordPress (PHP-FPM) | works with config | rw: wp-content; ro: rest of docroot (rw for core auto-updates); rw: socket dir shared with web server | Same php-fpm changes as Nextcloud; `WP_TEMP_DIR` optional; consider `DISABLE_WP_CRON` + jailed timer | `mail()` fails -> SMTP plugin; web server stays outside |
| Keycloak | works with config | ro: install dir (/opt/keycloak) after build; rw: `data/` | `kc.sh build` beforehand, then `kc.sh start --optimized`; `--http-port`/`--https-port` | MaxRAMPercentage heap now relative to the cgroup limit; a build writes into the install dir |
| HashiCorp Nomad | partial | rw: `data_dir`; ro: config dir | `data_dir`; `server { enabled = true }` only | Server agents work. Client agents not suitable: exec/java drivers need root, chroot, cgroup management and mounts; run clients unjailed as root |
| Mattermost | works with config | rw: `config/`, `data/`, `logs/`, `plugins/`, `client/plugins/` (or whole /opt/mattermost) | `MM_CONFIG`; `FileSettings.Directory`; `LogSettings.EnableFile=false` or a workdir path | Server rewrites config.json and unpacks plugin webapps, so those dirs must be writable |
| Jupyter Server / JupyterHub | partial | ro: venv/conda env (e.g. /opt/conda); rw: notebook dir | `--ServerApp.terminals_enabled=False` | Jupyter dirs under ~ now land in workdir. No PTYs, so web terminals fail; kernels and notebooks work. JupyterHub with PAM + LocalProcessSpawner/sudospawner not suitable; Hub only with OAuth + Docker/K8s spawner (?) |
| Apache Airflow | works with config | rw: AIRFLOW_HOME shared by all components; ro: venv | `AIRFLOW_HOME`; `[logging] base_log_folder`; Local/Celery executor with external Postgres | One jailed service per component on a shared rw mount; `run_as_user` (sudo) fails; host tools must be in /usr or mounted |
| Apache Superset | works with config | rw: SUPERSET_HOME; ro: venv | `SUPERSET_HOME`, `SUPERSET_CONFIG_PATH`; gunicorn bind; Celery workers as separate services | Alerts/reports/thumbnails via headless Chromium likely need `--no-sandbox` via `WEBDRIVER_OPTION_ARGS` (?) |
| n8n | works | rw: user folder; ro: node + n8n install if in /opt | `N8N_USER_FOLDER`; `N8N_PORT`; `NODE_OPTIONS=--max-old-space-size=...` only if unsure (?) | Execute Command node sees only /usr tools, no sudo |
| Home Assistant | partial | rw: config dir; rw: venv if deps install at runtime; rw: /run/dbus for Bluetooth (?) | `hass -c <dir>`; pre-install deps or keep venv writable | No serial/USB sticks (Zigbee/Z-Wave), Bluetooth needs NET_RAW/NET_ADMIN, DHCP discovery needs raw sockets, System Monitor hardware data needs /sys; cloud/LAN integrations work |
| Jellyfin | partial | rw: data, config, cache, log dirs; ro: media libraries | `--datadir`, `--configdir`, `--cachedir`, `--logdir` (package defaults in /var/lib, /etc (written), /var/cache, /var/log) | No /dev/dri or /dev/nvidia*: software transcoding only; DLNA multicast OK |
| Minecraft Java server | works | ro: JDK if in /opt | `eula.txt`; `enable-rcon` for console | Writes world and server.properties to workdir; avoid `-XX:+UseLargePages` |
| Odoo | works with config | rw: data dir; ro: addons paths; ro: install if /opt | `--data-dir` (default ~/.local/share/Odoo, now in workdir; package config uses /var/lib/odoo); `--logfile` unset; `--db_host` TCP or mount /var/run/postgresql | Refuses root anyway; /etc/odoo/odoo.conf read-only, so `-s` fails |
| Discourse | not suitable | - | - | Only supported install is discourse_docker (needs Docker/root, bundles nginx, Postgres, Redis under runit) |
| Sentry (self-hosted) | not suitable | - | - | docker-compose stack of dozens of containers; no supported bare-metal install |
| Uptime Kuma | works | rw: data dir; ro: node/app install | `DATA_DIR`; `UPTIME_KUMA_PORT` | Ping monitor needs host `ping_group_range` for unprivileged ICMP (fails if it relies on setuid/file caps) (?); Docker monitors need the socket; browser monitor: Chromium sandbox caveat |
| Vaultwarden | works | rw: data folder; ro: web-vault dir | `DATA_FOLDER`; `WEB_VAULT_FOLDER`; `ROCKET_ADDRESS`/`ROCKET_PORT` | Use SMTP, not `USE_SENDMAIL` |
| Matrix Synapse | works with config | rw: data dir (media store, sqlite) | `pid_file`, `media_store_path`, `log_config` with a console handler (deb's log.yaml writes /var/log/matrix-synapse); `--config-path`; generate the signing key once outside | Workers are separate jailed services sharing a rw media mount |

## Not suitable: what to use instead

- **Needs root or user impersonation** (OpenSSH sshd, Postfix, Samba, GitLab Omnibus): run as a
  plain, non-jailed processmaster service or a host systemd service. For GitLab, use the official
  container image as a processmaster container service (podman).
- **Needs `CAP_NET_ADMIN`/`CAP_NET_RAW`, TUN or `CAP_SYS_TIME`** (OpenVPN, WireGuard, Keepalived,
  chrony): run on the host as a plain non-jailed service (or the distro's own unit).
- **Needs host `/sys` and host process visibility** (node_exporter, host-metrics Telegraf, Nomad
  clients): run unjailed.
- **Hardware-tuned engine** (ScyllaDB): a plain non-jailed service on a dedicated host, or the
  official container image.
- **Shipped as a container stack** (Discourse, Sentry self-hosted): run their official containers
  through processmaster's podman container support.
