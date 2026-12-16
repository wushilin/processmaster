#![allow(private_interfaces)]

use serde::{Deserialize, Serialize};
use std::path::Path;
use std::path::PathBuf;
use std::time::UNIX_EPOCH;
use chrono::{Local, NaiveDate, NaiveDateTime, TimeZone};

// ---------------- Restart strategy (used by processmaster supervisor) ----------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestartConfig {
    #[serde(default)]
    pub policy: RestartPolicy,
    #[serde(default = "default_restart_backoff_ms")]
    pub restart_backoff_ms: u64,
    #[serde(default)]
    pub tolerance: RestartTolerance,
}

fn default_restart_backoff_ms() -> u64 {
    1000
}

impl Default for RestartConfig {
    fn default() -> Self {
        Self {
            policy: RestartPolicy::default(),
            restart_backoff_ms: default_restart_backoff_ms(),
            tolerance: RestartTolerance::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestartTolerance {
    #[serde(default = "default_tolerance_max_restarts")]
    pub max_restarts: usize,
    /// Window duration in milliseconds.
    #[serde(default = "default_tolerance_duration_ms", deserialize_with = "deserialize_duration_ms")]
    pub duration: u64,
}

fn default_tolerance_max_restarts() -> usize {
    3
}
fn default_tolerance_duration_ms() -> u64 {
    3 * 60_000
}

impl Default for RestartTolerance {
    fn default() -> Self {
        Self {
            max_restarts: default_tolerance_max_restarts(),
            duration: default_tolerance_duration_ms(),
        }
    }
}

fn deserialize_duration_ms<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error as _;
    let v = serde_yaml::Value::deserialize(deserializer)?;
    match v {
        serde_yaml::Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| D::Error::custom("duration must be a positive integer (ms)")),
        serde_yaml::Value::String(s) => parse_duration_str(&s).map_err(D::Error::custom),
        _ => Err(D::Error::custom(
            "duration must be an integer milliseconds or string like \"1m\"",
        )),
    }
}

fn parse_duration_str(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("empty duration".to_string());
    }
    // e.g. 1000ms, 10s, 1m, 2h
    let mut idx = 0usize;
    for (i, ch) in t.char_indices() {
        if !(ch.is_ascii_digit() || ch == '.') {
            idx = i;
            break;
        }
    }
    if idx == 0 {
        return Err(format!("invalid duration: {s}"));
    }
    let (num_s, unit_s) = t.split_at(idx);
    let num: f64 = num_s.parse().map_err(|e| format!("invalid duration number: {e}"))?;
    if num < 0.0 {
        return Err("duration must be >= 0".to_string());
    }
    let unit = unit_s.trim().to_ascii_lowercase();
    let mult: f64 = match unit.as_str() {
        "ms" => 1.0,
        "s" => 1000.0,
        "m" => 60_000.0,
        "h" => 3_600_000.0,
        _ => return Err(format!("unknown duration unit {unit_s:?} (use ms/s/m/h)")),
    };
    let ms = (num * mult).round();
    // `as u64` saturates silently; reject anything that is not a sane duration instead.
    if !ms.is_finite() || ms > MAX_DURATION_MS as f64 {
        return Err(format!("duration {s:?} is out of range (max 30 days)"));
    }
    Ok(ms as u64)
}

/// Upper bound for configured durations and delays. Larger values overflow
/// `Instant + Duration` (a panic) or `as i64` conversions further down.
pub(crate) const MAX_DURATION_MS: u64 = 30 * 24 * 3_600_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RestartPolicy {
    /// String form like "never" or "always"
    String(String),
}

impl Default for RestartPolicy {
    fn default() -> Self {
        RestartPolicy::String("always".to_string())
    }
}

impl RestartPolicy {
    pub fn parsed(&self) -> anyhow::Result<RestartPolicyParsed> {
        let RestartPolicy::String(s) = self;
        let t = s.trim().to_ascii_lowercase();
        if t == "never" {
            return Ok(RestartPolicyParsed::Never);
        }
        if t == "always" {
            return Ok(RestartPolicyParsed::Always);
        }
        anyhow::bail!("unknown restart.policy: {s:?} (supported: \"never\" | \"always\")");
    }
}

#[derive(Debug, Clone)]
pub enum RestartPolicyParsed {
    Never,
    Always,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogRotation {
    Minutely,
    Hourly,
    Daily,
    Weekly,
    Monthly,
    None,
}

fn default_log_rotation() -> LogRotation {
    LogRotation::Daily
}

fn default_stop_command_stdout_path() -> Option<PathBuf> {
    Some("./logs/stop_command_stdout.log".into())
}

fn default_stop_command_stderr_path() -> Option<PathBuf> {
    Some("./logs/stop_command_stderr.log".into())
}

fn default_rotation_max_age_ms() -> u64 {
    // 30 days
    30 * 24 * 60 * 60 * 1000
}

fn default_rotation_backups() -> usize {
    10
}

fn default_log_compression_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum LogRotationMode {
    Time,
    #[default]
    Size,
}


fn default_rotation_size() -> String {
    // Accepts base10 suffixes; "10m" => 10 MB.
    "10m".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppDefinition {
    pub application: String,

    /// Required: working directory for the job.
    pub working_directory: PathBuf,

    /// Optional: path to stdout log file (absolute or relative to working_directory).
    #[serde(default)]
    pub log_stdout: Option<PathBuf>,
    /// Optional: path to stderr log file (absolute or relative to working_directory).
    #[serde(default)]
    pub log_stderr: Option<PathBuf>,

    /// Optional: where to redirect `stop_command` stdout (absolute or relative to working_directory).
    /// If unset, stop_command stdout is discarded.
    #[serde(default)]
    pub stop_command_stdout: Option<PathBuf>,
    /// Optional: where to redirect `stop_command` stderr (absolute or relative to working_directory).
    /// If unset, stop_command stderr is discarded.
    #[serde(default)]
    pub stop_command_stderr: Option<PathBuf>,

    /// Optional: additional log files the application writes to (absolute or relative to working_directory).
    #[serde(default)]
    pub alt_log_file_hint: Vec<PathBuf>,

    /// Command argv list (same shape as stop_command).
    pub start_command: Vec<String>,

    /// Environment variables for the service.
    /// Values may be plain strings or indirections like `@file://...`, `@base64://...`, `@hex://...`.
    #[serde(default)]
    pub environment: Vec<EnvironmentVar>,

    /// Inherit the daemon's own environment instead of starting from a minimal base.
    ///
    /// Default false. Services normally get only PATH/HOME/USER/LOGNAME/SHELL plus
    /// whatever `environment:` declares, so secrets in the daemon's environment (systemd
    /// `Environment=`, an operator's exported tokens) are not handed to every service.
    /// Set true only for a service that genuinely needs something exported globally.
    #[serde(default)]
    pub inherit_environment: bool,

    /// Optional restart strategy configuration.
    #[serde(default)]
    pub restart: Option<RestartConfig>,

    #[serde(default)]
    pub stop_signal: Option<String>,

    #[serde(default)]
    /// Command argv list.
    pub stop_command: Option<Vec<String>>,

    /// How long to wait (in ms) for the app to exit after stop_command / stop_signal before force-kill.
    #[serde(default = "default_stop_grace_period_ms")]
    pub stop_grace_period_ms: u64,

    /// CPU limit, e.g. "100m" or "1.5"
    #[serde(default)]
    pub max_cpu: Option<String>,

    /// Memory limit, e.g. "4GiB"
    #[serde(default)]
    pub max_memory: Option<String>,

    /// Swap limit, e.g. "0" (default no swap)
    #[serde(default)]
    pub max_swap: Option<String>,

    /// Optional: cgroup v2 pids.max, the most processes and threads the service may have
    /// at once. Contains a fork bomb to its own cgroup.
    #[serde(default)]
    pub max_pids: Option<u64>,

    /// Optional: cgroup v2 io.weight (1..=10000). Proportional I/O share under contention.
    #[serde(default)]
    pub io_weight: Option<u16>,

    /// Optional: cgroup v2 io.max bandwidth cap (per block device).
    ///
    /// Example:
    ///   io_bandwidth:
    ///     - device: "253:8"
    ///       max_read_bytes_per_second: 75MiB   # rbps
    ///       max_write_bytes_per_second: 75MiB  # wbps
    ///       max_read_iops: 5000                # riops (optional)
    ///       max_write_iops: 2000               # wiops (optional)
    #[serde(default)]
    pub io_bandwidth: Option<IoBandwidthConfig>,

    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub group: Option<String>,

    /// Rotation mode for logs.
    #[serde(default)]
    pub rotation_mode: LogRotationMode,
    /// Time-based rotation frequency (only used when rotation_mode=time).
    #[serde(default = "default_log_rotation")]
    pub rotation_frequency: LogRotation,
    /// Time-based rotation max age (only used when rotation_mode=time).
    #[serde(default = "default_rotation_max_age_ms")]
    pub rotation_max_age_ms: u64,
    /// Size-based rotation threshold in bytes (only used when rotation_mode=size).
    #[serde(default)]
    pub rotation_size_bytes: Option<u64>,
    /// Size-based rotation backups to keep (only used when rotation_mode=size).
    #[serde(default)]
    pub rotation_backups: Option<usize>,

    /// Whether to compress rotated log files (best-effort using `gzip`).
    #[serde(default = "default_log_compression_enabled")]
    pub log_compression_enabled: bool,

    #[serde(default = "default_enabled")]
    pub enabled: bool,

    /// Whether boot/reconcile starts this service. Manual starts are unaffected.
    #[serde(default = "default_auto_start")]
    pub auto_start: bool,

    /// Cron schedule (5-field: `min hour day-of-month month day-of-week`).
    /// Minimum resolution is one minute (processmaster evaluates schedules on minute boundaries).
    #[serde(default)]
    pub schedule: Option<String>,
    /// Optional: do not trigger scheduled runs before this local time.
    /// Supports: "YYYY-MM-DD" or "YYYY-MM-DD HH:MM:SS".
    #[serde(default)]
    pub schedule_not_before_ms: Option<i64>,
    /// Optional: do not trigger scheduled runs after this local time.
    /// Supports: "YYYY-MM-DD" or "YYYY-MM-DD HH:MM:SS".
    #[serde(default)]
    pub schedule_not_after_ms: Option<i64>,
    /// Optional: maximum runtime per scheduled run (ms). If exceeded, daemon will attempt an OverTimeStop.
    /// Default: None (never).
    #[serde(default)]
    pub schedule_max_time_per_run_ms: Option<u64>,

    /// Optional: provisioning actions applied once per working_directory, guarded by `.pm_provisioned`.
    #[serde(default)]
    pub provisioning: Vec<ProvisioningEntry>,

    /// Set for container services: `start_command` is then only descriptive and the
    /// service runs `podman run` built from this spec.
    #[serde(default)]
    pub container: Option<crate::pm::container::ContainerSpec>,

    /// Set for jailed services (`process.jail: true`).
    #[serde(default)]
    pub jail: Option<crate::pm::jail::JailSpec>,

    /// `process.net_bind_service`: start the service with `CAP_NET_BIND_SERVICE` as an
    /// ambient capability (bind ports below 1024 as a non-root user; works in a jail).
    #[serde(default)]
    pub net_bind_service: bool,

    /// `process.limits`: per-process resource limits (setrlimit), soft = hard.
    #[serde(default)]
    pub limits: ProcessLimits,

    #[serde(skip)]
    pub source_file: Option<PathBuf>,

    /// Last modified time of `source_file` (ms since UNIX epoch), if known.
    /// Used for "update defs then restart modified services" semantics.
    #[serde(skip)]
    pub source_mtime_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct IoBandwidthConfig(pub Vec<IoBandwidthRule>);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IoBandwidthRule {
    /// Block device identifier (major:minor), e.g. "253:8".
    ///
    /// This is written into cgroup v2 `io.max` exactly as provided.
    pub device: String,
    /// Optional cap for reads (rbps). Human size allowed (e.g. 75MiB, 10MB).
    #[serde(default)]
    pub max_read_bytes_per_second: Option<String>,
    /// Optional cap for writes (wbps). Human size allowed (e.g. 75MiB, 10MB).
    #[serde(default)]
    pub max_write_bytes_per_second: Option<String>,
    /// Optional cap for read IOPS (riops).
    #[serde(default)]
    pub max_read_iops: Option<u64>,
    /// Optional cap for write IOPS (wiops).
    #[serde(default)]
    pub max_write_iops: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisioningEntry {
    /// Target path (absolute or relative to `working_directory`).
    pub path: PathBuf,
    #[serde(default)]
    pub ownership: Option<ProvisioningOwnership>,
    /// File mode (octal), e.g. 0700. Applies to this path only (not recursive).
    #[serde(default, deserialize_with = "deserialize_mode_octal_opt")]
    pub mode: Option<u32>,
    /// Apply `cap_net_bind_service` file capability to this path (requires root / CAP_SETFCAP).
    #[serde(default)]
    pub add_net_bind_capability: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisioningOwnership {
    /// Owner username (or numeric id as string). Default: none.
    #[serde(default)]
    pub owner: Option<String>,
    /// Group name (or numeric id as string). Default: none.
    #[serde(default)]
    pub group: Option<String>,
    /// If true, apply ownership recursively under `path` (best-effort; symlinks are not followed).
    #[serde(default)]
    pub recursive: bool,
}

fn deserialize_mode_octal_opt<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error as _;
    let v = Option::<serde_yaml::Value>::deserialize(deserializer)?;
    let Some(v) = v else { return Ok(None) };
    let mode = parse_mode_value(v).map_err(D::Error::custom)?;
    // Provisioning runs as root against files the service user can usually replace,
    // and it is re-applied automatically whenever a target changes. A setuid/setgid
    // bit would therefore be stamped onto whatever binary the service swaps in.
    if let Some(m) = mode
        && m & 0o6000 != 0 {
            return Err(D::Error::custom(format!(
                "mode 0o{m:o} sets setuid/setgid; provisioning refuses those bits"
            )));
        }
    Ok(mode)
}

fn parse_mode_value(v: serde_yaml::Value) -> Result<Option<u32>, String> {
    match v {
        serde_yaml::Value::Number(n) => {
            let u = n
                .as_u64()
                .ok_or_else(|| "mode must be a non-negative integer or octal string like \"0700\"".to_string())?;
            // Shared with the socket mode: unquoted YAML integers are decimal, but a
            // file mode is octal by convention. See config::parse_mode_number.
            crate::pm::config::parse_mode_number(u)
                .map(Some)
                .map_err(|e| e.to_string())
        }
        serde_yaml::Value::String(s) => {
            if s.trim().is_empty() {
                return Ok(None);
            }
            crate::pm::config::parse_mode_str(&s)
                .map(Some)
                .map_err(|e| e.to_string())
        }
        _ => Err("mode must be an integer or octal string like \"0700\"".to_string()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentVar {
    pub name: String,
    pub value: String,
}

/// `process.environment` accepts two forms:
///
/// ```yaml
/// environment:                # map form
///   FOO: bar
///   PORT: 8080                # numbers and booleans are taken as their YAML text
///   TOKEN: "@file:///etc/secret"
/// environment:                # list form (original)
///   - name: FOO
///     value: bar
/// ```
///
/// The map form keeps file order. Duplicate keys are rejected by the YAML parser.
pub(crate) fn deserialize_environment<'de, D>(deserializer: D) -> Result<Vec<EnvironmentVar>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error as _;
    let v = serde_yaml::Value::deserialize(deserializer)?;
    match v {
        serde_yaml::Value::Null => Ok(vec![]),
        serde_yaml::Value::Sequence(_) => serde_yaml::from_value(v).map_err(D::Error::custom),
        serde_yaml::Value::Mapping(m) => m
            .into_iter()
            .map(|(k, val)| {
                let name = match k {
                    serde_yaml::Value::String(s) => s,
                    other => {
                        return Err(D::Error::custom(format!(
                            "environment: variable names must be strings, got {other:?}"
                        )))
                    }
                };
                let value = match val {
                    serde_yaml::Value::String(s) => s,
                    // Floats are refused: YAML would turn `VERSION: 1.10` into "1.1".
                    serde_yaml::Value::Number(n) if !n.is_f64() => n.to_string(),
                    serde_yaml::Value::Number(_) => {
                        return Err(D::Error::custom(format!(
                            "environment.{name}: quote decimal values so they keep their exact text"
                        )))
                    }
                    serde_yaml::Value::Bool(b) => b.to_string(),
                    serde_yaml::Value::Null => {
                        return Err(D::Error::custom(format!(
                            "environment.{name}: value is missing (use \"\" for an empty value)"
                        )))
                    }
                    _ => {
                        return Err(D::Error::custom(format!(
                            "environment.{name}: value must be a string, number or boolean"
                        )))
                    }
                };
                Ok(EnvironmentVar { name, value })
            })
            .collect(),
        _ => Err(D::Error::custom(
            "environment must be a map (NAME: value) or a list of {name, value}",
        )),
    }
}

fn default_enabled() -> bool {
    true
}

fn default_auto_start() -> bool {
    true
}

fn default_stop_grace_period_ms() -> u64 {
    5_000
}

fn default_start_command() -> Vec<String> {
    vec!["./run.sh".to_string()]
}

fn default_max_str() -> Option<String> {
    Some("MAX".to_string())
}

// ---------------- App YAML (grouped; strict) ----------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LogsSection {
    #[serde(default)]
    stdout: Option<PathBuf>,
    #[serde(default)]
    stderr: Option<PathBuf>,
    #[serde(default)]
    rotation_mode: LogRotationMode,
    // size-mode config
    #[serde(default)]
    rotation_size: Option<String>,
    #[serde(default)]
    rotation_backups: Option<usize>,
    // time-mode config
    #[serde(default)]
    rotation_frequency: Option<LogRotation>,
    #[serde(default)]
    rotation_max_age_ms: Option<u64>,
    #[serde(default = "default_log_compression_enabled")]
    compression_enabled: bool,
    #[serde(default = "default_stop_command_stdout_path")]
    stop_command_stdout: Option<PathBuf>,
    #[serde(default = "default_stop_command_stderr_path")]
    stop_command_stderr: Option<PathBuf>,
    /// Additional log files the app writes to.
    #[serde(default)]
    hints: Vec<PathBuf>,
}

impl ProcessSection {
    /// A process section carrying only lifecycle settings (used for container services,
    /// which set these under `container:`).
    pub(crate) fn lifecycle(
        working_directory: Option<PathBuf>,
        stop_signal: Option<String>,
        stop_grace_period_ms: Option<u64>,
        schedule: Option<String>,
        not_before: Option<String>,
        not_after: Option<String>,
        max_time_per_run: Option<String>,
    ) -> Self {
        Self {
            working_directory,
            stop_signal,
            stop_grace_period_ms,
            schedule,
            not_before,
            not_after,
            max_time_per_run,
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProcessSection {
    #[serde(default)]
    start_command: Option<Vec<String>>,
    #[serde(default)]
    stop_command: Option<Vec<String>>,
    #[serde(default)]
    stop_signal: Option<String>,
    #[serde(default)]
    stop_grace_period_ms: Option<u64>,
    /// Optional cron schedule, e.g. "* * * * *"
    #[serde(default)]
    schedule: Option<String>,
    /// Optional: do not trigger scheduled runs before this local time.
    /// Supports: "YYYY-MM-DD" or "YYYY-MM-DD HH:MM:SS".
    #[serde(default)]
    not_before: Option<String>,
    /// Optional: do not trigger scheduled runs after this local time.
    /// Supports: "YYYY-MM-DD" or "YYYY-MM-DD HH:MM:SS".
    #[serde(default)]
    not_after: Option<String>,
    /// Optional: maximum runtime per scheduled run (e.g. "30s"). Default: never.
    #[serde(default)]
    max_time_per_run: Option<String>,
    #[serde(default)]
    working_directory: Option<PathBuf>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default, deserialize_with = "deserialize_environment")]
    environment: Vec<EnvironmentVar>,
    /// See `AppDefinition::inherit_environment`.
    #[serde(default)]
    inherit_environment: bool,
    /// Run in a jail: the working directory becomes `/` (see `crate::pm::jail`).
    #[serde(default)]
    jail: bool,
    /// Host paths visible in the jail (`$essential`, `/path`, or `{source, target, writable}`).
    #[serde(default)]
    jail_mounts: Option<crate::pm::jail::JailMountsYaml>,
    /// See `AppDefinition::net_bind_service`.
    #[serde(default)]
    net_bind_service: bool,
    /// See `AppDefinition::limits`.
    #[serde(default)]
    limits: Option<ProcessLimitsYaml>,
}

/// `process.limits` as written.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProcessLimitsYaml {
    /// RLIMIT_NOFILE: open files and sockets.
    #[serde(default)]
    open_files: Option<u64>,
    /// RLIMIT_MEMLOCK: a size ("64MiB") or "unlimited".
    #[serde(default)]
    locked_memory: Option<String>,
}

/// Resource limits a service's processes start with (soft and hard both set).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessLimits {
    pub open_files: Option<u64>,
    /// Bytes; `u64::MAX` is unlimited.
    pub locked_memory: Option<u64>,
}

/// The kernel's ceiling for RLIMIT_NOFILE (`fs.nr_open` cannot go higher).
const MAX_OPEN_FILES: u64 = 1_073_741_816;

impl ProcessLimitsYaml {
    fn lower(self, application: &str) -> anyhow::Result<ProcessLimits> {
        if let Some(n) = self.open_files {
            anyhow::ensure!(
                (1..=MAX_OPEN_FILES).contains(&n),
                "service {application}: process.limits.open_files must be between 1 and {MAX_OPEN_FILES}"
            );
        }
        let locked_memory = match self.locked_memory.as_deref().map(str::trim) {
            None => None,
            Some(v) if v.eq_ignore_ascii_case("unlimited") => Some(u64::MAX),
            Some(v) => Some(
                crate::pm::daemon::parse_size_spec_bytes(v)
                    .map_err(|e| anyhow::anyhow!("service {application}: process.limits.locked_memory: {e}"))?,
            ),
        };
        Ok(ProcessLimits { open_files: self.open_files, locked_memory })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GlobalSection {
    #[serde(default = "default_enabled")]
    enabled: bool,
    /// Start this service when the daemon boots or reconciles (`pmctl update`).
    /// `false` keeps it down until an operator starts it; once started it is
    /// supervised normally (crash restarts follow `restart_policy`).
    #[serde(default = "default_auto_start")]
    auto_start: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResourcesSection {
    #[serde(default)]
    max_cpu: Option<String>,
    #[serde(default)]
    max_memory: Option<String>,
    #[serde(default)]
    max_swap: Option<String>,
    /// Optional: cgroup v2 pids.max (see `AppDefinition.max_pids`).
    #[serde(default)]
    max_pids: Option<u64>,
    /// Optional: cgroup v2 io.weight (1..=10000).
    #[serde(default)]
    io_weight: Option<u16>,
    /// Optional: cgroup v2 io.max bandwidth cap (see `AppDefinition.io_bandwidth`).
    #[serde(default)]
    io_bandwidth: Option<IoBandwidthConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RestartPolicySection {
    policy: String, // "always" | "never"
    #[serde(default)]
    restart_backoff_ms: Option<u64>,
    #[serde(default)]
    tolerance: Option<RestartTolerance>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(private_interfaces)]
struct AppConfigFile {
    #[serde(default)]
    application: Option<String>,
    #[serde(default)]
    logs: Option<LogsSection>,
    /// A host command. Exactly one of `process:` and `container:` is required.
    #[serde(default)]
    process: Option<ProcessSection>,
    /// Run an OCI image with podman instead of a host command.
    #[serde(default)]
    container: Option<crate::pm::container::ContainerSection>,
    #[serde(default)]
    global: Option<GlobalSection>,
    #[serde(default)]
    resources: Option<ResourcesSection>,
    #[serde(default)]
    restart_policy: Option<RestartPolicySection>,
    #[serde(default)]
    provisioning: Vec<ProvisioningEntry>,
}

/// Placeholder for an auto service's directory (`<auto_service_directory>/<app>`).
///
/// Expanded before anything else in the definition is interpreted, so a relative
/// `working_directory` and the paths resolved under it all see the expanded value.
/// Only auto services have one; config_directory definitions use absolute paths.
pub const APP_DIR_TOKEN: &str = "%app_dir%";

fn expand_app_dir(s: &str, app_dir: Option<&Path>) -> anyhow::Result<String> {
    if !s.contains(APP_DIR_TOKEN) {
        return Ok(s.to_string());
    }
    let app_dir = app_dir.ok_or_else(|| {
        anyhow::anyhow!("{APP_DIR_TOKEN} is only available in auto_service_directory definitions")
    })?;
    let dir = app_dir
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{} is not valid UTF-8; cannot expand {APP_DIR_TOKEN}", app_dir.display()))?;
    Ok(s.replace(APP_DIR_TOKEN, dir))
}

fn expand_app_dir_path(p: PathBuf, app_dir: Option<&Path>) -> anyhow::Result<PathBuf> {
    // A non-UTF-8 path cannot contain the (ASCII) token.
    match p.to_str() {
        Some(s) if s.contains(APP_DIR_TOKEN) => Ok(PathBuf::from(expand_app_dir(s, app_dir)?)),
        _ => Ok(p),
    }
}

/// Longest accepted service name. Generous, but bounded so names stay usable as
/// cgroup directory components and in fixed-width status output.
pub const MAX_APPLICATION_NAME_LEN: usize = 64;

/// Reject any service name that could escape the master cgroup directory or corrupt
/// operator-facing output.
///
/// Names reach `<cgroup_root>/<cgroup_name>/pm-<app>` via `PathBuf::join`, which
/// splits on `/`, so an unvalidated name containing `..` would resolve outside the
/// master cgroup — and `cgroup.kill` on the result would signal unrelated services.
pub fn validate_application_name(name: &str) -> anyhow::Result<()> {
    anyhow::ensure!(!name.is_empty(), "service name must not be empty");
    anyhow::ensure!(
        name.len() <= MAX_APPLICATION_NAME_LEN,
        "service name {name:?} is longer than {MAX_APPLICATION_NAME_LEN} characters"
    );
    anyhow::ensure!(
        name != "." && name != "..",
        "service name {name:?} is reserved"
    );
    anyhow::ensure!(
        !name.starts_with('.'),
        "service name {name:?} must not start with '.'"
    );
    if let Some(bad) = name
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
    {
        anyhow::bail!(
            "service name {name:?} contains invalid character {bad:?} \
             (allowed: ASCII letters, digits, '-', '_', '.')"
        );
    }
    Ok(())
}

impl AppConfigFile {
    pub fn into_definition(
        self,
        source_file: Option<PathBuf>,
        auto_service_directory: Option<&Path>,
        app_dir: Option<&Path>,
    ) -> anyhow::Result<AppDefinition> {
        // A container service writes its lifecycle keys under `container:`; name them so
        // in errors (the checks below are shared with host commands).
        let is_container = self.container.is_some() && self.process.is_none();
        self.into_definition_inner(source_file, auto_service_directory, app_dir).map_err(|e| {
            if is_container {
                anyhow::anyhow!("{}", format!("{e:#}").replace("process.", "container."))
            } else {
                e
            }
        })
    }

    fn into_definition_inner(
        self,
        source_file: Option<PathBuf>,
        auto_service_directory: Option<&Path>,
        app_dir: Option<&Path>,
    ) -> anyhow::Result<AppDefinition> {
        let mut container_section = self.container;
        let process = match (self.process, container_section.as_mut()) {
            (Some(_), Some(_)) => anyhow::bail!(
                "`process:` and `container:` cannot both be set: a service is either a host command \
                 or a container (container services set working_directory, stop_signal, \
                 stop_grace_period_ms and schedule under container:)"
            ),
            (Some(p), None) => p,
            (None, Some(c)) => c.take_process(),
            (None, None) => anyhow::bail!("missing service definition: set `process:` (a host command) or `container:` (an image)"),
        };
        let application: String = match self.application {
            Some(a) if !a.trim().is_empty() => a.trim().to_string(),
            _ => {
                let sf = source_file
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("missing application and no source_file to derive it from"))?;

                // Special-case: `<app>/service.yml` should default to the parent folder name, not "service".
                let stem = sf.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                let derived = if stem.trim().eq_ignore_ascii_case("service") {
                    sf.parent()
                        .and_then(|p| p.file_name())
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default()
                } else {
                    stem
                };

                anyhow::ensure!(
                    !derived.trim().is_empty(),
                    "missing application and could not derive from filename {}",
                    sf.display()
                );
                derived
            }
        };

        // The application name is interpolated into cgroup directory paths
        // (`<master>/pm-<app>`) and into log/event output, so it must not be able to
        // escape that directory or carry control characters.
        validate_application_name(&application)?;

        // Mutual exclusivity: schedule vs restart_policy
        if process.schedule.is_some() && self.restart_policy.is_some() {
            anyhow::bail!(
                "service {}: `process.schedule` and `restart_policy` are mutually exclusive",
                application
            );
        }
        // Scheduled jobs are never auto-started (the schedule starts them), so
        // `auto_start: false` there would look meaningful while doing nothing.
        if process.schedule.is_some() && self.global.as_ref().is_some_and(|g| !g.auto_start) {
            anyhow::bail!(
                "service {}: `global.auto_start` applies to services, not scheduled jobs (`process.schedule`)",
                application
            );
        }

        fn parse_schedule_boundary_ms(spec: Option<String>, kind: &str, end_of_day: bool) -> anyhow::Result<Option<i64>> {
            let Some(raw) = spec else { return Ok(None) };
            let t = raw.trim();
            if t.is_empty() {
                return Ok(None);
            }
            // Date only
            if let Ok(d) = NaiveDate::parse_from_str(t, "%Y-%m-%d") {
                let dt = if end_of_day {
                    // inclusive end of day: 23:59:59.999
                    d.and_hms_milli_opt(23, 59, 59, 999).ok_or_else(|| anyhow::anyhow!("invalid {kind} date"))?
                } else {
                    d.and_hms_opt(0, 0, 0).ok_or_else(|| anyhow::anyhow!("invalid {kind} date"))?
                };
                let local = Local
                    .from_local_datetime(&dt)
                    .single()
                    .ok_or_else(|| anyhow::anyhow!("ambiguous local time for {kind}: {t:?}"))?;
                return Ok(Some(local.timestamp_millis()));
            }
            // Date-time
            let dt = NaiveDateTime::parse_from_str(t, "%Y-%m-%d %H:%M:%S")
                .or_else(|_| NaiveDateTime::parse_from_str(t, "%Y-%m-%d_%H:%M:%S"))
                .map_err(|e| anyhow::anyhow!("invalid {kind}: {t:?} (expected YYYY-MM-DD or YYYY-MM-DD HH:MM:SS): {e}"))?;
            let local = Local
                .from_local_datetime(&dt)
                .single()
                .ok_or_else(|| anyhow::anyhow!("ambiguous local time for {kind}: {t:?}"))?;
            Ok(Some(local.timestamp_millis()))
        }

        let schedule_not_before_ms = parse_schedule_boundary_ms(process.not_before.clone(), "process.not_before", false)?;
        let schedule_not_after_ms = parse_schedule_boundary_ms(process.not_after.clone(), "process.not_after", true)?;
        if let (Some(nb), Some(na)) = (schedule_not_before_ms, schedule_not_after_ms) {
            anyhow::ensure!(
                na >= nb,
                "service {}: process.not_after must be >= process.not_before",
                application
            );
        }

        let schedule_max_time_per_run_ms: Option<u64> = match process.max_time_per_run.clone() {
            None => None,
            Some(s) => {
                let t = s.trim();
                if t.is_empty() || t.eq_ignore_ascii_case("never") {
                    None
                } else {
                    Some(parse_duration_str(t).map_err(|e| {
                        anyhow::anyhow!(
                            "service {}: invalid process.max_time_per_run {:?}: {e}",
                            application,
                            t
                        )
                    })?)
                }
            }
        };

        // Stop behavior: stop_command vs stop_signal cannot both be set.
        if process.stop_command.is_some() && process.stop_signal.is_some() {
            anyhow::bail!(
                "service {}: choose exactly one of process.stop_command or process.stop_signal",
                application
            );
        }

        let logs = self.logs.unwrap_or(LogsSection {
            stdout: None,
            stderr: None,
            rotation_mode: LogRotationMode::default(),
            rotation_size: None,
            rotation_backups: None,
            rotation_frequency: None,
            rotation_max_age_ms: None,
            compression_enabled: default_log_compression_enabled(),
            stop_command_stdout: default_stop_command_stdout_path(),
            stop_command_stderr: default_stop_command_stderr_path(),
            hints: vec![],
        });
        let global = self.global.unwrap_or(GlobalSection { enabled: default_enabled(), auto_start: default_auto_start() });
        let resources = self.resources.unwrap_or(ResourcesSection {
            max_cpu: default_max_str(),
            max_memory: default_max_str(),
            max_swap: default_max_str(),
            max_pids: None,
            io_weight: None,
            io_bandwidth: None,
        });
        // Auto services have an app_dir (%app_dir%): it anchors a relative
        // working_directory and is the default when working_directory is omitted.
        // config_directory definitions must spell working_directory absolutely, or omit
        // it for ${auto_service_directory}/${application}.
        if let Some(d) = app_dir {
            anyhow::ensure!(d.is_absolute(), "service {application}: app dir {} is not absolute", d.display());
        }
        let working_directory = match process.working_directory {
            Some(wd) => {
                let wd = expand_app_dir_path(wd, app_dir)
                    .map_err(|e| anyhow::anyhow!("service {application}: process.working_directory: {e}"))?;
                // Log and provisioning paths are opened under it by the symlink-safe
                // walker, which refuses '..'; say so here rather than at first start.
                anyhow::ensure!(
                    !wd.components().any(|c| matches!(c, std::path::Component::ParentDir)),
                    "service {application}: process.working_directory {} must not contain '..'",
                    wd.display()
                );
                match app_dir {
                    Some(d) => d.join(wd), // join() keeps an absolute path as-is
                    None => {
                        anyhow::ensure!(
                            wd.is_absolute(),
                            "service {application}: process.working_directory {} must be absolute \
                             (relative paths are only resolved for auto services)",
                            wd.display()
                        );
                        wd
                    }
                }
            }
            None => match app_dir {
                Some(d) => d.to_path_buf(),
                None => {
                    let base = auto_service_directory.ok_or_else(|| {
                        anyhow::anyhow!(
                            "service {}: missing process.working_directory and global.auto_service_directory is not set",
                            application
                        )
                    })?;
                    base.join(&application)
                }
            },
        };
        let expand_cmd = |argv: Option<Vec<String>>, field: &str| -> anyhow::Result<Option<Vec<String>>> {
            argv.map(|v| v.iter().map(|a| expand_app_dir(a, app_dir)).collect::<anyhow::Result<Vec<_>>>())
                .transpose()
                .map_err(|e| anyhow::anyhow!("service {application}: process.{field}: {e}"))
        };
        let expand_path = |p: Option<PathBuf>, field: &str| -> anyhow::Result<Option<PathBuf>> {
            p.map(|p| expand_app_dir_path(p, app_dir))
                .transpose()
                .map_err(|e| anyhow::anyhow!("service {application}: {field}: {e}"))
        };
        let start_command = expand_cmd(process.start_command, "start_command")?;
        let stop_command = expand_cmd(process.stop_command, "stop_command")?;
        let log_stdout = expand_path(logs.stdout, "logs.stdout")?;
        let log_stderr = expand_path(logs.stderr, "logs.stderr")?;
        let stop_command_stdout = expand_path(logs.stop_command_stdout, "logs.stop_command_stdout")?;
        let stop_command_stderr = expand_path(logs.stop_command_stderr, "logs.stop_command_stderr")?;
        let alt_log_file_hint = logs
            .hints
            .into_iter()
            .map(|p| expand_app_dir_path(p, app_dir))
            .collect::<anyhow::Result<Vec<_>>>()
            .map_err(|e| anyhow::anyhow!("service {application}: logs.hints: {e}"))?;
        // Values may be indirections (`@file://%app_dir%/secret`), resolved later.
        let environment = process
            .environment
            .into_iter()
            .map(|v| {
                Ok(EnvironmentVar {
                    value: expand_app_dir(&v.value, app_dir)
                        .map_err(|e| anyhow::anyhow!("service {application}: environment {}: {e}", v.name))?,
                    name: v.name,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let provisioning = self
            .provisioning
            .into_iter()
            .map(|mut p| {
                p.path = expand_app_dir_path(p.path, app_dir)
                    .map_err(|e| anyhow::anyhow!("service {application}: provisioning.path: {e}"))?;
                Ok(p)
            })
            .collect::<anyhow::Result<Vec<_>>>()?;

        // Container services: podman runs the image; the process-level command and
        // environment fields do not apply.
        let container = match container_section {
            None => None,
            Some(sec) => {
                let ctx = |e: anyhow::Error| anyhow::anyhow!("service {application}: {e:#}");
                if let Some(m) = resources.max_memory.as_deref() {
                    let m = normalize_memory_string(m).map_err(ctx)?;
                    if m != "MAX" {
                        let bytes = crate::pm::daemon::parse_size_spec_bytes(&m)
                            .map_err(|e| anyhow::anyhow!("service {application}: resources.max_memory: {e}"))?;
                        anyhow::ensure!(
                            bytes >= crate::pm::container::MIN_CONTAINER_MEMORY_BYTES,
                            "service {application}: resources.max_memory {m} is below 64MiB; podman itself \
                             needs about 20MB inside the service cgroup to start a container"
                        );
                    }
                }
                if let Some(n) = resources.max_pids {
                    anyhow::ensure!(
                        n >= crate::pm::container::MIN_CONTAINER_PIDS,
                        "service {application}: resources.max_pids {n} is below 64; podman itself needs \
                         about 20 tasks inside the service cgroup to start a container"
                    );
                }
                let expand = |s: &str| expand_app_dir(s, app_dir);
                Some(
                    crate::pm::container::lower_container_section(sec, &working_directory, &expand)
                        .map_err(ctx)?,
                )
            }
        };

        // Default start command if omitted. For containers it only describes the service.
        let start_command = match &container {
            Some(c) => vec!["podman".to_string(), "run".to_string(), c.image.clone()],
            None => start_command.unwrap_or_else(default_start_command),
        };

        // Default restart config for non-scheduled apps if omitted.
        let restart = if process.schedule.is_some() {
            None
        } else {
            match self.restart_policy {
                None => Some(RestartConfig {
                    policy: RestartPolicy::default(),
                    restart_backoff_ms: default_restart_backoff_ms(),
                    tolerance: RestartTolerance::default(),
                }),
                Some(rp) => {
                    let parsed = RestartPolicy::String(rp.policy.clone()).parsed().map_err(|e| {
                        anyhow::anyhow!(
                            "service {}: invalid restart_policy.policy {:?}: {e}",
                            application,
                            rp.policy
                        )
                    })?;
                    if matches!(parsed, RestartPolicyParsed::Never)
                        && (rp.restart_backoff_ms.is_some() || rp.tolerance.is_some()) {
                            anyhow::bail!(
                                "service {}: restart_policy.policy=never must not set restart_backoff_ms or tolerance",
                                application
                            );
                        }
                    if let Some(t) = rp.tolerance.as_ref()
                        && t.max_restarts > 500 {
                            anyhow::bail!(
                                "service {}: restart_policy.tolerance.max_restarts={} exceeds limit 500",
                                application,
                                t.max_restarts
                            );
                        }
                    if let Some(b) = rp.restart_backoff_ms {
                        anyhow::ensure!(
                            b <= MAX_DURATION_MS,
                            "service {}: restart_policy.restart_backoff_ms={b} exceeds {MAX_DURATION_MS} (30 days)",
                            application
                        );
                    }
                    Some(RestartConfig {
                        policy: RestartPolicy::String(rp.policy),
                        restart_backoff_ms: rp.restart_backoff_ms.unwrap_or_else(default_restart_backoff_ms),
                        tolerance: rp.tolerance.unwrap_or_default(),
                    })
                }
            }
        };


        // Rotation config: exactly one mode.
        let rotation_mode = logs.rotation_mode;
        let (rotation_frequency, rotation_max_age_ms, rotation_size_bytes, rotation_backups) = match rotation_mode {
            LogRotationMode::Time => {
                if logs.rotation_size.is_some() || logs.rotation_backups.is_some() {
                    anyhow::bail!(
                        "service {}: logs.rotation_mode=time cannot set logs.rotation_size/rotation_backups",
                        application
                    );
                }
                let freq = logs.rotation_frequency.unwrap_or(default_log_rotation());
                let max_age = logs.rotation_max_age_ms.unwrap_or(default_rotation_max_age_ms());
                (freq, max_age, None, None)
            }
            LogRotationMode::Size => {
                if logs.rotation_frequency.is_some() || logs.rotation_max_age_ms.is_some() {
                    anyhow::bail!(
                        "service {}: logs.rotation_mode=size cannot set logs.rotation_frequency/rotation_max_age_ms",
                        application
                    );
                }
                let sz: String = logs.rotation_size.clone().unwrap_or_else(default_rotation_size);
                let bytes = crate::pm::daemon::parse_size_spec_bytes(&sz).map_err(|e| {
                    anyhow::anyhow!(
                        "service {}: invalid logs.rotation_size {sz:?}: {e}",
                        application
                    )
                })?;
                let backups = logs.rotation_backups.unwrap_or(default_rotation_backups());
                (default_log_rotation(), default_rotation_max_age_ms(), Some(bytes), Some(backups))
            }
        };

        // If neither stop_command nor stop_signal provided, default to SIGTERM.
        let stop_signal = if stop_command.is_none() {
            Some(process.stop_signal.unwrap_or_else(|| "SIGTERM".to_string()))
        } else {
            None
        };

        // Validate cpu at load, not first at start, so a bad value is reported by
        // `pmctl update` instead of surfacing as a start failure later.
        if let Some(cpu) = resources.max_cpu.as_deref() {
            let t = cpu.trim();
            if !t.is_empty() && !t.eq_ignore_ascii_case("max") {
                parse_cpu_millicores(t).map_err(|e| anyhow::anyhow!("service {application}: resources.max_cpu: {e}"))?;
            }
        }
        if let Some(n) = resources.max_pids {
            anyhow::ensure!(n >= 1, "service {application}: resources.max_pids must be at least 1");
        }
        let jail = crate::pm::jail::lower(&application, process.jail, process.jail_mounts, process.user.as_deref())?;
        if jail.is_some() && provisioning.iter().any(|p| p.add_net_bind_capability) {
            anyhow::bail!(
                "service {application}: provisioning.add_net_bind_capability has no effect in a jail (file capabilities are ignored there); use process.net_bind_service: true"
            );
        }
        if process.net_bind_service {
            anyhow::ensure!(
                !matches!(process.user.as_deref().map(str::trim), None | Some("") | Some("root") | Some("0")),
                "service {application}: process.net_bind_service needs a non-root process.user (root can bind any port already)"
            );
        }
        let limits = match process.limits {
            Some(l) => {
                anyhow::ensure!(
                    container.is_none(),
                    "service {application}: process.limits does not apply to container services"
                );
                l.lower(&application)?
            }
            None => ProcessLimits::default(),
        };
        if let Some(g) = process.stop_grace_period_ms {
            anyhow::ensure!(
                g <= MAX_DURATION_MS,
                "service {application}: stop_grace_period_ms={g} exceeds {MAX_DURATION_MS} (30 days)"
            );
        }
        Ok(AppDefinition {
            application,
            working_directory,
            log_stdout,
            log_stderr,
            stop_command_stdout,
            stop_command_stderr,
            alt_log_file_hint,
            start_command,
            environment,
            inherit_environment: process.inherit_environment,
            restart,
            stop_signal,
            stop_command,
            stop_grace_period_ms: process
                .stop_grace_period_ms
                .unwrap_or_else(default_stop_grace_period_ms),
            max_cpu: resources.max_cpu,
            max_memory: resources.max_memory,
            max_swap: resources.max_swap,
            max_pids: resources.max_pids,
            io_weight: resources.io_weight,
            io_bandwidth: resources.io_bandwidth,
            user: process.user,
            group: process.group,
            rotation_mode,
            rotation_frequency,
            rotation_max_age_ms,
            rotation_size_bytes,
            rotation_backups,
            log_compression_enabled: logs.compression_enabled,
            enabled: global.enabled,
            auto_start: global.auto_start,
            schedule: process.schedule,
            schedule_not_before_ms,
            schedule_not_after_ms,
            schedule_max_time_per_run_ms,
            provisioning,
            container,
            jail,
            net_bind_service: process.net_bind_service,
            limits,
            source_file,
            source_mtime_ms: None,
        })
    }
}

/// `app_dir` is `Some(<auto_service_directory>/<app>)` for an auto service and `None`
/// for a config_directory definition; only the former may use `%app_dir%` or a relative
/// working_directory.
pub fn parse_app_definition_yaml(
    raw: &str,
    source_file: &Path,
    auto_service_directory: Option<&Path>,
    app_dir: Option<&Path>,
) -> anyhow::Result<AppDefinition> {
    let file: AppConfigFile = serde_yaml::from_str(raw).map_err(|e| {
        // '%' cannot start a plain YAML scalar, so an unquoted `%app_dir%/...` is a
        // syntax error that says nothing about the token. Point at the fix.
        let hint = if raw.contains(APP_DIR_TOKEN) {
            format!(" (hint: a value starting with {APP_DIR_TOKEN} must be quoted, e.g. \"{APP_DIR_TOKEN}/run.sh\")")
        } else {
            String::new()
        };
        anyhow::anyhow!("failed to parse app def {}: {e}{hint}", source_file.display())
    })?;
    let mut def = file.into_definition(Some(source_file.to_path_buf()), auto_service_directory, app_dir)?;
    // Best-effort mtime capture for update/restart logic.
    def.source_mtime_ms = source_file
        .metadata()
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|mt| mt.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_millis()).ok());
    Ok(def)
}

/// Render a full `service.yml` for an auto-discovered service using canonical defaults.
///
/// This is intentionally centralized in `app.rs` so future config additions don’t require
/// remembering to update generation logic in `daemon.rs`.
pub(crate) fn render_auto_service_yaml(
    app: &str,
    default_service_user: &str,
    default_service_group: &str,
) -> anyhow::Result<String> {
    #[derive(Debug, Clone, Serialize)]
    #[serde(deny_unknown_fields)]
    struct YamlFile {
        application: String,
        global: YamlGlobal,
        process: YamlProcess,
        logs: YamlLogs,
        resources: YamlResources,
        restart_policy: YamlRestartPolicy,
    }
    #[derive(Debug, Clone, Serialize)]
    #[serde(deny_unknown_fields)]
    struct YamlGlobal {
        enabled: bool,
        auto_start: bool,
    }
    impl Default for YamlGlobal {
        fn default() -> Self {
            Self {
                enabled: default_enabled(),
                auto_start: default_auto_start(),
            }
        }
    }

    #[derive(Debug, Clone, Serialize)]
    #[serde(deny_unknown_fields)]
    struct YamlProcess {
        start_command: Vec<String>,
        stop_signal: String,
        stop_grace_period_ms: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        schedule: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        user: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        group: Option<String>,
        working_directory: String,
        #[serde(default)]
        environment: Vec<EnvironmentVar>,
    }
    impl Default for YamlProcess {
        fn default() -> Self {
            Self {
                start_command: default_start_command(),
                stop_signal: "SIGTERM".to_string(),
                stop_grace_period_ms: default_stop_grace_period_ms(),
                schedule: None,
                user: None,
                group: None,
                working_directory: String::new(),
                environment: vec![],
            }
        }
    }

    #[derive(Debug, Clone, Serialize)]
    #[serde(deny_unknown_fields)]
    struct YamlLogs {
        stdout: String,
        stderr: String,
        rotation_mode: LogRotationMode,
        rotation_size: String,
        rotation_backups: usize,
        compression_enabled: bool,
        stop_command_stdout: String,
        stop_command_stderr: String,
        #[serde(default)]
        hints: Vec<String>,
    }
    impl Default for YamlLogs {
        fn default() -> Self {
            Self {
                stdout: "./logs/stdout.log".to_string(),
                stderr: "./logs/stderr.log".to_string(),
                rotation_mode: LogRotationMode::default(),
                rotation_size: default_rotation_size(),
                rotation_backups: default_rotation_backups(),
                compression_enabled: default_log_compression_enabled(),
                stop_command_stdout: default_stop_command_stdout_path()
                    .unwrap_or_else(|| "./stop_command_stdout.log".into())
                    .display()
                    .to_string(),
                stop_command_stderr: default_stop_command_stderr_path()
                    .unwrap_or_else(|| "./stop_command_stderr.log".into())
                    .display()
                    .to_string(),
                hints: vec![],
            }
        }
    }

    #[derive(Debug, Clone, Serialize)]
    #[serde(deny_unknown_fields)]
    struct YamlResources {
        max_cpu: String,
        max_memory: String,
        max_swap: String,
    }
    impl Default for YamlResources {
        fn default() -> Self {
            Self {
                max_cpu: default_max_str().unwrap_or_else(|| "MAX".to_string()),
                max_memory: default_max_str().unwrap_or_else(|| "MAX".to_string()),
                max_swap: default_max_str().unwrap_or_else(|| "MAX".to_string()),
            }
        }
    }

    #[derive(Debug, Clone, Serialize)]
    #[serde(deny_unknown_fields)]
    struct YamlRestartTolerance {
        max_restarts: usize,
        /// Window duration in milliseconds.
        duration: u64,
    }
    impl Default for YamlRestartTolerance {
        fn default() -> Self {
            Self {
                max_restarts: default_tolerance_max_restarts(),
                duration: default_tolerance_duration_ms(),
            }
        }
    }

    #[derive(Debug, Clone, Serialize)]
    #[serde(deny_unknown_fields)]
    struct YamlRestartPolicy {
        policy: String,
        restart_backoff_ms: u64,
        tolerance: YamlRestartTolerance,
    }
    impl Default for YamlRestartPolicy {
        fn default() -> Self {
            Self {
                policy: match RestartPolicy::default() {
                    RestartPolicy::String(s) => s,
                },
                restart_backoff_ms: default_restart_backoff_ms(),
                tolerance: YamlRestartTolerance::default(),
            }
        }
    }

    let process = YamlProcess {
        // The generated file sits in the service directory; the token keeps it valid if
        // the directory is moved or renamed.
        working_directory: APP_DIR_TOKEN.to_string(),
        user: Some(default_service_user.to_string()),
        group: Some(default_service_group.to_string()),
        ..Default::default()
    };

    let out = YamlFile {
        application: app.to_string(),
        global: YamlGlobal::default(),
        process,
        logs: YamlLogs::default(),
        resources: YamlResources::default(),
        restart_policy: YamlRestartPolicy::default(),
    };

    serde_yaml::to_string(&out).map_err(|e| anyhow::anyhow!("failed to render auto service.yml: {e}"))
}

pub fn parse_cpu_millicores(s: &str) -> anyhow::Result<u64> {
    let s = s.trim();
    let mc: u64 = if let Some(m) = s.strip_suffix('m').or_else(|| s.strip_suffix('M')) {
        m.trim().parse()?
    } else {
        let v: f64 = s.parse()?;
        if !v.is_finite() || v < 0.0 {
            anyhow::bail!("cpu must be a finite number >= 0");
        }
        let mc = (v * 1000.0).round();
        anyhow::ensure!(mc <= MAX_CPU_MILLICORES as f64, "cpu {s:?} is out of range");
        mc as u64
    };
    // Below 10m the cpu.max quota (100ms period) drops under the kernel's 1ms minimum
    // and is rejected; a huge value overflows the quota arithmetic (period * millicores).
    anyhow::ensure!(
        (MIN_CPU_MILLICORES..=MAX_CPU_MILLICORES).contains(&mc),
        "cpu {s:?} must be between {MIN_CPU_MILLICORES}m and {MAX_CPU_MILLICORES}m"
    );
    Ok(mc)
}

/// 1024 cores: far above any real machine, far below overflowing `100_000 * mc`.
const MAX_CPU_MILLICORES: u64 = 1024 * 1000;
/// 10m = a 1000us quota per 100ms period, the smallest cpu.max the kernel accepts.
const MIN_CPU_MILLICORES: u64 = 10;

pub fn normalize_swap_string(swap: Option<&str>) -> anyhow::Result<String> {
    // For historical compatibility with earlier examples, treat "0" as "no swap".
    let s = swap.unwrap_or("0").trim();
    if s == "0" {
        return Ok("0MiB".to_string());
    }
    normalize_memory_string(s)
}

pub fn normalize_memory_string(mem: &str) -> anyhow::Result<String> {
    let s = mem.trim();
    if s.eq_ignore_ascii_case("max") {
        // Accept MAX/max as a generic "no limit" marker.
        return Ok("MAX".to_string());
    }
    // If already ends with B/KB/KiB/MB/MiB/... just pass through after trimming.
    // This is intentionally permissive; validation can tighten later.
    Ok(s.to_string())
}

// Back-compat aliases (internal): kept temporarily to avoid any lingering references.
#[deprecated(note = "use normalize_memory_string")]
#[allow(dead_code)]
pub fn normalize_mem_for_launcher(mem: &str) -> anyhow::Result<String> {
    normalize_memory_string(mem)
}

#[deprecated(note = "use normalize_swap_string")]
#[allow(dead_code)]
pub fn normalize_swap_for_launcher(swap: Option<&str>) -> anyhow::Result<String> {
    normalize_swap_string(swap)
}



#[cfg(test)]
mod tests {
    use super::*;

    // ---- validate_application_name ---------------------------------------------
    //
    // Security regression: the name is interpolated into `<master>/pm-<app>` via
    // PathBuf::join, which splits on '/'. An unvalidated `x/../../system.slice`
    // resolved outside the master cgroup, so `pmctl stop` would write to
    // /sys/fs/cgroup/system.slice/cgroup.kill and SIGKILL every systemd service.

    #[test]
    fn service_name_rejects_path_traversal() {
        for bad in [
            "x/../../system.slice",
            "../evil",
            "..",
            ".",
            "a/b",
            "/absolute",
            "trailing/",
        ] {
            assert!(
                validate_application_name(bad).is_err(),
                "{bad:?} must be rejected as a service name"
            );
        }
    }

    #[test]
    fn service_name_rejects_empty_hidden_and_control_characters() {
        assert!(validate_application_name("").is_err());
        assert!(validate_application_name(".hidden").is_err());
        assert!(validate_application_name("has space").is_err());
        assert!(validate_application_name("nul\0byte").is_err());
        assert!(validate_application_name("new\nline").is_err());
        assert!(validate_application_name("semi;colon").is_err());
        assert!(validate_application_name(&"a".repeat(MAX_APPLICATION_NAME_LEN + 1)).is_err());
    }

    #[test]
    fn service_name_accepts_ordinary_names() {
        for ok in [
            "web",
            "my-service",
            "my_service",
            "api.v2",
            "worker3",
            &"a".repeat(MAX_APPLICATION_NAME_LEN),
        ] {
            assert!(
                validate_application_name(ok).is_ok(),
                "{ok:?} should be a valid service name"
            );
        }
    }

    // ---- %app_dir% / working_directory -----------------------------------------

    fn parse_auto(yaml: &str) -> anyhow::Result<AppDefinition> {
        let dir = Path::new("/srv/apps/web");
        parse_app_definition_yaml(yaml, &dir.join("service.yml"), Some(Path::new("/srv/apps")), Some(dir))
    }

    fn parse_confd(yaml: &str) -> anyhow::Result<AppDefinition> {
        parse_app_definition_yaml(yaml, Path::new("/etc/pm/conf.d/web.yml"), Some(Path::new("/srv/apps")), None)
    }

    #[test]
    fn app_dir_expands_everywhere_in_auto_services() {
        let def = parse_auto(
            r#"
application: web
logs:
  stdout: "%app_dir%/out.log"
  stderr: logs/err.log
  hints: ["%app_dir%/logs/extra.log"]
process:
  working_directory: "%app_dir%/data"
  start_command: ["%app_dir%/bin/run", "--root=%app_dir%"]
  stop_command: ["%app_dir%/bin/stop"]
  environment:
    - name: SECRET
      value: "@file://%app_dir%/secret"
provisioning:
  - path: "%app_dir%/bin/run"
    mode: 0755
"#,
        )
        .unwrap();
        assert_eq!(def.working_directory, Path::new("/srv/apps/web/data"));
        assert_eq!(def.start_command, ["/srv/apps/web/bin/run", "--root=/srv/apps/web"]);
        assert_eq!(def.stop_command.unwrap(), ["/srv/apps/web/bin/stop"]);
        assert_eq!(def.log_stdout.unwrap(), Path::new("/srv/apps/web/out.log"));
        // Plain relative paths are untouched here and resolve under working_directory later.
        assert_eq!(def.log_stderr.unwrap(), Path::new("logs/err.log"));
        assert_eq!(def.alt_log_file_hint, [PathBuf::from("/srv/apps/web/logs/extra.log")]);
        assert_eq!(def.environment[0].value, "@file:///srv/apps/web/secret");
        assert_eq!(def.provisioning[0].path, Path::new("/srv/apps/web/bin/run"));
    }

    #[test]
    fn auto_start_defaults_to_true_and_can_be_disabled() {
        let base = "application: web\nprocess:\n  working_directory: /srv/w\n  start_command: [/bin/true]\n";
        let def = parse_confd(base).unwrap();
        assert!(def.enabled && def.auto_start);
        // A `global:` section without the key still defaults it to true.
        let def = parse_confd(&format!("{base}global:\n  enabled: true\n")).unwrap();
        assert!(def.auto_start);

        let def = parse_confd(&format!("{base}global:\n  auto_start: false\n")).unwrap();
        assert!(def.enabled, "auto_start does not touch enabled");
        assert!(!def.auto_start);
    }

    #[test]
    fn auto_start_false_is_rejected_for_scheduled_jobs() {
        let job = "application: job\nprocess:\n  working_directory: /srv/w\n  start_command: [/bin/true]\n  \
                   schedule: \"*/5 * * * *\"\n";
        let err = parse_confd(&format!("{job}global:\n  auto_start: false\n")).unwrap_err();
        assert!(format!("{err:#}").contains("auto_start"), "{err:#}");
        // Spelling out the default is harmless.
        assert!(parse_confd(&format!("{job}global:\n  auto_start: true\n")).is_ok());
    }

    #[test]
    fn auto_service_template_spells_out_auto_start() {
        let y = render_auto_service_yaml("web", "nobody", "nogroup").unwrap();
        assert!(y.contains("auto_start: true"), "{y}");
    }

    #[test]
    fn environment_map_form() {
        let def = parse_auto(
            r#"
application: web
process:
  environment:
    ZED: last-alpha-first-in-file
    PORT: 8080
    DEBUG: true
    EMPTY: ""
    SECRET: "@file://%app_dir%/secret"
"#,
        )
        .unwrap();
        let got: Vec<(&str, &str)> = def
            .environment
            .iter()
            .map(|e| (e.name.as_str(), e.value.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("ZED", "last-alpha-first-in-file"),
                ("PORT", "8080"),
                ("DEBUG", "true"),
                ("EMPTY", ""),
                ("SECRET", "@file:///srv/apps/web/secret"),
            ]
        );
    }

    #[test]
    fn environment_list_form_still_works_and_empty_forms_are_empty() {
        let def = parse_auto(
            "application: web\nprocess:\n  environment:\n    - name: FOO\n      value: bar\n",
        )
        .unwrap();
        assert_eq!(def.environment[0].name, "FOO");
        assert_eq!(def.environment[0].value, "bar");
        for empty in ["environment:", "environment: {}", "environment: []"] {
            let def = parse_auto(&format!("application: web\nprocess:\n  {empty}\n")).unwrap();
            assert!(def.environment.is_empty(), "{empty}");
        }
    }

    #[test]
    fn environment_map_form_rejects_bad_values() {
        for (bad, why) in [
            ("VERSION: 1.10", "quote decimal"),
            ("FOO:", "value is missing"),
            ("FOO: [a, b]", "string, number or boolean"),
            ("FOO: a\n    FOO: b", "duplicate"),
            ("1: a", "must be strings"),
        ] {
            let err = parse_auto(&format!("application: web\nprocess:\n  environment:\n    {bad}\n"))
                .unwrap_err();
            let msg = format!("{err:#}");
            assert!(msg.contains(why), "{bad:?}: {msg}");
        }
        let err = parse_auto("application: web\nprocess:\n  environment: FOO=bar\n").unwrap_err();
        assert!(format!("{err:#}").contains("must be a map"), "{err:#}");
    }

    #[test]
    fn file_capability_is_refused_for_a_jailed_service() {
        let y = "application: web\nprocess:\n  start_command: [./srv]\n  user: nobody\n  jail: true\nprovisioning:\n  - path: ./srv\n    add_net_bind_capability: true\n";
        let err = parse_auto(y).unwrap_err();
        assert!(format!("{err:#}").contains("net_bind_service"), "{err:#}");
        assert!(parse_auto(&y.replace("  jail: true\n", "")).is_ok());
    }

    #[test]
    fn process_limits_parse_and_validate() {
        let base = "application: web\nprocess:\n  start_command: [./srv]\n";
        let d = parse_auto(&format!("{base}  limits: {{open_files: 65536, locked_memory: 64MiB}}\n")).unwrap();
        assert_eq!(d.limits, ProcessLimits { open_files: Some(65536), locked_memory: Some(64 << 20) });
        let d = parse_auto(&format!("{base}  limits: {{locked_memory: unlimited}}\n")).unwrap();
        assert_eq!(d.limits, ProcessLimits { open_files: None, locked_memory: Some(u64::MAX) });
        assert_eq!(parse_auto(base).unwrap().limits, ProcessLimits::default());
        for (bad, needle) in [
            ("{open_files: 0}", "open_files"),
            ("{open_files: 2000000000}", "open_files"),
            ("{locked_memory: lots}", "locked_memory"),
            ("{max_procs: 5}", "unknown field"),
        ] {
            let err = parse_auto(&format!("{base}  limits: {bad}\n")).unwrap_err();
            assert!(format!("{err:#}").contains(needle), "{bad}: {err:#}");
        }
    }

    #[test]
    fn process_limits_are_refused_for_container_services() {
        // Under container: it is not a known key; with process: next to container:, the
        // definition is refused as a whole.
        for y in [
            "application: web\ncontainer: {image: x, limits: {open_files: 1024}}\n",
            "application: web\ncontainer: {image: x}\nprocess: {start_command: [./x], limits: {open_files: 1024}}\n",
        ] {
            let err = parse_auto(y).unwrap_err();
            let msg = format!("{err:#}");
            assert!(msg.contains("limits") || msg.contains("cannot both be set"), "{y}: {msg}");
        }
    }

    #[test]
    fn net_bind_service_needs_a_non_root_user() {
        let base = "application: web\nprocess:\n  start_command: [./srv]\n  net_bind_service: true\n";
        for user in ["", "  user: root\n", "  user: '0'\n"] {
            let err = parse_auto(&format!("{base}{user}")).unwrap_err();
            assert!(format!("{err:#}").contains("net_bind_service"), "{user:?}: {err:#}");
        }
        assert!(parse_auto(&format!("{base}  user: nobody\n")).unwrap().net_bind_service);
        assert!(!parse_auto("application: web\nprocess:\n  start_command: [./srv]\n").unwrap().net_bind_service);
    }

    #[test]
    fn container_service_has_no_process_section() {
        let def = parse_auto("application: web\ncontainer:\n  image: nginx:1.27\n  volumes: ['./html:/usr/share/nginx/html:ro']\n").unwrap();
        let c = def.container.as_ref().unwrap();
        assert_eq!(c.image, "nginx:1.27");
        assert_eq!(c.volumes[0].to_arg(), "/srv/apps/web/html:/usr/share/nginx/html:ro");
        assert_eq!(def.start_command, ["podman", "run", "nginx:1.27"]);
        assert_eq!(def.stop_signal.as_deref(), Some("SIGTERM"));
        assert_eq!(def.working_directory, Path::new("/srv/apps/web"));
        // Neither section: refused.
        let err = parse_auto("application: web\n").unwrap_err();
        assert!(format!("{err:#}").contains("process:"), "{err:#}");
        // Both sections: refused, even with only lifecycle keys under process:.
        let err = parse_auto("application: web\ncontainer: {image: x}\nprocess: {stop_signal: SIGINT}\n").unwrap_err();
        assert!(format!("{err:#}").contains("cannot both be set"), "{err:#}");
    }

    #[test]
    fn container_lifecycle_settings_live_under_container() {
        let def = parse_auto(
            "application: web\ncontainer:\n  image: x\n  working_directory: data\n  stop_signal: SIGINT\n  \
             stop_grace_period_ms: 30000\n  schedule: '0 * * * *'\n  max_time_per_run: 10m\n  volumes: ['./v:/v']\n",
        )
        .unwrap();
        assert_eq!(def.working_directory, Path::new("/srv/apps/web/data"));
        assert_eq!(def.stop_signal.as_deref(), Some("SIGINT"));
        assert_eq!(def.stop_grace_period_ms, 30_000);
        assert_eq!(def.schedule.as_deref(), Some("0 * * * *"));
        assert_eq!(def.schedule_max_time_per_run_ms, Some(600_000));
        // Relative volume sources resolve under the container's working_directory.
        assert_eq!(def.container.unwrap().volumes[0].to_arg(), "/srv/apps/web/data/v:/v");
        // Process-only keys do not exist under container:.
        for bad in ["start_command: [x]", "environment: {A: b}", "group: app", "inherit_environment: true"] {
            assert!(parse_auto(&format!("application: web\ncontainer:\n  image: x\n  {bad}\n")).is_err(), "{bad}");
        }
    }

    #[test]
    fn container_service_resource_floors() {
        for (extra, needle) in [("resources: {max_memory: 32MiB}", "64MiB"), ("resources: {max_pids: 16}", "below 64")] {
            let err = parse_auto(&format!("application: web\ncontainer: {{image: x}}\n{extra}\n")).unwrap_err();
            assert!(format!("{err:#}").contains(needle), "{extra}: {err:#}");
        }
        parse_auto("application: web\ncontainer: {image: x}\nresources: {max_memory: 64MiB, max_pids: 64}\n").unwrap();
    }

    #[test]
    fn auto_service_working_directory_defaults_to_and_resolves_under_app_dir() {
        let def = parse_auto("application: web\nprocess: {}\n").unwrap();
        assert_eq!(def.working_directory, Path::new("/srv/apps/web"));
        let def = parse_auto("application: web\nprocess:\n  working_directory: data\n").unwrap();
        assert_eq!(def.working_directory, Path::new("/srv/apps/web/data"));
        let def = parse_auto("application: web\nprocess:\n  working_directory: /opt/web\n").unwrap();
        assert_eq!(def.working_directory, Path::new("/opt/web"));
    }

    #[test]
    fn working_directory_rejects_parent_components() {
        let e = parse_auto("application: web\nprocess:\n  working_directory: \"%app_dir%/../other\"\n").unwrap_err();
        assert!(format!("{e:#}").contains("'..'"), "{e:#}");
    }

    #[test]
    fn config_directory_definitions_need_absolute_paths() {
        let e = parse_confd("application: web\nprocess:\n  start_command: [\"%app_dir%/run\"]\n").unwrap_err();
        assert!(format!("{e:#}").contains("only available"), "{e:#}");
        let e = parse_confd("application: web\nprocess:\n  working_directory: data\n").unwrap_err();
        assert!(format!("{e:#}").contains("must be absolute"), "{e:#}");
        // Omitted: unchanged default of ${auto_service_directory}/${application}.
        let def = parse_confd("application: web\nprocess: {}\n").unwrap();
        assert_eq!(def.working_directory, Path::new("/srv/apps/web"));
    }

    #[test]
    fn unquoted_app_dir_token_gets_a_quoting_hint() {
        let e = parse_auto("application: web\nprocess:\n  working_directory: %app_dir%/data\n").unwrap_err();
        assert!(format!("{e:#}").contains("must be quoted"), "{e:#}");
    }

    #[test]
    fn generated_auto_service_yaml_uses_the_app_dir_token() {
        let yaml = render_auto_service_yaml("web", "root", "root").unwrap();
        assert!(yaml.contains(APP_DIR_TOKEN), "{yaml}");
        let def = parse_auto(&yaml).unwrap();
        assert_eq!(def.working_directory, Path::new("/srv/apps/web"));
    }

    // ---- parse_duration_str ----------------------------------------------------

    #[test]
    fn duration_units_convert_to_milliseconds() {
        assert_eq!(parse_duration_str("1000ms").unwrap(), 1000);
        assert_eq!(parse_duration_str("10s").unwrap(), 10_000);
        assert_eq!(parse_duration_str("1m").unwrap(), 60_000);
        assert_eq!(parse_duration_str("2h").unwrap(), 7_200_000);
        assert_eq!(parse_duration_str("1.5s").unwrap(), 1500);
        assert_eq!(parse_duration_str("  10s  ").unwrap(), 10_000);
    }

    #[test]
    fn duration_rejects_unsupported_input() {
        assert!(parse_duration_str("").is_err());
        assert!(parse_duration_str("10").is_err(), "unit is required");
        assert!(parse_duration_str("s").is_err(), "number is required");
        assert!(parse_duration_str("-1s").is_err());
        // Documented divergence from flag TTLs, which *do* accept days. Pinned so the
        // inconsistency is a deliberate choice rather than a surprise.
        assert!(parse_duration_str("1d").is_err());
    }

    // ---- parse_cpu_millicores --------------------------------------------------

    #[test]
    fn cpu_accepts_millicores_and_fractional_cores() {
        assert_eq!(parse_cpu_millicores("100m").unwrap(), 100);
        assert_eq!(parse_cpu_millicores("1500m").unwrap(), 1500);
        assert_eq!(parse_cpu_millicores("1").unwrap(), 1000);
        assert_eq!(parse_cpu_millicores("1.5").unwrap(), 1500);
        assert_eq!(parse_cpu_millicores("0.25").unwrap(), 250);
    }

    #[test]
    fn cpu_rejects_garbage() {
        assert!(parse_cpu_millicores("").is_err());
        assert!(parse_cpu_millicores("abc").is_err());
        assert!(parse_cpu_millicores("-1").is_err());
        // Zero is a kernel-rejected quota; huge values overflowed period * millicores.
        assert!(parse_cpu_millicores("0").is_err());
        assert!(parse_cpu_millicores("0m").is_err());
        assert!(parse_cpu_millicores("9m").is_err(), "below the kernel's 1ms quota");
        assert_eq!(parse_cpu_millicores("10m").unwrap(), 10);
        assert!(parse_cpu_millicores("18446744073709551615m").is_err());
        assert!(parse_cpu_millicores("1e300").is_err());
        assert!(parse_cpu_millicores("inf").is_err());
    }

    #[test]
    fn durations_are_bounded() {
        assert_eq!(parse_duration_str("10s"), Ok(10_000));
        assert!(parse_duration_str("1e300h").is_err());
        assert!(parse_duration_str("31d").is_err(), "unknown unit");
        assert!(parse_duration_str("1000h").is_err(), "over 30 days");
    }

    // ---- provisioning mode parsing ---------------------------------------------

    #[test]
    fn provisioning_mode_is_octal_in_every_spelling() {
        #[derive(Deserialize)]
        struct Holder {
            #[serde(default, deserialize_with = "deserialize_mode_octal_opt")]
            mode: Option<u32>,
        }
        let parse = |y: &str| serde_yaml::from_str::<Holder>(y).map(|h| h.mode);

        assert_eq!(parse("mode: \"0755\"").unwrap(), Some(0o755));
        assert_eq!(parse("mode: 0755").unwrap(), Some(0o755));
        assert_eq!(parse("mode: 755").unwrap(), Some(0o755));
        assert_eq!(parse("mode: \"0o755\"").unwrap(), Some(0o755));
        assert_eq!(parse("other: 1").unwrap(), None);
        assert!(parse("mode: 799").is_err(), "9 is not an octal digit");
        assert!(parse("mode: \"4755\"").is_err(), "setuid is refused");
        assert!(parse("mode: \"2755\"").is_err(), "setgid is refused");
        assert!(parse("mode: \"1777\"").is_ok(), "sticky is fine");
    }
}
