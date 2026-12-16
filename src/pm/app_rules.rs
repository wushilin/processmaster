//! The rules a service definition must satisfy, in one place.
//!
//! Parsing (`crate::pm::app`) only turns YAML into typed values: units, paths, defaults,
//! and the few conflicts that are invisible once defaults are filled in (two mutually
//! exclusive keys both written). Everything about what is *allowed* lives here and runs
//! on the finished [`AppDefinition`], whatever produced it: a definition file, an auto
//! service, or a built-in default. Add a rule to [`RULES`]; do not check it at a call site.

use std::path::Component;

use crate::pm::app::{AppDefinition, MAX_DURATION_MS, ProcessLimits};

/// A rule: `Err(message)` when the definition breaks it. The message names the setting
/// (`process.limits ...`); [`validate`] adds the service name.
type Rule = fn(&AppDefinition) -> Result<(), String>;

/// Upper bound for `restart_policy.tolerance.max_restarts`.
pub const MAX_RESTARTS: usize = 500;
/// The kernel's ceiling for RLIMIT_NOFILE (`fs.nr_open` cannot go higher).
pub const MAX_OPEN_FILES: u64 = 1_073_741_816;

const RULES: &[(&str, Rule)] = &[
    ("application name", application_name),
    ("working directory", working_directory),
    ("schedule", schedule),
    ("restart policy", restart_policy),
    ("stop", stop),
    ("resources", resources),
    ("container", container),
    ("jail", jail),
    ("net_bind_service", net_bind_service),
    ("limits", limits),
];

/// Check `def` against every rule; the first broken one is the error.
pub fn validate(def: &AppDefinition) -> anyhow::Result<()> {
    for (_, rule) in RULES {
        rule(def).map_err(|msg| anyhow::anyhow!("service {}: {msg}", def.application))?;
    }
    Ok(())
}

fn non_root_user(def: &AppDefinition) -> bool {
    !matches!(def.user.as_deref().map(str::trim), None | Some("") | Some("root") | Some("0"))
}

fn application_name(def: &AppDefinition) -> Result<(), String> {
    // Interpolated into cgroup paths and log/event output.
    crate::pm::app::validate_application_name(&def.application).map_err(|e| format!("{e:#}"))
}

fn working_directory(def: &AppDefinition) -> Result<(), String> {
    let wd = &def.working_directory;
    // Log and provisioning paths are opened under it by the symlink-safe walker,
    // which refuses '..'.
    if wd.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("process.working_directory {} must not contain '..'", wd.display()));
    }
    if !wd.is_absolute() {
        return Err(format!(
            "process.working_directory {} must be absolute (relative paths are only resolved for auto services)",
            wd.display()
        ));
    }
    Ok(())
}

fn schedule(def: &AppDefinition) -> Result<(), String> {
    if let (Some(nb), Some(na)) = (def.schedule_not_before_ms, def.schedule_not_after_ms)
        && na < nb
    {
        return Err("process.not_after must be >= process.not_before".into());
    }
    // Scheduled jobs are started by the schedule: `auto_start: false` would look
    // meaningful while doing nothing.
    if def.schedule.is_some() && !def.auto_start {
        return Err("`global.auto_start` applies to services, not scheduled jobs (`process.schedule`)".into());
    }
    Ok(())
}

fn restart_policy(def: &AppDefinition) -> Result<(), String> {
    let Some(r) = &def.restart else { return Ok(()) };
    if r.tolerance.max_restarts > MAX_RESTARTS {
        return Err(format!(
            "restart_policy.tolerance.max_restarts={} exceeds limit {MAX_RESTARTS}",
            r.tolerance.max_restarts
        ));
    }
    if r.restart_backoff_ms > MAX_DURATION_MS {
        return Err(format!(
            "restart_policy.restart_backoff_ms={} exceeds {MAX_DURATION_MS} (30 days)",
            r.restart_backoff_ms
        ));
    }
    Ok(())
}

fn stop(def: &AppDefinition) -> Result<(), String> {
    if def.stop_grace_period_ms > MAX_DURATION_MS {
        return Err(format!(
            "stop_grace_period_ms={} exceeds {MAX_DURATION_MS} (30 days)",
            def.stop_grace_period_ms
        ));
    }
    Ok(())
}

fn resources(def: &AppDefinition) -> Result<(), String> {
    // At load, so `pmctl update` reports it rather than the next start.
    if let Some(cpu) = def.max_cpu.as_deref() {
        let t = cpu.trim();
        if !t.is_empty() && !t.eq_ignore_ascii_case("max") {
            crate::pm::app::parse_cpu_millicores(t).map_err(|e| format!("resources.max_cpu: {e}"))?;
        }
    }
    if def.max_pids == Some(0) {
        return Err("resources.max_pids must be at least 1".into());
    }
    Ok(())
}

/// Container services: podman needs room in the service cgroup, and the host-process
/// settings do not apply (podman has its own).
fn container(def: &AppDefinition) -> Result<(), String> {
    if def.container.is_none() {
        return Ok(());
    }
    if let Some(m) = def.max_memory.as_deref() {
        let m = crate::pm::app::normalize_memory_string(m).map_err(|e| format!("resources.max_memory: {e}"))?;
        if m != "MAX" {
            let bytes = crate::pm::daemon::parse_size_spec_bytes(&m).map_err(|e| format!("resources.max_memory: {e}"))?;
            if bytes < crate::pm::container::MIN_CONTAINER_MEMORY_BYTES {
                return Err(format!(
                    "resources.max_memory {m} is below 64MiB; podman itself needs about 20MB inside the \
                     service cgroup to start a container"
                ));
            }
        }
    }
    if let Some(n) = def.max_pids
        && n < crate::pm::container::MIN_CONTAINER_PIDS
    {
        return Err(format!(
            "resources.max_pids {n} is below 64; podman itself needs about 20 tasks inside the service \
             cgroup to start a container"
        ));
    }
    for (set, what) in [
        (def.jail.is_some(), "process.jail"),
        (def.net_bind_service, "process.net_bind_service"),
        (def.limits != ProcessLimits::default(), "process.limits"),
    ] {
        if set {
            return Err(format!("{what} does not apply to container services"));
        }
    }
    Ok(())
}

fn jail(def: &AppDefinition) -> Result<(), String> {
    if def.jail.is_none() {
        return Ok(());
    }
    if !non_root_user(def) {
        return Err(if def.user.as_deref().map(str::trim).is_none_or(str::is_empty) {
            "process.jail requires process.user (a non-root user)".into()
        } else {
            "process.jail cannot run as root; set a non-root process.user".into()
        });
    }
    if def.provisioning.iter().any(|p| p.add_net_bind_capability) {
        return Err("provisioning.add_net_bind_capability has no effect in a jail (file capabilities are \
                    ignored there); use process.net_bind_service: true"
            .into());
    }
    Ok(())
}

fn net_bind_service(def: &AppDefinition) -> Result<(), String> {
    if def.net_bind_service && !non_root_user(def) {
        return Err(
            "process.net_bind_service needs a non-root process.user (root can bind any port already)".into(),
        );
    }
    Ok(())
}

fn limits(def: &AppDefinition) -> Result<(), String> {
    if let Some(n) = def.limits.open_files
        && !(1..=MAX_OPEN_FILES).contains(&n)
    {
        return Err(format!("process.limits.open_files must be between 1 and {MAX_OPEN_FILES}"));
    }
    Ok(())
}
