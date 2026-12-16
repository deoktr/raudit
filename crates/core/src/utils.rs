use crate::context::Ctx;
use std::fs;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Get the hostname of the running system.
///
/// Reads `/proc/sys/kernel/hostname`, which is what `hostname` reports on
/// Linux, then falls back to the `HOSTNAME` environment variable used by some
/// shells and containers, and finally to `unknown`.
pub fn hostname() -> String {
    if let Ok(hostname) = fs::read_to_string("/proc/sys/kernel/hostname") {
        let hostname = hostname.trim();
        if !hostname.is_empty() {
            return hostname.to_string();
        }
    }

    if let Ok(hostname) = std::env::var("HOSTNAME") {
        let hostname = hostname.trim();
        if !hostname.is_empty() {
            return hostname.to_string();
        }
    }

    "unknown".to_string()
}

/// Current time in milliseconds since the Unix epoch.
pub fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

/// Get the username that started the audit.
///
/// `SUDO_USER` comes first so that an audit started with `sudo` records the
/// invoking user rather than `root`, then the usual `USER` and `LOGNAME`
/// variables, and finally `unknown`.
pub fn username() -> String {
    for variable in ["SUDO_USER", "USER", "LOGNAME"] {
        if let Ok(username) = std::env::var(variable) {
            let username = username.trim();
            if !username.is_empty() {
                return username.to_string();
            }
        }
    }

    if let Some(uid) = current_uid()
        && let Some(username) = name_from_id("/etc/passwd", uid)
    {
        return username;
    }

    "unknown".to_string()
}

/// Effective user ID of the current process, from `/proc/self/status`.
fn current_uid() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(uids) = line.strip_prefix("Uid:") {
            return uids.split_whitespace().nth(1)?.parse().ok();
        }
    }
    None
}

/// Resolve a username from a UID by reading a passwd-like database.
fn name_from_id(path: &str, id: u32) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    for line in content.lines() {
        let mut fields = line.splitn(4, ':');
        let name = fields.next()?;
        fields.next()?;
        if fields.next()?.parse::<u32>().ok() == Some(id) {
            return Some(name.to_string());
        }
    }
    None
}

fn id_from_name(ctx: &Ctx, path: &str, name: &str) -> Option<u32> {
    let content = ctx.read_to_string(path).ok()?;
    for line in content.lines() {
        let mut fields = line.splitn(4, ':');
        if fields.next()? != name {
            continue;
        }
        fields.next()?;
        return fields.next()?.parse::<u32>().ok();
    }
    None
}

/// Resolve UID from a username by reading `/etc/passwd`.
///
/// Returns `None` if the file cannot be read or the user is not found.
pub fn uid_from_name(ctx: &Ctx, username: &str) -> Option<u32> {
    id_from_name(ctx, "/etc/passwd", username)
}

/// Resolve GID from a group name by reading `/etc/group`.
///
/// Returns `None` if the file cannot be read or the group is not found.
pub fn gid_from_name(ctx: &Ctx, group: &str) -> Option<u32> {
    id_from_name(ctx, "/etc/group", group)
}

/// Format short duration, under an hour.
pub fn format_duration(dur: Duration) -> String {
    let total_secs = dur.as_secs_f64();
    if total_secs >= 60.0 {
        format!("{:.2} m", total_secs / 60.0)
    } else if total_secs >= 1.0 {
        format!("{:.2} s", total_secs)
    } else {
        let millis = total_secs * 1000.0;
        if millis >= 1.0 {
            format!("{:.2} ms", millis)
        } else {
            let micros = total_secs * 1_000_000.0;
            format!("{:.2} μs", micros)
        }
    }
}
