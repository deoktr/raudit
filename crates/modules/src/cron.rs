use crate::{systemd, utils};

/// Skip when no cron daemon is installed (no cron or crond binary).
pub fn skip_no_cron() -> bool {
    utils::which("cron").is_none() && utils::which("crond").is_none()
}

/// Get the path of the cron systemd service file: `cron.service` (Debian),
/// or `crond.service` (cronie, RHEL).
pub fn get_cron_service_file() -> Option<String> {
    systemd::get_service_file("cron").or_else(|| systemd::get_service_file("crond"))
}

/// Skip when there is no `anacron.service`: cronie-anacron (RHEL) starts
/// anacron from `/etc/cron.hourly/0anacron`, covered by the cron.hourly checks.
pub fn skip_no_anacron_service() -> bool {
    systemd::get_service_file("anacron").is_none()
}

/// Skip when anacron is not installed.
pub fn skip_no_anacron() -> bool {
    utils::which("anacron").is_none()
}
