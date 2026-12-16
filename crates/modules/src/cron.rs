use crate::{systemd, utils};
use raudit_core::Ctx;

/// Skip when no cron daemon is installed (no cron or crond binary).
pub fn skip_no_cron(ctx: &Ctx) -> bool {
    utils::which(ctx, "cron").is_none() && utils::which(ctx, "crond").is_none()
}

/// Get the path of the cron systemd service file: `cron.service` (Debian),
/// or `crond.service` (cronie, RHEL).
pub fn get_cron_service_file(ctx: &Ctx) -> Option<String> {
    systemd::get_service_file(ctx, "cron").or_else(|| systemd::get_service_file(ctx, "crond"))
}

/// Skip when there is no `anacron.service`: cronie-anacron (RHEL) starts
/// anacron from `/etc/cron.hourly/0anacron`, covered by the cron.hourly checks.
pub fn skip_no_anacron_service(ctx: &Ctx) -> bool {
    systemd::get_service_file(ctx, "anacron").is_none()
}

/// Skip when anacron is not installed.
pub fn skip_no_anacron(ctx: &Ctx) -> bool {
    utils::which(ctx, "anacron").is_none()
}
