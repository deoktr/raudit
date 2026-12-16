// TODO: check if clamav runs periodic scans

use raudit_core::Ctx;
use raudit_core::check;

use crate::utils;

/// Ensure ClamAV is installed.
pub fn clamav_installed(ctx: &Ctx) -> check::CheckReturn {
    match utils::which(ctx, "clamscan") {
        Some(_) => (check::CheckState::Pass, None),
        None => (
            check::CheckState::Fail,
            Some("clamscan bin was not found".to_string()),
        ),
    }
}
