// TODO: check if clamav runs periodic scans

use raudit_core::check;

use crate::utils;

/// Ensure ClamAV is installed.
pub fn clamav_installed() -> check::CheckReturn {
    match utils::which("clamscan") {
        Some(_) => (check::CheckState::Pass, None),
        None => (
            check::CheckState::Fail,
            Some("clamscan bin was not found".to_string()),
        ),
    }
}
