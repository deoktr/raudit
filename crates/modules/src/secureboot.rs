use std::io;

use raudit_core::check;
use raudit_core::rootfs;

/// Ensure Secure Boot is enabled.
///
/// Try to read the efivarfs entry for Secure Boot from:
/// `/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c`.
pub fn is_secureboot_enabled() -> check::CheckReturn {
    match rootfs::read_to_string(
        "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
    ) {
        Ok(content) => {
            // The file contains binary data; the last byte indicates the status
            // 1 = enabled, 0 = disabled
            let bytes = content.into_bytes();
            if bytes.len() >= 5 {
                if bytes[4] == 1 {
                    (check::CheckState::Pass, None)
                } else {
                    (check::CheckState::Fail, None)
                }
            } else {
                (
                    check::CheckState::Warning,
                    Some("invalid SecureBoot variable format".to_string()),
                )
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // if the file doesn't exist then Secure Boot is not available
            (check::CheckState::Fail, None)
        }
        Err(e) => (check::CheckState::Warning, Some(e.to_string())),
    }
}
