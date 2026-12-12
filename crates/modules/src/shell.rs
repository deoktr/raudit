use std::path::PathBuf;

use raudit_core::check;
use raudit_core::rootfs;
use raudit_core::rootfs::Rooted;

use crate::base;

const PROFILE_PATH: &str = "/etc/profile";
const PROFILE_D_PATH: &str = "/etc/profile.d";
pub const SHELLS_PATH: &str = "/etc/shells";

/// Ensure automatic logout from shells is configured.
///
/// Any file in `/etc/profile` or `/etc/profile.d/` setting a readonly,
/// exported `TMOUT` satisfies the check:
/// ```sh
/// TMOUT=900
/// readonly TMOUT
/// export TMOUT
/// ```
///
/// <https://wiki.archlinux.org/title/Security#Automatic_logout>
pub fn check_shell_timeout() -> check::CheckReturn {
    // TODO: add a capture group and the result is the value of TMOUT
    const PATTERN: &str = r#"TMOUT=[1-9][0-9]*\nreadonly TMOUT\nexport TMOUT"#;

    let mut paths = vec![PathBuf::from(PROFILE_PATH)];
    match rootfs::read_dir(PROFILE_D_PATH) {
        Ok(entries) => {
            paths.extend(
                entries
                    .filter_map(|entry| entry.ok())
                    .map(|entry| entry.path())
                    .filter(|path| path.rooted().is_file()),
            );
        }
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
            return (
                check::CheckState::Warning,
                Some(format!("failed to open `{}`: {}", PROFILE_D_PATH, err)),
            );
        }
        Err(_) => {}
    }

    for path in paths {
        let (state, _) = base::check_file_content_regex(&path.to_string_lossy(), PATTERN);
        if state == check::CheckState::Pass {
            return (check::CheckState::Pass, None);
        }
    }

    (
        check::CheckState::Fail,
        Some(format!(
            "no readonly exported TMOUT found in `{}` or `{}/`",
            PROFILE_PATH, PROFILE_D_PATH
        )),
    )
}

/// Shells listed in `/etc/shells`, comments and blank lines removed.
fn parse_shells(content: &str) -> Vec<&str> {
    content
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .filter(|line| !line.is_empty())
        .collect()
}

/// Ensure `nologin` is not listed in `/etc/shells` as a valid login shell.
pub fn check_shells_no_nologin() -> check::CheckReturn {
    let content = match rootfs::read_to_string(SHELLS_PATH) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return (
                check::CheckState::Pass,
                Some(format!("`{}` is missing", SHELLS_PATH)),
            );
        }
        Err(err) => {
            return (
                check::CheckState::Warning,
                Some(format!("failed to read `{}`: {}", SHELLS_PATH, err)),
            );
        }
    };
    let found: Vec<&str> = parse_shells(&content)
        .into_iter()
        .filter(|shell| shell.rsplit('/').next() == Some("nologin"))
        .collect();
    if found.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(found.join(", ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_shells() {
        assert_eq!(
            parse_shells("# /etc/shells\n/bin/sh\n\n/usr/sbin/nologin # no\n"),
            vec!["/bin/sh", "/usr/sbin/nologin"]
        );
    }
}
