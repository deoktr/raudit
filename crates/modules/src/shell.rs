use raudit_core::Ctx;
use std::path::PathBuf;

use raudit_core::Rooted;
use raudit_core::check;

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
pub fn check_shell_timeout(ctx: &Ctx) -> check::CheckReturn {
    let mut paths = vec![PathBuf::from(PROFILE_PATH)];
    match ctx.read_dir(PROFILE_D_PATH) {
        Ok(entries) => {
            paths.extend(
                entries
                    .filter_map(|entry| entry.ok())
                    .map(|entry| entry.path())
                    .filter(|path| path.rooted(ctx).is_file()),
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
        if ctx
            .read_to_string(&path)
            .is_ok_and(|content| has_readonly_tmout(&content))
        {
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

/// Whether `content` holds `TMOUT=<n>` (`n` > 0, no leading zero) directly
/// followed by `readonly TMOUT` and `export TMOUT` lines.
fn has_readonly_tmout(content: &str) -> bool {
    content.match_indices("TMOUT=").any(|(start, found)| {
        let rest = &content[start + found.len()..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        digits > 0
            && !rest.starts_with('0')
            && rest[digits..].starts_with("\nreadonly TMOUT\nexport TMOUT")
    })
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
pub fn check_shells_no_nologin(ctx: &Ctx) -> check::CheckReturn {
    let content = match ctx.read_to_string(SHELLS_PATH) {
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
    fn test_has_readonly_tmout() {
        assert!(has_readonly_tmout(
            "# idle\nTMOUT=600\nreadonly TMOUT\nexport TMOUT\n"
        ));
        assert!(!has_readonly_tmout(
            "TMOUT=0\nreadonly TMOUT\nexport TMOUT\n"
        ));
        assert!(!has_readonly_tmout(
            "TMOUT=060\nreadonly TMOUT\nexport TMOUT\n"
        ));
        assert!(!has_readonly_tmout("TMOUT=600\nexport TMOUT\n"));
        assert!(!has_readonly_tmout(
            "TMOUT=\nreadonly TMOUT\nexport TMOUT\n"
        ));
    }

    #[test]
    fn test_parse_shells() {
        assert_eq!(
            parse_shells("# /etc/shells\n/bin/sh\n\n/usr/sbin/nologin # no\n"),
            vec!["/bin/sh", "/usr/sbin/nologin"]
        );
    }
}
