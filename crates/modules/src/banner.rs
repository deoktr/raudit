//! Login banners: `/etc/issue`, `/etc/issue.net` and `/etc/motd`.

use raudit_core::Ctx;
use raudit_core::check;

pub const ISSUE_PATH: &str = "/etc/issue";
pub const ISSUE_NET_PATH: &str = "/etc/issue.net";
pub const MOTD_PATH: &str = "/etc/motd";

const OS_RELEASE_PATHS: &[&str] = &["/etc/os-release", "/usr/lib/os-release"];

/// agetty escapes printing system information: machine, release, OS name and
/// version, matched case-insensitively (`\S` prints the OS pretty name).
const ESCAPES: &[&str] = &["\\m", "\\r", "\\s", "\\v"];

/// `ID` of `os-release` (`ubuntu`, `debian`, `rhel`...), without quotes.
fn os_id(ctx: &Ctx) -> Option<String> {
    OS_RELEASE_PATHS.iter().find_map(|path| {
        let content = ctx.read_to_string(path).ok()?;
        parse_os_id(&content)
    })
}

fn parse_os_id(content: &str) -> Option<String> {
    content
        .lines()
        .find_map(|line| line.trim().strip_prefix("ID="))
        .map(|value| value.trim().trim_matches(['"', '\'']).to_string())
        .filter(|value| !value.is_empty())
}

/// What a banner content discloses: the agetty escapes and the OS `ID` as a
/// word, case-insensitively.
fn disclosed(content: &str, os_id: Option<&str>) -> Vec<String> {
    let lower = content.to_ascii_lowercase();
    let mut found: Vec<String> = ESCAPES
        .iter()
        .filter(|escape| lower.contains(*escape))
        .map(|escape| format!("`{}`", escape))
        .collect();
    if let Some(id) = os_id
        && contains_word(&lower, &id.to_ascii_lowercase())
    {
        found.push(format!("OS name `{}`", id));
    }
    found
}

/// Whether `word` occurs in `haystack` with no word character (alphanumeric
/// or `_`) right before or after it.
fn contains_word(haystack: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    haystack.match_indices(word).any(|(start, _)| {
        let end = start + word.len();
        !haystack[..start].chars().next_back().is_some_and(is_word)
            && !haystack[end..].chars().next().is_some_and(is_word)
    })
}

/// Ensure a banner file does not disclose the system: no `\m`, `\r`, `\s`,
/// `\v` escape and no OS name. A missing file discloses nothing.
pub fn check_no_system_info(ctx: &Ctx, path: &str) -> check::CheckReturn {
    let content = match ctx.read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return (
                check::CheckState::Pass,
                Some(format!("`{}` is missing", path)),
            );
        }
        Err(err) => {
            return (
                check::CheckState::Warning,
                Some(format!("failed to read `{}`: {}", path, err)),
            );
        }
    };
    let found = disclosed(&content, os_id(ctx).as_deref());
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
    fn test_parse_os_id() {
        assert_eq!(
            parse_os_id("NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n"),
            Some("ubuntu".to_string())
        );
        assert_eq!(parse_os_id("ID=\"rhel\"\n"), Some("rhel".to_string()));
        assert_eq!(parse_os_id("NAME=foo\n"), None);
    }

    #[test]
    fn test_disclosed() {
        assert_eq!(
            disclosed("Ubuntu 24.04 LTS \\n \\l\n", Some("ubuntu")),
            vec!["OS name `ubuntu`"]
        );
        assert_eq!(
            disclosed("\\S\nKernel \\r on \\m\n", Some("rhel")),
            vec!["`\\m`", "`\\r`", "`\\s`"]
        );
        assert!(disclosed("Authorized uses only.\n", Some("debian")).is_empty());
        // `ID` matched as a word only
        assert!(disclosed("archive access\n", Some("arch")).is_empty());
        assert_eq!(
            disclosed("Welcome to Arch!\n", Some("arch")),
            vec!["OS name `arch`"]
        );
    }
}
