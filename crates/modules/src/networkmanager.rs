//! NetworkManager connection profiles.
//!
//! Reads the keyfile profiles (`*.nmconnection`) of
//! `/etc/NetworkManager/system-connections` and
//! `/run/NetworkManager/system-connections`.

use raudit_core::Ctx;
use std::path::PathBuf;

use raudit_core::check;
use raudit_core::check::State;

use crate::utils;
use crate::utils::pass_or_fail as result;

const PROFILE_DIRS: [&str; 2] = [
    "/etc/NetworkManager/system-connections",
    "/run/NetworkManager/system-connections",
];

/// A keyfile profile: `(section, key, value)` assignments.
#[derive(Debug, Default, Clone)]
pub struct Profile {
    pub path: PathBuf,
    pub entries: Vec<(String, String, String)>,
}

impl Profile {
    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .rev()
            .find(|(s, k, _)| s == section && k == key)
            .map(|(_, _, v)| v.as_str())
    }

    fn has_section(&self, section: &str) -> bool {
        self.entries.iter().any(|(s, _, _)| s == section)
    }

    /// Profile name: `connection.id`, else the file name.
    fn name(&self) -> String {
        self.get("connection", "id")
            .map(str::to_string)
            .unwrap_or_else(|| self.path.display().to_string())
    }

    fn is_wifi(&self) -> bool {
        matches!(
            self.get("connection", "type"),
            Some("wifi") | Some("802-11-wireless")
        )
    }
}

/// Parse a keyfile: `[section]` headers and `key=value` lines, `#` and `;`
/// comments.
pub fn parse_keyfile(content: &str) -> Vec<(String, String, String)> {
    let mut section = String::new();
    let mut entries = Vec::new();
    for line in content.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = name.trim().to_string();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            entries.push((section.clone(), k.trim().to_string(), v.trim().to_string()));
        }
    }
    entries
}

static NM_PROFILES: State<Vec<Profile>> = State::new("NetworkManager connection profiles");

/// Skip if NetworkManager is not installed.
pub fn skip_no_networkmanager(ctx: &Ctx) -> bool {
    utils::which(ctx, "NetworkManager").is_none()
}

fn read_profiles(ctx: &Ctx) -> Result<Vec<Profile>, String> {
    let mut profiles = Vec::new();
    for dir in PROFILE_DIRS {
        for path in utils::glob(ctx, &format!("{}/*.nmconnection", dir)) {
            let content = ctx
                .read_to_string(&path)
                .map_err(|err| format!("failed to read `{}`: {}", path.display(), err))?;
            profiles.push(Profile {
                path,
                entries: parse_keyfile(&content),
            });
        }
    }
    Ok(profiles)
}

/// Init the NetworkManager connection profiles.
pub fn init_nm_profiles(ctx: &Ctx) {
    NM_PROFILES.init(ctx, || read_profiles(ctx));
}

fn check_profiles(ctx: &Ctx, failure: impl Fn(&Profile) -> Option<String>) -> check::CheckReturn {
    NM_PROFILES.with(ctx, |profiles| {
        let failures: Vec<String> = profiles.iter().filter_map(&failure).collect();
        result(failures.is_empty(), || failures.join(", "))
    })
}

/// Check that the profiles, which may hold Wi-Fi, VPN and 802.1X secrets,
/// are owned by root and only accessible to it. NetworkManager ignores a
/// profile that is not.
pub fn check_profile_permissions(ctx: &Ctx) -> check::CheckReturn {
    check_profiles(ctx, |profile| {
        utils::file_failure(ctx, &profile.path, true, 0o077)
    })
}

/// Check that no Wi-Fi profile connects to an open, WEP or dynamic WEP
/// network.
pub fn check_wifi_security(ctx: &Ctx) -> check::CheckReturn {
    check_profiles(ctx, |profile| {
        if !profile.is_wifi() {
            return None;
        }
        let section = if profile.has_section("wifi-security") {
            "wifi-security"
        } else {
            "802-11-wireless-security"
        };
        match profile.get(section, "key-mgmt") {
            None => Some(format!("`{}` is an open network", profile.name())),
            Some(mgmt @ ("none" | "ieee8021x")) => Some(format!(
                "`{}` uses WEP (`key-mgmt={}`)",
                profile.name(),
                mgmt
            )),
            Some(_) => None,
        }
    })
}

fn is_false(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "false" | "0" | "no" | "off"
    )
}

/// Check that no Wi-Fi profile connects automatically: `autoconnect` must be
/// explicitly disabled in the `[connection]` section (it defaults to true).
pub fn check_wifi_autoconnect(ctx: &Ctx) -> check::CheckReturn {
    check_profiles(ctx, |profile| {
        if !profile.is_wifi() {
            return None;
        }
        match profile.get("connection", "autoconnect") {
            Some(value) if is_false(value) => None,
            Some(value) => Some(format!("`{}` has `autoconnect={}`", profile.name(), value)),
            None => Some(format!(
                "`{}` does not set `autoconnect=false`",
                profile.name()
            )),
        }
    })
}

/// EAP methods authenticating with a TLS tunnel, the server certificate
/// must be validated.
const TLS_EAP: [&str; 5] = ["tls", "ttls", "peap", "fast", "teap"];

/// Check that the 802.1X profiles using a TLS based EAP method validate
/// the server certificate, against a CA and a server name.
pub fn check_8021x_server_validation(ctx: &Ctx) -> check::CheckReturn {
    check_profiles(ctx, |profile| {
        let section = "802-1x";
        let eap = profile.get(section, "eap")?;
        if !eap
            .split(';')
            .any(|m| TLS_EAP.contains(&m.trim().to_ascii_lowercase().as_str()))
        {
            return None;
        }
        let ca = profile.get(section, "ca-cert").is_some()
            || profile
                .get(section, "system-ca-certs")
                .is_some_and(|v| v == "true");
        let name = [
            "domain-suffix-match",
            "domain-match",
            "altsubject-matches",
            "subject-match",
        ]
        .iter()
        .any(|k| profile.get(section, k).is_some_and(|v| !v.is_empty()));
        match (ca, name) {
            (false, _) => Some(format!(
                "`{}` does not validate the server certificate (no `ca-cert`)",
                profile.name()
            )),
            (true, false) => Some(format!(
                "`{}` does not check the server name (no `domain-suffix-match`)",
                profile.name()
            )),
            _ => None,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_keyfile() {
        let entries =
            parse_keyfile("[connection]\nid=home\ntype=wifi\n# c\n[wifi-security]\nkey-mgmt=sae\n");
        let profile = Profile {
            path: PathBuf::from("/x"),
            entries,
        };
        assert!(profile.is_wifi());
        assert_eq!(profile.name(), "home");
        assert_eq!(profile.get("wifi-security", "key-mgmt"), Some("sae"));
        assert_eq!(profile.get("connection", "key-mgmt"), None);
    }

    #[test]
    fn test_is_false() {
        assert!(is_false("false"));
        assert!(is_false("FALSE"));
        assert!(is_false("0"));
        assert!(!is_false("true"));
        assert!(!is_false("1"));
        assert!(!is_false(""));
    }
}
