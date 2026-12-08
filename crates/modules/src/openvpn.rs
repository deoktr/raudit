/*
 * rAudit, a Linux security auditing toolkit
 * Copyright (C) 2024 - 2025  deoktr
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

//! OpenVPN configuration and version collection.

use raudit_core::rootfs;
use raudit_core::rootfs::Rooted;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process;
use std::process::Stdio;

use crate::tls::{self, TlsLibrary, curve_list_has_mlkem, weak_ciphers};
use crate::utils;
use raudit_core::check;
use raudit_core::check::State;

/// Directories holding one configuration file (`*.conf`) per instance: the
/// legacy `openvpn@` units, then the `openvpn-server@` and `openvpn-client@`
/// ones.
const OPENVPN_CONF_DIRS: [&str; 3] = ["/etc/openvpn", "/etc/openvpn/server", "/etc/openvpn/client"];

/// Options and inline blocks holding secret key material.
const SECRET_KEYS: [&str; 6] = [
    "key",
    "secret",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "pkcs12",
];

/// Data channel ciphers with a 64-bit block (SWEET32) or otherwise broken.
const WEAK_DATA_CIPHERS: [&str; 8] = ["none", "BF", "CAST", "DES", "RC2", "RC5", "IDEA", "SEED"];

/// HMAC digests too weak for packet authentication.
const WEAK_DIGESTS: [&str; 4] = ["none", "MD4", "MD5", "RSA-MD5"];

/// Role of an OpenVPN instance.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Role {
    Server,
    Client,
    /// Point-to-point, with TLS or a static key.
    Peer,
}

/// One instance configuration file.
#[derive(Debug, Clone)]
struct OpenvpnFile {
    path: PathBuf,
    /// Directives split in words, the leading `--` stripped.
    directives: Vec<Vec<String>>,
    /// Inline `<tag>` blocks.
    inline: Vec<String>,
    mode: u32,
    uid: u32,
    gid: u32,
}

/// OpenVPN version and the TLS library it is linked against.
#[derive(Debug, Clone)]
struct OpenvpnVersion {
    version: Option<(u32, u32)>,
    library: TlsLibrary,
}

static OPENVPN_CONFIG: State<Vec<OpenvpnFile>> = State::new("openvpn configuration");
static OPENVPN_VERSION: State<OpenvpnVersion> = State::new("openvpn version");

/// Skip if OpenVPN is not installed.
pub fn skip_no_openvpn() -> bool {
    utils::which("openvpn").is_none()
}

/// Split a configuration line in words, honoring quotes and backslash
/// escapes, stopping at a word starting with `#` or `;`.
fn split_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut in_word = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some('"') if c == '\\' => current.extend(chars.next()),
            Some(_) => current.push(c),
            None if c == '\\' => {
                current.extend(chars.next());
                in_word = true;
            }
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                in_word = true;
            }
            None if !in_word && (c == '#' || c == ';') => break,
            None if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            None => {
                current.push(c);
                in_word = true;
            }
        }
    }
    if in_word {
        words.push(current);
    }
    words
}

/// Parse a configuration file content in directives and inline blocks.
fn parse_openvpn_config(content: &str) -> (Vec<Vec<String>>, Vec<String>) {
    let mut directives = Vec::new();
    let mut inline = Vec::new();
    let mut block: Option<String> = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(tag) = &block {
            if trimmed == format!("</{}>", tag) {
                block = None;
            }
            continue;
        }
        if let Some(tag) = trimmed
            .strip_prefix('<')
            .and_then(|rest| rest.strip_suffix('>'))
            .filter(|tag| !tag.starts_with('/') && !tag.contains(char::is_whitespace))
        {
            inline.push(tag.to_string());
            block = Some(tag.to_string());
            continue;
        }
        let mut words = split_words(trimmed);
        let Some(first) = words.first_mut() else {
            continue;
        };
        if let Some(name) = first.strip_prefix("--") {
            *first = name.to_string();
        }
        directives.push(words);
    }
    (directives, inline)
}

/// Read every `*.conf` file of the configuration directories.
fn get_openvpn_config() -> Result<Vec<OpenvpnFile>, String> {
    let mut files = Vec::new();
    for dir in OPENVPN_CONF_DIRS {
        let Ok(entries) = rootfs::read_dir(dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.rooted().is_file() && path.extension().is_some_and(|ext| ext == "conf")
            })
            .collect();
        paths.sort();
        for path in paths {
            let content = rootfs::read_to_string(&path)
                .map_err(|err| format!("failed to read {:?}: {}", path, err))?;
            let metadata = rootfs::metadata(&path)
                .map_err(|err| format!("failed to stat {:?}: {}", path, err))?;
            let (directives, inline) = parse_openvpn_config(&content);
            files.push(OpenvpnFile {
                path,
                directives,
                inline,
                mode: metadata.mode() & 0o7777,
                uid: metadata.uid(),
                gid: metadata.gid(),
            });
        }
    }
    Ok(files)
}

/// Init the OpenVPN configuration files.
pub fn init_openvpn_config() {
    OPENVPN_CONFIG.init(get_openvpn_config);
}

impl OpenvpnFile {
    /// Last directive `name`, OpenVPN keeps the last value of an option.
    fn get(&self, name: &str) -> Option<&[String]> {
        self.directives
            .iter()
            .rev()
            .find(|words| words[0] == name)
            .map(|words| &words[1..])
    }

    /// First argument of the last directive `name`.
    fn value(&self, name: &str) -> Option<&str> {
        self.get(name)
            .and_then(|args| args.first())
            .map(String::as_str)
    }

    fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    fn has_key_material(&self, name: &str) -> bool {
        self.has(name) || self.inline.iter().any(|tag| tag == name)
    }

    fn role(&self) -> Role {
        if self.has("server")
            || self.has("server-bridge")
            || self.has("tls-server")
            || self.value("mode") == Some("server")
        {
            Role::Server
        } else if self.has("client") || self.has("tls-client") {
            Role::Client
        } else {
            Role::Peer
        }
    }

    /// Static key mode: a `secret` key and no TLS role.
    fn is_static_key(&self) -> bool {
        self.role() == Role::Peer && self.has_key_material("secret")
    }

    fn label(&self) -> String {
        format!("`{}`", self.path.display())
    }
}

fn result(failures: Vec<String>) -> check::CheckReturn {
    if failures.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(failures.join(", ")))
    }
}

/// Run `checker` on every configuration file matching `filter`, collect the
/// failure messages, pass with a message when no file matches.
fn for_each_file<P, F>(filter: P, checker: F) -> check::CheckReturn
where
    P: Fn(&OpenvpnFile) -> bool,
    F: Fn(&OpenvpnFile) -> Option<String>,
{
    OPENVPN_CONFIG.with(|files| {
        let files: Vec<&OpenvpnFile> = files.iter().filter(|file| filter(file)).collect();
        if files.is_empty() {
            return (
                check::CheckState::Pass,
                Some("no matching OpenVPN configuration".to_string()),
            );
        }
        result(
            files
                .into_iter()
                .filter_map(|file| checker(file).map(|msg| format!("{} {}", file.label(), msg)))
                .collect(),
        )
    })
}

/// Files of TLS instances, servers, clients or TLS peers.
fn is_tls(file: &OpenvpnFile) -> bool {
    !file.is_static_key()
}

fn is_server(file: &OpenvpnFile) -> bool {
    file.role() == Role::Server
}

fn is_client(file: &OpenvpnFile) -> bool {
    file.role() == Role::Client
}

fn any(_: &OpenvpnFile) -> bool {
    true
}

/// Minimum TLS version of a file, `None` when unset.
fn tls_version_min(file: &OpenvpnFile) -> Option<(u32, u32)> {
    file.value("tls-version-min")
        .and_then(tls::parse_major_minor)
}

fn tls_version_min_failure(file: &OpenvpnFile, version: Option<(u32, u32)>) -> Option<String> {
    match tls_version_min(file) {
        Some(min) => (min < (1, 2)).then(|| format!("sets `tls-version-min {}.{}`", min.0, min.1)),
        // OpenVPN 2.6 raised the default minimum to TLS 1.2
        None => match version {
            Some(version) if version >= (2, 6) => None,
            Some((major, minor)) => Some(format!(
                "sets no `tls-version-min` and OpenVPN {}.{} defaults to TLS 1.0",
                major, minor
            )),
            None => {
                Some("sets no `tls-version-min` and the OpenVPN version is unknown".to_string())
            }
        },
    }
}

/// Check that no TLS instance accepts a protocol older than TLS 1.2.
pub fn check_tls_version_min() -> check::CheckReturn {
    let version = OPENVPN_VERSION
        .try_get()
        .ok()
        .and_then(|version| version.version);
    for_each_file(is_tls, |file| tls_version_min_failure(file, version))
}

/// Check that the control channel TLS 1.2 cipher list has no weak cipher.
pub fn check_tls_cipher() -> check::CheckReturn {
    for_each_file(is_tls, |file| {
        let weak = file
            .value("tls-cipher")
            .map(weak_ciphers)
            .unwrap_or_default();
        (!weak.is_empty()).then(|| format!("enables weak TLS ciphers `{}`", weak.join("`, `")))
    })
}

fn is_weak_data_cipher(cipher: &str) -> bool {
    cipher.split('-').next().is_some_and(|family| {
        WEAK_DATA_CIPHERS.iter().any(|weak| {
            family.eq_ignore_ascii_case(weak)
                || (family.len() > weak.len()
                    && family[..weak.len()].eq_ignore_ascii_case(weak)
                    && family[weak.len()..].chars().all(|c| c.is_ascii_digit()))
        })
    })
}

/// Weak entries of the data channel cipher options.
fn weak_data_ciphers(file: &OpenvpnFile) -> Vec<String> {
    let mut weak: Vec<String> = [
        "data-ciphers",
        "ncp-ciphers",
        "data-ciphers-fallback",
        "cipher",
    ]
    .iter()
    .filter_map(|name| file.value(name))
    .flat_map(|value| value.split(':'))
    .map(|cipher| cipher.trim_start_matches('?'))
    .filter(|cipher| is_weak_data_cipher(cipher))
    .map(str::to_string)
    .collect();
    weak.sort();
    weak.dedup();
    weak
}

/// Check that the data channel never negotiates a weak cipher.
pub fn check_data_ciphers() -> check::CheckReturn {
    for_each_file(any, |file| {
        let weak = weak_data_ciphers(file);
        (!weak.is_empty()).then(|| format!("enables weak data ciphers `{}`", weak.join("`, `")))
    })
}

/// Check that the HMAC digest is not broken.
pub fn check_auth_digest() -> check::CheckReturn {
    for_each_file(any, |file| {
        file.value("auth")
            .filter(|digest| {
                WEAK_DIGESTS
                    .iter()
                    .any(|weak| digest.eq_ignore_ascii_case(weak))
            })
            .map(|digest| format!("sets `auth {}`", digest))
    })
}

/// Check that the control channel is authenticated with a pre-shared key.
pub fn check_tls_auth() -> check::CheckReturn {
    for_each_file(is_tls, |file| {
        (!["tls-auth", "tls-crypt", "tls-crypt-v2"]
            .iter()
            .any(|name| file.has_key_material(name)))
        .then(|| "sets no `tls-crypt`, `tls-crypt-v2` or `tls-auth`".to_string())
    })
}

/// Check that a server requires a client certificate.
pub fn check_verify_client_cert() -> check::CheckReturn {
    for_each_file(is_server, |file| {
        if file.has("client-cert-not-required") {
            return Some("sets `client-cert-not-required`".to_string());
        }
        file.value("verify-client-cert")
            .filter(|value| matches!(*value, "none" | "optional"))
            .map(|value| format!("sets `verify-client-cert {}`", value))
    })
}

/// Check that a client verifies the server certificate is a server one.
pub fn check_remote_cert_tls() -> check::CheckReturn {
    for_each_file(is_client, |file| {
        let verified = file.value("remote-cert-tls") == Some("server")
            || file.has("verify-x509-name")
            || file.has("peer-fingerprint")
            || file.inline.iter().any(|tag| tag == "peer-fingerprint")
            || file.has("remote-cert-eku");
        (!verified).then(|| "sets no `remote-cert-tls server` or `verify-x509-name`".to_string())
    })
}

/// Check that a server drops its root privileges after startup.
pub fn check_drop_privileges() -> check::CheckReturn {
    for_each_file(is_server, |file| {
        let missing: Vec<&str> = ["user", "group"]
            .into_iter()
            .filter(|name| !file.has(name))
            .collect();
        (!missing.is_empty()).then(|| format!("sets no `{}`", missing.join("`, `")))
    })
}

/// Check that external scripts cannot receive passwords through the
/// environment.
pub fn check_script_security() -> check::CheckReturn {
    for_each_file(any, |file| {
        file.value("script-security")
            .filter(|level| level.parse::<u32>().is_ok_and(|level| level >= 3))
            .map(|level| format!("sets `script-security {}`", level))
    })
}

/// Check that a server does not let several clients share a certificate.
pub fn check_duplicate_cn() -> check::CheckReturn {
    for_each_file(is_server, |file| {
        file.has("duplicate-cn")
            .then(|| "sets `duplicate-cn`".to_string())
    })
}

/// Compression algorithm a file enables, `None` when compression is off.
fn compression(file: &OpenvpnFile) -> Option<String> {
    if file.value("allow-compression") == Some("no") {
        return None;
    }
    // last of `compress` and `comp-lzo` wins
    let directive = file
        .directives
        .iter()
        .rev()
        .find(|words| words[0] == "compress" || words[0] == "comp-lzo")?;
    let arg = directive.get(1).map(String::as_str);
    match (directive[0].as_str(), arg) {
        // `compress` alone and `stub` only frame packets
        ("compress", None | Some("stub") | Some("stub-v2")) => None,
        ("comp-lzo", Some("no")) => None,
        (name, arg) => Some(
            format!("{} {}", name, arg.unwrap_or_default())
                .trim()
                .to_string(),
        ),
    }
}

/// Check that compression is disabled on the encrypted tunnel (VORACLE).
pub fn check_compression() -> check::CheckReturn {
    for_each_file(any, |file| {
        compression(file).map(|value| format!("enables compression with `{}`", value))
    })
}

/// Check that the management interface is not reachable over the network
/// without a password.
fn management_failure(file: &OpenvpnFile) -> Option<String> {
    let args = file.get("management")?;
    let addr = args.first()?;
    let port = args.get(1).map(String::as_str);
    if port == Some("unix") {
        return None;
    }
    if args.get(2).is_some() {
        // a password file is set, only a non-loopback address is an issue
        return (!is_loopback(addr))
            .then(|| format!("exposes the management interface on `{}`", addr));
    }
    Some(format!(
        "exposes the management interface on `{}` without a password file",
        addr
    ))
}

fn is_loopback(addr: &str) -> bool {
    addr == "localhost" || addr.starts_with("127.") || addr == "::1"
}

pub fn check_management() -> check::CheckReturn {
    for_each_file(any, management_failure)
}

/// Check that no instance uses the static key mode, without forward secrecy.
pub fn check_no_static_key() -> check::CheckReturn {
    for_each_file(any, |file| {
        file.is_static_key()
            .then(|| "uses the static key mode (`secret`)".to_string())
    })
}

/// Check that every configuration file is owned by root.
pub fn check_config_owner() -> check::CheckReturn {
    for_each_file(any, |file| {
        (file.uid != 0 || file.gid != 0).then(|| format!("is owned by {}:{}", file.uid, file.gid))
    })
}

/// Check that every configuration file is not writable by group or others,
/// nor readable by others when it holds inline keys.
pub fn check_config_permissions() -> check::CheckReturn {
    for_each_file(any, |file| {
        let secret = file
            .inline
            .iter()
            .any(|tag| SECRET_KEYS.contains(&tag.as_str()));
        let forbidden = if secret { 0o037 } else { 0o022 };
        (file.mode & forbidden != 0).then(|| {
            format!(
                "has permissions {:o}{}",
                file.mode,
                if secret { " and holds inline keys" } else { "" }
            )
        })
    })
}

/// Secret key files referenced by a file, relative paths resolved against
/// its `cd` directive or its own directory.
fn key_files(file: &OpenvpnFile) -> Vec<PathBuf> {
    let base = file
        .value("cd")
        .map(PathBuf::from)
        .or_else(|| file.path.parent().map(Path::to_path_buf))
        .unwrap_or_default();
    SECRET_KEYS
        .iter()
        .filter_map(|name| file.value(name))
        .filter(|value| *value != "[inline]")
        .map(|value| base.join(value))
        .collect()
}

/// Check that the private key files are not accessible by other users, nor
/// writable by their group.
pub fn check_key_permissions() -> check::CheckReturn {
    for_each_file(any, |file| {
        let failures: Vec<String> = key_files(file)
            .iter()
            .filter_map(|path| match rootfs::metadata(path) {
                Ok(metadata) => {
                    let mode = metadata.mode() & 0o777;
                    (mode & 0o037 != 0)
                        .then(|| format!("`{}` has permissions {:o}", path.display(), mode))
                }
                Err(err) => Some(format!("`{}`: {}", path.display(), err)),
            })
            .collect();
        (!failures.is_empty()).then(|| format!("references {}", failures.join(", ")))
    })
}

/// Check that every TLS instance offers an ML-KEM hybrid group, an unset
/// `tls-groups` uses the TLS library defaults.
pub fn check_tls_groups_pqc() -> check::CheckReturn {
    let library = OPENVPN_VERSION
        .try_get()
        .ok()
        .map(|version| version.library.clone());
    for_each_file(is_tls, |file| match file.value("tls-groups") {
        Some(groups) => (!curve_list_has_mlkem(groups))
            .then(|| format!("has no ML-KEM hybrid group in `tls-groups {}`", groups)),
        None => (!library.as_ref().is_some_and(TlsLibrary::mlkem_by_default)).then(|| {
            format!(
                "sets no `tls-groups` and `{}` offers no ML-KEM hybrid group by default",
                library
                    .as_ref()
                    .map_or_else(|| "unknown TLS library".to_string(), TlsLibrary::name)
            )
        }),
    })
}

/// Check that every TLS instance keeps TLS 1.3 enabled.
pub fn check_tls13_enabled() -> check::CheckReturn {
    for_each_file(is_tls, |file| {
        file.value("tls-version-max")
            .and_then(tls::parse_major_minor)
            .filter(|max| *max < (1, 3))
            .map(|max| format!("sets `tls-version-max {}.{}`", max.0, max.1))
    })
}

/// Parse `openvpn --version`: the version from the first line, the TLS
/// library from the `library versions` line.
fn parse_version(output: &str) -> OpenvpnVersion {
    // `OpenVPN 2.6.9 x86_64-pc-linux-gnu [SSL (OpenSSL)] ...`
    let version = output
        .lines()
        .find_map(|line| line.trim().strip_prefix("OpenVPN "))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(tls::parse_major_minor);
    // `library versions: OpenSSL 3.0.13 30 Jan 2024, LZO 2.10`
    let library = output
        .lines()
        .find_map(|line| line.trim().strip_prefix("library versions:"))
        .and_then(tls::parse_library)
        .unwrap_or_else(|| {
            TlsLibrary::Unknown("no TLS library found in `openvpn --version`".to_string())
        });
    OpenvpnVersion { version, library }
}

fn get_openvpn_version() -> Result<OpenvpnVersion, String> {
    rootfs::live()?;
    let binary = utils::which("openvpn").ok_or("openvpn not found")?;
    let output = process::Command::new(Path::new(&binary))
        .stdin(Stdio::null())
        .arg("--version")
        .output()
        .map_err(|err| format!("failed to run `openvpn --version`: {}", err))?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    Ok(parse_version(&text))
}

/// Init the OpenVPN version and TLS library.
pub fn init_openvpn_version() {
    OPENVPN_VERSION.init(get_openvpn_version);
}

/// Check that OpenVPN is linked against a TLS library implementing ML-KEM.
pub fn check_tls_library_pqc() -> check::CheckReturn {
    OPENVPN_VERSION.with(|version| {
        let library = &version.library;
        if library.supports_mlkem() {
            (check::CheckState::Pass, Some(library.name()))
        } else {
            (
                check::CheckState::Fail,
                Some(format!(
                    "`{}` has no ML-KEM hybrid key exchange support",
                    library.name()
                )),
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> OpenvpnFile {
        let (directives, inline) = parse_openvpn_config(content);
        OpenvpnFile {
            path: PathBuf::from("/etc/openvpn/server/test.conf"),
            directives,
            inline,
            mode: 0o600,
            uid: 0,
            gid: 0,
        }
    }

    #[test]
    fn test_split_words() {
        assert_eq!(
            split_words(r#"push "route 10.0.0.0 255.0.0.0" # comment"#),
            vec!["push", "route 10.0.0.0 255.0.0.0"]
        );
        assert_eq!(split_words("; commented"), Vec::<String>::new());
        assert_eq!(split_words("auth SHA256 ;x"), vec!["auth", "SHA256"]);
        assert_eq!(split_words(r"ca C:\\a.crt"), vec!["ca", r"C:\a.crt"]);
    }

    #[test]
    fn test_parse_inline_and_role() {
        let file = parse(
            "--server 10.8.0.0 255.255.255.0\n<ca>\nauth MD5\n</ca>\n<tls-crypt>\nxx\n</tls-crypt>\nauth SHA256\n",
        );
        assert_eq!(file.role(), Role::Server);
        assert_eq!(file.value("auth"), Some("SHA256"));
        assert_eq!(file.inline, vec!["ca", "tls-crypt"]);
        assert!(file.has_key_material("tls-crypt"));
        assert_eq!(parse("client\nremote a 1194\n").role(), Role::Client);
        let p2p = parse("secret static.key\n");
        assert!(p2p.is_static_key());
    }

    #[test]
    fn test_tls_version_min() {
        let file = parse("client\n");
        assert!(tls_version_min_failure(&file, Some((2, 6))).is_none());
        assert!(tls_version_min_failure(&file, Some((2, 5))).is_some());
        assert!(tls_version_min_failure(&file, None).is_some());
        let file = parse("client\ntls-version-min 1.0 or-highest\n");
        assert!(tls_version_min_failure(&file, Some((2, 6))).is_some());
        let file = parse("client\ntls-version-min 1.2\n");
        assert!(tls_version_min_failure(&file, Some((2, 4))).is_none());
    }

    #[test]
    fn test_weak_data_ciphers() {
        let file =
            parse("data-ciphers AES-256-GCM:BF-CBC:?CHACHA20-POLY1305\ncipher DES-EDE3-CBC\n");
        assert_eq!(weak_data_ciphers(&file), vec!["BF-CBC", "DES-EDE3-CBC"]);
        assert!(is_weak_data_cipher("CAST5-CBC"));
        assert!(is_weak_data_cipher("none"));
        assert!(!is_weak_data_cipher("AES-128-CBC"));
    }

    #[test]
    fn test_compression() {
        assert_eq!(
            compression(&parse("compress lz4-v2\n")).as_deref(),
            Some("compress lz4-v2")
        );
        assert_eq!(
            compression(&parse("comp-lzo\n")).as_deref(),
            Some("comp-lzo")
        );
        assert!(compression(&parse("comp-lzo no\n")).is_none());
        assert!(compression(&parse("compress\n")).is_none());
        assert!(compression(&parse("compress lz4\nallow-compression no\n")).is_none());
    }

    #[test]
    fn test_management() {
        assert!(management_failure(&parse("management /run/ovpn.sock unix\n")).is_none());
        assert!(management_failure(&parse("management 127.0.0.1 7505 /etc/pw\n")).is_none());
        assert!(management_failure(&parse("management 127.0.0.1 7505\n")).is_some());
        assert!(management_failure(&parse("management 0.0.0.0 7505 /etc/pw\n")).is_some());
        assert!(management_failure(&parse("verb 3\n")).is_none());
    }

    #[test]
    fn test_parse_version() {
        let output = "OpenVPN 2.6.9 x86_64-pc-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4]\nlibrary versions: OpenSSL 3.0.13 30 Jan 2024, LZO 2.10\n";
        let version = parse_version(output);
        assert_eq!(version.version, Some((2, 6)));
        assert_eq!(version.library, TlsLibrary::OpenSsl(3, 0));
        let version = parse_version("garbage");
        assert_eq!(version.version, None);
        assert!(matches!(version.library, TlsLibrary::Unknown(_)));
    }
}
