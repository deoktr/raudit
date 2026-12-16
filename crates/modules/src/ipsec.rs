//! IPsec (strongSwan and Libreswan) configuration collection.
//!
//! Two configuration formats are read:
//!
//! - `ipsec.conf` (`/etc/ipsec.conf`, `/etc/strongswan/ipsec.conf` on RHEL),
//!   used by Libreswan and by the legacy strongSwan `starter`, with its
//!   `include` files and the `ipsec.secrets` file. A `/etc/ipsec.conf`
//!   belongs to strongSwan when `strongswan.conf` exists, else to Libreswan.
//! - `swanctl.conf` (`/etc/swanctl/swanctl.conf`,
//!   `/etc/strongswan/swanctl/swanctl.conf`), the strongSwan `vici`
//!   configuration, with its `include` files and section references.

use raudit_core::Ctx;
use std::collections::BTreeMap;
use std::fmt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use raudit_core::Rooted;
use raudit_core::check;
use raudit_core::check::State;

use crate::utils;

/// `ipsec.conf` locations.
const IPSEC_CONF_PATHS: [&str; 2] = ["/etc/ipsec.conf", "/etc/strongswan/ipsec.conf"];

/// `ipsec.secrets` locations.
const IPSEC_SECRETS_PATHS: [&str; 2] = ["/etc/ipsec.secrets", "/etc/strongswan/ipsec.secrets"];

/// `strongswan.conf` locations, its presence tells a strongSwan
/// `/etc/ipsec.conf` from a Libreswan one.
const STRONGSWAN_CONF_PATHS: [&str; 2] =
    ["/etc/strongswan.conf", "/etc/strongswan/strongswan.conf"];

const SWANCTL_CONF_PATHS: [&str; 2] = [
    "/etc/swanctl/swanctl.conf",
    "/etc/strongswan/swanctl/swanctl.conf",
];

/// Directories of private keys.
const KEY_DIRS: [&str; 12] = [
    "/etc/ipsec.d/private",
    "/etc/strongswan/ipsec.d/private",
    "/etc/swanctl/private",
    "/etc/swanctl/rsa",
    "/etc/swanctl/ecdsa",
    "/etc/swanctl/pkcs8",
    "/etc/swanctl/pkcs12",
    "/etc/strongswan/swanctl/private",
    "/etc/strongswan/swanctl/rsa",
    "/etc/strongswan/swanctl/ecdsa",
    "/etc/strongswan/swanctl/pkcs8",
    "/etc/strongswan/swanctl/pkcs12",
];

/// Libreswan NSS private key databases.
const NSS_KEY_DBS: [&str; 2] = ["/etc/ipsec.d/key4.db", "/var/lib/ipsec/nss/key4.db"];

/// Encryption algorithm families with a 64-bit block or otherwise broken,
/// matched with an optional key size suffix (`cast128`, `blowfish256`).
const WEAK_ENCRYPTION: [&str; 8] = [
    "des", "3des", "des3", "cast", "blowfish", "rc5", "idea", "3idea",
];

/// Key exchange groups under 2048 bits, or with small subgroups (RFC 8247).
const WEAK_GROUPS: [&str; 15] = [
    "modp768",
    "modp1024",
    "modp1536",
    "modp1024s160",
    "modp2048s224",
    "modp2048s256",
    "ecp192",
    "ecp224",
    "ecp224bp",
    "dh1",
    "dh2",
    "dh5",
    "dh22",
    "dh23",
    "dh24",
];

/// Prefixes of the key exchange method names.
const KE_PREFIXES: [&str; 12] = [
    "modp",
    "ecp",
    "x25519",
    "x448",
    "curve25519",
    "curve448",
    "dh",
    "mlkem",
    "ntru",
    "newhope",
    "frodo",
    "hqc",
];

/// Minimum pre-shared key length, in bytes.
const MIN_PSK_LEN: usize = 20;

/// Recursion limit of `include`, `also` and section references.
const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Implementation {
    Strongswan,
    Libreswan,
}

/// A setting, rendered in its file syntax in the messages.
#[derive(Debug, Clone, PartialEq)]
struct Param {
    key: String,
    value: String,
    swanctl: bool,
}

impl fmt::Display for Param {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.swanctl {
            write!(f, "`{} = {}`", self.key, self.value)
        } else {
            write!(f, "`{}={}`", self.key, self.value)
        }
    }
}

/// A CHILD_SA (IPsec SA) of a connection.
#[derive(Debug, Clone)]
struct Child {
    /// swanctl child name, `None` for an `ipsec.conf` conn.
    name: Option<String>,
    esp: Option<Param>,
    ah: Option<Param>,
    /// Libreswan `pfs=no`.
    pfs_off: Option<Param>,
}

impl Child {
    fn prefix(&self) -> String {
        self.name
            .as_ref()
            .map(|name| format!("child `{}` ", name))
            .unwrap_or_default()
    }
}

/// A connection negotiating an IKE SA, normalized from either format.
#[derive(Debug, Clone)]
struct Conn {
    name: String,
    file: PathBuf,
    implementation: Implementation,
    swanctl: bool,
    /// Setting making the connection initiate IKEv1.
    ikev1: Option<Param>,
    aggressive: Option<Param>,
    ike: Option<Param>,
    /// Settings selecting the NULL authentication.
    null_auth: Vec<Param>,
    children: Vec<Child>,
}

impl Conn {
    fn label(&self) -> String {
        if self.swanctl {
            format!("connection `{}`", self.name)
        } else {
            format!("`conn {}` (`{}`)", self.name, self.file.display())
        }
    }

    /// Key name of the ESP proposals, in messages.
    fn esp_key(&self) -> &'static str {
        if self.swanctl { "esp_proposals" } else { "esp" }
    }

    fn ike_key(&self) -> &'static str {
        if self.swanctl { "proposals" } else { "ike" }
    }
}

/// A pre-shared key, without its value.
#[derive(Debug, Clone)]
struct Psk {
    file: PathBuf,
    /// IDs of an `ipsec.secrets` entry, or the swanctl `secrets` section.
    label: String,
    /// Length in bytes, after decoding `0x` and `0s` values.
    len: usize,
}

#[derive(Debug, Clone, Default)]
struct IpsecConfig {
    conns: Vec<Conn>,
    psks: Vec<Psk>,
    /// Configuration files read, `strongswan.conf` included.
    config_files: Vec<PathBuf>,
    /// Files holding secrets: `ipsec.secrets` and its includes, swanctl
    /// files defining `secrets`, private keys.
    secret_files: Vec<PathBuf>,
}

static IPSEC_CONFIG: State<IpsecConfig> = State::new("ipsec configuration");

/// Skip if neither strongSwan nor Libreswan is installed.
pub fn skip_no_ipsec(ctx: &Ctx) -> bool {
    ["ipsec", "swanctl", "strongswan"]
        .iter()
        .all(|bin| utils::which(ctx, bin).is_none())
}

/// Remove a `#` comment outside double quotes.
fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '#' if !quoted => return &line[..i],
            _ => {}
        }
    }
    line
}

fn unquote(value: &str) -> &str {
    let value = value.trim();
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value)
}

fn is_yes(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "yes" | "true" | "enabled" | "1"
    )
}

/// Files of an `include` pattern, relative to the including file directory.
fn include_paths(ctx: &Ctx, pattern: &str, file: &Path) -> Vec<PathBuf> {
    let pattern = unquote(pattern);
    let path = if pattern.starts_with('/') {
        PathBuf::from(pattern)
    } else {
        file.parent().unwrap_or(Path::new("/")).join(pattern)
    };
    utils::glob(ctx, &path.to_string_lossy())
        .into_iter()
        .filter(|path| path.rooted(ctx).is_file())
        .collect()
}

/// The argument of an `include` line.
fn include_arg(line: &str) -> Option<&str> {
    line.strip_prefix("include")
        .filter(|rest| rest.starts_with(char::is_whitespace))
        .map(str::trim)
}

fn read(ctx: &Ctx, path: &Path) -> Result<String, String> {
    ctx.read_to_string(path)
        .map_err(|err| format!("failed to read {:?}: {}", path, err))
}

// ---------------------------------------------------------------------------
// ipsec.conf

/// A `conn` section of `ipsec.conf`, before `also` and `%default` apply.
#[derive(Debug, Clone, Default)]
struct RawConn {
    name: String,
    file: PathBuf,
    params: BTreeMap<String, String>,
    also: Vec<String>,
}

/// Parse one `ipsec.conf` file: sections start at column 0, their
/// parameters are indented `key=value` lines. Returns the conns and the
/// `include` patterns.
fn parse_ipsec_conf_content(content: &str, file: &Path) -> (Vec<RawConn>, Vec<String>) {
    let mut conns = Vec::new();
    let mut includes = Vec::new();
    let mut current: Option<RawConn> = None;
    for line in content.lines() {
        let text = strip_comment(line);
        if text.trim().is_empty() {
            continue;
        }
        if !text.starts_with(char::is_whitespace) {
            conns.extend(current.take());
            let text = text.trim();
            if let Some(pattern) = include_arg(text) {
                includes.push(pattern.to_string());
            } else if let Some(name) = text.strip_prefix("conn ") {
                current = Some(RawConn {
                    name: name.trim().to_string(),
                    file: file.to_path_buf(),
                    ..Default::default()
                });
            }
            // `config setup`, `ca` sections and `version` are not used
            continue;
        }
        let Some(conn) = current.as_mut() else {
            continue;
        };
        let Some((key, value)) = text.trim().split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), unquote(value).to_string());
        if key == "also" {
            conn.also.push(value);
        } else {
            conn.params.insert(key.to_string(), value);
        }
    }
    conns.extend(current);
    (conns, includes)
}

fn read_ipsec_conf(
    ctx: &Ctx,
    path: &Path,
    conns: &mut Vec<RawConn>,
    files: &mut Vec<PathBuf>,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_DEPTH || files.iter().any(|file| file == path) {
        return Ok(());
    }
    let content = read(ctx, path)?;
    files.push(path.to_path_buf());
    let (parsed, includes) = parse_ipsec_conf_content(&content, path);
    conns.extend(parsed);
    for pattern in includes {
        for include in include_paths(ctx, &pattern, path) {
            read_ipsec_conf(ctx, &include, conns, files, depth + 1)?;
        }
    }
    Ok(())
}

/// Parameters of a conn with its `also` conns applied, its own winning.
fn resolve_also(conn: &RawConn, raw: &[RawConn], depth: usize) -> BTreeMap<String, String> {
    let mut params = BTreeMap::new();
    if depth > MAX_DEPTH {
        return params;
    }
    for name in &conn.also {
        if let Some(other) = raw.iter().find(|other| &other.name == name) {
            params.extend(resolve_also(other, raw, depth + 1));
        }
    }
    params.extend(conn.params.clone());
    params
}

fn param(params: &BTreeMap<String, String>, key: &str) -> Option<Param> {
    params.get(key).map(|value| Param {
        key: key.to_string(),
        value: value.clone(),
        swanctl: false,
    })
}

/// Loaded conns of `ipsec.conf`: `%default` and the `also` conns applied,
/// without the `auto=ignore` ones, the templates (referenced by `also`
/// with no `auto`) and the shunts (`type=passthrough|drop|reject`,
/// `authby=never`).
fn ipsec_conf_conns(raw: &[RawConn], implementation: Implementation) -> Vec<Conn> {
    let default: BTreeMap<String, String> = raw
        .iter()
        .filter(|conn| conn.name == "%default")
        .flat_map(|conn| conn.params.clone())
        .collect();
    let mut conns = Vec::new();
    for conn in raw.iter().filter(|conn| conn.name != "%default") {
        let own = resolve_also(conn, raw, 0);
        let referenced = raw.iter().any(|other| other.also.contains(&conn.name));
        if own.get("auto").map(String::as_str) == Some("ignore")
            || (referenced && !own.contains_key("auto"))
        {
            continue;
        }
        let mut params = default.clone();
        params.extend(own);
        let get = |key: &str| params.get(key).map(String::as_str);
        if matches!(
            get("type"),
            Some("passthrough" | "pass" | "drop" | "reject")
        ) || get("authby") == Some("never")
        {
            continue;
        }
        let ikev1 = param(&params, "keyexchange")
            .filter(|p| p.value == "ikev1")
            .or_else(|| {
                param(&params, "ikev2")
                    .filter(|p| matches!(p.value.as_str(), "no" | "never" | "permit"))
            });
        let aggressive = ["aggressive", "aggrmode"]
            .iter()
            .filter_map(|key| param(&params, key))
            .find(|p| is_yes(&p.value));
        let null_auth = ["authby", "leftauth", "rightauth", "leftauth2", "rightauth2"]
            .iter()
            .filter_map(|key| param(&params, key))
            .filter(|p| p.value == "null")
            .collect();
        let child = Child {
            name: None,
            esp: param(&params, "esp").or_else(|| param(&params, "phase2alg")),
            ah: param(&params, "ah"),
            pfs_off: param(&params, "pfs").filter(|p| !is_yes(&p.value)),
        };
        conns.push(Conn {
            name: conn.name.clone(),
            file: conn.file.clone(),
            implementation,
            swanctl: false,
            ikev1,
            aggressive,
            ike: param(&params, "ike"),
            null_auth,
            children: vec![child],
        });
    }
    conns
}

/// Join the indented continuation lines of `ipsec.secrets` entries.
fn secrets_entries(content: &str) -> Vec<String> {
    let mut entries: Vec<String> = Vec::new();
    for line in content.lines() {
        let text = strip_comment(line);
        if text.trim().is_empty() {
            continue;
        }
        match entries.last_mut() {
            Some(last) if text.starts_with(char::is_whitespace) => {
                last.push(' ');
                last.push_str(text.trim());
            }
            _ => entries.push(text.trim().to_string()),
        }
    }
    entries
}

/// Byte length of a secret: `0x` hex, `0s` base64 or a plain string.
fn secret_len(secret: &str) -> usize {
    if let Some(hex) = secret.strip_prefix("0x") {
        hex.chars().filter(char::is_ascii_hexdigit).count() / 2
    } else if let Some(b64) = secret.strip_prefix("0s") {
        let data = b64.trim_end_matches('=').len();
        data * 3 / 4
    } else {
        secret.len()
    }
}

/// The IDs and the PSK of an `ipsec.secrets` entry `[ids] : PSK secret`.
fn parse_psk_entry(entry: &str) -> Option<(String, String)> {
    let words: Vec<&str> = entry.split_whitespace().collect();
    let index = words
        .iter()
        .enumerate()
        .position(|(i, word)| *word == "PSK" && i > 0 && words[i - 1].ends_with(':'))?;
    let ids = words[..index].join(" ");
    let ids = ids.trim_end_matches(':').trim().to_string();
    // the secret starts after the `PSK` word
    let offset = entry.find(" PSK").map(|i| i + 4)?;
    let rest = entry[offset..].trim();
    let secret = match rest.chars().next() {
        Some(quote @ ('"' | '\'')) => rest[1..].split(quote).next().unwrap_or_default(),
        _ => rest.split_whitespace().next().unwrap_or_default(),
    };
    Some((ids, secret.to_string()))
}

fn read_ipsec_secrets(
    ctx: &Ctx,
    path: &Path,
    psks: &mut Vec<Psk>,
    files: &mut Vec<PathBuf>,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_DEPTH || files.iter().any(|file| file == path) {
        return Ok(());
    }
    let content = read(ctx, path)?;
    files.push(path.to_path_buf());
    for entry in secrets_entries(&content) {
        if let Some(pattern) = include_arg(&entry) {
            for include in include_paths(ctx, pattern, path) {
                read_ipsec_secrets(ctx, &include, psks, files, depth + 1)?;
            }
        } else if let Some((ids, secret)) = parse_psk_entry(&entry) {
            psks.push(Psk {
                file: path.to_path_buf(),
                label: if ids.is_empty() {
                    "any".to_string()
                } else {
                    ids
                },
                len: secret_len(&secret),
            });
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// swanctl.conf

/// strongSwan settings (`swanctl.conf` syntax): nested `name { }` sections
/// with `key = value` settings, flattened to dotted paths.
#[derive(Debug, Clone, Default)]
struct Settings {
    /// Setting path to its value and file, the last one winning.
    values: BTreeMap<String, (String, PathBuf)>,
    /// Section paths, in order.
    sections: Vec<String>,
    /// Section references (`name : ref1, ref2 {`).
    refs: BTreeMap<String, Vec<String>>,
    files: Vec<PathBuf>,
}

impl Settings {
    fn open(&mut self, stack: &mut Vec<String>, header: &str) {
        let (name, refs) = match header.split_once(':') {
            Some((name, refs)) => (name.trim(), Some(refs)),
            None => (header.trim(), None),
        };
        stack.push(name.to_string());
        let path = stack.join(".");
        if let Some(refs) = refs {
            self.refs.entry(path.clone()).or_default().extend(
                refs.split(',')
                    .map(str::trim)
                    .filter(|r| !r.is_empty())
                    .map(str::to_string),
            );
        }
        if !self.sections.contains(&path) {
            self.sections.push(path);
        }
    }

    fn parse_content(
        &mut self,
        ctx: &Ctx,
        content: &str,
        file: &Path,
        stack: &mut Vec<String>,
        depth: usize,
    ) -> Result<(), String> {
        let mut pending: Option<String> = None;
        for line in content.lines() {
            let mut text = strip_comment(line).trim();
            while !text.is_empty() {
                if let Some(rest) = text.strip_prefix('}') {
                    stack.pop();
                    text = rest.trim();
                } else if let Some(rest) = text.strip_prefix('{') {
                    if let Some(name) = pending.take() {
                        self.open(stack, &name);
                    }
                    text = rest.trim();
                } else if let Some(pattern) = include_arg(text) {
                    for include in include_paths(ctx, pattern, file) {
                        self.read(ctx, &include, stack, depth + 1)?;
                    }
                    text = "";
                } else if let Some((key, value)) =
                    text.split_once('=').filter(|(key, _)| !key.contains('{'))
                {
                    let mut path = stack.clone();
                    path.push(key.trim().to_string());
                    let value = value.trim().trim_end_matches('}').trim();
                    self.values.insert(
                        path.join("."),
                        (unquote(value).to_string(), file.to_path_buf()),
                    );
                    // a `}` closing the section on the same line
                    if text.trim_end().ends_with('}') && !value.ends_with('"') {
                        stack.pop();
                    }
                    text = "";
                } else if let Some((header, rest)) = text.split_once('{') {
                    self.open(stack, header);
                    text = rest.trim();
                } else {
                    pending = Some(text.to_string());
                    text = "";
                }
            }
        }
        Ok(())
    }

    fn read(
        &mut self,
        ctx: &Ctx,
        path: &Path,
        stack: &mut Vec<String>,
        depth: usize,
    ) -> Result<(), String> {
        if depth > MAX_DEPTH || self.files.iter().any(|file| file == path) {
            return Ok(());
        }
        let content = read(ctx, path)?;
        self.files.push(path.to_path_buf());
        let len = stack.len();
        self.parse_content(ctx, &content, path, stack, depth)?;
        stack.truncate(len);
        Ok(())
    }

    /// The section path and the paths it inherits from, by reference
    /// to itself or to one of its parents.
    fn candidates(&self, path: &str, depth: usize) -> Vec<String> {
        let mut out = vec![path.to_string()];
        if depth > MAX_DEPTH {
            return out;
        }
        for r in self.refs.get(path).into_iter().flatten() {
            out.extend(self.candidates(r, depth + 1));
        }
        if let Some((parent, last)) = path.rsplit_once('.') {
            for candidate in self.candidates(parent, depth + 1).into_iter().skip(1) {
                out.extend(self.candidates(&format!("{}.{}", candidate, last), depth + 1));
            }
        }
        let mut seen = Vec::new();
        out.retain(|p| {
            let new = !seen.contains(p);
            seen.push(p.clone());
            new
        });
        out
    }

    fn get(&self, section: &str, key: &str) -> Option<&(String, PathBuf)> {
        self.candidates(section, 0)
            .iter()
            .find_map(|c| self.values.get(&format!("{}.{}", c, key)))
    }

    fn param(&self, section: &str, key: &str) -> Option<Param> {
        self.get(section, key).map(|(value, _)| Param {
            key: key.to_string(),
            value: value.clone(),
            swanctl: true,
        })
    }

    /// Names of the direct subsections of `section`, inherited included.
    fn subsections(&self, section: &str) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for candidate in self.candidates(section, 0) {
            let prefix = format!("{}.", candidate);
            for path in &self.sections {
                if let Some(name) = path.strip_prefix(&prefix).filter(|n| !n.contains('.'))
                    && !names.iter().any(|known| known == name)
                {
                    names.push(name.to_string());
                }
            }
        }
        names
    }
}

fn swanctl_conns(settings: &Settings, file: &Path) -> Vec<Conn> {
    let mut conns = Vec::new();
    for name in settings.subsections("connections") {
        let section = format!("connections.{}", name);
        let null_auth = settings
            .subsections(&section)
            .iter()
            .filter(|sub| sub.starts_with("local") || sub.starts_with("remote"))
            .filter_map(|sub| {
                settings
                    .param(&format!("{}.{}", section, sub), "auth")
                    .filter(|p| p.value == "null")
                    .map(|p| Param {
                        key: format!("{}.auth", sub),
                        ..p
                    })
            })
            .collect();
        let children_section = format!("{}.children", section);
        let children = settings
            .subsections(&children_section)
            .into_iter()
            .filter_map(|child| {
                let path = format!("{}.{}", children_section, child);
                let mode = settings.get(&path, "mode").map(|(mode, _)| mode.as_str());
                if matches!(mode, Some("pass" | "drop")) {
                    return None;
                }
                Some(Child {
                    esp: settings.param(&path, "esp_proposals"),
                    ah: settings.param(&path, "ah_proposals"),
                    pfs_off: None,
                    name: Some(child),
                })
            })
            .collect();
        conns.push(Conn {
            name,
            file: file.to_path_buf(),
            implementation: Implementation::Strongswan,
            swanctl: true,
            ikev1: settings
                .param(&section, "version")
                .filter(|p| p.value == "1"),
            aggressive: settings
                .param(&section, "aggressive")
                .filter(|p| is_yes(&p.value)),
            ike: settings.param(&section, "proposals"),
            null_auth,
            children,
        });
    }
    conns
}

/// Pre-shared keys of the swanctl `secrets` section (`ike<suffix>`
/// subsections), and the files defining them.
fn swanctl_psks(settings: &Settings) -> (Vec<Psk>, Vec<PathBuf>) {
    let mut psks = Vec::new();
    for name in settings
        .subsections("secrets")
        .into_iter()
        .filter(|name| name.starts_with("ike"))
    {
        if let Some((secret, file)) = settings.get(&format!("secrets.{}", name), "secret") {
            psks.push(Psk {
                file: file.clone(),
                label: format!("secrets.{}", name),
                len: secret_len(secret),
            });
        }
    }
    let mut files: Vec<PathBuf> = settings
        .values
        .iter()
        .filter(|(path, _)| path.starts_with("secrets."))
        .map(|(_, (_, file))| file.clone())
        .collect();
    files.sort();
    files.dedup();
    (psks, files)
}

// ---------------------------------------------------------------------------
// collection

/// Regular files of the private key directories and NSS key databases.
fn key_files(ctx: &Ctx) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = KEY_DIRS
        .iter()
        .filter(|dir| Path::new(dir).rooted(ctx).is_dir())
        .flat_map(|dir| utils::expand_include(ctx, dir))
        .collect();
    files.extend(
        NSS_KEY_DBS
            .iter()
            .map(PathBuf::from)
            .filter(|path| path.rooted(ctx).is_file()),
    );
    files
}

fn get_ipsec_config(ctx: &Ctx) -> Result<IpsecConfig, String> {
    let mut config = IpsecConfig::default();
    let strongswan_conf = utils::first_existing(ctx, &STRONGSWAN_CONF_PATHS);
    for conf in IPSEC_CONF_PATHS {
        let path = Path::new(conf);
        if !path.rooted(ctx).is_file() {
            continue;
        }
        let implementation = if conf.starts_with("/etc/strongswan/") || strongswan_conf.is_some() {
            Implementation::Strongswan
        } else {
            Implementation::Libreswan
        };
        let mut raw = Vec::new();
        read_ipsec_conf(ctx, path, &mut raw, &mut config.config_files, 0)?;
        config.conns.extend(ipsec_conf_conns(&raw, implementation));
    }
    for secrets in IPSEC_SECRETS_PATHS {
        let path = Path::new(secrets);
        if path.rooted(ctx).is_file() {
            read_ipsec_secrets(ctx, path, &mut config.psks, &mut config.secret_files, 0)?;
        }
    }
    for conf in SWANCTL_CONF_PATHS {
        let path = Path::new(conf);
        if !path.rooted(ctx).is_file() {
            continue;
        }
        let mut settings = Settings::default();
        settings.read(ctx, path, &mut Vec::new(), 0)?;
        config.conns.extend(swanctl_conns(&settings, path));
        let (psks, files) = swanctl_psks(&settings);
        config.psks.extend(psks);
        config.secret_files.extend(files);
        config.config_files.extend(settings.files);
    }
    config.config_files.extend(
        STRONGSWAN_CONF_PATHS
            .iter()
            .map(PathBuf::from)
            .filter(|path| path.rooted(ctx).is_file()),
    );
    config.secret_files.extend(key_files(ctx));
    Ok(config)
}

/// Init the IPsec configuration.
pub fn init_ipsec_config(ctx: &Ctx) {
    IPSEC_CONFIG.init(ctx, || get_ipsec_config(ctx));
}

// ---------------------------------------------------------------------------
// checks

fn result(failures: Vec<String>) -> check::CheckReturn {
    if failures.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(failures.join(", ")))
    }
}

/// Run `checker` on every connection, collect the failure messages, pass
/// with a message when there is no connection.
fn for_each_conn<F>(ctx: &Ctx, checker: F) -> check::CheckReturn
where
    F: Fn(&Conn) -> Option<String>,
{
    IPSEC_CONFIG.with(ctx, |config| {
        if config.conns.is_empty() {
            return (
                check::CheckState::Pass,
                Some("no IPsec connection".to_string()),
            );
        }
        result(
            config
                .conns
                .iter()
                .filter_map(|conn| checker(conn).map(|msg| format!("{} {}", conn.label(), msg)))
                .collect(),
        )
    })
}

/// Tokens of a proposal: algorithms separated by `-`, `;` (Libreswan) or
/// `+`, without the strongSwan `!` strict flag and `keN_` prefixes.
fn tokens(proposal: &str) -> Vec<String> {
    proposal
        .split(['-', ';', '+'])
        .map(|token| token.trim().trim_end_matches('!').to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .map(|token| strip_ke_prefix(&token).to_string())
        .collect()
}

/// `ke1_mlkem768` to `mlkem768`.
fn strip_ke_prefix(token: &str) -> &str {
    token
        .strip_prefix("ke")
        .and_then(|rest| rest.split_once('_'))
        .filter(|(n, _)| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
        .map_or(token, |(_, name)| name)
}

fn proposals(value: &str) -> impl Iterator<Item = &str> {
    value.split(',').map(str::trim).filter(|p| !p.is_empty())
}

fn is_weak_encryption(token: &str) -> bool {
    let family = token.trim_end_matches(|c: char| c.is_ascii_digit());
    WEAK_ENCRYPTION.contains(&token) || WEAK_ENCRYPTION.contains(&family)
}

/// Weak algorithms of a proposal list: broken encryption, NULL encryption
/// (first algorithm), MD5, small key exchange groups.
fn weak_algorithms(value: &str) -> Vec<String> {
    let mut weak = Vec::new();
    for proposal in proposals(value) {
        for (i, token) in tokens(proposal).into_iter().enumerate() {
            if is_weak_encryption(&token)
                || token.contains("md5")
                || WEAK_GROUPS.contains(&token.as_str())
                || (i == 0 && (token == "null" || token.starts_with("null_")))
            {
                weak.push(token);
            }
        }
    }
    weak.sort();
    weak.dedup();
    weak
}

fn is_ke(token: &str) -> bool {
    KE_PREFIXES.iter().any(|prefix| {
        token
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_digit()))
    })
}

/// Check that no connection initiates IKEv1.
pub fn check_no_ikev1(ctx: &Ctx) -> check::CheckReturn {
    for_each_conn(ctx, |conn| {
        conn.ikev1.as_ref().map(|p| format!("sets {}", p))
    })
}

/// Check that no connection enables the IKEv1 aggressive mode.
pub fn check_no_aggressive(ctx: &Ctx) -> check::CheckReturn {
    for_each_conn(ctx, |conn| {
        conn.aggressive.as_ref().map(|p| format!("sets {}", p))
    })
}

/// Check that the IKE proposals have no weak algorithm.
pub fn check_ike_proposals(ctx: &Ctx) -> check::CheckReturn {
    for_each_conn(ctx, |conn| {
        let ike = conn.ike.as_ref()?;
        let weak = weak_algorithms(&ike.value);
        (!weak.is_empty()).then(|| {
            format!(
                "enables weak algorithms `{}` in `{}`",
                weak.join("`, `"),
                ike.key
            )
        })
    })
}

/// Check that the ESP and AH proposals have no weak algorithm.
pub fn check_child_proposals(ctx: &Ctx) -> check::CheckReturn {
    for_each_conn(ctx, |conn| {
        let failures: Vec<String> = conn
            .children
            .iter()
            .flat_map(|child| {
                [&child.esp, &child.ah]
                    .into_iter()
                    .flatten()
                    .filter_map(move |p| {
                        let weak = weak_algorithms(&p.value);
                        (!weak.is_empty()).then(|| {
                            format!(
                                "{}enables weak algorithms `{}` in `{}`",
                                child.prefix(),
                                weak.join("`, `"),
                                p.key
                            )
                        })
                    })
            })
            .collect();
        (!failures.is_empty()).then(|| failures.join(", "))
    })
}

fn pfs_failure(conn: &Conn, child: &Child) -> Option<String> {
    if let Some(pfs) = &child.pfs_off {
        return Some(format!("{}sets {}", child.prefix(), pfs));
    }
    if conn.implementation == Implementation::Libreswan {
        // Libreswan uses the IKE key exchange group by default
        return None;
    }
    match child.esp.as_ref().or(child.ah.as_ref()) {
        None => Some(format!(
            "{}sets no `{}`, the default proposals have no key exchange group",
            child.prefix(),
            conn.esp_key()
        )),
        Some(p) => {
            let missing: Vec<&str> = proposals(&p.value)
                .filter(|proposal| !tokens(proposal).iter().any(|t| is_ke(t)))
                .collect();
            (!missing.is_empty()).then(|| {
                format!(
                    "{}has proposals without a key exchange group `{}` in `{}`",
                    child.prefix(),
                    missing.join("`, `"),
                    p.key
                )
            })
        }
    }
}

/// Check that the CHILD_SA rekeyings use a fresh key exchange (PFS).
pub fn check_pfs(ctx: &Ctx) -> check::CheckReturn {
    for_each_conn(ctx, |conn| {
        let failures: Vec<String> = conn
            .children
            .iter()
            .filter_map(|child| pfs_failure(conn, child))
            .collect();
        (!failures.is_empty()).then(|| failures.join(", "))
    })
}

/// Check that no connection uses the NULL authentication.
pub fn check_no_null_auth(ctx: &Ctx) -> check::CheckReturn {
    for_each_conn(ctx, |conn| {
        (!conn.null_auth.is_empty()).then(|| {
            format!(
                "sets {}",
                conn.null_auth
                    .iter()
                    .map(Param::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
    })
}

/// Check that every pre-shared key is at least 20 bytes long.
pub fn check_psk_length(ctx: &Ctx) -> check::CheckReturn {
    IPSEC_CONFIG.with(ctx, |config| {
        result(
            config
                .psks
                .iter()
                .filter(|psk| psk.len < MIN_PSK_LEN)
                .map(|psk| {
                    format!(
                        "`{}` PSK for `{}` is {} bytes long",
                        psk.file.display(),
                        psk.label,
                        psk.len
                    )
                })
                .collect(),
        )
    })
}

/// Owner or mode failure of a file: not owned by root, or a bit of `mask`.
fn file_failure(ctx: &Ctx, path: &Path, mask: u32) -> Option<String> {
    match ctx.metadata(path) {
        Ok(m) if m.uid() != 0 => Some(format!("`{}` is owned by uid {}", path.display(), m.uid())),
        Ok(m) if m.mode() & mask != 0 => Some(format!(
            "`{}` has permissions {:o}",
            path.display(),
            m.mode() & 0o7777
        )),
        Ok(_) => None,
        Err(err) => Some(format!("`{}`: {}", path.display(), err)),
    }
}

fn files_check(ctx: &Ctx, files: &[PathBuf], mask: u32) -> check::CheckReturn {
    let mut files = files.to_vec();
    files.sort();
    files.dedup();
    result(
        files
            .iter()
            .filter_map(|path| file_failure(ctx, path, mask))
            .collect(),
    )
}

/// Check that the configuration files are owned by root and not writable by
/// group or others.
pub fn check_config_permissions(ctx: &Ctx) -> check::CheckReturn {
    IPSEC_CONFIG.with(ctx, |config| files_check(ctx, &config.config_files, 0o022))
}

/// Check that the secrets and private keys are owned by root and not
/// accessible to others nor writable by the group.
pub fn check_secret_permissions(ctx: &Ctx) -> check::CheckReturn {
    IPSEC_CONFIG.with(ctx, |config| files_check(ctx, &config.secret_files, 0o037))
}

/// Check that the IKE proposals offer an ML-KEM key exchange.
pub fn check_ike_pqc(ctx: &Ctx) -> check::CheckReturn {
    for_each_conn(ctx, |conn| match &conn.ike {
        None => Some(format!(
            "sets no `{}`, the default proposals have no ML-KEM key exchange",
            conn.ike_key()
        )),
        Some(p) => (!tokens(&p.value).iter().any(|t| t.starts_with("mlkem")))
            .then(|| format!("has no ML-KEM key exchange in {}", p)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_conns(content: &str, implementation: Implementation) -> Vec<Conn> {
        let (raw, _) = parse_ipsec_conf_content(content, Path::new("/etc/ipsec.conf"));
        ipsec_conf_conns(&raw, implementation)
    }

    fn settings(ctx: &Ctx, content: &str) -> Settings {
        let mut settings = Settings::default();
        settings
            .parse_content(
                ctx,
                content,
                Path::new("/etc/swanctl/swanctl.conf"),
                &mut Vec::new(),
                0,
            )
            .unwrap();
        settings
    }

    #[test]
    fn test_ipsec_conf_resolution() {
        let content = "config setup\n  uniqueids=yes\n\nconn %default\n  ike=aes256-sha256-modp2048\n  keyexchange=ikev2\n\nconn base\n  esp=aes128gcm16 # comment\n\nconn site\n  also=base\n  auto=start\n  keyexchange=ikev1\n\nconn bypass\n  type=passthrough\n  auto=route\n\nconn off\n  auto=ignore\n";
        let conns = parse_conns(content, Implementation::Strongswan);
        assert_eq!(conns.len(), 1);
        let site = &conns[0];
        assert_eq!(site.name, "site");
        assert_eq!(site.ike.as_ref().unwrap().value, "aes256-sha256-modp2048");
        assert_eq!(
            site.ikev1.as_ref().unwrap().to_string(),
            "`keyexchange=ikev1`"
        );
        assert_eq!(site.children[0].esp.as_ref().unwrap().value, "aes128gcm16");
    }

    #[test]
    fn test_libreswan() {
        let conns = parse_conns(
            "conn a\n  ikev2=no\n  aggrmode=yes\n  pfs=no\n  phase2alg=aes_gcm256-null\n  authby=null\n",
            Implementation::Libreswan,
        );
        let a = &conns[0];
        assert!(a.ikev1.is_some());
        assert!(a.aggressive.is_some());
        assert_eq!(a.null_auth.len(), 1);
        assert!(pfs_failure(a, &a.children[0]).is_some());
        // `null` integrity after an AEAD is not weak
        assert!(weak_algorithms("aes_gcm256-null").is_empty());
        let b = &parse_conns("conn b\n  ikev2=insist\n", Implementation::Libreswan)[0];
        assert!(b.ikev1.is_none());
        assert!(pfs_failure(b, &b.children[0]).is_none());
    }

    #[test]
    fn test_weak_algorithms() {
        assert_eq!(
            weak_algorithms("aes256-sha256-modp2048,3des-md5-modp1024!"),
            vec!["3des", "md5", "modp1024"]
        );
        assert_eq!(weak_algorithms("3des-sha1;dh2"), vec!["3des", "dh2"]);
        assert_eq!(weak_algorithms("null-sha256"), vec!["null"]);
        assert_eq!(
            weak_algorithms("cast128-sha256,blowfish256-sha1"),
            vec!["blowfish256", "cast128"]
        );
        assert!(weak_algorithms("aes256gcm16-prfsha384-ecp384-ke1_mlkem768").is_empty());
        assert!(weak_algorithms("default").is_empty());
    }

    #[test]
    fn test_pfs_strongswan() {
        let conns = parse_conns(
            "conn a\n  auto=add\n  esp=aes256gcm16-ecp384,aes128gcm16\nconn b\n  auto=add\nconn c\n  auto=add\n  esp=aes256gcm16-x25519-ke1_mlkem768\n",
            Implementation::Strongswan,
        );
        assert!(
            pfs_failure(&conns[0], &conns[0].children[0])
                .unwrap()
                .contains("`aes128gcm16`")
        );
        assert!(pfs_failure(&conns[1], &conns[1].children[0]).is_some());
        assert!(pfs_failure(&conns[2], &conns[2].children[0]).is_none());
    }

    #[test]
    fn test_parse_psk_entry() {
        assert_eq!(
            parse_psk_entry(r#"10.0.0.1 2001:db8::1 : PSK "secret value""#),
            Some((
                "10.0.0.1 2001:db8::1".to_string(),
                "secret value".to_string()
            ))
        );
        assert_eq!(
            parse_psk_entry(": PSK 0x0123456789abcdef"),
            Some((String::new(), "0x0123456789abcdef".to_string()))
        );
        assert_eq!(parse_psk_entry(": RSA moon.key"), None);
        assert_eq!(secret_len("0x0123456789abcdef"), 8);
        assert_eq!(secret_len("0sAAAAAAAA"), 6);
        assert_eq!(secret_len("abc"), 3);
    }

    #[test]
    fn test_secrets_entries() {
        assert_eq!(
            secrets_entries("a.example : PSK\n  \"x\"\n# c\ninclude /etc/ipsec.d/*.secrets\n"),
            vec!["a.example : PSK \"x\"", "include /etc/ipsec.d/*.secrets"]
        );
    }

    #[test]
    fn test_swanctl() {
        let ctx = &raudit_core::Ctx::new();
        let s = settings(
            ctx,
            r#"
connections {
    base {
        version = 2
        proposals = aes256-sha256-modp1024
        local { auth = psk }
        children {
            net {
                esp_proposals = aes256gcm16
            }
        }
    }
    site : connections.base {
        remote-1 {
            auth = null
        }
        children {
            bypass {
                mode = pass
            }
        }
    }
    legacy
    {
        version = 1
        aggressive = yes
    }
}
secrets {
    ike-site {
        secret = "short"
    }
    eap-user {
        secret = x
    }
}
"#,
        );
        let conns = swanctl_conns(&s, Path::new("/etc/swanctl/swanctl.conf"));
        let names: Vec<&str> = conns.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["base", "site", "legacy"]);
        let site = &conns[1];
        assert_eq!(site.ike.as_ref().unwrap().value, "aes256-sha256-modp1024");
        assert_eq!(site.null_auth[0].to_string(), "`remote-1.auth = null`");
        let children: Vec<&str> = site
            .children
            .iter()
            .filter_map(|c| c.name.as_deref())
            .collect();
        assert_eq!(children, vec!["net"]);
        assert!(conns[2].ikev1.is_some());
        assert!(conns[2].aggressive.is_some());
        let (psks, files) = swanctl_psks(&s);
        assert_eq!(psks.len(), 1);
        assert_eq!(psks[0].len, 5);
        assert_eq!(files, vec![PathBuf::from("/etc/swanctl/swanctl.conf")]);
    }

    #[test]
    fn test_strip_ke_prefix() {
        assert_eq!(strip_ke_prefix("ke1_mlkem768"), "mlkem768");
        assert_eq!(strip_ke_prefix("key"), "key");
        assert!(is_ke("modp3072"));
        assert!(is_ke("x25519"));
        assert!(!is_ke("sha256"));
        assert!(!is_ke("default"));
    }
}
