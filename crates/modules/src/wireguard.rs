//! WireGuard interface configuration collection.

use raudit_core::Ctx;
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use raudit_core::Rooted;
use raudit_core::check;
use raudit_core::check::State;

use crate::utils;

/// Directory of the `wg-quick` configuration files, one `<interface>.conf`
/// per interface.
const WG_QUICK_DIR: &str = "/etc/wireguard";

/// Directories of the systemd-networkd `.netdev` files set by the
/// administrator.
const NETDEV_DIRS: [&str; 2] = ["/etc/systemd/network", "/run/systemd/network"];

/// Configuration file flavor.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Flavor {
    /// `wg-quick` `[Interface]` and `[Peer]` file.
    Quick,
    /// systemd-networkd `.netdev` with `Kind=wireguard`.
    Netdev,
}

/// Key-value assignments of one section.
type Entries = Vec<(String, String)>;

/// One WireGuard interface configuration file.
#[derive(Debug, Clone)]
struct WgFile {
    path: PathBuf,
    flavor: Flavor,
    /// `[Interface]` (wg-quick) or `[WireGuard]` (networkd) assignments.
    interface: Entries,
    /// `[Peer]` (wg-quick) or `[WireGuardPeer]` (networkd) sections.
    peers: Vec<Entries>,
    mode: u32,
    uid: u32,
    gid: u32,
}

/// The `wg-quick` configuration directory metadata.
#[derive(Debug, Clone)]
struct WgDir {
    mode: u32,
    uid: u32,
    gid: u32,
}

#[derive(Debug, Clone)]
struct WgConfig {
    files: Vec<WgFile>,
    /// `None` when `/etc/wireguard` does not exist.
    dir: Option<WgDir>,
}

static WG_CONFIG: State<WgConfig> = State::new("wireguard configuration");

/// Sections of an INI-like file, in order, keys and section names as is.
fn parse_sections(content: &str) -> Vec<(String, Entries)> {
    let mut sections: Vec<(String, Entries)> = Vec::new();
    for line in content.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            sections.push((name.trim().to_string(), Vec::new()));
            continue;
        }
        if let (Some((_, entries)), Some((k, v))) = (sections.last_mut(), line.split_once('=')) {
            // wg-quick strips `#` comments at the end of a line
            let v = v.split('#').next().unwrap_or_default();
            entries.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    sections
}

/// Interface and peer sections of a file, `None` for a `.netdev` that is not
/// a WireGuard one.
fn parse_wg(content: &str, flavor: Flavor) -> Option<(Entries, Vec<Entries>)> {
    let sections = parse_sections(content);
    let (iface_name, peer_name) = match flavor {
        Flavor::Quick => ("Interface", "Peer"),
        Flavor::Netdev => {
            let is_wg = sections.iter().any(|(name, entries)| {
                name == "NetDev"
                    && entries
                        .iter()
                        .rev()
                        .find(|(k, _)| k == "Kind")
                        .is_some_and(|(_, v)| v == "wireguard")
            });
            if !is_wg {
                return None;
            }
            ("WireGuard", "WireGuardPeer")
        }
    };
    let mut interface = Vec::new();
    let mut peers = Vec::new();
    for (name, entries) in sections {
        if name.eq_ignore_ascii_case(iface_name) {
            interface.extend(entries);
        } else if name.eq_ignore_ascii_case(peer_name) {
            peers.push(entries);
        }
    }
    Some((interface, peers))
}

/// Regular files of `dir` with the extension `ext`, sorted.
fn files_with_ext(ctx: &Ctx, dir: &str, ext: &str) -> Vec<PathBuf> {
    let Ok(entries) = ctx.read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.rooted(ctx).is_file() && path.extension().is_some_and(|e| e == ext))
        .collect();
    paths.sort();
    paths
}

fn read_file(ctx: &Ctx, path: PathBuf, flavor: Flavor) -> Result<Option<WgFile>, String> {
    let content = ctx
        .read_to_string(&path)
        .map_err(|err| format!("failed to read {:?}: {}", path, err))?;
    let Some((interface, peers)) = parse_wg(&content, flavor) else {
        return Ok(None);
    };
    let metadata = ctx
        .metadata(&path)
        .map_err(|err| format!("failed to stat {:?}: {}", path, err))?;
    Ok(Some(WgFile {
        path,
        flavor,
        interface,
        peers,
        mode: metadata.mode() & 0o7777,
        uid: metadata.uid(),
        gid: metadata.gid(),
    }))
}

fn get_wg_config(ctx: &Ctx) -> Result<WgConfig, String> {
    let mut files = Vec::new();
    for path in files_with_ext(ctx, WG_QUICK_DIR, "conf") {
        files.extend(read_file(ctx, path, Flavor::Quick)?);
    }
    for dir in NETDEV_DIRS {
        for path in files_with_ext(ctx, dir, "netdev") {
            files.extend(read_file(ctx, path, Flavor::Netdev)?);
        }
    }
    let dir = ctx
        .metadata(WG_QUICK_DIR)
        .ok()
        .filter(|metadata| metadata.is_dir())
        .map(|metadata| WgDir {
            mode: metadata.mode() & 0o7777,
            uid: metadata.uid(),
            gid: metadata.gid(),
        });
    Ok(WgConfig { files, dir })
}

/// Init the WireGuard configuration files.
pub fn init_wireguard_config(ctx: &Ctx) {
    WG_CONFIG.init(ctx, || get_wg_config(ctx));
}

/// Skip if the WireGuard tools are not installed and no interface is
/// configured.
pub fn skip_no_wireguard(ctx: &Ctx) -> bool {
    ["wg", "wg-quick"]
        .iter()
        .all(|bin| utils::which(ctx, bin).is_none())
        && get_wg_config(ctx).is_ok_and(|config| config.files.is_empty() && config.dir.is_none())
}

fn get<'a>(entries: &'a Entries, key: &str) -> Option<&'a str> {
    entries
        .iter()
        .rev()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
}

impl WgFile {
    fn label(&self) -> String {
        format!("`{}`", self.path.display())
    }

    fn private_key(&self) -> Option<&str> {
        get(&self.interface, "PrivateKey")
    }

    /// Whether the file holds a private or pre-shared key inline.
    fn has_inline_secret(&self) -> bool {
        self.private_key().is_some()
            || self
                .peers
                .iter()
                .any(|peer| get(peer, "PresharedKey").is_some())
    }

    /// `wg-quick` hook commands.
    fn hooks(&self) -> impl Iterator<Item = &str> {
        self.interface
            .iter()
            .filter(|(k, _)| {
                ["PreUp", "PostUp", "PreDown", "PostDown"]
                    .iter()
                    .any(|hook| k.eq_ignore_ascii_case(hook))
            })
            .map(|(_, v)| v.as_str())
    }

    /// Key files referenced by the file: networkd `PrivateKeyFile` and
    /// `PresharedKeyFile`, and `wg set ... private-key|preshared-key <file>`
    /// in the wg-quick hooks.
    fn key_files(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = Vec::new();
        if self.flavor == Flavor::Netdev {
            paths.extend(get(&self.interface, "PrivateKeyFile").map(PathBuf::from));
            paths.extend(
                self.peers
                    .iter()
                    .filter_map(|peer| get(peer, "PresharedKeyFile"))
                    .map(PathBuf::from),
            );
        }
        for hook in self.hooks() {
            let words: Vec<&str> = hook.split_whitespace().collect();
            for pair in words.windows(2) {
                if matches!(pair[0], "private-key" | "preshared-key") && pair[1].starts_with('/') {
                    paths.push(PathBuf::from(pair[1].trim_end_matches(';')));
                }
            }
        }
        paths.sort();
        paths.dedup();
        paths
    }

    fn has_psk(peer: &Entries) -> bool {
        get(peer, "PresharedKey").is_some() || get(peer, "PresharedKeyFile").is_some()
    }
}

fn result(failures: Vec<String>) -> check::CheckReturn {
    if failures.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(failures.join(", ")))
    }
}

/// Run `checker` on every configuration file, collect the failure messages,
/// pass with a message when no interface is configured.
fn for_each_file<F>(ctx: &Ctx, checker: F) -> check::CheckReturn
where
    F: Fn(&WgFile) -> Option<String>,
{
    WG_CONFIG.with(ctx, |config| {
        if config.files.is_empty() {
            return (
                check::CheckState::Pass,
                Some("no WireGuard configuration".to_string()),
            );
        }
        result(
            config
                .files
                .iter()
                .filter_map(|file| checker(file).map(|msg| format!("{} {}", file.label(), msg)))
                .collect(),
        )
    })
}

/// Check that every configuration file is owned by root. A `.netdev` may
/// belong to the `systemd-network` group.
pub fn check_config_owner(ctx: &Ctx) -> check::CheckReturn {
    for_each_file(ctx, |file| {
        let bad_group = file.flavor == Flavor::Quick && file.gid != 0;
        (file.uid != 0 || bad_group).then(|| format!("is owned by {}:{}", file.uid, file.gid))
    })
}

/// Permission bits a configuration file must not have.
fn forbidden_config_bits(file: &WgFile) -> u32 {
    match (file.has_inline_secret(), file.flavor) {
        (false, _) => 0o022,
        (true, Flavor::Quick) => 0o077,
        // systemd-networkd reads it as the `systemd-network` group
        (true, Flavor::Netdev) => 0o027,
    }
}

/// Check that every configuration file is not writable by group or others,
/// nor accessible by others when it holds a key inline.
pub fn check_config_permissions(ctx: &Ctx) -> check::CheckReturn {
    for_each_file(ctx, |file| {
        (file.mode & forbidden_config_bits(file) != 0).then(|| {
            format!(
                "has permissions {:o}{}",
                file.mode,
                if file.has_inline_secret() {
                    " and holds a key"
                } else {
                    ""
                }
            )
        })
    })
}

/// Check that the private and pre-shared key files are not accessible by
/// other users nor writable by their group.
pub fn check_key_permissions(ctx: &Ctx) -> check::CheckReturn {
    for_each_file(ctx, |file| {
        let failures: Vec<String> = file
            .key_files()
            .iter()
            .filter_map(|path| match ctx.metadata(path) {
                Ok(metadata) => {
                    let mode = metadata.mode() & 0o777;
                    (mode & 0o027 != 0 || metadata.uid() != 0).then(|| {
                        format!(
                            "`{}` has permissions {:o} and owner {}",
                            path.display(),
                            mode,
                            metadata.uid()
                        )
                    })
                }
                Err(err) => Some(format!("`{}`: {}", path.display(), err)),
            })
            .collect();
        (!failures.is_empty()).then(|| format!("references {}", failures.join(", ")))
    })
}

/// Check that `/etc/wireguard` is owned by root and only accessible by it.
pub fn check_dir_permissions(ctx: &Ctx) -> check::CheckReturn {
    WG_CONFIG.with(ctx, |config| match &config.dir {
        None => (
            check::CheckState::Pass,
            Some(format!("`{}` does not exist", WG_QUICK_DIR)),
        ),
        Some(dir) => {
            let mut failures = Vec::new();
            if dir.uid != 0 || dir.gid != 0 {
                failures.push(format!("is owned by {}:{}", dir.uid, dir.gid));
            }
            if dir.mode & 0o077 != 0 {
                failures.push(format!("has permissions {:o}", dir.mode));
            }
            result(
                failures
                    .into_iter()
                    .map(|msg| format!("`{}` {}", WG_QUICK_DIR, msg))
                    .collect(),
            )
        }
    })
}

/// Number of peers of a file without a pre-shared key.
fn peers_without_psk(file: &WgFile) -> usize {
    file.peers
        .iter()
        .filter(|peer| !WgFile::has_psk(peer))
        .count()
}

/// Check that every peer uses a pre-shared key, the WireGuard mitigation
/// against a quantum computer recording the handshakes.
pub fn check_preshared_key(ctx: &Ctx) -> check::CheckReturn {
    for_each_file(ctx, |file| {
        let missing = peers_without_psk(file);
        (missing > 0).then(|| format!("has {} peer(s) without a pre-shared key", missing))
    })
}

/// Number of inline pre-shared keys of a file used by more than one peer.
fn reused_psks(file: &WgFile) -> usize {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for psk in file
        .peers
        .iter()
        .filter_map(|peer| get(peer, "PresharedKey"))
    {
        *counts.entry(psk).or_default() += 1;
    }
    counts.values().filter(|count| **count > 1).count()
}

/// Check that a pre-shared key is not shared by several peers of an
/// interface.
pub fn check_unique_preshared_key(ctx: &Ctx) -> check::CheckReturn {
    for_each_file(ctx, |file| {
        let reused = reused_psks(file);
        (reused > 0).then(|| format!("reuses {} pre-shared key(s) across peers", reused))
    })
}

/// Check that `wg-quick` does not overwrite its configuration on shutdown.
pub fn check_save_config(ctx: &Ctx) -> check::CheckReturn {
    for_each_file(ctx, |file| {
        (file.flavor == Flavor::Quick
            && get(&file.interface, "SaveConfig").is_some_and(|v| v.eq_ignore_ascii_case("true")))
        .then(|| "sets `SaveConfig = true`".to_string())
    })
}

/// Check that no two interfaces share a private key.
pub fn check_unique_private_key(ctx: &Ctx) -> check::CheckReturn {
    WG_CONFIG.with(ctx, |config| {
        let mut by_key: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for file in &config.files {
            if let Some(key) = file.private_key() {
                by_key.entry(key).or_default().push(file.label());
            }
        }
        result(
            by_key
                .into_values()
                .filter(|labels| labels.len() > 1)
                .map(|labels| format!("{} share a private key", labels.join(" and ")))
                .collect(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quick(content: &str) -> WgFile {
        let (interface, peers) = parse_wg(content, Flavor::Quick).unwrap();
        WgFile {
            path: PathBuf::from("/etc/wireguard/wg0.conf"),
            flavor: Flavor::Quick,
            interface,
            peers,
            mode: 0o600,
            uid: 0,
            gid: 0,
        }
    }

    #[test]
    fn test_parse_quick() {
        let file = quick(
            "# c\n[Interface]\nPrivateKey = aaa= # inline comment\nPostUp = wg set %i private-key /etc/wireguard/k\n\n[Peer]\nPublicKey = b\nPresharedKey = p\n[peer]\nPublicKey = c\n",
        );
        assert_eq!(file.private_key(), Some("aaa="));
        assert_eq!(file.peers.len(), 2);
        assert_eq!(peers_without_psk(&file), 1);
        assert!(file.has_inline_secret());
        assert_eq!(file.key_files(), vec![PathBuf::from("/etc/wireguard/k")]);
    }

    #[test]
    fn test_parse_netdev() {
        assert!(parse_wg("[NetDev]\nName=br0\nKind=bridge\n", Flavor::Netdev).is_none());
        let (interface, peers) = parse_wg(
            "[NetDev]\nName=wg0\nKind=wireguard\n[WireGuard]\nPrivateKeyFile=/etc/systemd/network/wg0.key\n[WireGuardPeer]\nPublicKey=x\nPresharedKeyFile=/etc/systemd/network/psk\n",
            Flavor::Netdev,
        )
        .unwrap();
        let file = WgFile {
            path: PathBuf::from("/etc/systemd/network/wg0.netdev"),
            flavor: Flavor::Netdev,
            interface,
            peers,
            mode: 0o640,
            uid: 0,
            gid: 101,
        };
        assert!(!file.has_inline_secret());
        assert_eq!(peers_without_psk(&file), 0);
        assert_eq!(file.key_files().len(), 2);
        assert_eq!(forbidden_config_bits(&file), 0o022);
    }

    #[test]
    fn test_reused_psks() {
        let file = quick(
            "[Interface]\n[Peer]\nPresharedKey = a\n[Peer]\nPresharedKey = a\n[Peer]\nPresharedKey = b\n",
        );
        assert_eq!(reused_psks(&file), 1);
        assert_eq!(
            reused_psks(&quick("[Interface]\n[Peer]\nPresharedKey = a\n")),
            0
        );
    }
}
