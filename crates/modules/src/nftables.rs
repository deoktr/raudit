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

//! nftables firewall ruleset collection.
//!
//! On the running host the ruleset is the one loaded in the kernel, read with
//! `nft list ruleset`. With `--root` it is the configuration loaded at boot,
//! `/etc/nftables.conf` and its includes.

use raudit_core::rootfs;
use raudit_core::rootfs::Rooted;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::utils;
use raudit_core::check;
use raudit_core::check::State;

/// Configuration files loaded by the distribution services, first found wins:
/// Debian and Arch, RHEL, Alpine.
const NFT_CONF_PATHS: [&str; 3] = [
    "/etc/nftables.conf",
    "/etc/sysconfig/nftables.conf",
    "/etc/nftables.nft",
];

/// Directory searched for relative includes, `nft` default include path.
const DEFAULT_INCLUDE_DIR: &str = "/etc";

/// Maximum `include` nesting, guards against include loops.
const MAX_INCLUDE_DEPTH: usize = 16;

/// Firewall services that also manage the netfilter rules.
const OTHER_FIREWALLS: [&str; 3] = ["firewalld", "ufw", "iptables"];

static NFT_RULESET: State<Ruleset> = State::new("nftables ruleset");
/// Configuration files read: the main one and its includes.
static NFT_CONFIG_FILES: State<Vec<PathBuf>> = State::new("nftables configuration files");

/// A chain, `hook` is set on base chains only.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Chain {
    pub name: String,
    pub chain_type: Option<String>,
    pub hook: Option<String>,
    pub policy: Option<String>,
    /// Rules, tokens joined by a space, quotes removed.
    pub rules: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Table {
    pub family: String,
    pub name: String,
    pub chains: Vec<Chain>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Ruleset {
    pub tables: Vec<Table>,
}

impl Ruleset {
    fn table_mut(&mut self, family: &str, name: &str) -> &mut Table {
        let pos = match self
            .tables
            .iter()
            .position(|t| t.family == family && t.name == name)
        {
            Some(pos) => pos,
            None => {
                self.tables.push(Table {
                    family: family.to_string(),
                    name: name.to_string(),
                    chains: Vec::new(),
                });
                self.tables.len() - 1
            }
        };
        &mut self.tables[pos]
    }

    fn chain_mut(&mut self, family: &str, table: &str, name: &str) -> &mut Chain {
        let table = self.table_mut(family, table);
        let pos = match table.chains.iter().position(|c| c.name == name) {
            Some(pos) => pos,
            None => {
                table.chains.push(Chain {
                    name: name.to_string(),
                    ..Chain::default()
                });
                table.chains.len() - 1
            }
        };
        &mut table.chains[pos]
    }
}

/// Skip if nftables is not installed.
pub fn skip_no_nft() -> bool {
    utils::which("nft").is_none()
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Word(String),
    Open,
    Close,
    /// `;` or a new line.
    End,
}

/// Split a ruleset in tokens: words, quoted strings (without their quotes),
/// braces and statement ends. Comments and line continuations are dropped.
fn tokenize(content: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut chars = content.chars().peekable();
    let flush = |word: &mut String, tokens: &mut Vec<Token>| {
        if !word.is_empty() {
            tokens.push(Token::Word(std::mem::take(word)));
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                for c in chars.by_ref() {
                    if c == '"' {
                        break;
                    }
                    word.push(c);
                }
                // an empty string is still an argument
                if word.is_empty() {
                    tokens.push(Token::Word(String::new()));
                }
            }
            '#' => {
                flush(&mut word, &mut tokens);
                while chars.next_if(|c| *c != '\n').is_some() {}
            }
            '\\' if chars.peek() == Some(&'\n') => {
                chars.next();
                flush(&mut word, &mut tokens);
            }
            '{' | '}' | ';' | '\n' => {
                flush(&mut word, &mut tokens);
                tokens.push(match c {
                    '{' => Token::Open,
                    '}' => Token::Close,
                    _ => Token::End,
                });
            }
            c if c.is_whitespace() => flush(&mut word, &mut tokens),
            c => word.push(c),
        }
    }
    flush(&mut word, &mut tokens);
    tokens
}

/// Families of the `nft` syntax, a table without one is `ip`.
const FAMILIES: [&str; 6] = ["ip", "ip6", "inet", "arp", "bridge", "netdev"];

/// Split optional family from `[family] name`.
fn family_and(words: &[String]) -> (&str, &[String]) {
    match words.first() {
        Some(family) if FAMILIES.contains(&family.as_str()) => (family, &words[1..]),
        _ => ("ip", words),
    }
}

struct Parser<'a> {
    tokens: Vec<Token>,
    pos: usize,
    ruleset: &'a mut Ruleset,
    read: &'a dyn Fn(&str, usize) -> Vec<String>,
    depth: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    /// Words of the next statement, up to `;`, a new line or a brace, the
    /// brace is not consumed.
    fn statement(&mut self) -> Vec<String> {
        let mut words = Vec::new();
        while let Some(token) = self.peek() {
            match token {
                Token::Word(word) => {
                    words.push(word.clone());
                    self.pos += 1;
                }
                Token::End => {
                    self.pos += 1;
                    if !words.is_empty() {
                        break;
                    }
                }
                Token::Open | Token::Close => break,
            }
        }
        words
    }

    /// Consume `{` when it is next.
    fn open(&mut self) -> bool {
        if self.peek() == Some(&Token::Open) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    /// Skip a block whose `{` was consumed, nested blocks included.
    fn skip_block(&mut self) {
        let mut depth = 1;
        while let Some(token) = self.tokens.get(self.pos) {
            self.pos += 1;
            match token {
                Token::Open => depth += 1,
                Token::Close => {
                    depth -= 1;
                    if depth == 0 {
                        return;
                    }
                }
                _ => {}
            }
        }
    }

    fn parse_top(&mut self) {
        while self.pos < self.tokens.len() {
            let words = self.statement();
            let opened = self.open();
            if words.is_empty() {
                if opened {
                    self.skip_block();
                } else if self.peek() == Some(&Token::Close) {
                    // stray brace
                    self.pos += 1;
                }
                continue;
            }
            let (command, args) = match words[0].as_str() {
                "add" | "create" | "insert" | "replace" => (
                    words.get(1).map_or("", String::as_str),
                    &words[2.min(words.len())..],
                ),
                command => (command, &words[1..]),
            };
            match command {
                "include" => {
                    if let Some(path) = args.first() {
                        for content in (self.read)(path, self.depth) {
                            if self.depth < MAX_INCLUDE_DEPTH {
                                let mut parser = Parser {
                                    tokens: tokenize(&content),
                                    pos: 0,
                                    ruleset: self.ruleset,
                                    read: self.read,
                                    depth: self.depth + 1,
                                };
                                parser.parse_top();
                            }
                        }
                    }
                }
                "flush" if args.first().map(String::as_str) == Some("ruleset") => {
                    self.ruleset.tables.clear();
                }
                "flush" if args.first().map(String::as_str) == Some("table") => {
                    let (family, rest) = family_and(&args[1..]);
                    if let Some(name) = rest.first() {
                        for chain in &mut self.ruleset.table_mut(family, name).chains {
                            chain.rules.clear();
                        }
                    }
                }
                "delete" | "destroy" if args.first().map(String::as_str) == Some("table") => {
                    let (family, rest) = family_and(&args[1..]);
                    if let Some(name) = rest.first() {
                        self.ruleset
                            .tables
                            .retain(|t| !(t.family == family && &t.name == name));
                    }
                }
                "table" => {
                    let (family, rest) = family_and(args);
                    if let Some(name) = rest.first() {
                        let (family, name) = (family.to_string(), name.clone());
                        self.ruleset.table_mut(&family, &name);
                        if opened {
                            self.parse_table(&family, &name);
                        }
                    } else if opened {
                        self.skip_block();
                    }
                }
                "chain" => {
                    let (family, rest) = family_and(args);
                    if let [table, name, ..] = rest {
                        let (family, table, name) =
                            (family.to_string(), table.clone(), name.clone());
                        self.ruleset.chain_mut(&family, &table, &name);
                        if opened {
                            self.parse_chain(&family, &table, &name);
                        }
                    } else if opened {
                        self.skip_block();
                    }
                }
                "rule" => {
                    let (family, rest) = family_and(args);
                    if let [table, chain, rule @ ..] = rest {
                        let mut rule = rule.join(" ");
                        // anonymous set in the rule
                        if opened {
                            rule.push_str(" { ");
                            rule.push_str(&self.rule_rest());
                        }
                        let chain = self.ruleset.chain_mut(family, table, chain);
                        chain.rules.push(rule);
                    } else if opened {
                        self.skip_block();
                    }
                }
                _ => {
                    if opened {
                        self.skip_block();
                    }
                }
            }
        }
    }

    fn parse_table(&mut self, family: &str, table: &str) {
        while let Some(token) = self.peek() {
            if *token == Token::Close {
                self.pos += 1;
                return;
            }
            let words = self.statement();
            let opened = self.open();
            match words.as_slice() {
                [keyword, name, ..] if keyword == "chain" => {
                    let name = name.clone();
                    self.ruleset.chain_mut(family, table, &name);
                    if opened {
                        self.parse_chain(family, table, &name);
                    }
                }
                _ => {
                    // set, map, flowtable, counter... or a table flag
                    if opened {
                        self.skip_block();
                    }
                }
            }
        }
    }

    /// Rest of a rule after an opening brace of an anonymous set, up to the
    /// end of the rule at depth 0.
    fn rule_rest(&mut self) -> String {
        let mut text = String::new();
        let mut depth = 1;
        while let Some(token) = self.tokens.get(self.pos) {
            match token {
                Token::Open => {
                    depth += 1;
                    text.push_str("{ ");
                }
                Token::Close if depth == 0 => break,
                Token::Close => {
                    depth -= 1;
                    text.push_str("} ");
                }
                Token::End if depth == 0 => {
                    self.pos += 1;
                    break;
                }
                Token::End => {}
                Token::Word(word) => {
                    text.push_str(word);
                    text.push(' ');
                }
            }
            self.pos += 1;
        }
        text.trim_end().to_string()
    }

    fn parse_chain(&mut self, family: &str, table: &str, name: &str) {
        loop {
            let mut words = self.statement();
            match self.peek() {
                None => return,
                Some(Token::Close) if words.is_empty() => {
                    self.pos += 1;
                    return;
                }
                Some(Token::Open) => {
                    self.pos += 1;
                    words.push("{".to_string());
                    words.push(self.rule_rest());
                }
                _ => {}
            }
            if words.is_empty() {
                continue;
            }
            let chain = self.ruleset.chain_mut(family, table, name);
            match words[0].as_str() {
                "type" => {
                    chain.chain_type = words.get(1).cloned();
                    if let Some(i) = words.iter().position(|w| w == "hook") {
                        chain.hook = words.get(i + 1).cloned();
                    }
                }
                "policy" => chain.policy = words.get(1).cloned(),
                "comment" | "devices" | "flags" => {}
                _ => chain.rules.push(words.join(" ")),
            }
        }
    }
}

/// Parse a ruleset or configuration file into `ruleset`. `read` returns the
/// content of the files an `include` names.
pub fn parse_ruleset(
    content: &str,
    ruleset: &mut Ruleset,
    read: &dyn Fn(&str, usize) -> Vec<String>,
) {
    Parser {
        tokens: tokenize(content),
        pos: 0,
        ruleset,
        read,
        depth: 0,
    }
    .parse_top();
}

/// Whether a file name matches a glob pattern with `*` and `?`.
fn glob_match(pattern: &str, name: &str) -> bool {
    fn matches(p: &[char], n: &[char]) -> bool {
        match (p.first(), n.first()) {
            (None, None) => true,
            (Some('*'), _) => matches(&p[1..], n) || (!n.is_empty() && matches(p, &n[1..])),
            (Some('?'), Some(_)) => matches(&p[1..], &n[1..]),
            (Some(a), Some(b)) if a == b => matches(&p[1..], &n[1..]),
            _ => false,
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    matches(&p, &n)
}

/// Files an `include` names, from the including file directory or the
/// default include directory. A glob in the file name matches every file of
/// the directory, sorted, like `nft`.
fn include_paths(include: &str, current_dir: &Path) -> Vec<PathBuf> {
    let candidates: Vec<PathBuf> = if include.starts_with('/') {
        vec![PathBuf::from(include)]
    } else {
        vec![
            current_dir.join(include),
            Path::new(DEFAULT_INCLUDE_DIR).join(include),
        ]
    };
    for candidate in candidates {
        let name = candidate
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if name.contains(['*', '?']) {
            let dir = candidate.parent().unwrap_or(Path::new("/"));
            let Ok(entries) = rootfs::read_dir(dir) else {
                continue;
            };
            let mut paths: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .filter(|e| glob_match(&name, &e.file_name().to_string_lossy()))
                .map(|e| dir.join(e.file_name()))
                .filter(|p| p.rooted().is_file())
                .collect();
            paths.sort();
            return paths;
        } else if candidate.rooted().is_file() {
            return vec![candidate];
        }
    }
    Vec::new()
}

/// Read the first existing configuration file and its includes, return the
/// ruleset with the list of files read.
fn read_config() -> Result<(Ruleset, Vec<PathBuf>), String> {
    let path = NFT_CONF_PATHS
        .iter()
        .find(|path| Path::new(path).rooted().is_file())
        .ok_or_else(|| format!("no configuration file in: {}", NFT_CONF_PATHS.join(", ")))?;
    let content = rootfs::read_to_string(path)
        .map_err(|err| format!("failed to read {:?}: {}", path, err))?;

    // includes are resolved from the main file directory
    let dir = Path::new(path)
        .parent()
        .unwrap_or(Path::new("/"))
        .to_path_buf();
    let files = std::cell::RefCell::new(vec![PathBuf::from(path)]);
    let mut ruleset = Ruleset::default();
    parse_ruleset(&content, &mut ruleset, &|include, _| {
        include_paths(include, &dir)
            .into_iter()
            .filter_map(|path| {
                let content = rootfs::read_to_string(&path).ok()?;
                files.borrow_mut().push(path);
                Some(content)
            })
            .collect()
    });
    let mut files = files.into_inner();
    files.sort();
    files.dedup();
    Ok((ruleset, files))
}

/// Read the ruleset loaded in the kernel with `nft list ruleset`.
fn read_live_ruleset() -> Result<Ruleset, String> {
    let output = Command::new("nft")
        .args(["list", "ruleset"])
        .stdin(Stdio::null())
        .output()
        .map_err(|err| format!("failed to run `nft list ruleset`: {}", err))?;
    if !output.status.success() {
        return Err(format!(
            "`nft list ruleset` {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let mut ruleset = Ruleset::default();
    parse_ruleset(
        &String::from_utf8_lossy(&output.stdout),
        &mut ruleset,
        &|_, _| Vec::new(),
    );
    Ok(ruleset)
}

fn get_ruleset() -> Result<Ruleset, String> {
    if rootfs::is_live() {
        read_live_ruleset()
    } else {
        read_config().map(|(ruleset, _)| ruleset)
    }
}

/// Init the ruleset: the loaded one on the running host, the boot
/// configuration with `--root`.
pub fn init_nft_ruleset() {
    NFT_RULESET.init(get_ruleset);
}

/// Init the list of configuration files.
pub fn init_nft_config_files() {
    NFT_CONFIG_FILES.init(|| read_config().map(|(_, files)| files));
}

fn result(ok: bool, fail_message: impl FnOnce() -> String) -> check::CheckReturn {
    if ok {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(fail_message()))
    }
}

/// Whether a service is enabled at boot: a systemd `*.wants/` link or an
/// OpenRC runlevel link.
fn service_enabled(name: &str) -> bool {
    let unit = format!("{}.service", name);
    let enabled_in = |dir: &str, file: &str| {
        rootfs::read_dir(dir).is_ok_and(|entries| {
            entries.filter_map(Result::ok).any(|entry| {
                // the link target may be absolute, outside `--root`
                rootfs::symlink_metadata(entry.path().join(file)).is_ok()
            })
        })
    };
    enabled_in("/etc/systemd/system", &unit) || enabled_in("/etc/runlevels", name)
}

/// Check that the nftables service loads the ruleset at boot.
pub fn check_service_enabled() -> check::CheckReturn {
    result(service_enabled("nftables"), || {
        "`nftables` service is not enabled".to_string()
    })
}

/// Check that no other firewall service is enabled with nftables.
pub fn check_single_firewall() -> check::CheckReturn {
    if !service_enabled("nftables") {
        return (
            check::CheckState::Pass,
            Some("`nftables` service is not enabled".to_string()),
        );
    }
    let others: Vec<String> = OTHER_FIREWALLS
        .iter()
        .filter(|name| service_enabled(name))
        .map(|name| format!("`{}`", name))
        .collect();
    result(others.is_empty(), || {
        format!("`nftables` and {} services are enabled", others.join(", "))
    })
}

/// Words of a rule without `counter` and its values, which do not change
/// the verdict.
fn verdict_words(rule: &str) -> Vec<&str> {
    let mut words = Vec::new();
    let mut iter = rule.split_whitespace().peekable();
    while let Some(word) = iter.next() {
        if word == "counter" {
            // `counter packets 0 bytes 0` in `nft list` output
            while iter
                .next_if(|w| matches!(*w, "packets" | "bytes"))
                .is_some()
            {
                iter.next();
            }
            continue;
        }
        words.push(word);
    }
    words
}

/// Whether a rule drops every packet: a bare `drop` or `reject`.
fn is_catch_all_drop(rule: &str) -> bool {
    matches!(verdict_words(rule).first(), Some(&"drop") | Some(&"reject"))
}

/// Whether a filter base chain drops what its rules did not accept: a `drop`
/// policy, or a last rule dropping every packet.
fn default_deny(chain: &Chain) -> bool {
    chain.policy.as_deref() == Some("drop")
        || chain.rules.last().is_some_and(|r| is_catch_all_drop(r))
}

/// Filter base chains of the IPv4 and IPv6 families attached to `hook`, with
/// the family of their table.
fn base_chains<'a>(ruleset: &'a Ruleset, hook: &str) -> Vec<(&'a Table, &'a Chain)> {
    ruleset
        .tables
        .iter()
        .filter(|t| matches!(t.family.as_str(), "ip" | "ip6" | "inet"))
        .flat_map(|t| t.chains.iter().map(move |c| (t, c)))
        .filter(|(_, c)| {
            c.hook.as_deref() == Some(hook) && c.chain_type.as_deref().is_none_or(|t| t == "filter")
        })
        .collect()
}

/// IP versions missing from `chains`, `inet` covers both.
fn uncovered<'a, I>(tables: I) -> Vec<&'static str>
where
    I: Iterator<Item = &'a Table> + Clone,
{
    let covers = |family: &str| {
        tables
            .clone()
            .any(|t| t.family == family || t.family == "inet")
    };
    let mut missing = Vec::new();
    if !covers("ip") {
        missing.push("IPv4");
    }
    if !covers("ip6") {
        missing.push("IPv6");
    }
    missing
}

/// Check that `hook` packets are dropped by default, for IPv4 and IPv6.
pub fn check_default_deny(hook: &str) -> check::CheckReturn {
    NFT_RULESET.with(|ruleset| {
        let chains = base_chains(ruleset, hook);
        if chains.is_empty() {
            return (
                check::CheckState::Fail,
                Some(format!("no `{}` base chain", hook)),
            );
        }
        let missing = uncovered(
            chains
                .iter()
                .filter(|(_, c)| default_deny(c))
                .map(|(t, _)| *t),
        );
        result(missing.is_empty(), || {
            format!(
                "{} `{}` traffic is accepted by default",
                missing.join(" and "),
                hook
            )
        })
    })
}

/// Rules of the tables with an `input` base chain, the chains it jumps to
/// included.
fn input_rules(ruleset: &Ruleset) -> Vec<(&Table, &str)> {
    base_chains(ruleset, "input")
        .iter()
        .map(|(t, _)| *t)
        .flat_map(|t| {
            t.chains
                .iter()
                .flat_map(move |c| c.rules.iter().map(move |r| (t, r.as_str())))
        })
        .collect()
}

/// Whether a rule matches the loopback interface and accepts.
fn is_loopback_accept(rule: &str) -> bool {
    let words = verdict_words(rule);
    words
        .windows(2)
        .any(|w| matches!(w[0], "iif" | "iifname") && w[1] == "lo")
        && words.last() == Some(&"accept")
}

/// Whether a rule drops a loopback source address coming from another
/// interface, `127.0.0.0/8` or `::1`.
fn is_loopback_spoof_drop(rule: &str, version: &str) -> bool {
    let words = verdict_words(rule);
    let (proto, addr) = match version {
        "IPv4" => ("ip", "127.0.0.0/8"),
        _ => ("ip6", "::1"),
    };
    words
        .windows(3)
        .any(|w| w[0] == proto && w[1] == "saddr" && w[2] == addr)
        && matches!(words.last(), Some(&"drop") | Some(&"reject"))
}

/// Check that the loopback interface traffic is accepted.
pub fn check_loopback_accept() -> check::CheckReturn {
    NFT_RULESET.with(|ruleset| {
        let rules = input_rules(ruleset);
        let accepting = rules
            .iter()
            .filter(|(_, r)| is_loopback_accept(r))
            .map(|(t, _)| *t);
        let missing = uncovered(accepting);
        result(missing.is_empty(), || {
            format!(
                "no rule accepts {} loopback `input` traffic",
                missing.join(" and ")
            )
        })
    })
}

/// Check that loopback source addresses from other interfaces are dropped.
pub fn check_loopback_spoof() -> check::CheckReturn {
    NFT_RULESET.with(|ruleset| {
        let rules = input_rules(ruleset);
        let missing: Vec<&str> = ["IPv4", "IPv6"]
            .into_iter()
            .filter(|version| {
                let family = if *version == "IPv4" { "ip" } else { "ip6" };
                !rules.iter().any(|(t, r)| {
                    (t.family == family || t.family == "inet") && is_loopback_spoof_drop(r, version)
                })
            })
            .collect();
        result(missing.is_empty(), || {
            format!(
                "no rule drops {} loopback source addresses from other interfaces",
                missing.join(" and ")
            )
        })
    })
}

/// Check that the configuration files are owned by root and not writable by
/// group or others: they define the firewall loaded at boot.
pub fn check_config_permissions() -> check::CheckReturn {
    NFT_CONFIG_FILES.with(|files| {
        let failures: Vec<String> = files
            .iter()
            .filter_map(|path| match rootfs::metadata(path) {
                Ok(m) if m.uid() != 0 => {
                    Some(format!("`{}` is owned by uid {}", path.display(), m.uid()))
                }
                Ok(m) if m.mode() & 0o022 != 0 => Some(format!(
                    "`{}` has permissions {:o}",
                    path.display(),
                    m.mode() & 0o7777
                )),
                Ok(_) => None,
                Err(err) => Some(format!("`{}`: {}", path.display(), err)),
            })
            .collect();
        result(failures.is_empty(), || failures.join(", "))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> Ruleset {
        let mut ruleset = Ruleset::default();
        parse_ruleset(content, &mut ruleset, &|_, _| Vec::new());
        ruleset
    }

    const DEBIAN: &str = r#"#!/usr/sbin/nft -f

flush ruleset

table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		iif "lo" accept # loopback
		iif != lo ip saddr 127.0.0.0/8 counter packets 0 bytes 0 drop
		iif != lo ip6 saddr ::1 drop
		ct state { established, related } accept
		tcp dport { 22,
			443 } accept
	}
	set blocked { type ipv4_addr; elements = { 10.0.0.1 } }
	chain forward { type filter hook forward priority 0; policy drop; }
	chain output {
		type filter hook output priority filter;
		counter reject
	}
}
"#;

    #[test]
    fn test_parse_blocks() {
        let ruleset = parse(DEBIAN);
        assert_eq!(ruleset.tables.len(), 1);
        let table = &ruleset.tables[0];
        assert_eq!(
            (table.family.as_str(), table.name.as_str()),
            ("inet", "filter")
        );
        let input = &table.chains[0];
        assert_eq!(input.hook.as_deref(), Some("input"));
        assert_eq!(input.policy.as_deref(), Some("drop"));
        assert_eq!(
            input.rules,
            vec![
                "iif lo accept",
                "iif != lo ip saddr 127.0.0.0/8 counter packets 0 bytes 0 drop",
                "iif != lo ip6 saddr ::1 drop",
                "ct state { established, related } accept",
                "tcp dport { 22, 443 } accept",
            ]
        );
        let names: Vec<&str> = table.chains.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["input", "forward", "output"]);
        assert_eq!(table.chains[1].policy.as_deref(), Some("drop"));
        assert!(default_deny(&table.chains[2]));
    }

    #[test]
    fn test_parse_commands() {
        let ruleset = parse(
            "table ip filter { chain old { type filter hook input priority 0; policy drop; } }\n\
             flush ruleset\n\
             add table filter\n\
             add chain ip filter INPUT { type filter hook input priority 0 ; policy accept ; }\n\
             add rule ip filter INPUT tcp dport { 22, 80 } accept\n\
             add rule ip filter INPUT drop\n\
             table ip6 t\n\
             delete table ip6 t\n",
        );
        assert_eq!(ruleset.tables.len(), 1);
        let chain = &ruleset.tables[0].chains[0];
        assert_eq!(chain.name, "INPUT");
        assert_eq!(chain.policy.as_deref(), Some("accept"));
        assert_eq!(chain.rules, vec!["tcp dport { 22, 80 } accept", "drop"]);
        assert!(default_deny(chain));
    }

    #[test]
    fn test_include() {
        let mut ruleset = Ruleset::default();
        parse_ruleset(
            "flush ruleset\ninclude \"/etc/nftables.d/*.nft\"\n",
            &mut ruleset,
            &|path, _| {
                assert_eq!(path, "/etc/nftables.d/*.nft");
                vec![
                    "table inet f { chain i { type filter hook input priority 0; policy drop; } }"
                        .to_string(),
                ]
            },
        );
        assert_eq!(ruleset.tables[0].chains[0].policy.as_deref(), Some("drop"));
    }

    #[test]
    fn test_glob_match() {
        assert!(glob_match("*.nft", "a.nft"));
        assert!(!glob_match("*.nft", "a.conf"));
        assert!(glob_match("?.nft", "a.nft"));
        assert!(glob_match("*", ""));
    }

    #[test]
    fn test_rules() {
        assert!(is_catch_all_drop("counter packets 1 bytes 2 drop"));
        assert!(is_catch_all_drop("reject with icmpx admin-prohibited"));
        assert!(!is_catch_all_drop("tcp dport 22 drop"));
        assert!(is_loopback_accept("iifname lo counter accept"));
        assert!(!is_loopback_accept("iif != lo accept"));
        assert!(is_loopback_spoof_drop(
            "iif != lo ip saddr 127.0.0.0/8 drop",
            "IPv4"
        ));
        assert!(!is_loopback_spoof_drop(
            "ip saddr 127.0.0.0/8 accept",
            "IPv4"
        ));
    }

    #[test]
    fn test_coverage() {
        let ruleset = parse(
            "table ip f { chain i { type filter hook input priority 0; policy drop; } }\n\
             table ip6 f { chain i { type filter hook input priority 0; policy accept; } }\n",
        );
        let chains = base_chains(&ruleset, "input");
        let missing = uncovered(
            chains
                .iter()
                .filter(|(_, c)| default_deny(c))
                .map(|(t, _)| *t),
        );
        assert_eq!(missing, vec!["IPv6"]);
        assert!(base_chains(&ruleset, "forward").is_empty());
    }
}
