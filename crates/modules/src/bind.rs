//! BIND 9 (`named`) DNS server configuration.
//!
//! Reads `/etc/bind/named.conf` (Debian, Ubuntu) or `/etc/named.conf` (RHEL,
//! SUSE, Arch) and the files it includes with `include`, at any level
//! (relative paths are relative to the including file, `*` globs in the file
//! name). The configuration is kept as a tree of statements: `options`, `view`,
//! `zone` and `acl` blocks are looked up from it, a setting of a zone
//! overriding the one of its view, overriding the one of `options`.

use raudit_core::Ctx;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use raudit_core::check;
use raudit_core::check::State;

use crate::{ps, utils};

const NAMED_CONF_PATHS: [&str; 2] = ["/etc/bind/named.conf", "/etc/named.conf"];

/// Default `rndc` keys, holding a TSIG secret even when not included.
const RNDC_KEY_PATHS: [&str; 2] = ["/etc/bind/rndc.key", "/etc/rndc.key"];

/// Maximum `include` and `acl` nesting, guards against loops.
const MAX_DEPTH: usize = 8;

/// Address match list elements matching every client.
const OPEN_ELEMENTS: [&str; 4] = ["any", "0.0.0.0/0", "::/0", "0/0"];

static BIND_CONFIG: State<Config> = State::new("BIND configuration");

/// A token of a statement: a word (quotes removed) or a `{ ... }` block.
#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    Word(String),
    Block(Vec<Statement>),
}

/// A statement, the tokens up to its `;`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Statement {
    pub tokens: Vec<Token>,
}

impl Statement {
    /// Word at `index`, `None` for a block or past the end.
    fn word(&self, index: usize) -> Option<&str> {
        match self.tokens.get(index)? {
            Token::Word(word) => Some(word),
            Token::Block(_) => None,
        }
    }

    fn name(&self) -> Option<&str> {
        self.word(0)
    }

    /// First block of the statement, `allow-transfer port 53 { ... }`
    /// included.
    fn block(&self) -> Option<&[Statement]> {
        self.tokens.iter().find_map(|token| match token {
            Token::Block(block) => Some(block.as_slice()),
            Token::Word(_) => None,
        })
    }
}

/// First statement named `name`, BIND refuses duplicates.
fn find<'a>(statements: &'a [Statement], name: &str) -> Option<&'a Statement> {
    statements.iter().find(|s| s.name() == Some(name))
}

/// Statement `name` of the first scope setting it.
fn lookup<'a>(scopes: &[&'a [Statement]], name: &str) -> Option<&'a Statement> {
    scopes.iter().find_map(|scope| find(scope, name))
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Config {
    /// Top-level statements, `include` replaced by the included statements.
    pub statements: Vec<Statement>,
    /// Configuration files read, the main one first.
    pub files: Vec<PathBuf>,
    /// Configuration files holding a `secret`.
    pub secret_files: Vec<PathBuf>,
}

/// A zone with the scopes its settings are looked up in.
struct Zone<'a> {
    name: String,
    /// The zone, then its view if any, then `options`.
    scopes: Vec<&'a [Statement]>,
}

impl Zone<'_> {
    fn kind(&self) -> Option<&str> {
        find(self.scopes[0], "type").and_then(|s| s.word(1))
    }

    /// Zone served to other servers: primary or secondary.
    fn is_served(&self) -> bool {
        matches!(
            self.kind(),
            Some("primary" | "master" | "secondary" | "slave")
        )
    }
}

impl Config {
    fn options(&self) -> &[Statement] {
        find(&self.statements, "options")
            .and_then(Statement::block)
            .unwrap_or(&[])
    }

    fn views(&self) -> Vec<(&str, &[Statement])> {
        self.statements
            .iter()
            .filter(|s| s.name() == Some("view"))
            .filter_map(|s| Some((s.word(1).unwrap_or("?"), s.block()?)))
            .collect()
    }

    /// Recursion scopes: each view after `options`, or `options` alone.
    fn scopes(&self) -> Vec<(String, Vec<&[Statement]>)> {
        let views = self.views();
        if views.is_empty() {
            return vec![("`options`".to_string(), vec![self.options()])];
        }
        views
            .into_iter()
            .map(|(name, view)| (format!("view `{}`", name), vec![view, self.options()]))
            .collect()
    }

    fn zones(&self) -> Vec<Zone<'_>> {
        let mut zones = zones_in(&self.statements, None, self.options());
        for (_, view) in self.views() {
            zones.extend(zones_in(view, Some(view), self.options()));
        }
        zones
    }

    /// Named `acl` lists.
    fn acls(&self) -> HashMap<&str, &[Statement]> {
        self.statements
            .iter()
            .filter(|s| s.name() == Some("acl"))
            .filter_map(|s| Some((s.word(1)?, s.block()?)))
            .collect()
    }

    /// Whether an address match list lets every client in: `any`,
    /// `0.0.0.0/0`, `::/0`, directly, in a nested list or in a named `acl`.
    fn is_open(&self, list: &[Statement]) -> bool {
        self.is_open_at(list, &self.acls(), 0)
    }

    fn is_open_at(
        &self,
        list: &[Statement],
        acls: &HashMap<&str, &[Statement]>,
        depth: usize,
    ) -> bool {
        if depth > MAX_DEPTH {
            return false;
        }
        list.iter().any(|element| match element.tokens.first() {
            Some(Token::Block(nested)) => self.is_open_at(nested, acls, depth + 1),
            Some(Token::Word(word)) if word.starts_with('!') => false,
            Some(Token::Word(word)) if OPEN_ELEMENTS.contains(&word.as_str()) => true,
            Some(Token::Word(word)) => acls
                .get(word.as_str())
                .is_some_and(|acl| self.is_open_at(acl, acls, depth + 1)),
            None => false,
        })
    }

    /// Whether `statement`, an address match list setting, is open.
    fn is_open_setting(&self, statement: &Statement) -> bool {
        statement.block().is_some_and(|list| self.is_open(list))
    }
}

/// Zones of `statements`, the top level or a view.
fn zones_in<'a>(
    statements: &'a [Statement],
    view: Option<&'a [Statement]>,
    options: &'a [Statement],
) -> Vec<Zone<'a>> {
    statements
        .iter()
        .filter(|s| s.name() == Some("zone"))
        .filter_map(|s| {
            let mut scopes = vec![s.block()?];
            scopes.extend(view);
            scopes.push(options);
            Some(Zone {
                name: s.word(1).unwrap_or("?").to_string(),
                scopes,
            })
        })
        .collect()
}

/// BIND boolean: `yes`, `true` or `1`.
fn is_yes(value: &str) -> bool {
    matches!(value.to_ascii_lowercase().as_str(), "yes" | "true" | "1")
}

/// Skip if BIND is not installed.
pub fn skip_no_bind(ctx: &Ctx) -> bool {
    utils::which(ctx, "named").is_none()
}

#[derive(Debug, PartialEq)]
enum Lexeme {
    Word(String),
    Open,
    Close,
    Semicolon,
}

/// Split a configuration into lexemes, removing the `//`, `#` and `/* */`
/// comments and the quotes.
fn lex(content: &str) -> Vec<Lexeme> {
    let mut lexemes = Vec::new();
    let mut chars = content.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' => lexemes.push(Lexeme::Open),
            '}' => lexemes.push(Lexeme::Close),
            ';' => lexemes.push(Lexeme::Semicolon),
            '#' => {
                chars.by_ref().find(|&c| c == '\n');
            }
            '/' if chars.peek() == Some(&'/') => {
                chars.by_ref().find(|&c| c == '\n');
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut previous = ' ';
                for c in chars.by_ref() {
                    if previous == '*' && c == '/' {
                        break;
                    }
                    previous = c;
                }
            }
            '"' => {
                let mut word = String::new();
                while let Some(c) = chars.next() {
                    match c {
                        '"' => break,
                        '\\' => word.extend(chars.next()),
                        c => word.push(c),
                    }
                }
                lexemes.push(Lexeme::Word(word));
            }
            c if c.is_whitespace() => {}
            c => {
                let mut word = c.to_string();
                while let Some(&next) = chars.peek() {
                    if next.is_whitespace() || "{};\"#".contains(next) {
                        break;
                    }
                    if next == '/' {
                        let mut ahead = chars.clone();
                        ahead.next();
                        if matches!(ahead.peek(), Some('/' | '*')) {
                            break;
                        }
                    }
                    word.push(next);
                    chars.next();
                }
                lexemes.push(Lexeme::Word(word));
            }
        }
    }
    lexemes
}

/// Parse statements up to the closing `}` of the block, or the end.
fn parse_block(lexemes: &mut std::vec::IntoIter<Lexeme>) -> Vec<Statement> {
    let mut statements = Vec::new();
    let mut current = Statement::default();
    while let Some(lexeme) = lexemes.next() {
        match lexeme {
            Lexeme::Word(word) => current.tokens.push(Token::Word(word)),
            Lexeme::Open => current.tokens.push(Token::Block(parse_block(lexemes))),
            Lexeme::Semicolon => {
                if !current.tokens.is_empty() {
                    statements.push(std::mem::take(&mut current));
                }
            }
            Lexeme::Close => break,
        }
    }
    if !current.tokens.is_empty() {
        statements.push(current);
    }
    statements
}

/// Parse a configuration file, without following its `include`.
pub fn parse_statements(content: &str) -> Vec<Statement> {
    parse_block(&mut lex(content).into_iter())
}

/// Whether a `secret` is set anywhere in `statements`.
fn has_secret(statements: &[Statement]) -> bool {
    statements.iter().any(|s| {
        s.name() == Some("secret")
            || s.tokens.iter().any(|token| match token {
                Token::Block(block) => has_secret(block),
                Token::Word(_) => false,
            })
    })
}

struct Loader<'a> {
    read: &'a dyn Fn(&str) -> Vec<(PathBuf, String)>,
    files: Vec<PathBuf>,
    secret_files: Vec<PathBuf>,
}

impl Loader<'_> {
    fn load(&mut self, file: &Path, content: &str, depth: usize) -> Vec<Statement> {
        self.files.push(file.to_path_buf());
        let statements = parse_statements(content);
        if has_secret(&statements) {
            self.secret_files.push(file.to_path_buf());
        }
        self.expand(file, statements, depth)
    }

    /// Replace the `include` statements of `statements` and its blocks.
    fn expand(&mut self, file: &Path, statements: Vec<Statement>, depth: usize) -> Vec<Statement> {
        let mut expanded = Vec::new();
        for mut statement in statements {
            if statement.name() == Some("include") {
                if let Some(pattern) = statement.word(1).filter(|_| depth < MAX_DEPTH) {
                    let pattern = if pattern.starts_with('/') {
                        pattern.to_string()
                    } else {
                        file.parent()
                            .unwrap_or(Path::new("/"))
                            .join(pattern)
                            .to_string_lossy()
                            .into_owned()
                    };
                    for (path, included) in (self.read)(&pattern) {
                        expanded.extend(self.load(&path, &included, depth + 1));
                    }
                }
                continue;
            }
            for token in &mut statement.tokens {
                if let Token::Block(block) = token {
                    *block = self.expand(file, std::mem::take(block), depth);
                }
            }
            expanded.push(statement);
        }
        expanded
    }
}

/// Parse a configuration, `read` returns the files of an `include` pattern.
pub fn parse_config(
    file: &Path,
    content: &str,
    read: &dyn Fn(&str) -> Vec<(PathBuf, String)>,
) -> Config {
    let mut loader = Loader {
        read,
        files: Vec::new(),
        secret_files: Vec::new(),
    };
    let statements = loader.load(file, content, 0);
    Config {
        statements,
        files: loader.files,
        secret_files: loader.secret_files,
    }
}

fn read_config(ctx: &Ctx) -> Result<Config, String> {
    let path = utils::first_existing(ctx, &NAMED_CONF_PATHS)
        .ok_or_else(|| format!("no configuration found in {}", NAMED_CONF_PATHS.join(", ")))?;
    let content = ctx
        .read_to_string(path)
        .map_err(|err| format!("failed to read `{}`: {}", path, err))?;
    let read = |pattern: &str| {
        utils::glob(ctx, pattern)
            .into_iter()
            .filter_map(|p| ctx.read_to_string(&p).ok().map(|c| (p, c)))
            .collect()
    };
    Ok(parse_config(Path::new(path), &content, &read))
}

/// Init the BIND configuration.
pub fn init_bind_config(ctx: &Ctx) {
    BIND_CONFIG.init(ctx, || read_config(ctx));
}

/// Run `failures` on the configuration, fail with the messages returned.
fn check_config<F>(ctx: &Ctx, failures: F) -> check::CheckReturn
where
    F: Fn(&Config) -> Vec<String>,
{
    BIND_CONFIG.with(ctx, |config| {
        let failures = failures(config);
        utils::pass_or_fail(failures.is_empty(), || failures.join(", "))
    })
}

/// Check that `version` is set in `options`, hiding the version from
/// `version.bind` CHAOS queries.
pub fn check_version_hidden(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        if find(config.options(), "version").is_some() {
            Vec::new()
        } else {
            vec!["`version` is not set in `options`".to_string()]
        }
    })
}

/// Check that `hostname` is set in `options`, hiding the host name from
/// `hostname.bind` and `id.server` CHAOS queries.
pub fn check_hostname_hidden(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        if find(config.options(), "hostname").is_some() {
            Vec::new()
        } else {
            vec!["`hostname` is not set in `options`".to_string()]
        }
    })
}

/// Check that no view with recursion lets every client recurse or read the
/// cache. `recursion` defaults to yes, `allow-recursion` and
/// `allow-query-cache` to `localnets; localhost;`.
pub fn check_no_open_recursion(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        let mut failures = Vec::new();
        for (scope, scopes) in config.scopes() {
            let recursion = lookup(&scopes, "recursion").and_then(|s| s.word(1));
            if recursion.is_some_and(|value| !is_yes(value)) {
                continue;
            }
            for name in ["allow-recursion", "allow-query-cache"] {
                if lookup(&scopes, name).is_some_and(|s| config.is_open_setting(s)) {
                    failures.push(format!("`{}` open to any client in {}", name, scope));
                }
            }
        }
        failures
    })
}

/// Check that every primary and secondary zone restricts zone transfers.
/// `allow-transfer` defaults to `any` before BIND 9.20, `none` since.
pub fn check_transfer_restricted(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        config
            .zones()
            .iter()
            .filter(|zone| zone.is_served())
            .filter_map(|zone| match lookup(&zone.scopes, "allow-transfer") {
                None => Some(format!("`allow-transfer` not set for zone `{}`", zone.name)),
                Some(s) if config.is_open_setting(s) => Some(format!(
                    "`allow-transfer` open to any client for zone `{}`",
                    zone.name
                )),
                Some(_) => None,
            })
            .collect()
    })
}

/// Check that no zone accepts dynamic updates, or forwards them, from any
/// client.
pub fn check_update_restricted(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        let mut failures = Vec::new();
        for zone in config.zones() {
            for name in ["allow-update", "allow-update-forwarding"] {
                if lookup(&zone.scopes, name).is_some_and(|s| config.is_open_setting(s)) {
                    failures.push(format!(
                        "`{}` open to any client for zone `{}`",
                        name, zone.name
                    ));
                }
            }
        }
        failures
    })
}

/// Check that DNSSEC validation is not disabled, `dnssec-validation`
/// defaults to `auto`.
pub fn check_dnssec_validation(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        config
            .scopes()
            .into_iter()
            .filter(|(_, scopes)| {
                lookup(scopes, "dnssec-validation")
                    .and_then(|s| s.word(1))
                    .is_some_and(|value| !is_yes(value) && value != "auto")
            })
            .map(|(scope, _)| format!("`dnssec-validation no` in {}", scope))
            .collect()
    })
}

fn file_failure(ctx: &Ctx, path: &Path, check_owner: bool, mask: u32) -> Option<String> {
    match ctx.metadata(path) {
        Ok(m) if check_owner && m.uid() != 0 => {
            Some(format!("`{}` is owned by uid {}", path.display(), m.uid()))
        }
        Ok(m) if m.mode() & mask != 0 => Some(format!(
            "`{}` has permissions {:o}",
            path.display(),
            m.mode() & 0o7777
        )),
        Ok(_) => None,
        Err(err) => Some(format!("`{}`: {}", path.display(), err)),
    }
}

/// Check that the configuration files are owned by root and not writable by
/// group or others.
pub fn check_config_permissions(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        config
            .files
            .iter()
            .filter_map(|path| file_failure(ctx, path, true, 0o022))
            .collect()
    })
}

/// Check that the files holding a TSIG or `rndc` secret are not accessible
/// to others.
pub fn check_key_permissions(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        let mut paths = config.secret_files.clone();
        for path in RNDC_KEY_PATHS {
            let path = PathBuf::from(path);
            if ctx.metadata(&path).is_ok() && !paths.contains(&path) {
                paths.push(path);
            }
        }
        paths
            .iter()
            .filter_map(|path| file_failure(ctx, path, false, 0o007))
            .collect()
    })
}

/// UIDs of the `Uid:` line of a `/proc/<pid>/status`: real, effective,
/// saved and filesystem.
fn status_uids(status: &str) -> Vec<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .map(|uids| {
            uids.split_whitespace()
                .filter_map(|u| u.parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Check that the running `named` processes do not keep root, `named -u`
/// switches to an unprivileged user after binding the ports.
pub fn check_not_root(ctx: &Ctx) -> check::CheckReturn {
    let pids = match ps::pids(ctx) {
        Ok(pids) => pids,
        Err(err) => return (check::CheckState::Warning, Some(err)),
    };
    let named: Vec<(String, Vec<u32>)> = pids
        .into_iter()
        .filter(|pid| ps::name(ctx, pid).as_deref() == Some("named"))
        .filter_map(|pid| {
            let status = ctx.read_to_string(format!("/proc/{}/status", pid)).ok()?;
            Some((pid, status_uids(&status)))
        })
        .collect();
    if named.is_empty() {
        return (
            check::CheckState::Warning,
            Some("named is not running".to_string()),
        );
    }
    let root: Vec<String> = named
        .iter()
        .filter(|(_, uids)| uids.is_empty() || uids.contains(&0))
        .map(|(pid, _)| format!("pid {} runs as root", pid))
        .collect();
    utils::pass_or_fail(root.is_empty(), || root.join(", "))
}

/// Check that response rate limiting is configured in `options`, or in
/// every view.
pub fn check_rate_limit(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        config
            .scopes()
            .into_iter()
            .filter(|(_, scopes)| lookup(scopes, "rate-limit").is_none())
            .map(|(scope, _)| format!("`rate-limit` not set in {}", scope))
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> Config {
        parse_config(Path::new("/etc/bind/named.conf"), content, &|pattern| {
            assert_eq!(pattern, "/etc/bind/named.conf.options");
            vec![(
                PathBuf::from("/etc/bind/named.conf.options"),
                "options { version \"none\"; // comment\n allow-transfer { none; }; };\nkey \"k\" { algorithm hmac-sha256; secret \"abc\"; };".to_string(),
            )]
        })
    }

    #[test]
    fn test_parse_config() {
        let config = parse(
            "# comment\ninclude \"named.conf.options\";\n/* block\ncomment */\nacl trusted { 10.0.0.0/8; };\nacl everyone { trusted; any; };\nzone \"example.com\" { type master; file \"/var/lib/bind/db.example.com\"; allow-update { everyone; }; };\n",
        );
        assert_eq!(config.files.len(), 2);
        assert_eq!(
            config.secret_files,
            vec![PathBuf::from("/etc/bind/named.conf.options")]
        );
        assert_eq!(
            find(config.options(), "version").and_then(|s| s.word(1)),
            Some("none")
        );
        let zones = config.zones();
        assert_eq!(zones.len(), 1);
        assert_eq!(zones[0].name, "example.com");
        assert!(zones[0].is_served());
        let transfer = lookup(&zones[0].scopes, "allow-transfer").unwrap();
        assert!(!config.is_open_setting(transfer));
        let update = lookup(&zones[0].scopes, "allow-update").unwrap();
        assert!(config.is_open_setting(update));
    }

    #[test]
    fn test_is_open() {
        let config = parse_config(Path::new("/etc/named.conf"), "acl loop { loop; };", &|_| {
            Vec::new()
        });
        let open = |list: &str| config.is_open(&parse_statements(list));
        assert!(open("any;"));
        assert!(open("10.0.0.1; { 0.0.0.0/0; };"));
        assert!(!open("!any; localhost;"));
        assert!(!open("loop;"));
    }

    #[test]
    fn test_status_uids() {
        assert_eq!(
            status_uids("Name:\tnamed\nUid:\t105\t105\t105\t105\n"),
            vec![105, 105, 105, 105]
        );
    }
}
