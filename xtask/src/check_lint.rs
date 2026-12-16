//! Lint the registered checks: unique, well-formed IDs (`AAA_999`), description and fix present, and
//! optionally that every link still answers.
//!
//! Usage: `cargo xtask check-lint [--links]`
//!
//! Checks exempt from the description or fix requirement are listed in
//! `xtask/check-lint-exempt.txt`, one `<description|fix> <ID>` per line.

use std::collections::{BTreeMap, HashSet};
use std::process::Command;
use std::sync::Mutex;

use raudit_core::check;

const EXEMPT_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/check-lint-exempt.txt");
const LINK_JOBS: usize = 16;

struct Exempt {
    description: HashSet<String>,
    fix: HashSet<String>,
}

fn load_exempt() -> Result<Exempt, String> {
    let mut ex = Exempt {
        description: HashSet::new(),
        fix: HashSet::new(),
    };
    let src = match std::fs::read_to_string(EXEMPT_FILE) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ex),
        Err(e) => return Err(format!("{EXEMPT_FILE}: {e}")),
    };
    for (n, line) in src.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (kind, id) = (parts.next(), parts.next());
        let set = match kind {
            Some("description") => &mut ex.description,
            Some("fix") => &mut ex.fix,
            _ => return Err(format!("{EXEMPT_FILE}:{}: unknown kind", n + 1)),
        };
        match (id, parts.next()) {
            (Some(id), None) => {
                set.insert(id.to_string());
            }
            _ => return Err(format!("{EXEMPT_FILE}:{}: expected `<kind> <ID>`", n + 1)),
        }
    }
    Ok(ex)
}

/// Check IDs look like `AAA_999`: 3 uppercase ASCII letters, `_`, 3 digits.
fn valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 7
        && b[..3].iter().all(u8::is_ascii_uppercase)
        && b[3] == b'_'
        && b[4..].iter().all(u8::is_ascii_digit)
}

/// Return an error message if the URL does not answer with a success status.
fn check_link(url: &str) -> Option<String> {
    let out = Command::new("curl")
        .args([
            "--silent",
            "--location",
            "--output",
            "/dev/null",
            "--max-time",
            "20",
            "--user-agent",
            "Mozilla/5.0 (link checker)",
            "--write-out",
            "%{http_code}",
            url,
        ])
        .output();
    match out {
        Err(e) => Some(format!("cannot run curl: {e}")),
        Ok(o) => {
            let code = String::from_utf8_lossy(&o.stdout).trim().to_string();
            match code.parse::<u16>() {
                Ok(200..=399) => None,
                // some sites refuse automated clients, they are not dead
                Ok(403 | 429) => None,
                Ok(0) | Err(_) => Some(format!("no answer (curl exit {:?})", o.status.code())),
                Ok(c) => Some(format!("HTTP {c}")),
            }
        }
    }
}

fn check_links(links: BTreeMap<String, Vec<String>>) -> Vec<String> {
    let queue = Mutex::new(links.into_iter().collect::<Vec<_>>());
    let errors = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..LINK_JOBS {
            s.spawn(|| {
                loop {
                    let Some((url, ids)) = queue.lock().unwrap().pop() else {
                        break;
                    };
                    if let Some(e) = check_link(&url) {
                        errors
                            .lock()
                            .unwrap()
                            .push(format!("{}: broken link {url}: {e}", ids.join(", ")));
                    }
                }
            });
        }
    });
    let mut errors = errors.into_inner().unwrap();
    errors.sort();
    errors
}

pub fn run(args: impl Iterator<Item = String>) -> std::io::Result<()> {
    let mut links_flag = false;
    for a in args {
        match a.as_str() {
            "--links" => links_flag = true,
            _ => {
                eprintln!("usage: cargo xtask check-lint [--links]");
                std::process::exit(2);
            }
        }
    }
    let exempt = load_exempt().unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });

    let registry = raudit_rules::registry();

    let checks = registry.checks();
    let (mut errors, links, ids) = {
        let mut errors = Vec::new();
        let mut by_id: BTreeMap<&str, Vec<Option<&str>>> = BTreeMap::new();
        let mut links: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for c in checks {
            if !valid_id(&c.id) {
                errors.push(format!(
                    "{}: ID must be 3 uppercase letters, `_`, 3 digits (e.g. AAA_999)",
                    c.id
                ));
            }
            by_id.entry(&c.id).or_default().push(c.variant.as_deref());
            let empty = |s: &Option<check::Text>| s.as_deref().is_none_or(|s| s.trim().is_empty());
            if empty(&c.description) && !exempt.description.contains(&*c.id) {
                errors.push(format!("{}: missing description", c.id));
            }
            if empty(&c.fix) && !exempt.fix.contains(&*c.id) {
                errors.push(format!("{}: missing fix", c.id));
            }
            for l in &c.links {
                links
                    .entry(l.to_string())
                    .or_default()
                    .push(c.id.to_string());
            }
        }
        for (id, variants) in &by_id {
            if variants.len() < 2 {
                continue;
            }
            // several checks may share an ID only as distinct named variants
            let mut seen = HashSet::new();
            let ok = variants.iter().all(|v| v.is_some_and(|v| seen.insert(v)));
            if !ok {
                errors.push(format!("{id}: duplicate ID ({} checks)", variants.len()));
            }
        }
        let ids: HashSet<String> = by_id.keys().map(|s| s.to_string()).collect();
        (errors, links, ids)
    };

    for id in exempt.description.iter().chain(&exempt.fix) {
        if !ids.contains(id) {
            errors.push(format!("{id}: exempted in {EXEMPT_FILE} but no such check"));
        }
    }

    if links_flag {
        eprintln!("checking {} links...", links.len());
        errors.extend(check_links(links));
    }

    if errors.is_empty() {
        eprintln!("ok: {} check IDs", ids.len());
        Ok(())
    } else {
        for e in &errors {
            eprintln!("{e}");
        }
        eprintln!("{} error(s)", errors.len());
        std::process::exit(1);
    }
}
