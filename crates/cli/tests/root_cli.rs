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

//! Fixture tests of `--root`: the checks run against a fake filesystem tree.
//!
//! Each directory under `crates/modules/tests/fixtures/root/` is a root tree (`etc/`,
//! `proc/sys/`...) with an `expected` file listing one `<CHECK_ID> <state>`
//! per line (`#` comments allowed). Only the listed checks are run, and each
//! must end in the given state (`Pass`, `Fail`, `Warning`...).
//!
//! To cover a new check, add its files to a fixture (or a new fixture
//! directory) and a line to its `expected` file.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../modules/tests/fixtures/root")
}

/// Run raudit on `root` without inherited option env vars.
fn raudit(root: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_raudit"));
    for var in [
        "TAGS",
        "TAGS_EXCLUDE",
        "FILTERS",
        "FILTERS_EXCLUDE",
        "SEVERITY",
        "SEVERITY_EXACT",
        "VARIANT",
        "FORMAT",
        "OUTPUT",
        "ROOT",
        "AUDIT_USERS",
    ] {
        cmd.env_remove(var);
    }
    cmd.arg("--root")
        .arg(root)
        .args(["--no-skip", "--no-time", "--no-colors"])
        .args(args)
        .output()
        .unwrap()
}

/// Check ID to (status, message) from a JSON report.
fn statuses(output: &Output) -> BTreeMap<String, (String, String)> {
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "invalid JSON report: {}\nstderr: {}",
            err,
            String::from_utf8_lossy(&output.stderr)
        )
    });
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["finding_info"]["uid"].as_str().unwrap().to_string(),
                (
                    f["compliance"]["status"].as_str().unwrap().to_string(),
                    f["message"].as_str().unwrap_or_default().to_string(),
                ),
            )
        })
        .collect()
}

fn parse_expected(path: &Path) -> BTreeMap<String, String> {
    std::fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("{}: {}", path.display(), err))
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let (id, state) = line
                .split_once(char::is_whitespace)
                .unwrap_or_else(|| panic!("{}: bad line `{}`", path.display(), line));
            (id.to_string(), state.trim().to_string())
        })
        .collect()
}

#[test]
fn fixtures_match_expected_states() {
    let mut fixtures: Vec<PathBuf> = std::fs::read_dir(fixtures_dir())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_dir())
        .collect();
    fixtures.sort();
    assert!(!fixtures.is_empty());

    let mut errors = Vec::new();
    for fixture in &fixtures {
        let name = fixture.file_name().unwrap().to_string_lossy();
        let expected = parse_expected(&fixture.join("expected"));
        let ids = expected.keys().cloned().collect::<Vec<_>>().join(",");
        let got = statuses(&raudit(fixture, &["--format", "json", "--filters", &ids]));

        for (id, state) in &expected {
            match got.get(id) {
                Some((got_state, _)) if got_state == state => {}
                Some((got_state, message)) => errors.push(format!(
                    "{}: {} expected {}, got {} ({})",
                    name, id, state, got_state, message
                )),
                None => errors.push(format!("{}: {} did not run", name, id)),
            }
        }
    }
    assert!(errors.is_empty(), "\n{}", errors.join("\n"));
}

#[test]
fn commands_are_not_run_with_root() {
    // sshd -T inspects the running host, not the root
    let got = statuses(&raudit(
        &fixtures_dir().join("hardened"),
        &["--format", "json", "--filters", "SSH_038"],
    ));
    let (_, message) = &got["SSH_038"];
    assert!(message.contains("--root"), "{}", message);
}

#[test]
fn root_must_be_a_directory() {
    let output = raudit(&fixtures_dir().join("missing"), &[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--root"));
}
