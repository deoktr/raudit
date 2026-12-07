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

//! End-to-end tests of the `--variant` flag, running the built binary.

use std::process::{Command, Output};

/// Run raudit on SSH_038 only, keeping skipped checks so the host does not
/// matter, without inherited option env vars.
fn raudit(args: &[&str]) -> Output {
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
    ] {
        cmd.env_remove(var);
    }
    cmd.args([
        "--filters",
        "SSH_038",
        "--no-skip",
        "--no-time",
        "--no-colors",
    ])
    .args(args)
    .output()
    .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

const STANDARD: &str = "ecdh-sha2-nistp521`";
const PQC: &str = "sntrup761x25519-sha512@openssh.com`";

#[test]
fn default_variant_runs_alone() {
    let out = stdout(&raudit(&[]));
    assert_eq!(out.matches("SSH_038").count(), 1, "{out}");
    assert!(out.contains(STANDARD), "{out}");
    assert!(!out.contains(PQC), "{out}");
}

#[test]
fn selected_variant_replaces_default() {
    let out = stdout(&raudit(&["--variant", "pqc"]));
    assert_eq!(out.matches("SSH_038").count(), 1, "{out}");
    assert!(out.contains(PQC), "{out}");
    assert!(!out.contains(STANDARD), "{out}");
}

#[test]
fn unknown_variant_is_rejected() {
    let output = raudit(&["--variant", "nope"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown variant: nope"));
}

/// IDs listed for `variant` by `--variant`, from its `  <variant>: <IDs>` line.
fn listed_ids(out: &str, variant: &str) -> Vec<String> {
    let prefix = format!("{variant}:");
    out.lines()
        .find_map(|line| line.trim().strip_prefix(&prefix))
        .map(|ids| ids.split(',').map(|id| id.trim().to_string()).collect())
        .unwrap_or_default()
}

#[test]
fn empty_variant_lists_them() {
    let out = stdout(&raudit(&["--variant"]));
    // only check SSH_038, so adding other check variants does not break it
    for variant in ["standard", "pqc"] {
        assert!(
            listed_ids(&out, variant).iter().any(|id| id == "SSH_038"),
            "{out}"
        );
    }
}
