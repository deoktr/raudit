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

//! End-to-end tests of `--output`, running the built binary.

use std::process::Command;

#[test]
fn test_json_output_file() {
    let dir = std::env::temp_dir().join(format!("raudit-cli-output-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let report = dir.join("r.json");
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
        "CONVERT",
        "OUTPUT",
    ] {
        cmd.env_remove(var);
    }
    let output = cmd
        .args([
            "--filters",
            "USR_001",
            "--no-time",
            "--format",
            "json",
            "-o",
        ])
        .arg(&report)
        .output()
        .unwrap();
    assert!(output.status.success());
    let content = std::fs::read_to_string(&report).unwrap();
    assert!(content.starts_with('{'));
    assert!(content.contains("\"findings\""));
    assert!(content.ends_with("}\n"));
    std::fs::remove_dir_all(&dir).unwrap();
}
