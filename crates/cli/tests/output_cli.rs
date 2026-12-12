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
