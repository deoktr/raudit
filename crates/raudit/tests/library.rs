//! The library runs audits as values: no state is shared between runs, so
//! audits of different roots and selections can run in the same process, at
//! the same time or one after the other, each giving the result it gives
//! alone.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;

use raudit::{Audit, Report, Severity, Status, TagSelector};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../modules/tests/fixtures/root")
        .join(name)
}

fn audit(root: &Path, tags: &str) -> Audit {
    Audit::builder()
        .root(root)
        .tags(TagSelector::parse(tags).unwrap())
        .skip(false)
        .build()
        .unwrap()
}

/// What a report says, without the run times.
fn outcome(report: &Report) -> Vec<(String, Status, Option<String>)> {
    report
        .findings()
        .iter()
        .map(|f| {
            (
                f.id().to_string(),
                f.status(),
                f.message().map(str::to_string),
            )
        })
        .collect()
}

#[test]
fn audits_are_independent() {
    let hardened = audit(&fixture("banner-hardened"), "banner");
    let weak = audit(&fixture("kconfig-weak"), "kconfig");
    let alone_hardened = outcome(&hardened.run());
    let alone_weak = outcome(&weak.run());
    assert!(!alone_hardened.is_empty());
    assert!(!alone_weak.is_empty());
    assert!(
        alone_weak
            .iter()
            .any(|(_, status, _)| *status == Status::Fail),
        "the weak fixture must fail some checks"
    );
    // different filters: no check of one selection leaks into the other
    assert!(
        alone_hardened
            .iter()
            .all(|(id, _, _)| !alone_weak.iter().any(|(other, _, _)| other == id))
    );

    // concurrently, several times, and re-running the same audit values
    for _ in 0..3 {
        let (a, b) = thread::scope(|s| {
            let a = s.spawn(|| outcome(&hardened.run()));
            let b = s.spawn(|| outcome(&weak.run()));
            (a.join().unwrap(), b.join().unwrap())
        });
        assert_eq!(a, alone_hardened);
        assert_eq!(b, alone_weak);
    }

    // a second audit of another root, same selection, reads its own files
    let banner_weak = outcome(&audit(&fixture("banner-weak"), "banner").run());
    assert_ne!(banner_weak, alone_hardened, "the fixtures must differ");
    assert_eq!(outcome(&hardened.run()), alone_hardened);
}

#[test]
fn selection() {
    let all = Audit::builder().root(fixture("hardened")).build().unwrap();
    let high = Audit::builder()
        .root(fixture("hardened"))
        .min_severity(Severity::High)
        .ids(["SSH_", "KNP_"])
        .build()
        .unwrap();
    assert!(high.check_ids().len() < all.check_ids().len());
    assert!(
        high.check_ids()
            .all(|id| id.starts_with("SSH_") || id.starts_with("KNP_"))
    );
    let report = high.run();
    assert!(
        report
            .findings()
            .iter()
            .all(|f| f.severity() >= Severity::High)
    );
    assert_eq!(report.stats().total as usize, report.findings().len());
}

#[test]
fn build_errors() {
    assert!(matches!(
        Audit::builder().root("/nonexistent/raudit").build(),
        Err(raudit::Error::InvalidRoot(_))
    ));
    assert!(matches!(
        Audit::builder().variants(["no-such-variant"]).build(),
        Err(raudit::Error::UnknownVariants(_))
    ));
    assert!(matches!(
        TagSelector::parse(" , "),
        Err(raudit::Error::InvalidTagSelector(_))
    ));
    assert!(matches!(
        raudit::parse_severity("severe"),
        Err(raudit::Error::InvalidSeverity(_))
    ));
}

#[test]
fn listings() {
    assert!(raudit::available_tags().iter().any(|t| t == "ssh"));
    assert!(raudit::available_id_prefixes().iter().any(|p| p == "SSH"));
    for variant in raudit::available_variants() {
        assert!(!variant.ids.is_empty());
    }
}

#[test]
fn report_is_typed_and_serializable() {
    let report = audit(&fixture("banner-weak"), "banner").run();
    assert!(
        report
            .findings()
            .iter()
            .all(|f| f.status() != Status::Unknown)
    );
    let json = serde_json::to_value(report.clone()).unwrap();
    assert_eq!(
        json["findings"].as_array().unwrap().len(),
        report.findings().len()
    );
    assert_eq!(json["stats"]["total"], report.stats().total);
}

/// Path of the `raudit` binary, built with the profile of this test.
fn cli_binary() -> PathBuf {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let mut build = Command::new(cargo);
    build.args(["build", "-p", "raudit-cli", "--message-format=json"]);
    if !cfg!(debug_assertions) {
        build.arg("--release");
    }
    let output = build.output().unwrap();
    assert!(output.status.success(), "failed to build the raudit binary");
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find_map(|msg| {
            (msg["target"]["name"] == "raudit" && msg["target"]["kind"][0] == "bin")
                .then(|| msg["executable"].as_str().map(PathBuf::from))
                .flatten()
        })
        .expect("no raudit executable built")
}

#[test]
fn ocsf_matches_cli() {
    const EPOCH_S: i64 = 1_700_000_000;
    let root = fixture("hardened");

    let output = Command::new(cli_binary())
        .arg("--root")
        .arg(&root)
        .args(["--format", "json", "--no-time"])
        .env("SOURCE_DATE_EPOCH", EPOCH_S.to_string())
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    let cli = String::from_utf8(output.stdout).unwrap();

    let timestamp = EPOCH_S * 1000;
    let report = Audit::builder()
        .root(&root)
        .build()
        .unwrap()
        .run()
        .with_finished_at(timestamp);
    let json = report
        .to_ocsf_json(timestamp, &raudit::__cli::hostname())
        .unwrap();

    assert!(
        report.findings().len() > 100,
        "the fixture runs most checks"
    );
    assert_eq!(cli, json + "\n");

    let value: serde_json::Value = serde_json::from_str(&cli).unwrap();
    let finding = &value["findings"][0];
    assert_eq!(finding["class_uid"], 2003);
    assert_eq!(finding["type_uid"], 200301);
    assert_eq!(finding["class_name"], "Compliance Finding");
}
