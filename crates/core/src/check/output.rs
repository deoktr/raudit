//! Data views of the checks and renderers of a [`Report`]. Nothing here
//! prints: the caller decides where the output goes.

use super::types::{Check, CheckState, Finding, Report, ReportStats, Severity};
use crate::{html, ocsf};

/// Tags of `checks`, in order of first appearance.
pub fn tags(checks: &[Check]) -> Vec<String> {
    let mut tags: Vec<String> = vec![];
    for tag in checks.iter().flat_map(|check| &check.tags) {
        if !tags.iter().any(|t| t == tag) {
            tags.push(tag.to_string());
        }
    }
    tags
}

/// Variants of `checks` with the IDs offering each of them, in order of first
/// appearance. The first variant listed per ID is its default.
pub fn variants(checks: &[Check]) -> Vec<(String, Vec<String>)> {
    let mut variants: Vec<(String, Vec<String>)> = vec![];
    for check in checks {
        let Some(name) = &check.variant else { continue };
        match variants.iter_mut().find(|(n, _)| n == name) {
            Some((_, ids)) => ids.push(check.id.to_string()),
            None => variants.push((name.to_string(), vec![check.id.to_string()])),
        }
    }
    variants
}

/// ID prefixes of `checks` (`SSH` for `SSH_001`), in order of first appearance.
pub fn id_prefixes(checks: &[Check]) -> Vec<String> {
    let mut prefixes: Vec<String> = vec![];
    for check in checks {
        let Some((prefix, _)) = check.id.split_once('_') else {
            continue;
        };
        if !prefixes.iter().any(|p| p == prefix) {
            prefixes.push(prefix.to_string());
        }
    }
    prefixes
}

impl Report {
    /// The OCSF report: an object holding one Compliance Finding event
    /// (`class_uid` 2003) per finding, the stats, and the audit interval from
    /// `timestamp` (milliseconds since the Unix epoch, when the audit
    /// started) to [`Report::finished_at`]. No trailing newline.
    pub fn to_ocsf_json(&self, timestamp: i64, host: &str) -> serde_json::Result<String> {
        serde_json::to_string(&self.to_ocsf(timestamp, host))
    }

    /// A self-contained HTML page presenting the report.
    pub fn to_html(&self, timestamp: i64, host: &str) -> String {
        let report = html::HtmlReport::from_ocsf(self.to_ocsf(timestamp, host));
        html::render(&[report], timestamp)
    }

    fn to_ocsf(&self, timestamp: i64, host: &str) -> ocsf::OcsfReport {
        ocsf::build_ocsf_report(
            &self.findings,
            self.stats.clone(),
            timestamp,
            self.finished_at,
            host,
        )
    }
}

impl ReportStats {
    /// Count the statuses of `findings`.
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut stats = ReportStats::default();
        for finding in findings {
            stats.total += 1;
            match finding.status {
                CheckState::Pass => stats.pass += 1,
                CheckState::Fail => {
                    stats.fail += 1;
                    match finding.severity {
                        Severity::Critical => stats.fail_critical += 1,
                        Severity::High => stats.fail_high += 1,
                        Severity::Medium => stats.fail_medium += 1,
                        Severity::Low => stats.fail_low += 1,
                        Severity::Informational => stats.fail_informational += 1,
                    }
                }
                CheckState::Warning => stats.warning += 1,
                CheckState::Unknown => stats.unknown += 1,
            }
        }
        stats
    }
}
