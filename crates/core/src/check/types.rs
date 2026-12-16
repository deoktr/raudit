use serde::Serialize;
use std::borrow::Cow;

use std::fmt::{Display, Formatter, Result};

use super::registry::Registry;
use crate::context::Ctx;

pub type CheckReturn = (CheckState, Option<String>);
pub type CheckFn = fn(&Ctx) -> CheckReturn;
/// Collect host state into the context before the checks reading it run.
pub type DependencyFn = fn(&Ctx);

/// Skip a check if returns true
pub type SkipFn = fn(&Ctx) -> bool;

/// Check text: borrowed when static, the common case, owned when generated.
pub type Text = Cow<'static, str>;

/// Conversion into [Text], static strings are not copied.
pub trait IntoText {
    fn into_text(self) -> Text;
}

impl IntoText for &'static str {
    fn into_text(self) -> Text {
        Cow::Borrowed(self)
    }
}

impl IntoText for String {
    fn into_text(self) -> Text {
        Cow::Owned(self)
    }
}

impl IntoText for &String {
    fn into_text(self) -> Text {
        Cow::Owned(self.clone())
    }
}

/// First step of a check that is not a pass, the last one when they all do.
///
/// A check is often a sequence of requirements, ex: a rule must be present and
/// set a given flag. The steps go from the requirement itself to its details, a
/// missing rule making the steps reading its settings meaningless, and the last
/// step is the most specific one, it carries the value the check settled on.
pub fn require_all<const N: usize>(steps: [CheckReturn; N]) -> CheckReturn {
    let mut last = (CheckState::Pass, None);
    for step in steps {
        if !matches!(step.0, CheckState::Pass) {
            return step;
        }
        last = step;
    }
    last
}

/// Security impact of a check, from [`Informational`](Severity::Informational)
/// to [`Critical`](Severity::Critical). Severities are ordered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[repr(u8)]
#[non_exhaustive]
pub enum Severity {
    /// Informational, no direct security impact.
    Informational = 1,
    /// Low impact.
    Low = 2,
    /// Medium impact.
    Medium = 3,
    /// High impact.
    High = 4,
    /// Critical impact.
    Critical = 5,
}

/// Outcome of a check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[non_exhaustive]
pub enum CheckState {
    /// Check is yet to execute or in progress.
    Unknown,
    /// Check passed.
    Pass,
    /// Check function execution error, usually missing permissions.
    Warning,
    /// Check failed.
    Fail,
}

/// Check is a verification to perform on the host.
#[derive(Clone, Serialize)]
pub struct Check {
    /// ID of the check, can be used to filter the list
    pub id: Text,
    /// Title shown in the check list
    pub title: Text,
    /// Description of the check
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<Text>,
    /// Fix of the check
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<Text>,
    /// List of links
    #[serde(skip_serializing)]
    pub links: Vec<Text>,
    /// List of tags, can be used to filter the list
    #[serde(skip_serializing)]
    pub tags: Vec<&'static str>,
    /// Variant name, when several checks share the same ID as alternatives of
    /// each other. Only one variant per ID is kept, see `resolve_variants`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variant: Option<Text>,
    /// Message to give result information
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// State of the check
    pub state: CheckState,
    /// Security impact severity level
    pub severity: Severity,
    /// Check function
    #[serde(skip_serializing)]
    pub check: CheckFn,
    /// List of dependencies to run before the check
    #[serde(skip_serializing)]
    pub dependencies: Vec<DependencyFn>,
    /// List of skip rules, if a check is skipped it will not appear in output
    #[serde(skip_serializing)]
    pub skip_if: Vec<SkipFn>,
}

/// Count of the findings of a [`Report`] by status, and of the failures by
/// severity.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct ReportStats {
    /// Number of findings.
    pub total: i32,
    /// Findings that passed.
    pub pass: i32,
    /// Findings that failed.
    pub fail: i32,
    /// Findings that could not be evaluated (missing permission...).
    pub warning: i32,
    /// Findings that did not run.
    pub unknown: i32,
    /// Failed findings of [`Severity::Critical`].
    pub fail_critical: i32,
    /// Failed findings of [`Severity::High`].
    pub fail_high: i32,
    /// Failed findings of [`Severity::Medium`].
    pub fail_medium: i32,
    /// Failed findings of [`Severity::Low`].
    pub fail_low: i32,
    /// Failed findings of [`Severity::Informational`].
    pub fail_informational: i32,
}

/// Result of one check of an audit.
#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub struct Finding {
    pub(crate) id: Text,
    pub(crate) title: Text,
    pub(crate) severity: Severity,
    pub(crate) status: CheckState,
    pub(crate) tags: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) variant: Option<Text>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<Text>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) fix: Option<Text>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) links: Vec<Text>,
}

impl Finding {
    /// ID of the check, e.g. `SSH_001`, stable across releases.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// One line summary of what is checked.
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Security impact of the check.
    pub fn severity(&self) -> Severity {
        self.severity
    }

    /// Outcome of the check.
    pub fn status(&self) -> CheckState {
        self.status
    }

    /// Tags of the check: subsystem, frameworks and profiles it belongs to.
    pub fn tags(&self) -> &[&'static str] {
        &self.tags
    }

    /// Variant of the check, when its ID offers alternatives.
    pub fn variant(&self) -> Option<&str> {
        self.variant.as_deref()
    }

    /// Details on the outcome: the value found, why it could not be read...
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// Why the check matters.
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// How to fix a failure.
    pub fn fix(&self) -> Option<&str> {
        self.fix.as_deref()
    }

    /// Reference links.
    pub fn links(&self) -> impl ExactSizeIterator<Item = &str> {
        self.links.iter().map(|link| &**link)
    }
}

impl From<Check> for Finding {
    fn from(check: Check) -> Self {
        Finding {
            id: check.id,
            title: check.title,
            severity: check.severity,
            status: check.state,
            tags: check.tags,
            variant: check.variant,
            message: check.message,
            description: check.description,
            fix: check.fix,
            links: check.links,
        }
    }
}

/// Result of an audit run: one [`Finding`] per check that ran.
#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub struct Report {
    pub(crate) version: String,
    pub(crate) finished_at: i64,
    pub(crate) findings: Vec<Finding>,
    pub(crate) stats: ReportStats,
}

impl Report {
    /// Report of checks that already ran, finished now.
    pub fn new(checks: Vec<Check>) -> Self {
        let findings: Vec<Finding> = checks.into_iter().map(Finding::from).collect();
        Report {
            stats: ReportStats::from_findings(&findings),
            findings,
            version: env!("CARGO_PKG_VERSION").to_string(),
            finished_at: crate::utils::now_millis(),
        }
    }

    /// The findings, in check registration order.
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// Counts of the findings.
    pub fn stats(&self) -> &ReportStats {
        &self.stats
    }

    /// Version of rAudit that produced the report.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// When the run finished, in milliseconds since the Unix epoch.
    pub fn finished_at(&self) -> i64 {
        self.finished_at
    }

    /// Override when the run finished, in milliseconds since the Unix epoch,
    /// to render reproducible reports.
    pub fn with_finished_at(mut self, timestamp_ms: i64) -> Self {
        self.finished_at = timestamp_ms;
        self
    }
}

impl Check {
    pub fn new(
        id: impl IntoText,
        title: impl IntoText,
        severity: Severity,
        tags: Vec<&'static str>,
        check: CheckFn,
        dependencies: Vec<DependencyFn>,
    ) -> Self {
        Check {
            id: id.into_text(),
            title: title.into_text(),
            description: None,
            fix: None,
            state: CheckState::Unknown,
            severity,
            check,
            message: None,
            dependencies,
            skip_if: vec![],
            links: vec![],
            tags,
            variant: None,
        }
    }

    pub fn run(&mut self, ctx: &Ctx) {
        let (state, message) = (self.check)(ctx);
        self.state = state;
        self.message = message;
    }

    pub fn skip_when(mut self, predicate: SkipFn) -> Self {
        self.skip_if.push(predicate);
        self
    }

    /// Mark the check as a named variant of its ID.
    ///
    /// Checks sharing an ID are mutually exclusive alternatives: only one of
    /// them is ever kept. The first registered variant is the default, others
    /// are selected with `--variant`.
    pub fn variant(mut self, name: impl IntoText) -> Self {
        self.variant = Some(name.into_text());
        self
    }

    pub fn with_description(mut self, description: impl IntoText) -> Self {
        self.description = Some(description.into_text());
        self
    }

    pub fn with_fix(mut self, fix: impl IntoText) -> Self {
        self.fix = Some(fix.into_text());
        self
    }

    pub fn with_link(mut self, link: impl IntoText) -> Self {
        self.links.push(link.into_text());
        self
    }

    /// Add the check to `registry`, making it available to a run.
    pub fn register(self, registry: &mut Registry) {
        registry.add(self);
    }
}

impl std::str::FromStr for Severity {
    type Err = String;

    /// Parse a severity level from a string (case-insensitive).
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s.to_lowercase().as_str() {
            "informational" => Ok(Severity::Informational),
            "low" => Ok(Severity::Low),
            "medium" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" => Ok(Severity::Critical),
            _ => Err(format!(
                "Invalid severity '{}'. Valid: informational, low, medium, high, critical",
                s
            )),
        }
    }
}

impl Display for Severity {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        match self {
            Severity::Informational => write!(f, "Info"),
            Severity::Low => write!(f, "Low"),
            Severity::Medium => write!(f, "Medium"),
            Severity::High => write!(f, "High"),
            Severity::Critical => write!(f, "Critical"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_require_all() {
        // the first step that is not a pass is the one reported, the steps
        // after it cannot be evaluated once the rule they read is missing
        assert_eq!(
            require_all([
                (CheckState::Pass, None),
                (CheckState::Fail, Some("second".to_string())),
                (CheckState::Fail, Some("third".to_string())),
            ]),
            (CheckState::Fail, Some("second".to_string()))
        );
        // a warning stops the steps like a failure does
        assert_eq!(
            require_all([
                (CheckState::Warning, Some("undetermined".to_string())),
                (CheckState::Fail, Some("second".to_string())),
            ]),
            (CheckState::Warning, Some("undetermined".to_string()))
        );
        // all the steps passing reports the last one, it carries the value
        assert_eq!(
            require_all([
                (CheckState::Pass, None),
                (CheckState::Pass, Some("5".to_string())),
            ]),
            (CheckState::Pass, Some("5".to_string()))
        );
        // an empty sequence has nothing to require
        assert_eq!(require_all([]), (CheckState::Pass, None));
    }
}
