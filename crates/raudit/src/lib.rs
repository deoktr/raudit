//! Audit the security configuration of a Linux system from your own program.
//!
//! Configure an [`Audit`] with [`Audit::builder`], [`run`](Audit::run) it to
//! get a [`Report`] of typed [`Finding`]s, then render the report as OCSF
//! JSON or HTML:
//!
//! ```no_run
//! use raudit::{Audit, Severity, Status, TagSelector};
//!
//! let audit = Audit::builder()
//!     .root("/")
//!     .tags(TagSelector::parse("ssh,sysctl+server")?)
//!     .exclude_ids(["SSH_0"])
//!     .min_severity(Severity::Medium)
//!     .build()?;
//!
//! let report = audit.run();
//! let failed: Vec<&str> = report
//!     .findings()
//!     .iter()
//!     .filter(|finding| finding.status() == Status::Fail)
//!     .map(|finding| finding.id())
//!     .collect();
//!
//! let timestamp_ms = 1_700_000_000_000;
//! let ocsf_json: String = report.to_ocsf_json(timestamp_ms, "web-01")?;
//! let html: String = report.to_html(timestamp_ms, "web-01");
//! # Ok::<(), raudit::Error>(())
//! ```
//!
//! # Runs are independent
//!
//! An [`Audit`] holds its own copy of the checks and every
//! [`run`](Audit::run) collects the system state (parsed configuration
//! files, command outputs...) into a context dropped at the end of the run.
//! Nothing is kept in globals: audits with different settings can run one
//! after the other or concurrently in the same process, and running the same
//! [`Audit`] again audits the system again.
//!
//! # Logging
//!
//! The library logs through the [`log`](https://docs.rs/log) facade and
//! never writes to stdout or stderr: install the logger of your choice to see
//! the messages.
//!
//! # Stability
//!
//! This crate is the only one of the rAudit workspace following semantic
//! versioning. Its enums and structs are `#[non_exhaustive]`, so variants,
//! fields and options can be added in minor releases. Check IDs are stable,
//! checks themselves are added, improved and sometimes retired.

#![warn(missing_docs)]

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use raudit_core::Ctx;
use raudit_core::check::{self, Registry};
use serde::Serialize;

pub use raudit_core::check::CheckState as Status;
pub use raudit_core::check::Finding;
pub use raudit_core::check::ReportStats as Stats;
pub use raudit_core::check::Severity;

/// Error of the library.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The alternate root does not exist or is not a directory.
    InvalidRoot(PathBuf),
    /// Variants selected but offered by no check.
    UnknownVariants(Vec<String>),
    /// A tag selector without any tag.
    InvalidTagSelector(String),
    /// A severity name that is none of `informational`, `low`, `medium`,
    /// `high` or `critical`.
    InvalidSeverity(String),
    /// The report could not be serialized.
    Serialize(serde_json::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidRoot(root) => write!(f, "`{}` is not a directory", root.display()),
            Error::UnknownVariants(names) => write!(f, "unknown variant: {}", names.join(", ")),
            Error::InvalidTagSelector(selector) => write!(f, "empty tag selector `{}`", selector),
            Error::InvalidSeverity(name) => write!(
                f,
                "Invalid severity '{}'. Valid: informational, low, medium, high, critical",
                name
            ),
            Error::Serialize(err) => write!(f, "failed to serialize the report: {}", err),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Serialize(err) => Some(err),
            _ => None,
        }
    }
}

/// Parse a severity name, case insensitive: `informational`, `low`,
/// `medium`, `high` or `critical`.
pub fn parse_severity(name: &str) -> Result<Severity, Error> {
    name.parse()
        .map_err(|_| Error::InvalidSeverity(name.to_string()))
}

/// Selection of checks by tags: a union of groups, a check matching a group
/// when it carries every tag of the group.
///
/// `sysctl,workstation` selects the checks tagged `sysctl` or `workstation`,
/// `sysctl+workstation` those tagged with both.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TagSelector(check::TagSelector);

impl TagSelector {
    /// Parse a selector such as `sysctl+server,ssh`.
    pub fn parse(selector: &str) -> Result<Self, Error> {
        check::TagSelector::parse(selector)
            .map(TagSelector)
            .map_err(|_| Error::InvalidTagSelector(selector.to_string()))
    }

    /// Build a selector from values already split on the comma: each value
    /// is a group, its tags joined with `+`. Empty values are ignored.
    pub fn from_values<I, S>(values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        TagSelector(check::TagSelector::from_values(values))
    }

    /// Whether the selector holds no group.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether a check carrying `tags` is selected.
    pub fn matches(&self, tags: &[&str]) -> bool {
        self.0.matches(tags)
    }
}

/// Configuration of an [`Audit`], see [`Audit::builder`].
///
/// By default every check runs, in parallel, against the running host, and
/// the checks that do not apply (service not installed...) are left out.
#[derive(Clone, Debug)]
#[must_use]
pub struct AuditBuilder {
    root: Option<PathBuf>,
    users: Option<Vec<String>>,
    variants: Vec<String>,
    tags: TagSelector,
    tags_exclude: TagSelector,
    ids: Vec<String>,
    ids_exclude: Vec<String>,
    min_severity: Option<Severity>,
    severities: Vec<Severity>,
    parallel: bool,
    skip: bool,
}

impl Default for AuditBuilder {
    fn default() -> Self {
        AuditBuilder {
            root: None,
            users: None,
            variants: Vec::new(),
            tags: TagSelector::default(),
            tags_exclude: TagSelector::default(),
            ids: Vec::new(),
            ids_exclude: Vec::new(),
            min_severity: None,
            severities: Vec::new(),
            parallel: true,
            skip: true,
        }
    }
}

impl AuditBuilder {
    /// Audit the system under `root` (an image, a mounted disk...) instead of
    /// the running host. The default, `/`, audits the running host.
    ///
    /// With another root the files are read under it, and the checks needing
    /// the running system (commands, live kernel state) report a warning.
    pub fn root(mut self, root: impl Into<PathBuf>) -> Self {
        self.root = Some(root.into());
        self
    }

    /// Only audit the own configuration (shell, SSH client...) of these
    /// users, instead of every user.
    pub fn users<I, S>(mut self, users: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.users = Some(users.into_iter().map(Into::into).collect());
        self
    }

    /// Pick these variants for the IDs offering alternatives, see
    /// [`available_variants`].
    pub fn variants<I, S>(mut self, variants: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.variants = variants.into_iter().map(Into::into).collect();
        self
    }

    /// Keep only the checks matching `selector`, see [`available_tags`].
    pub fn tags(mut self, selector: TagSelector) -> Self {
        self.tags = selector;
        self
    }

    /// Leave out the checks matching `selector`.
    pub fn exclude_tags(mut self, selector: TagSelector) -> Self {
        self.tags_exclude = selector;
        self
    }

    /// Keep only the checks whose ID starts with one of `prefixes`, see
    /// [`available_id_prefixes`].
    pub fn ids<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.ids = prefixes.into_iter().map(Into::into).collect();
        self
    }

    /// Leave out the checks whose ID starts with one of `prefixes`.
    pub fn exclude_ids<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.ids_exclude = prefixes.into_iter().map(Into::into).collect();
        self
    }

    /// Keep only the checks of severity `min` or above.
    pub fn min_severity(mut self, min: Severity) -> Self {
        self.min_severity = Some(min);
        self
    }

    /// Keep only the checks of exactly one of `levels`.
    pub fn severities(mut self, levels: impl IntoIterator<Item = Severity>) -> Self {
        self.severities = levels.into_iter().collect();
        self
    }

    /// Run the checks on several threads, the default.
    pub fn parallel(mut self, parallel: bool) -> Self {
        self.parallel = parallel;
        self
    }

    /// Leave out the checks that do not apply to the audited system (the
    /// service is not installed...), the default.
    pub fn skip(mut self, skip: bool) -> Self {
        self.skip = skip;
        self
    }

    /// Validate the configuration and select the checks.
    pub fn build(self) -> Result<Audit, Error> {
        let root = match self.root {
            None => None,
            Some(root) => match std::fs::canonicalize(&root) {
                // `/` is the running host, commands stay available
                Ok(path) if path == Path::new("/") => None,
                Ok(path) if path.is_dir() => Some(path),
                _ => return Err(Error::InvalidRoot(root)),
            },
        };

        let mut registry = raudit_rules::registry();

        // resolved first so that tag filters act on the chosen variant only
        let unknown = registry.resolve_variants(&self.variants);
        if !unknown.is_empty() {
            return Err(Error::UnknownVariants(unknown));
        }
        registry.filter_tags(&self.tags.0);
        registry.filter_id(&self.ids);
        registry.filter_tags_exclude(&self.tags_exclude.0);
        registry.filter_id_exclude(&self.ids_exclude);
        if let Some(min) = self.min_severity {
            registry.filter_severity(min);
        }
        registry.filter_severity_exact(&self.severities);

        Ok(Audit {
            wanted: registry.wanted().into(),
            root,
            users: self.users,
            registry,
            parallel: self.parallel,
            skip: self.skip,
        })
    }
}

/// A selection of checks ready to run against a system.
#[derive(Clone)]
pub struct Audit {
    root: Option<PathBuf>,
    users: Option<Vec<String>>,
    wanted: Arc<[&'static str]>,
    registry: Registry,
    parallel: bool,
    skip: bool,
}

impl fmt::Debug for Audit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Audit")
            .field("root", &self.root)
            .field("users", &self.users)
            .field("checks", &self.registry.len())
            .field("parallel", &self.parallel)
            .field("skip", &self.skip)
            .finish_non_exhaustive()
    }
}

impl Audit {
    /// Start configuring an audit.
    pub fn builder() -> AuditBuilder {
        AuditBuilder::default()
    }

    /// IDs of the selected checks, before the checks that do not apply to the
    /// audited system are left out.
    pub fn check_ids(&self) -> impl ExactSizeIterator<Item = &str> {
        self.registry.checks().iter().map(|check| &*check.id)
    }

    /// Audit the system. Every call audits it again, from scratch.
    pub fn run(&self) -> Report {
        let mut ctx = Ctx::new().with_wanted(self.wanted.clone());
        if let Some(root) = &self.root {
            ctx = ctx.with_root(root);
        }
        if let Some(users) = &self.users {
            ctx = ctx.with_users(users.clone());
        }

        let mut registry = self.registry.clone();
        if self.skip {
            registry.remove_skipped(&ctx, self.parallel);
        }
        Report(registry.run(&ctx, self.parallel))
    }
}

/// Result of an audit run: one [`Finding`] per check that ran.
///
/// Serializes as `{"version", "finished_at", "findings", "stats"}`, use
/// [`Report::to_ocsf_json`] for the OCSF format.
#[derive(Clone, Debug, Serialize)]
#[serde(transparent)]
pub struct Report(check::Report);

impl Report {
    /// The findings, in a stable order.
    pub fn findings(&self) -> &[Finding] {
        self.0.findings()
    }

    /// Counts of the findings by status and severity.
    pub fn stats(&self) -> &Stats {
        self.0.stats()
    }

    /// Version of rAudit that produced the report.
    pub fn version(&self) -> &str {
        self.0.version()
    }

    /// When the run finished, in milliseconds since the Unix epoch.
    pub fn finished_at(&self) -> i64 {
        self.0.finished_at()
    }

    /// Replace when the run finished, in milliseconds since the Unix epoch,
    /// to render reproducible reports.
    pub fn with_finished_at(self, timestamp_ms: i64) -> Self {
        Report(self.0.with_finished_at(timestamp_ms))
    }

    /// Render the report in the OCSF format, as produced by
    /// `raudit --format json`: one Compliance Finding event (`class_uid`
    /// 2003, `type_uid` 200301) per finding, with the stats and the audit
    /// details.
    ///
    /// `timestamp_ms` is when the audit started, in milliseconds since the
    /// Unix epoch, and `hostname` identifies the audited system (omitted when
    /// empty). There is no trailing newline.
    pub fn to_ocsf_json(&self, timestamp_ms: i64, hostname: &str) -> Result<String, Error> {
        self.0
            .to_ocsf_json(timestamp_ms, hostname)
            .map_err(Error::Serialize)
    }

    /// Render the report as a self-contained HTML page, as produced by
    /// `raudit --format html`. See [`Report::to_ocsf_json`] for the
    /// arguments.
    pub fn to_html(&self, timestamp_ms: i64, hostname: &str) -> String {
        self.0.to_html(timestamp_ms, hostname)
    }
}

/// A variant offered by some check IDs, see [`AuditBuilder::variants`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Variant {
    /// Name of the variant.
    pub name: String,
    /// IDs offering the variant, it is their default when listed first.
    pub ids: Vec<String>,
}

/// Every tag of the checks, in a stable order.
pub fn available_tags() -> Vec<String> {
    check::tags(raudit_rules::registry().checks())
}

/// Every ID prefix of the checks (`SSH` for `SSH_001`), in a stable order.
pub fn available_id_prefixes() -> Vec<String> {
    check::id_prefixes(raudit_rules::registry().checks())
}

/// Every variant of the checks, in a stable order.
pub fn available_variants() -> Vec<Variant> {
    check::variants(raudit_rules::registry().checks())
        .into_iter()
        .map(|(name, ids)| Variant { name, ids })
        .collect()
}

/// Every severity, from the lowest to the highest.
pub fn available_severities() -> [Severity; 5] {
    [
        Severity::Informational,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ]
}

/// Support of the `raudit` command line tool, not part of the public API.
#[doc(hidden)]
pub mod __cli {
    pub use raudit_core::html;
    pub use raudit_core::utils::{format_duration, hostname, now_millis};
}
