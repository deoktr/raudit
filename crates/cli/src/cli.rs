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

use clap::Parser;
use raudit_core::html::{self, HtmlReport};
use raudit_core::{check, config, logger, rootfs, utils};
use raudit_rules as rules;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Extended help printed by `--help` after the list of options.
const LONG_HELP: &str = r#"Selection:

  By default every check runs. Each selection flag narrows that set down, and
  the flags combine with AND: a check has to satisfy --tags, --filters and
  --severity at the same time, and match neither --tags-exclude nor
  --filters-exclude. Inside a single flag the values are alternatives, except
  for the tag groups described below.

  Checks that cannot apply to the host are skipped and hidden from the report,
  use --no-skip to keep them.

  Every selection flag prints the vocabulary it accepts when given no value:

    raudit --tags              list all tags
    raudit --filters           list all ID prefixes
    raudit --severity-exact    list all severity levels
    raudit --variant           list all variants

Tags:

  A tag is a free-form label attached to a check, and a check usually carries
  several. They describe the role it targets (server, workstation), its cost
  and applicability (slow, conditional), the subsystem it inspects (sysctl,
  kernel, kconfig, modprobe, sshd, apt, pam, sudo, mount, docker, ...), the
  source (CIS, STIG, KSPP, mozilla, tails).

  Tags are selected with a comma separates list. A '+' joins the tags of a
  group that all have to be present, so it is an intersection. Groups are
  alternatives of each other:

    --tags sysctl,workstation       every sysctl OR every workstation check
    --tags sysctl+workstation       sysctl checks that also target workstations
    --tags sysctl+workstation,apt   that intersection, plus every apt check

  --tags-exclude takes the same grammar, and drops a check only when the whole
  group matches:

    --tags-exclude slow             drop every slow check
    --tags-exclude slow+server      drop the slow checks targeting servers

Variants:

  Some checks have mutually exclusive alternatives sharing the same ID, for
  example SSH_038 pins KexAlgorithms either to a modern set (default) or to
  post-quantum algorithms only. Exactly one variant per ID is ever run: the
  default one, unless --variant selects another. A variant name applies to
  every check offering it, and is resolved before any other selection flag:

    --variant pqc                   post-quantum only crypto checks

Filters:

  A filter matches the check ID by prefix, so it selects either a family of
  rules or one exact rule. Matching is a plain string prefix, so the shorter
  the value the more it selects:

    --filters APT                   every apt rule
    --filters SYK,SYN               kernel and network sysctls
    --filters SYK_00                SYK_001 up to SYK_009
    --filters USR_001               one exact rule

  --filters-exclude take the same grammar, and drops checks on match

Severity:

  Five ascending levels, matched case-insensitively: informational, low,
  medium, high, critical. --severity is a floor and keeps everything above it,
  --severity-exact is a closed set, and the two cannot be combined:

    --severity high                 high and critical
    --severity-exact medium,high    exactly those two

Environment:

  Every flag has an env var counterpart accepting the same values:

    TAGS=sysctl+workstation SEVERITY=high raudit

Users:

  Some tools are also configured from the user's home, the OpenSSH client reads
  ~/.ssh/config (and the files it includes) before /etc/ssh/ssh_config, and the
  first value obtained wins. The effective configuration of each audited user
  is checked, so a weak system default fixed in the user configuration passes.
  A user without ~/.ssh/config uses the system-wide one. The audited users are,
  in order of precedence:

    --user alice,bob                these users, requires root for other users
    sudo raudit                     the user who ran sudo ($SUDO_USER)
    raudit                          the current user, when not root

  Running as root without sudo and without --user audits the system-wide
  configuration only.

Output:

  --format selects the report format: text (default, human readable), json
  (OCSF Compliance Finding) or html (self-contained report). The report goes to
  stdout, use --output to write it to a file instead. A text report written to a
  file has no colors.

  --convert reads one or more OCSF JSON reports, each from a different host, and
  combines them into a single HTML report. Use - as a file name to read a report
  from stdin. The HTML report embeds all of its styles and scripts, so it works
  offline, with no network access.

    raudit --format html -o report.html
    raudit --format json > host1.json
    raudit --convert host1.json host2.json -o report.html
    raudit --convert - < host1.json > report.html

"#;

/// Audit Linux systems security configurations
#[derive(Debug, Parser)]
#[command(name = "raudit", version, after_long_help = LONG_HELP)]
struct Cli {
    /// Comma-separated list of tags to include, '+' requires all tags of a group
    #[arg(long, value_delimiter = ',', num_args(0..), env = "TAGS")]
    tags: Option<Vec<String>>,

    /// Comma-separated list of tags to exclude, '+' requires all tags of a group
    #[arg(long, value_delimiter = ',', num_args(0..), env = "TAGS_EXCLUDE")]
    tags_exclude: Option<Vec<String>>,

    /// Comma-separated list of check variants to select (e.g. pqc)
    #[arg(long, value_delimiter = ',', num_args(0..), env = "VARIANT")]
    variant: Option<Vec<String>>,

    /// Comma-separated list of ID prefixes to include
    #[arg(long, value_delimiter = ',', num_args(0..), env = "FILTERS")]
    filters: Option<Vec<String>>,

    /// Comma-separated list of ID prefixes to exclude
    #[arg(long, value_delimiter = ',', num_args(0..), env = "FILTERS_EXCLUDE")]
    filters_exclude: Option<Vec<String>>,

    /// Minimum severity level to include (includes specified level and above)
    #[arg(long, conflicts_with = "severity_exact", env = "SEVERITY")]
    severity: Option<String>,

    /// Comma-separated list of exact severity levels to include
    #[arg(long, value_delimiter = ',', num_args(0..), conflicts_with = "severity", env = "SEVERITY_EXACT")]
    severity_exact: Option<Vec<String>>,

    /// Log level
    #[arg(long, value_enum, default_value_t = logger::DEFAULT_LOG_LEVEL, env = "LOG_LEVEL")]
    log_level: logger::LogLevel,

    /// Disable multi-threading parallelization
    #[arg(long, action = clap::ArgAction::SetTrue, env = "NO_PARALLELIZATION")]
    no_parallelization: bool,

    /// Disable print of individual checks
    #[arg(long, action = clap::ArgAction::SetTrue, env = "NO_PRINT_CHECKS")]
    no_print_checks: bool,

    /// Disable print of passed checks
    #[arg(long, action = clap::ArgAction::SetTrue, env = "NO_PRINT_PASSED")]
    no_print_passed: bool,

    /// Disable print of check description
    #[arg(long, action = clap::ArgAction::SetTrue, env = "NO_PRINT_DESCRIPTION")]
    no_print_description: bool,

    /// Disable print of check fix if it failed
    #[arg(long, action = clap::ArgAction::SetTrue, env = "NO_PRINT_FIX")]
    no_print_fix: bool,

    /// Disable print of stats
    #[arg(long, action = clap::ArgAction::SetTrue, env = "NO_STATS")]
    no_stats: bool,

    /// Disable colored output
    #[arg(long, action = clap::ArgAction::SetTrue, env = "NO_COLORS")]
    no_colors: bool,

    /// Disable timer
    #[arg(long, action = clap::ArgAction::SetTrue, env = "NO_TIME")]
    no_time: bool,

    /// Disable automatic skipping of rules
    #[arg(long, action = clap::ArgAction::SetTrue, env = "NO_SKIP")]
    no_skip: bool,

    /// Comma-separated list of users whose own configuration is audited
    /// (e.g. `~/.ssh/config`), defaults to `$SUDO_USER` or the current user
    #[arg(
        long = "user",
        value_name = "USER",
        value_delimiter = ',',
        env = "AUDIT_USERS"
    )]
    users: Option<Vec<String>>,

    /// Audit the filesystem under DIR instead of the running host (mounted
    /// disk, extracted image, test fixture). Checks needing the running host
    /// (commands such as `sshd -T` or `sysctl`) report an error
    #[arg(long, value_name = "DIR", env = "ROOT")]
    root: Option<PathBuf>,

    /// Output format: text (human readable), json (OCSF) or html
    #[arg(long, value_enum, value_name = "FORMAT", env = "FORMAT", default_value_t = Format::Text)]
    format: Format,

    /// Convert one or more OCSF JSON reports to a single HTML report
    #[arg(
        long,
        value_name = "FILE",
        num_args = 1..,
        env = "CONVERT",
    )]
    convert: Option<Vec<PathBuf>>,

    /// Write the report to FILE instead of stdout
    #[arg(short = 'o', long, value_name = "FILE", env = "OUTPUT")]
    output: Option<PathBuf>,
}

/// Report output format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum Format {
    /// Human readable report
    Text,
    /// OCSF Compliance Finding JSON
    Json,
    /// Self-contained HTML report
    Html,
}

pub fn cli() {
    let now = Instant::now();
    let timestamp = utils::now_millis();

    let args = Cli::parse();

    if args.convert.is_some() && args.format != Format::Html && args.format != Format::Text {
        eprintln!("--convert only produces an HTML report");
        std::process::exit(2);
    }

    if let Some(ref inputs) = args.convert {
        let result = convert_reports(inputs, timestamp)
            .and_then(|document| write_output(&document, args.output.as_deref()));
        if let Err(err) = result {
            eprintln!("error: {}", err);
            std::process::exit(1);
        }

        if !args.no_time {
            eprintln!("took: {}", utils::format_duration(now.elapsed()));
        }
        return;
    }

    // No ANSI colors in a report file.
    let to_file = args
        .output
        .as_deref()
        .is_some_and(|path| path != Path::new("-"));
    config::set_colored_output(!args.no_colors && !to_file);

    logger::set_log_level(args.log_level);

    if let Some(ref root) = args.root {
        match std::fs::canonicalize(root) {
            Ok(root) if root.is_dir() => rootfs::set_root(root),
            _ => {
                eprintln!("--root: `{}` is not a directory", root.display());
                std::process::exit(2);
            }
        }
    }

    if let Some(ref users) = args.users {
        config::set_audit_users(users.clone());
    }

    rules::add_all_checks();

    // Resolved first so that tag filters act on the chosen variant only.
    match args.variant {
        Some(ref variants) if variants.is_empty() => {
            check::print_variants();
            return;
        }
        ref variants => {
            let selected = variants.clone().unwrap_or_default();
            let unknown = check::resolve_variants(&selected);
            if !unknown.is_empty() {
                eprintln!("unknown variant: {}", unknown.join(", "));
                std::process::exit(1);
            }
        }
    }

    match args.tags {
        None => (),
        Some(ref tags) if tags.is_empty() => {
            check::print_tags();
            return;
        }
        Some(ref tags) => check::filter_tags(check::parse_tag_selector(tags)),
    }

    match args.filters {
        None => (),
        Some(ref filters) if filters.is_empty() => {
            check::print_id_prefixes();
            return;
        }
        Some(filters) => check::filter_id(filters),
    }

    match args.tags_exclude {
        None => (),
        Some(ref tags_exclude) if tags_exclude.is_empty() => {
            check::print_tags();
            return;
        }
        Some(ref tags_exclude) => {
            check::filter_tags_exclude(check::parse_tag_selector(tags_exclude))
        }
    }

    match args.filters_exclude {
        None => (),
        Some(ref filters_exclude) if filters_exclude.is_empty() => {
            check::print_id_prefixes();
            return;
        }
        Some(filters_exclude) => check::filter_id_exclude(filters_exclude),
    }

    match args.severity {
        None => (),
        Some(severity) => match severity.parse::<check::Severity>() {
            Ok(min) => check::filter_severity(min),
            Err(e) => {
                eprintln!("{}", e);
                std::process::exit(1);
            }
        },
    }

    match args.severity_exact {
        None => (),
        Some(ref severity_exact) if severity_exact.is_empty() => {
            check::print_severities();
            return;
        }
        Some(ref severity_exact) => {
            let mut levels = Vec::new();
            for s in severity_exact {
                match s.parse::<check::Severity>() {
                    Ok(level) => {
                        if !levels.contains(&level) {
                            levels.push(level);
                        }
                    }
                    Err(e) => {
                        eprintln!("{}", e);
                        std::process::exit(1);
                    }
                }
            }
            check::filter_severity_exact(levels);
        }
    }

    if !args.no_skip {
        check::remove_skipped(!args.no_parallelization);
    }

    check::run_dependencies(!args.no_parallelization);
    check::run_checks(!args.no_parallelization);

    check::calculate_stats();

    let document = match args.format {
        Format::Html => check::build_html(timestamp, &utils::hostname()),
        Format::Json => {
            let mut document = check::build_json(timestamp);
            document.push('\n');
            document
        }
        Format::Text => {
            let mut document = String::new();
            if !args.no_print_checks {
                document.push_str(&check::build_checks(
                    args.no_print_passed,
                    args.no_print_description,
                    args.no_print_fix,
                ));
            }
            if !args.no_stats {
                document.push_str(&check::build_stats());
            }
            document
        }
    };

    if let Err(err) = write_output(&document, args.output.as_deref()) {
        eprintln!("error: {}", err);
        std::process::exit(1);
    }

    if !args.no_time {
        eprintln!("took: {}", utils::format_duration(now.elapsed()));
    }
}

/// Convert one or more OCSF JSON files into a single HTML report.
fn convert_reports(inputs: &[PathBuf], timestamp: i64) -> Result<String, String> {
    let mut reports = Vec::with_capacity(inputs.len());

    for input in inputs {
        let content = read_input(input)?;
        let mut report = HtmlReport::from_json(&content)
            .map_err(|err| format!("{}: invalid OCSF report: {}", display_input(input), err))?;
        report.ensure_host(&fallback_host(input));
        report.source = Some(display_input(input));
        reports.push(report);
    }

    Ok(html::render(&reports, timestamp))
}

/// Read a report from a file, or from stdin when the path is `-`.
fn read_input(path: &Path) -> Result<String, String> {
    if path == Path::new("-") {
        let mut input = String::new();
        std::io::stdin()
            .read_to_string(&mut input)
            .map_err(|err| format!("failed to read stdin: {}", err))?;
        Ok(input)
    } else {
        fs::read_to_string(path)
            .map_err(|err| format!("failed to read `{}`: {}", path.display(), err))
    }
}

/// Name to use when a report does not carry a hostname.
fn fallback_host(path: &Path) -> String {
    if path == Path::new("-") {
        return "stdin".to_string();
    }

    path.file_stem()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("unknown")
        .to_string()
}

/// Human-readable source name shown in the report.
fn display_input(path: &Path) -> String {
    if path == Path::new("-") {
        "stdin".to_string()
    } else {
        path.display().to_string()
    }
}

/// Write a report to a file, or to stdout when no path is given.
fn write_output(content: &str, output: Option<&Path>) -> Result<(), String> {
    match output {
        Some(path) if path == Path::new("-") => {
            print!("{}", content);
            Ok(())
        }
        Some(path) => fs::write(path, content)
            .map_err(|err| format!("failed to write `{}`: {}", path.display(), err)),
        None => {
            print!("{}", content);
            Ok(())
        }
    }
}
