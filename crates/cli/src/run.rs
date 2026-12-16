use std::fmt::Write as _;
use std::path::Path;
use std::time::Instant;

use raudit::__cli::{format_duration, hostname, now_millis};

use crate::args::{Cli, Format};
use crate::convert::convert_reports;
use crate::output::write_output;
use crate::text::{self, TextOptions};
use crate::{logger, selection};

/// Start of the audit in milliseconds since the Unix epoch: now, or the
/// reproducible build convention `SOURCE_DATE_EPOCH` (seconds) when set,
/// which then also stands for the end of the audit.
fn timestamp() -> (i64, Option<i64>) {
    match std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|epoch| epoch.trim().parse::<i64>().ok())
    {
        Some(epoch) => {
            let ms = epoch.saturating_mul(1000);
            (ms, Some(ms))
        }
        None => (now_millis(), None),
    }
}

pub fn run() {
    let now = Instant::now();
    let (timestamp, fixed_end) = timestamp();

    let args = Cli::parse();

    if args.convert.is_some() && args.format != Format::Html && args.format != Format::Text {
        eprintln!("--convert only produces an HTML report");
        std::process::exit(2);
    }

    if let Some(ref inputs) = args.convert {
        let result = convert_reports(inputs, timestamp).and_then(|document| {
            write_output(args.output.as_deref(), |out| out.write_str(&document))
        });
        if let Err(err) = result {
            eprintln!("error: {}", err);
            std::process::exit(1);
        }

        if !args.no_time {
            eprintln!("took: {}", format_duration(now.elapsed()));
        }
        return;
    }

    // No ANSI colors in a report file.
    let to_file = args
        .output
        .as_deref()
        .is_some_and(|path| path != Path::new("-"));
    let colored = !args.no_colors && !to_file;
    logger::init(args.log_level, colored);

    // Validated before the audit, so a typo does not waste a whole run.
    let fail_on = args.fail_on.as_deref().map(selection::parse_severity);

    let Some(builder) = selection::builder(&args) else {
        return;
    };
    let audit = match builder.build() {
        Ok(audit) => audit,
        Err(err @ raudit::Error::InvalidRoot(_)) => {
            eprintln!("--root: {}", err);
            std::process::exit(2);
        }
        Err(err) => {
            eprintln!("{}", err);
            std::process::exit(1);
        }
    };
    let mut report = audit.run();
    if let Some(end) = fixed_end {
        report = report.with_finished_at(end);
    }

    let result = write_output(args.output.as_deref(), |out| match args.format {
        Format::Html => out.write_str(&report.to_html(timestamp, &hostname())),
        Format::Json => {
            let json = report.to_ocsf_json(timestamp, &hostname()).map_err(|err| {
                log::error!("{}", err);
                std::fmt::Error
            })?;
            out.write_str(&json)?;
            out.write_char('\n')
        }
        Format::Text => {
            if !args.no_print_checks {
                text::write_checks(
                    &report,
                    out,
                    &TextOptions {
                        colored,
                        skip_passed: args.no_print_passed,
                        description: !args.no_print_description,
                        fix: !args.no_print_fix,
                    },
                );
            }
            if !args.no_stats {
                out.write_str(&text::render_stats(report.stats(), colored))?;
            }
            Ok(())
        }
    });

    if let Err(err) = result {
        eprintln!("error: {}", err);
        std::process::exit(1);
    }

    if !args.no_time {
        eprintln!("took: {}", format_duration(now.elapsed()));
    }

    if let Some(min) = fail_on {
        let failed = failed_at_or_above(&report, min);
        if failed > 0 {
            eprintln!("{failed} failed check(s) of severity {min} or above");
            std::process::exit(3);
        }
    }
}

/// Number of failed findings of severity `min` or above.
fn failed_at_or_above(report: &raudit::Report, min: raudit::Severity) -> i32 {
    let stats = report.stats();
    [
        (raudit::Severity::Informational, stats.fail_informational),
        (raudit::Severity::Low, stats.fail_low),
        (raudit::Severity::Medium, stats.fail_medium),
        (raudit::Severity::High, stats.fail_high),
        (raudit::Severity::Critical, stats.fail_critical),
    ]
    .into_iter()
    .filter(|(level, _)| *level >= min)
    .map(|(_, count)| count)
    .sum()
}
