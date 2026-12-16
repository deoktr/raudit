use std::fmt::Write as _;
use std::path::Path;
use std::time::Instant;

use raudit_core::{check, config, logger, rootfs, utils};
use raudit_rules as rules;

use crate::args::{Cli, Format};
use crate::convert::convert_reports;
use crate::output::write_output;
use crate::selection;

pub fn run() {
    let now = Instant::now();
    let timestamp = utils::now_millis();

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

    if !selection::apply(&args) {
        return;
    }

    if !args.no_skip {
        check::remove_skipped(!args.no_parallelization);
    }

    check::run_checks(!args.no_parallelization);

    check::calculate_stats();

    let result = write_output(args.output.as_deref(), |out| match args.format {
        Format::Html => out.write_str(&check::build_html(timestamp, &utils::hostname())),
        Format::Json => {
            out.write_str(&check::build_json(timestamp))?;
            out.write_char('\n')
        }
        Format::Text => {
            if !args.no_print_checks {
                check::write_checks(
                    out,
                    args.no_print_passed,
                    args.no_print_description,
                    args.no_print_fix,
                );
            }
            if !args.no_stats {
                out.write_str(&check::build_stats())?;
            }
            Ok(())
        }
    });

    if let Err(err) = result {
        eprintln!("error: {}", err);
        std::process::exit(1);
    }

    if !args.no_time {
        eprintln!("took: {}", utils::format_duration(now.elapsed()));
    }
}
