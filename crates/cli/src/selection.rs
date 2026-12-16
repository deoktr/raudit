use raudit_core::check;

use crate::args::Cli;

/// Narrow the registered checks down to the selection flags.
///
/// Returns `false` when a flag was given without a value: its vocabulary was
/// printed and nothing is left to run.
pub fn apply(args: &Cli) -> bool {
    // Resolved first so that tag filters act on the chosen variant only.
    match args.variant {
        Some(ref variants) if variants.is_empty() => {
            check::print_variants();
            return false;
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
            return false;
        }
        Some(ref tags) => check::filter_tags(check::parse_tag_selector(tags)),
    }

    match args.filters {
        None => (),
        Some(ref filters) if filters.is_empty() => {
            check::print_id_prefixes();
            return false;
        }
        Some(ref filters) => check::filter_id(filters.clone()),
    }

    match args.tags_exclude {
        None => (),
        Some(ref tags_exclude) if tags_exclude.is_empty() => {
            check::print_tags();
            return false;
        }
        Some(ref tags_exclude) => {
            check::filter_tags_exclude(check::parse_tag_selector(tags_exclude))
        }
    }

    match args.filters_exclude {
        None => (),
        Some(ref filters_exclude) if filters_exclude.is_empty() => {
            check::print_id_prefixes();
            return false;
        }
        Some(ref filters_exclude) => check::filter_id_exclude(filters_exclude.clone()),
    }

    match args.severity {
        None => (),
        Some(ref severity) => match severity.parse::<check::Severity>() {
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
            return false;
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

    true
}
