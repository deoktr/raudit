use raudit::{AuditBuilder, Severity, TagSelector};

use crate::args::Cli;

/// Turn the selection flags into an audit configuration.
///
/// Returns `None` when a flag was given without a value: its vocabulary was
/// printed and nothing is left to run.
pub fn builder(args: &Cli) -> Option<AuditBuilder> {
    let empty = |values: &Option<Vec<String>>| values.as_ref().is_some_and(Vec::is_empty);
    if [
        &args.variant,
        &args.tags,
        &args.tags_exclude,
        &args.filters,
        &args.filters_exclude,
        &args.severity_exact,
    ]
    .into_iter()
    .any(empty)
    {
        if empty(&args.variant) {
            print_variants();
        } else if empty(&args.tags) || empty(&args.tags_exclude) {
            println!("Available tags: {}.", raudit::available_tags().join(", "));
        } else if empty(&args.filters) || empty(&args.filters_exclude) {
            println!(
                "Available prefixes: {}.",
                raudit::available_id_prefixes().join(", ")
            );
        } else {
            println!("Available severities: informational, low, medium, high, critical.");
        }
        return None;
    }

    let mut builder = raudit::Audit::builder()
        .parallel(!args.no_parallelization)
        .skip(!args.no_skip)
        .variants(args.variant.clone().unwrap_or_default())
        .ids(args.filters.clone().unwrap_or_default())
        .exclude_ids(args.filters_exclude.clone().unwrap_or_default());

    if let Some(ref tags) = args.tags {
        builder = builder.tags(TagSelector::from_values(tags));
    }
    if let Some(ref tags) = args.tags_exclude {
        builder = builder.exclude_tags(TagSelector::from_values(tags));
    }
    if let Some(ref root) = args.root {
        builder = builder.root(root);
    }
    if let Some(ref users) = args.users {
        builder = builder.users(users.clone());
    }
    if let Some(ref severity) = args.severity {
        builder = builder.min_severity(parse_severity(severity));
    }
    if let Some(ref levels) = args.severity_exact {
        let mut exact: Vec<Severity> = Vec::new();
        for level in levels.iter().map(|s| parse_severity(s)) {
            if !exact.contains(&level) {
                exact.push(level);
            }
        }
        builder = builder.severities(exact);
    }

    Some(builder)
}

fn print_variants() {
    let variants = raudit::available_variants();
    if variants.is_empty() {
        println!("No variants available.");
        return;
    }
    println!("Available variants (first listed per ID is the default):");
    for variant in variants {
        println!("  {}: {}", variant.name, variant.ids.join(", "));
    }
}

pub fn parse_severity(value: &str) -> Severity {
    raudit::parse_severity(value).unwrap_or_else(|err| {
        eprintln!("{}", err);
        std::process::exit(2);
    })
}
