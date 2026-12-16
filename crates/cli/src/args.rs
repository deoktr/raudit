//! Hand-written command line parser.
//!
//! Every option is described once in [`OPTS`]: parsing, environment fallback
//! and `--help` are all driven from that table.

use std::path::PathBuf;

use log::LevelFilter as LogLevel;

use crate::help::LONG_HELP;

const ABOUT: &str = "Audit Linux systems security configurations";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Boolean switch, takes no value.
    Flag,
    /// Single value.
    Value,
    /// Zero or more comma-separated values.
    List,
    /// One or more values, not split on commas (file paths).
    Multi,
}

struct Opt {
    long: &'static str,
    short: Option<char>,
    env: &'static str,
    kind: Kind,
    value_name: &'static str,
    help: &'static str,
}

const fn opt(long: &'static str, env: &'static str, kind: Kind, help: &'static str) -> Opt {
    let value_name = match kind {
        Kind::Flag => "",
        Kind::Value => "VALUE",
        Kind::List => "LIST",
        Kind::Multi => "FILE...",
    };
    Opt {
        long,
        short: None,
        env,
        kind,
        value_name,
        help,
    }
}

const OPTS: &[Opt] = &[
    opt(
        "tags",
        "TAGS",
        Kind::List,
        "Comma-separated list of tags to include, '+' requires all tags of a group",
    ),
    opt(
        "tags-exclude",
        "TAGS_EXCLUDE",
        Kind::List,
        "Comma-separated list of tags to exclude, '+' requires all tags of a group",
    ),
    opt(
        "variant",
        "VARIANT",
        Kind::List,
        "Comma-separated list of check variants to select (e.g. pqc)",
    ),
    opt(
        "filters",
        "FILTERS",
        Kind::List,
        "Comma-separated list of ID prefixes to include",
    ),
    opt(
        "filters-exclude",
        "FILTERS_EXCLUDE",
        Kind::List,
        "Comma-separated list of ID prefixes to exclude",
    ),
    Opt {
        value_name: "LEVEL",
        ..opt(
            "severity",
            "SEVERITY",
            Kind::Value,
            "Minimum severity level to include (includes specified level and above)",
        )
    },
    opt(
        "severity-exact",
        "SEVERITY_EXACT",
        Kind::List,
        "Comma-separated list of exact severity levels to include",
    ),
    Opt {
        value_name: "LEVEL",
        ..opt(
            "fail-on",
            "FAIL_ON",
            Kind::Value,
            "Exit with code 3 when a check of LEVEL or above failed",
        )
    },
    Opt {
        value_name: "LEVEL",
        ..opt(
            "log-level",
            "LOG_LEVEL",
            Kind::Value,
            "Log level: error, warn, info (default), debug, trace",
        )
    },
    opt(
        "no-parallelization",
        "NO_PARALLELIZATION",
        Kind::Flag,
        "Disable multi-threading parallelization",
    ),
    opt(
        "no-print-checks",
        "NO_PRINT_CHECKS",
        Kind::Flag,
        "Disable print of individual checks",
    ),
    opt(
        "no-print-passed",
        "NO_PRINT_PASSED",
        Kind::Flag,
        "Disable print of passed checks",
    ),
    opt(
        "no-print-description",
        "NO_PRINT_DESCRIPTION",
        Kind::Flag,
        "Disable print of check description",
    ),
    opt(
        "no-print-fix",
        "NO_PRINT_FIX",
        Kind::Flag,
        "Disable print of check fix if it failed",
    ),
    opt("no-stats", "NO_STATS", Kind::Flag, "Disable print of stats"),
    opt(
        "no-colors",
        "NO_COLORS",
        Kind::Flag,
        "Disable colored output",
    ),
    opt("no-time", "NO_TIME", Kind::Flag, "Disable timer"),
    opt(
        "no-skip",
        "NO_SKIP",
        Kind::Flag,
        "Disable automatic skipping of rules",
    ),
    Opt {
        value_name: "USER,...",
        ..opt(
            "user",
            "AUDIT_USERS",
            Kind::List,
            "Comma-separated list of users whose own configuration is audited (e.g. `~/.ssh/config`), defaults to `$SUDO_USER` or the current user",
        )
    },
    Opt {
        value_name: "DIR",
        ..opt(
            "root",
            "ROOT",
            Kind::Value,
            "Audit the filesystem under DIR instead of the running host (mounted disk, extracted image, test fixture). Checks needing the running host (commands such as `sshd -T` or `sysctl`) report an error",
        )
    },
    Opt {
        value_name: "FORMAT",
        ..opt(
            "format",
            "FORMAT",
            Kind::Value,
            "Output format: text (default, human readable), json (OCSF) or html",
        )
    },
    opt(
        "convert",
        "CONVERT",
        Kind::Multi,
        "Convert one or more OCSF JSON reports to a single HTML report",
    ),
    Opt {
        short: Some('o'),
        value_name: "FILE",
        ..opt(
            "output",
            "OUTPUT",
            Kind::Value,
            "Write the report to FILE instead of stdout",
        )
    },
];

/// Report output format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// Human readable report
    Text,
    /// OCSF Compliance Finding JSON
    Json,
    /// Self-contained HTML report
    Html,
}

#[derive(Debug)]
pub struct Cli {
    pub tags: Option<Vec<String>>,
    pub tags_exclude: Option<Vec<String>>,
    pub variant: Option<Vec<String>>,
    pub filters: Option<Vec<String>>,
    pub filters_exclude: Option<Vec<String>>,
    pub severity: Option<String>,
    pub severity_exact: Option<Vec<String>>,
    pub fail_on: Option<String>,
    pub log_level: LogLevel,
    pub no_parallelization: bool,
    pub no_print_checks: bool,
    pub no_print_passed: bool,
    pub no_print_description: bool,
    pub no_print_fix: bool,
    pub no_stats: bool,
    pub no_colors: bool,
    pub no_time: bool,
    pub no_skip: bool,
    pub users: Option<Vec<String>>,
    pub root: Option<PathBuf>,
    pub format: Format,
    pub convert: Option<Vec<PathBuf>>,
    pub output: Option<PathBuf>,
}

impl Cli {
    /// Parses the process arguments and environment, exiting on error,
    /// `--help` or `--version`.
    pub fn parse() -> Self {
        let args: Vec<String> = std::env::args().skip(1).collect();
        match parse_from(&args, |name| std::env::var(name).ok()) {
            Ok(cli) => cli,
            Err(err) => {
                eprintln!("error: {err}\n\nFor more information, try '--help'.");
                std::process::exit(2);
            }
        }
    }
}

/// Raw values per entry of [`OPTS`]; `None` when not given.
struct Raw(Vec<Option<Vec<String>>>);

impl Raw {
    fn get(&self, long: &str) -> Option<&Vec<String>> {
        let index = OPTS
            .iter()
            .position(|o| o.long == long)
            .expect("unknown option");
        self.0[index].as_ref()
    }
    fn flag(&self, long: &str) -> bool {
        self.get(long).is_some()
    }
    fn value(&self, long: &str) -> Option<String> {
        self.get(long).and_then(|v| v.last().cloned())
    }
    fn list(&self, long: &str) -> Option<Vec<String>> {
        self.get(long).cloned()
    }
}

fn split_list(value: &str) -> impl Iterator<Item = String> + '_ {
    value
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn parse_from(args: &[String], env: impl Fn(&str) -> Option<String>) -> Result<Cli, String> {
    let mut raw = Raw(OPTS.iter().map(|_| None).collect());
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        i += 1;
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
            _ => (arg.as_str(), None),
        };
        match name {
            "-h" => {
                print_help(false);
                std::process::exit(0);
            }
            "--help" => {
                print_help(true);
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("raudit {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            _ => {}
        }
        let index = OPTS
            .iter()
            .position(|o| {
                name.strip_prefix("--") == Some(o.long)
                    || o.short.is_some_and(|c| name == format!("-{c}"))
            })
            .ok_or_else(|| format!("unexpected argument '{arg}'"))?;
        let opt = &OPTS[index];
        let slot = raw.0[index].get_or_insert_with(Vec::new);

        // Following arguments up to the next option.
        let mut take_following = |max: usize| {
            let mut taken = Vec::new();
            while taken.len() < max && i < args.len() && !args[i].starts_with('-') {
                taken.push(args[i].clone());
                i += 1;
            }
            taken
        };
        match opt.kind {
            Kind::Flag => {
                if inline.is_some() {
                    return Err(format!("--{} takes no value", opt.long));
                }
            }
            Kind::Value => {
                let value = match inline {
                    Some(v) => v,
                    // A single value may start with '-' (e.g. `-o -`).
                    None if i < args.len() => {
                        i += 1;
                        args[i - 1].clone()
                    }
                    None => {
                        return Err(format!(
                            "--{} requires a value <{}>",
                            opt.long, opt.value_name
                        ));
                    }
                };
                slot.push(value);
            }
            Kind::List => {
                let values = inline.map_or_else(|| take_following(usize::MAX), |v| vec![v]);
                slot.extend(values.iter().flat_map(|v| split_list(v)));
            }
            Kind::Multi => {
                let mut values: Vec<String> = inline.into_iter().collect();
                values.extend(take_following(usize::MAX));
                if values.is_empty() {
                    return Err(format!(
                        "--{} requires at least one <{}>",
                        opt.long, opt.value_name
                    ));
                }
                slot.extend(values);
            }
        }
    }

    // Environment fallback for options not given on the command line.
    for (opt, slot) in OPTS.iter().zip(raw.0.iter_mut()) {
        let Some(value) = slot.is_none().then(|| env(opt.env)).flatten() else {
            continue;
        };
        *slot = match opt.kind {
            Kind::Flag => match value.to_ascii_lowercase().as_str() {
                "" | "n" | "no" | "f" | "false" | "off" | "0" => None,
                _ => Some(Vec::new()),
            },
            Kind::Value => Some(vec![value]),
            Kind::List => Some(split_list(&value).collect()),
            Kind::Multi => Some(value.split_whitespace().map(str::to_string).collect()),
        };
    }

    if raw.flag("severity") && raw.flag("severity-exact") {
        return Err("--severity cannot be used with --severity-exact".into());
    }

    let log_level = match raw.value("log-level").as_deref() {
        None | Some("info") => LogLevel::Info,
        Some("error") => LogLevel::Error,
        Some("warn") => LogLevel::Warn,
        Some("debug") => LogLevel::Debug,
        Some("trace") => LogLevel::Trace,
        Some(other) => {
            return Err(format!(
                "invalid --log-level '{other}' [possible values: error, warn, info, debug, trace]"
            ));
        }
    };
    let format = match raw.value("format").as_deref() {
        None | Some("text") => Format::Text,
        Some("json") => Format::Json,
        Some("html") => Format::Html,
        Some(other) => {
            return Err(format!(
                "invalid --format '{other}' [possible values: text, json, html]"
            ));
        }
    };
    let paths = |v: Vec<String>| v.into_iter().map(PathBuf::from).collect();

    Ok(Cli {
        tags: raw.list("tags"),
        tags_exclude: raw.list("tags-exclude"),
        variant: raw.list("variant"),
        filters: raw.list("filters"),
        filters_exclude: raw.list("filters-exclude"),
        severity: raw.value("severity"),
        severity_exact: raw.list("severity-exact"),
        fail_on: raw.value("fail-on"),
        log_level,
        no_parallelization: raw.flag("no-parallelization"),
        no_print_checks: raw.flag("no-print-checks"),
        no_print_passed: raw.flag("no-print-passed"),
        no_print_description: raw.flag("no-print-description"),
        no_print_fix: raw.flag("no-print-fix"),
        no_stats: raw.flag("no-stats"),
        no_colors: raw.flag("no-colors"),
        no_time: raw.flag("no-time"),
        no_skip: raw.flag("no-skip"),
        users: raw.list("user"),
        root: raw.value("root").map(PathBuf::from),
        format,
        convert: raw.list("convert").map(paths),
        output: raw.value("output").map(PathBuf::from),
    })
}

/// `-h` prints one line per option, `--help` the detailed layout followed
/// by [`LONG_HELP`].
fn print_help(long: bool) {
    let usage = |opt: &Opt| {
        let short = opt.short.map_or("    ".to_string(), |c| format!("-{c}, "));
        let value = if opt.kind == Kind::Flag {
            String::new()
        } else {
            format!(" <{}>", opt.value_name)
        };
        format!("{short}--{}{value}", opt.long)
    };
    println!("{ABOUT}\n\nUsage: raudit [OPTIONS]\n\nOptions:");
    if long {
        for opt in OPTS {
            println!(
                "  {}\n          {} [env: {}]",
                usage(opt),
                opt.help,
                opt.env
            );
        }
        println!(
            "  -h, --help\n          Print help (see a summary with '-h')\n  -V, --version\n          Print version\n\n{LONG_HELP}"
        );
    } else {
        let width = OPTS.iter().map(|o| usage(o).len()).max().unwrap_or(0);
        for opt in OPTS {
            println!("  {:width$}  {} [env: {}]", usage(opt), opt.help, opt.env);
        }
        println!(
            "  {:width$}  Print help (see more with '--help')",
            "-h, --help"
        );
        println!("  {:width$}  Print version", "-V, --version");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str], env: &[(&str, &str)]) -> Result<Cli, String> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        parse_from(&args, |name| {
            env.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        })
    }

    #[test]
    fn lists_values_and_flags() {
        let cli = parse(
            &[
                "--tags",
                "a,b",
                "c",
                "--format=json",
                "-o",
                "-",
                "--no-time",
            ],
            &[],
        )
        .unwrap();
        assert_eq!(cli.tags.unwrap(), ["a", "b", "c"]);
        assert_eq!(cli.format, Format::Json);
        assert_eq!(cli.output.unwrap(), PathBuf::from("-"));
        assert!(cli.no_time && !cli.no_stats);
    }

    #[test]
    fn empty_list_and_convert() {
        let cli = parse(&["--tags", "--convert", "a.json", "b.json"], &[]).unwrap();
        assert_eq!(cli.tags.unwrap(), Vec::<String>::new());
        assert_eq!(cli.convert.unwrap().len(), 2);
        assert!(parse(&["--convert"], &[]).is_err());
    }

    #[test]
    fn env_fallback_and_precedence() {
        let env = [
            ("NO_COLORS", "1"),
            ("NO_STATS", "false"),
            ("FILTERS", "X,Y"),
            ("FORMAT", "html"),
        ];
        let cli = parse(&["--format", "text"], &env).unwrap();
        assert!(cli.no_colors && !cli.no_stats);
        assert_eq!(cli.filters.unwrap(), ["X", "Y"]);
        assert_eq!(cli.format, Format::Text);
    }

    #[test]
    fn fail_on() {
        assert_eq!(
            parse(&["--fail-on", "high"], &[]).unwrap().fail_on.unwrap(),
            "high"
        );
        let cli = parse(&[], &[("FAIL_ON", "low")]).unwrap();
        assert_eq!(cli.fail_on.unwrap(), "low");
    }

    #[test]
    fn errors() {
        assert!(parse(&["--nope"], &[]).is_err());
        assert!(parse(&["--format", "xml"], &[]).is_err());
        assert!(parse(&["--severity", "high", "--severity-exact", "low"], &[]).is_err());
        assert!(parse(&["--root"], &[]).is_err());
        assert!(parse(&["--fail-on"], &[]).is_err());
        assert!(parse(&["--no-time=1"], &[]).is_err());
    }
}
