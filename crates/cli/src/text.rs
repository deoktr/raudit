//! Human readable output: the list of checks and the stats summary.

use std::fmt::Write;

use raudit::{Finding, Report, Severity, Stats, Status};

use crate::style as consts;
use crate::wrap::wrap_text;

/// Maximum width of a printed line.
const OUTPUT_WIDTH: usize = 100;

/// Prefix of every line belonging to a check.
const CHILD_PREFIX: &str = "| ";

/// Width left for the content of a line belonging to a check.
const CHILD_WIDTH: usize = OUTPUT_WIDTH - CHILD_PREFIX.len();

/// ANSI color of a status, empty when `colored` is false.
fn state_color(colored: bool, status: Status) -> &'static str {
    if !colored {
        return "";
    }
    match status {
        Status::Pass => consts::CHK_PASS_COLOR,
        Status::Fail => consts::CHK_FAIL_COLOR,
        Status::Warning => consts::CHK_WARNING_COLOR,
        _ => consts::CHK_UNKNOWN_COLOR,
    }
}

/// Status label, used when colored output is disabled.
fn state_label(status: Status) -> &'static str {
    match status {
        Status::Pass => "PASS",
        Status::Fail => "FAIL",
        Status::Warning => "WARNING",
        _ => "UNKNOWN",
    }
}

fn severity_color(severity: Severity) -> &'static str {
    match severity {
        Severity::Informational => consts::SEV_INFORMATIONAL_COLOR,
        Severity::Low => consts::SEV_LOW_COLOR,
        Severity::Medium => consts::SEV_MEDIUM_COLOR,
        Severity::High => consts::SEV_HIGH_COLOR,
        _ => consts::SEV_CRITICAL_COLOR,
    }
}

/// Check header: state, ID and severity, e.g. `FAIL [APT_001] [Medium] `.
///
/// Leaves the state color active, the caller must reset it once done.
fn header_prefix(colored: bool, check: &Finding) -> String {
    let status = check.status();
    if colored {
        format!(
            "{}[{}] {}[{}]{} {}",
            state_color(colored, status),
            check.id(),
            severity_color(check.severity()),
            check.severity(),
            consts::RESET_COLOR,
            state_color(colored, status),
        )
    } else {
        format!(
            "{} [{}] [{}] ",
            state_label(status),
            check.id(),
            check.severity()
        )
    }
}

/// Style `text` with an ANSI attribute, or return it as is when colored output
/// is disabled.
fn styled(colored: bool, attribute: &str, reset: &str, text: &str) -> String {
    if colored {
        format!("{}{}{}", attribute, text, reset)
    } else {
        text.to_string()
    }
}

/// Highlight with `CODE_BACKGROUND` the backtick delimited spans of `line`,
/// they wrap commands, file paths and configuration entries.
fn highlight_code(colored: bool, line: &str, in_code: &mut bool) -> String {
    if !colored {
        return line.to_string();
    }

    let mut out = String::with_capacity(line.len());
    let mut rest = line;

    if *in_code {
        out.push_str(consts::CODE_STYLE);
    }

    while let Some((before, after)) = rest.split_once('`') {
        out.push_str(before);

        if *in_code {
            out.push('`');
            out.push_str(consts::RESET_CODE_STYLE);
        } else {
            out.push_str(consts::CODE_STYLE);
            out.push('`');
        }

        *in_code = !*in_code;
        rest = after;
    }

    out.push_str(rest);

    if *in_code {
        out.push_str(consts::RESET_CODE_STYLE);
    }

    out
}

/// Write the check header, wrapping the title to the output width.
fn write_check_header(out: &mut impl Write, colored: bool, check: &Finding) {
    let color = state_color(colored, check.status());
    let reset = if color.is_empty() {
        ""
    } else {
        consts::RESET_COLOR
    };
    let header = format!("{}{}", header_prefix(colored, check), check.title());
    let lines = wrap_text(&header, OUTPUT_WIDTH);

    if let Some((first, rest)) = lines.split_first() {
        let _ = writeln!(out, "{}{}", first, reset);

        for line in rest {
            let _ = writeln!(out, "{}{}{}", color, line, reset);
        }
    }
}

/// Write a line belonging to a check, wrapped to the output width.
fn write_check_line(out: &mut impl Write, colored: bool, text: &str) {
    let prefix = styled(
        colored,
        consts::DIM_COLOR,
        consts::RESET_COLOR,
        CHILD_PREFIX,
    );
    let mut in_code = false;

    for line in wrap_text(text, CHILD_WIDTH) {
        let _ = writeln!(
            out,
            "{}{}",
            prefix,
            highlight_code(colored, &line, &mut in_code)
        );
    }
}

/// Write a check detail, with its label in bold, wrapped to the output width.
fn write_check_detail(out: &mut impl Write, colored: bool, label: &str, text: &str) {
    let label = styled(colored, consts::BOLD_STYLE, consts::RESET_BOLD_STYLE, label);
    write_check_line(out, colored, format!("{} {}", label, text).trim_end());
}

/// Options of the human readable list of checks.
#[derive(Clone, Copy, Debug)]
pub struct TextOptions {
    /// ANSI colors.
    pub colored: bool,
    /// Leave the passed checks out.
    pub skip_passed: bool,
    /// Print the description of the checks not passing.
    pub description: bool,
    /// Print the fix of the failed checks.
    pub fix: bool,
}

impl Default for TextOptions {
    fn default() -> Self {
        TextOptions {
            colored: false,
            skip_passed: false,
            description: true,
            fix: true,
        }
    }
}

/// Append the human readable list of checks to `out`.
pub fn write_checks(report: &Report, out: &mut impl Write, options: &TextOptions) {
    let colored = options.colored;
    let skip_passed = options.skip_passed;
    let no_print_description = !options.description;
    let no_print_fix = !options.fix;

    for check in report.findings() {
        if skip_passed && check.status() == Status::Pass {
            continue;
        }

        write_check_header(out, colored, check);

        let mut add_new_line = false;

        if let Some(message) = check.message() {
            write_check_detail(out, colored, "Result:", message);
            add_new_line = true;
        }

        if check.status() != Status::Pass
            && !no_print_description
            && let Some(description) = check.description()
        {
            write_check_detail(out, colored, "Description:", description);
            add_new_line = true;
        }

        if check.status() == Status::Fail
            && !no_print_fix
            && let Some(fix) = check.fix()
        {
            write_check_detail(out, colored, "Fix:", fix);
            add_new_line = true;
        }

        if check.status() == Status::Fail && check.links().len() > 0 {
            write_check_detail(out, colored, "Links:", "");
            for link in check.links() {
                write_check_line(out, colored, link);
            }
            add_new_line = true;
        }

        if add_new_line {
            let _ = out.write_char('\n');
        }
    }
}

fn format_percent(val: i32, tot: i32) -> String {
    let mut purcent = (val as f32 / tot as f32) * 100.0;
    if purcent.is_nan() {
        purcent = 0.0;
    }
    format!("({:.2}%)", purcent)
}

/// The stats summary.
pub fn render_stats(stats: &Stats, colored: bool) -> String {
    let mut out = String::new();
    let mut pass = format!(
        "\tPass: {:6}/{} {:>9}",
        stats.pass,
        stats.total,
        format_percent(stats.pass, stats.total),
    );
    let mut fail = format!(
        "\tFail: {:6}/{} {:>9}",
        stats.fail,
        stats.total,
        format_percent(stats.fail, stats.total),
    );
    let mut warning = format!(
        "\tWarning: {:3}/{} {:>9}",
        stats.warning,
        stats.total,
        format_percent(stats.warning, stats.total),
    );

    if colored {
        pass = format!("{}{}{}", consts::CHK_PASS_COLOR, pass, consts::RESET_COLOR);
        fail = format!("{}{}{}", consts::CHK_FAIL_COLOR, fail, consts::RESET_COLOR);
        warning = format!(
            "{}{}{}",
            consts::CHK_WARNING_COLOR,
            warning,
            consts::RESET_COLOR
        );
    }

    let _ = write!(
        out,
        "\n\t{}Result:\n{}\n{}\n{}\n",
        if colored { consts::RESET_COLOR } else { "" },
        pass,
        fail,
        warning,
    );

    if stats.fail > 0 {
        let mut critical = format!("\tCritical: {:8}", stats.fail_critical,);
        let mut high = format!("\tHigh: {:12}", stats.fail_high,);
        let mut medium = format!("\tMedium: {:10}", stats.fail_medium,);
        let mut low = format!("\tLow: {:13}", stats.fail_low,);
        let mut informational = format!("\tInformational: {:3}", stats.fail_informational,);

        if colored {
            critical = format!(
                "{}{}{}",
                consts::SEV_CRITICAL_COLOR,
                critical,
                consts::RESET_COLOR
            );
            high = format!("{}{}{}", consts::SEV_HIGH_COLOR, high, consts::RESET_COLOR);
            medium = format!(
                "{}{}{}",
                consts::SEV_MEDIUM_COLOR,
                medium,
                consts::RESET_COLOR
            );
            low = format!("{}{}{}", consts::SEV_LOW_COLOR, low, consts::RESET_COLOR);
            informational = format!(
                "{}{}{}",
                consts::SEV_INFORMATIONAL_COLOR,
                informational,
                consts::RESET_COLOR
            );
        }

        let _ = write!(
            out,
            "\n\tFailed by severity:\n{}\n{}\n{}\n{}\n{}\n",
            critical, high, medium, low, informational
        );
    }
    out.push('\n');
    out
}
