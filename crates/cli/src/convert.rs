use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use raudit::__cli::html::{self, HtmlReport};

/// Convert one or more OCSF JSON files into a single HTML report.
pub fn convert_reports(inputs: &[PathBuf], timestamp: i64) -> Result<String, String> {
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
