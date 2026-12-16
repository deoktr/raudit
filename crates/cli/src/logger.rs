//! `log` backend of the command line: one line per message on stderr, with
//! the format and colors rAudit always used.

use log::{Level, LevelFilter, Log, Metadata, Record};

use crate::style;

struct StderrLogger {
    colored: bool,
}

impl Log for StderrLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let level = record.level();
        if self.colored {
            let (color, mark) = match level {
                Level::Error => (style::CHK_FAIL_COLOR, '!'),
                Level::Warn => (style::SEV_MEDIUM_COLOR, '-'),
                Level::Info => (style::CHK_PASS_COLOR, '+'),
                Level::Debug => (style::CHK_WARNING_COLOR, '*'),
                Level::Trace => (style::CHK_WARNING_COLOR, '\''),
            };
            eprintln!("{color}[{mark}] {}\x1b[0m", record.args());
        } else {
            eprintln!("[{level}] {}", record.args());
        }
    }

    fn flush(&self) {}
}

/// Install the logger, once at startup.
pub fn init(level: LevelFilter, colored: bool) {
    if log::set_logger(Box::leak(Box::new(StderrLogger { colored }))).is_ok() {
        log::set_max_level(level);
    }
}
