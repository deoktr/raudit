use std::fs;
use std::io;
use std::path::Path;

/// Write a report to a file, or to stdout when no path is given.
pub fn write_output(
    output: Option<&Path>,
    write: impl FnOnce(&mut IoWriter) -> std::fmt::Result,
) -> Result<(), String> {
    let (sink, name): (Box<dyn io::Write>, _) = match output {
        Some(path) if path != Path::new("-") => (
            Box::new(
                fs::File::create(path)
                    .map_err(|err| format!("failed to write `{}`: {}", path.display(), err))?,
            ),
            path.display().to_string(),
        ),
        _ => (Box::new(io::stdout().lock()), "stdout".to_string()),
    };

    let mut out = IoWriter {
        inner: io::BufWriter::new(sink),
        error: None,
    };
    let result = write(&mut out)
        .map_err(|_| ())
        .and_then(|()| io::Write::flush(&mut out.inner).map_err(|err| out.error = Some(err)));

    match (result, out.error) {
        (Ok(()), _) => Ok(()),
        // the reader went away, ex: `raudit | head`, nothing left to do
        (Err(()), Some(err)) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        (Err(()), Some(err)) => Err(format!("failed to write `{}`: {}", name, err)),
        (Err(()), None) => Err(format!("failed to write `{}`", name)),
    }
}

/// Adapter streaming formatted text to an [io::Write], keeping the I/O error
/// that [std::fmt::Error] cannot carry.
pub struct IoWriter {
    inner: io::BufWriter<Box<dyn io::Write>>,
    error: Option<io::Error>,
}

impl std::fmt::Write for IoWriter {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        io::Write::write_all(&mut self.inner, s.as_bytes()).map_err(|err| {
            self.error = Some(err);
            std::fmt::Error
        })
    }
}
