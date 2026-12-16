//! Minimal embedder: audit the running host (or the root given as first
//! argument) and print the OCSF JSON report on stdout.
//!
//! ```sh
//! cargo run -p raudit --example embed -- /mnt/image > report.json
//! ```

use std::time::{SystemTime, UNIX_EPOCH};

fn main() -> Result<(), raudit::Error> {
    let root = std::env::args().nth(1).unwrap_or_else(|| "/".to_string());
    let started_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64);

    let report = raudit::Audit::builder().root(root).build()?.run();

    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    println!("{}", report.to_ocsf_json(started_ms, hostname.trim())?);
    Ok(())
}
