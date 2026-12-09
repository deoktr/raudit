//! systemd-coredump.
//!
//! Checks that crashing processes do not leave their memory on disk.

use raudit_core::check;
use raudit_core::check::Severity;
use raudit_modules::coredump;

const CONF: &str = "`/etc/systemd/coredump.conf` (or a drop-in in `/etc/systemd/coredump.conf.d/`)";

pub fn add_checks() {
    check::Check::new(
        "CDM_001",
        "systemd-coredump does not store core dumps",
        Severity::Medium,
        vec!["coredump", "systemd", "server", "workstation"],
        coredump::check_storage_none,
        vec![coredump::init_coredump_config],
    )
    .skip_when(coredump::skip_no_coredump)
    .with_description("Core dumps hold the memory of the crashing process: keys, passwords and decrypted data. systemd-coredump stores them in `/var/lib/systemd/coredump` by default, where they stay after the process exits. `kernel.core_pattern` pipes the dumps to systemd-coredump, which overrides `fs.suid_dumpable` and `ulimit -c` settings. Prevents post-mortem debugging with `coredumpctl`.")
    .with_fix(&format!("Set `Storage=none` in the `[Coredump]` section of {}.", CONF))
    .with_link("https://www.freedesktop.org/software/systemd/man/latest/coredump.conf.html")
    .register();

    check::Check::new(
        "CDM_002",
        "systemd-coredump does not process core dumps",
        Severity::Low,
        vec!["coredump", "systemd", "server", "workstation"],
        coredump::check_process_size_max,
        vec![coredump::init_coredump_config],
    )
    .skip_when(coredump::skip_no_coredump)
    .with_description("With `Storage=none`, systemd-coredump still reads the dump and logs a stack trace to the journal, which can leak memory content. `ProcessSizeMax=0` disables the processing entirely.")
    .with_fix(&format!("Set `ProcessSizeMax=0` in the `[Coredump]` section of {}.", CONF))
    .register();
}
