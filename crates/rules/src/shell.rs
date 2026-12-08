//! Interactive shells.
//!
//! Checks the shell configuration, such as the automatic logout of idle
//! sessions.

use raudit_core::check;
use raudit_core::check::Severity;
use raudit_modules::shell;

pub fn add_checks() {
    check::Check::new(
        "SHL_001",
        "Automatic logout from shells is configured",
        Severity::High,
        vec!["shell", "server"],
        shell::check_shell_timeout,
        vec![],
    )
    .with_description("Avoid leaving opened shells, potentially with elevated permissions. Set a readonly `TMOUT` shell variable in `/etc/profile` or any file under `/etc/profile.d/`: `TMOUT=900\nreadonly TMOUT\nexport TMOUT`")
    .with_link("https://wiki.archlinux.org/title/Security#Automatic_logout")
    .with_fix("In `/etc/profile.d/tmout.sh` add `TMOUT=900\nreadonly TMOUT\nexport TMOUT`")
    .register();
}
