//! Interactive shells.
//!
//! Checks the shell configuration, such as the automatic logout of idle
//! sessions.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::{base, shell};

pub fn add_checks(r: &mut Registry) {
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
    .register(r);

    check::Check::new(
        "SHL_002",
        "`nologin` is not listed in `/etc/shells`",
        Severity::Low,
        vec!["shell", "CIS", "server", "workstation"],
        shell::check_shells_no_nologin,
        vec![],
    )
    .with_description("`/etc/shells` lists the valid login shells: `chsh`, `pam_shells`, FTP daemons and some sshd setups only accept users whose shell is listed. Listing `nologin` turns the service accounts using it into accounts these services accept.")
    .with_fix("Remove the `nologin` lines from `/etc/shells`.")
    .register(r);

    check::Check::new(
        "SHL_003",
        "`/etc/shells` is owned by `root:root` with permissions 644 or stricter, or is missing",
        Severity::Medium,
        vec!["shell", "CIS", "server", "workstation"],
        |ctx| {
            check::require_all([
                base::check_file_owner_id_ignore_missing(ctx, shell::SHELLS_PATH, 0, 0),
                base::check_file_permission_or_stricter_ignore_missing(ctx, shell::SHELLS_PATH, 0o644),
            ])
        },
        vec![],
    )
    .with_description("A user able to write `/etc/shells` can add a program of their own as a valid login shell, then set it with `chsh`, or let a service account with an unusual shell through `pam_shells`.")
    .with_fix("`chown root:root /etc/shells && chmod 644 /etc/shells`")
    .register(r);
}
