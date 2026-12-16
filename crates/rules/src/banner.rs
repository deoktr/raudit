//! Login banners.
//!
//! Checks that `/etc/issue`, `/etc/issue.net` and `/etc/motd` do not tell an
//! unauthenticated user which system runs, and that only root can change them.

use raudit_core::Ctx;
use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::{CheckReturn, Severity};
use raudit_modules::{banner, base};

/// Register the check that `path` discloses no system information.
fn add_info_check(
    r: &mut Registry,
    id: &'static str,
    path: &str,
    shown: &str,
    check: check::CheckFn,
) {
    check::Check::new(
        id,
        format!("`{}` does not disclose the system name or version", path),
        Severity::Low,
        vec!["banner", "CIS", "server", "workstation"],
        check,
        vec![],
    )
    .with_description(format!("`{path}` is shown {shown}. The agetty escapes `\\m` (architecture), `\\r` (kernel release), `\\s` (system name, `\\S` the OS pretty name) and `\\v` (kernel version), or the OS name written out, give an attacker the exact platform to pick exploits for. The OS name is the `ID` of `/etc/os-release`, matched as a word case-insensitively. A missing file discloses nothing."))
    .with_fix(format!("Replace the content of `{path}` with a site policy text, without the `\\m`, `\\r`, `\\s`, `\\v` escapes nor the OS name: `echo 'Authorized users only. All activity may be monitored and reported.' > {path}`."))
    .register(r);
}

/// Register the check that only root can change `path`.
fn add_perm_check(r: &mut Registry, id: &'static str, path: &str, check: check::CheckFn) {
    check::Check::new(
        id,
        format!("`{}` is owned by `root:root` with permissions 644 or stricter, or is missing", path),
        Severity::Low,
        vec!["banner", "CIS", "server", "workstation"],
        check,
        vec![],
    )
    .with_description(format!("A user able to write `{path}` can change the text shown to other users around login: fake instructions asking for a password, a misleading legal notice, or escapes disclosing the system. A symlink is followed, `/etc/motd` pointing to `/run/motd.dynamic` on Ubuntu checks the generated file."))
    .with_fix(format!("`chown root:root {path} && chmod 644 {path}`"))
    .register(r);
}

/// Owner `root:root` and mode 0644 or stricter, a missing file passing.
fn root_owned_644(ctx: &Ctx, path: &str) -> CheckReturn {
    check::require_all([
        base::check_file_owner_id_ignore_missing(ctx, path, 0, 0),
        base::check_file_permission_or_stricter_ignore_missing(ctx, path, 0o644),
    ])
}

pub fn add_checks(r: &mut Registry) {
    add_info_check(
        r,
        "BNR_001",
        banner::ISSUE_PATH,
        "on the local consoles, before login",
        |ctx| banner::check_no_system_info(ctx, banner::ISSUE_PATH),
    );
    add_info_check(
        r,
        "BNR_002",
        banner::ISSUE_NET_PATH,
        "to remote users before login, by telnet and by sshd when `Banner` points to it",
        |ctx| banner::check_no_system_info(ctx, banner::ISSUE_NET_PATH),
    );
    add_info_check(
        r,
        "BNR_003",
        banner::MOTD_PATH,
        "after every login",
        |ctx| banner::check_no_system_info(ctx, banner::MOTD_PATH),
    );

    add_perm_check(r, "BNR_101", banner::ISSUE_PATH, |ctx| {
        root_owned_644(ctx, banner::ISSUE_PATH)
    });
    add_perm_check(r, "BNR_102", banner::ISSUE_NET_PATH, |ctx| {
        root_owned_644(ctx, banner::ISSUE_NET_PATH)
    });
    add_perm_check(r, "BNR_103", banner::MOTD_PATH, |ctx| {
        root_owned_644(ctx, banner::MOTD_PATH)
    });
}
