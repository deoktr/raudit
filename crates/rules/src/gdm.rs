//! GNOME Display Manager (GDM).
//!
//! Checks the graphical login configuration of GDM and the GNOME settings
//! of the dconf system databases.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::gdm;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "GDM_001",
        "Automatic GUI login is disabled",
        Severity::Medium,
        vec!["gdm", "workstation"],
        gdm::no_gdm_auto_logon,
        vec![],
    )
    .skip_when(gdm::skip_no_gdm)
    .with_description("Automatic GUI login bypasses authentication, allowing anyone with physical access to gain immediate access to the system.")
    .with_fix("Set `AutomaticLoginEnable=false` (and remove `AutomaticLogin=`) in the `[daemon]` section of `/etc/gdm3/custom.conf` (Ubuntu), `/etc/gdm3/daemon.conf` (Debian) or `/etc/gdm/custom.conf` (RHEL), then restart gdm.")
    .register(r);

    check::Check::new(
        "GDM_002",
        "GDM is not installed",
        Severity::Low,
        vec!["gdm", "CIS", "server"],
        gdm::check_not_installed,
        vec![],
    )
    .with_description("A server has no use for a graphical login: GDM and the graphical stack it pulls in are a large attack surface running as root.")
    .with_fix("On Debian and Ubuntu: `apt purge gdm3`\nOn RHEL: `dnf remove gdm`")
    .register(r);

    check::Check::new(
        "GDM_003",
        "GDM login banner is configured",
        Severity::Low,
        vec!["gdm", "CIS", "workstation"],
        |ctx| {
            gdm::check_keys(ctx, &[
                ("/org/gnome/login-screen/banner-message-enable", gdm::is_true),
                ("/org/gnome/login-screen/banner-message-text", gdm::is_non_empty),
            ])
        },
        vec![gdm::init_dconf],
    )
    .skip_when(gdm::skip_no_gdm)
    .with_description("A warning banner on the login screen informs users of the authorized use of the system and of the monitoring, a prerequisite to prosecute an intrusion in some jurisdictions.")
    .with_fix("In `/etc/dconf/db/gdm.d/01-banner-message` (with `system-db:gdm` in `/etc/dconf/profile/gdm`):\n```\n[org/gnome/login-screen]\nbanner-message-enable=true\nbanner-message-text='Authorized uses only. All activity may be monitored and reported.'\n```\nthen `dconf update`.")
    .with_link("https://help.gnome.org/admin/system-admin-guide/stable/login-banner.html.en")
    .register(r);

    check::Check::new(
        "GDM_004",
        "GDM user list is disabled",
        Severity::Low,
        vec!["gdm", "CIS", "workstation"],
        |ctx| gdm::check_keys(ctx, &[("/org/gnome/login-screen/disable-user-list", gdm::is_true)]),
        vec![gdm::init_dconf],
    )
    .skip_when(gdm::skip_no_gdm)
    .with_description("The login screen lists the user accounts by default, giving half of the credentials to anyone in front of the screen.")
    .with_fix("In `/etc/dconf/db/gdm.d/00-login-screen`:\n```\n[org/gnome/login-screen]\ndisable-user-list=true\n```\nthen `dconf update`.")
    .with_link("https://help.gnome.org/admin/system-admin-guide/stable/login-userlist-disable.html.en")
    .register(r);

    check::Check::new(
        "GDM_005",
        "GNOME screen locks when the session is idle",
        Severity::Medium,
        vec!["gdm", "CIS", "workstation"],
        |ctx| {
            gdm::check_keys(ctx, &[
                ("/org/gnome/desktop/session/idle-delay", gdm::is_idle_delay_ok),
                ("/org/gnome/desktop/screensaver/lock-delay", gdm::is_lock_delay_ok),
            ])
        },
        vec![gdm::init_dconf],
    )
    .skip_when(gdm::skip_no_gdm)
    .with_description("An unattended session stays open to anyone with physical access. The screen saver must start after at most 15 minutes idle (`idle-delay` 1 to 900 seconds) and lock at most 5 seconds later (`lock-delay`).")
    .with_fix("In `/etc/dconf/db/local.d/00-screensaver` (with `system-db:local` in `/etc/dconf/profile/user`):\n```\n[org/gnome/desktop/session]\nidle-delay=uint32 900\n\n[org/gnome/desktop/screensaver]\nlock-delay=uint32 5\n```\nthen `dconf update`.")
    .with_link("https://help.gnome.org/admin/system-admin-guide/stable/desktop-lockscreen.html.en")
    .register(r);

    check::Check::new(
        "GDM_006",
        "GNOME screen lock settings cannot be overridden",
        Severity::Medium,
        vec!["gdm", "CIS", "workstation"],
        |ctx| {
            gdm::check_locked(ctx, &[
                "/org/gnome/desktop/session/idle-delay",
                "/org/gnome/desktop/screensaver/lock-delay",
            ])
        },
        vec![gdm::init_dconf],
    )
    .skip_when(gdm::skip_no_gdm)
    .with_description("Without a lock, every user can change the idle and lock delays of their session, and disable the screen lock.")
    .with_fix("In `/etc/dconf/db/local.d/locks/00-screensaver`:\n```\n/org/gnome/desktop/session/idle-delay\n/org/gnome/desktop/screensaver/lock-delay\n```\nthen `dconf update`.")
    .with_link("https://help.gnome.org/admin/system-admin-guide/stable/dconf-lockdown.html.en")
    .register(r);

    check::Check::new(
        "GDM_007",
        "GNOME automatic mounting of removable media is disabled",
        Severity::Medium,
        vec!["gdm", "CIS", "workstation"],
        |ctx| {
            gdm::check_keys(ctx, &[
                ("/org/gnome/desktop/media-handling/automount", gdm::is_false),
                ("/org/gnome/desktop/media-handling/automount-open", gdm::is_false),
            ])
        },
        vec![gdm::init_dconf],
    )
    .skip_when(gdm::skip_no_gdm)
    .with_description("Mounting a plugged USB drive automatically exposes the kernel filesystem drivers to a crafted image without any user action, and makes copying data out easier.")
    .with_fix("In `/etc/dconf/db/local.d/00-media-automount`:\n```\n[org/gnome/desktop/media-handling]\nautomount=false\nautomount-open=false\n```\nthen `dconf update`.")
    .register(r);

    check::Check::new(
        "GDM_008",
        "GNOME automatic mounting settings cannot be overridden",
        Severity::Medium,
        vec!["gdm", "CIS", "workstation"],
        |ctx| {
            gdm::check_locked(ctx, &[
                "/org/gnome/desktop/media-handling/automount",
                "/org/gnome/desktop/media-handling/automount-open",
            ])
        },
        vec![gdm::init_dconf],
    )
    .skip_when(gdm::skip_no_gdm)
    .with_description("Without a lock, every user can enable the automatic mounting of removable media again.")
    .with_fix("In `/etc/dconf/db/local.d/locks/00-media-automount`:\n```\n/org/gnome/desktop/media-handling/automount\n/org/gnome/desktop/media-handling/automount-open\n```\nthen `dconf update`.")
    .register(r);

    check::Check::new(
        "GDM_009",
        "GNOME autorun of removable media is disabled",
        Severity::Medium,
        vec!["gdm", "CIS", "workstation"],
        |ctx| gdm::check_keys(ctx, &[("/org/gnome/desktop/media-handling/autorun-never", gdm::is_true)]),
        vec![gdm::init_dconf],
    )
    .skip_when(gdm::skip_no_gdm)
    .with_description("Autorun opens or runs the software of an inserted medium, a way to run code from a malicious USB drive.")
    .with_fix("In `/etc/dconf/db/local.d/00-media-autorun`:\n```\n[org/gnome/desktop/media-handling]\nautorun-never=true\n```\nthen `dconf update`.")
    .register(r);

    check::Check::new(
        "GDM_010",
        "GNOME autorun setting cannot be overridden",
        Severity::Medium,
        vec!["gdm", "CIS", "workstation"],
        |ctx| gdm::check_locked(ctx, &["/org/gnome/desktop/media-handling/autorun-never"]),
        vec![gdm::init_dconf],
    )
    .skip_when(gdm::skip_no_gdm)
    .with_description("Without a lock, every user can enable autorun again.")
    .with_fix("In `/etc/dconf/db/local.d/locks/00-media-autorun`:\n```\n/org/gnome/desktop/media-handling/autorun-never\n```\nthen `dconf update`.")
    .register(r);

    check::Check::new(
        "GDM_011",
        "GDM XDMCP is disabled",
        Severity::High,
        vec!["gdm", "CIS", "workstation"],
        gdm::check_xdmcp_disabled,
        vec![],
    )
    .skip_when(gdm::skip_no_gdm)
    .with_description("XDMCP serves graphical logins over the network in clear text: the session, keystrokes and passwords included, can be sniffed and hijacked.")
    .with_fix("Remove `Enable=true` from the `[xdmcp]` section of `/etc/gdm3/custom.conf` (Ubuntu), `/etc/gdm3/daemon.conf` (Debian) or `/etc/gdm/custom.conf` (RHEL), then restart gdm.")
    .register(r);
}
