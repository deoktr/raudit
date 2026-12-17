//! Kernel modules loading (`modprobe`).
//!
//! Checks that unused or risky kernel modules are blacklisted, to reduce the
//! kernel attack surface, and that the modprobe configuration is protected.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::{base, modprobe};

// Most kernel CVEs live in drivers and protocol parsers. The danger is that
// many modules are autoloaded on demand, and some autoload triggers are
// reachable by unprivileged users or by physical attack.
//
// Limitations:
//
// The module could also be directly inside the kernel, compiled-in-modules,
// making it's impossible to disable/blacklist and will always be loaded. In
// that case the solution would be to re-compile the kernel. A message is shown
// to the user in that case.
//
// Those measures only protect from attacks as user, not as root. They protect
// from auto-loading of modules on some triggers from user-space like:
// - Using certain syscalls (netlink, sockets, files operations...)
// - Plugging a USB or other device

/// Build the description for a blacklisted module check, at compile time.
macro_rules! description_blacklist {
    ($module:literal, $description:literal $(,)?) => {
        concat!(
            "Prevents the kernel module `",
            $module,
            "` from auto-loading on hardware probe or subsystem request, reducing the attack surface from unused modules that could contain exploitable vulnerabilities. The module remains manually loadable by root if needed. ",
            $description
        )
    };
}

/// Build the description for a disabled module check, at compile time.
macro_rules! description_disabled {
    ($module:literal, $description:literal $(,)?) => {
        concat!(
            "Prohibits the kernel module `",
            $module,
            "` from loading, reducing the attack surface from unused modules that could contain exploitable vulnerabilities. Note that as root it's still possible to update the configuration and load the module. ",
            $description
        )
    };
}

/// Build the remediation text for a blacklisted-module check, at compile time.
macro_rules! fix_blacklist {
    ($module:literal) => {
        concat!(
            "Add entry in `/etc/modprobe.d/blacklist.conf` with: `blacklist ",
            $module,
            "`"
        )
    };
}

/// Build the remediation text for a disabled-module check, at compile time.
macro_rules! fix_disabled {
    ($module:literal) => {
        concat!(
            "Add entry in `/etc/modprobe.d/disabled.conf` with: `install ",
            $module,
            " /bin/true`"
        )
    };
}

pub fn add_checks(r: &mut Registry) {
    // modprobe.d configuration directory and files (KMD_)
    check::Check::new(
        "KMD_001",
        "`/etc/modprobe.d` directory is owned by root",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| base::check_dir_owner_id(ctx, "/etc/modprobe.d", 0, 0),
        vec![],
    )
    .with_description("`/etc/modprobe.d` holds the module loading policy (blacklist, install, options) that every other module check relies on, non-root ownership lets that user rewrite the policy, re-enable disabled modules or inject module options, allowing for local privilege escalation.")
    .with_fix("`chown root:root /etc/modprobe.d`")
    .register(r);

    check::Check::new(
        "KMD_002",
        "`/etc/modprobe.d` directory has permissions 755 or stricter",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| base::check_dir_permission_or_stricter(ctx, "/etc/modprobe.d", 0o755),
        vec![],
    )
    .with_description("`/etc/modprobe.d` holds the module loading policy, group or world writable permissions let unprivileged users drop a config file to override blacklists, re-enable disabled modules or inject module options, allowing for local privilege escalation.")
    .with_fix("`chmod 755 /etc/modprobe.d`")
    .register(r);

    check::Check::new(
        "KMD_003",
        "`/etc/modprobe.d` files are owned by root",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| base::check_dir_files_owner_id(ctx, "/etc/modprobe.d/", 0, 0),
        vec![],
    )
    .with_description("Modprobe reads every `.conf` file in `/etc/modprobe.d` to build the module loading policy, a config file owned by a non-root user lets that user blacklist, re-enable or change options of any module, allowing for local privilege escalation.")
    .with_fix("`chown -R root:root /etc/modprobe.d/*`")
    .register(r);

    check::Check::new(
        "KMD_004",
        "`/etc/modprobe.d` files have permissions 644 or stricter",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| base::check_dir_files_permission_or_stricter(ctx, "/etc/modprobe.d/", 0o644),
        vec![],
    )
    .with_description("Modprobe reads every `.conf` file in `/etc/modprobe.d` to build the module loading policy, a writable config file lets unprivileged users blacklist, re-enable or change options of any module, allowing for local privilege escalation.")
    .with_fix("`chmod -R 644 /etc/modprobe.d/*`")
    .register(r);

    // blacklisted modules
    check::Check::new(
        "KMB_001",
        "Kernel module `amd76x_edac` is blacklisted",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_blacklist(ctx, "amd76x_edac"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_blacklist!(
        "amd76x_edac",
        "Legacy AMD 76x EDAC memory-error reporting driver.",
    ))
    .with_fix(fix_blacklist!("amd76x_edac"))
    .register(r);

    check::Check::new(
        "KMB_002",
        "Kernel module `cdrom` is blacklisted",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_blacklist(ctx, "cdrom"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_blacklist!("cdrom", "CD/DVD drive support."))
    .with_fix(fix_blacklist!("cdrom"))
    .register(r);

    check::Check::new(
        "KMB_003",
        "Kernel module `evbug` is blacklisted",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_blacklist(ctx, "evbug"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_blacklist!(
        "evbug",
        "Logs every input event, debug.",
    ))
    .with_fix(fix_blacklist!("evbug"))
    .register(r);

    check::Check::new(
        "KMB_004",
        "Kernel module `snd_aw2` is blacklisted",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_blacklist(ctx, "snd_aw2"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_blacklist!(
        "snd_aw2",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_blacklist!("snd_aw2"))
    .register(r);

    check::Check::new(
        "KMB_005",
        "Kernel module `snd_intel8x0` is blacklisted",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_blacklist(ctx, "snd_intel8x0"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_blacklist!(
        "snd_intel8x0",
        "Ancient Intel AC97."
    ))
    .with_fix(fix_blacklist!("snd_intel8x0"))
    .register(r);

    check::Check::new(
        "KMB_006",
        "Kernel module `snd_intel8x0m` is blacklisted",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_blacklist(ctx, "snd_intel8x0m"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_blacklist!(
        "snd_intel8x0m",
        "Ancient Intel AC97.",
    ))
    .with_fix(fix_blacklist!("snd_intel8x0m"))
    .register(r);

    check::Check::new(
        "KMB_007",
        "Kernel module `snd_pcsp` is blacklisted",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_blacklist(ctx, "snd_pcsp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_blacklist!("snd_pcsp", "Speaker as sound card."))
    .with_fix(fix_blacklist!("snd_pcsp"))
    .register(r);

    check::Check::new(
        "KMB_008",
        "Kernel module `sr_mod` is blacklisted",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_blacklist(ctx, "sr_mod"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_blacklist!("sr_mod", "CD/DVD drive support."))
    .with_fix(fix_blacklist!("sr_mod"))
    .register(r);

    check::Check::new(
        "KMB_009",
        "Kernel module `usbkbd` is blacklisted",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_blacklist(ctx, "usbkbd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_blacklist!(
        "usbkbd",
        "Legacy boot-protocol drivers superseded by usbhid. Can hijack input at boot.",
    ))
    .with_fix(fix_blacklist!("usbkbd"))
    .register(r);

    check::Check::new(
        "KMB_010",
        "Kernel module `usbmouse` is blacklisted",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_blacklist(ctx, "usbmouse"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_blacklist!(
        "usbmouse",
        "Legacy boot-protocol drivers superseded by usbhid. Can hijack input at boot.",
    ))
    .with_fix(fix_blacklist!("usbmouse"))
    .register(r);

    // disabled modules, grouped by theme with a dedicated ID prefix per theme

    // testing, debug and development-only modules (KMT_)
    check::Check::new(
        "KMT_001",
        "Kernel module `adummy` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "adummy"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "adummy",
        "Dummy ATM / ATM-over-TCP test.",
    ))
    .with_fix(fix_disabled!("adummy"))
    .register(r);

    check::Check::new(
        "KMT_002",
        "Kernel module `atmtcp` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "atmtcp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "atmtcp",
        "Dummy ATM / ATM-over-TCP test.",
    ))
    .with_fix(fix_disabled!("atmtcp"))
    .register(r);

    check::Check::new(
        "KMT_003",
        "Kernel module `comedi_example_test` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "comedi_example_test"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "comedi_example_test",
        "Comedi tests."
    ))
    .with_fix(fix_disabled!("comedi_example_test"))
    .register(r);

    check::Check::new(
        "KMT_004",
        "Kernel module `comedi_test` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "comedi_test"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("comedi_test", "Comedi tests."))
    .with_fix(fix_disabled!("comedi_test"))
    .register(r);

    check::Check::new(
        "KMT_005",
        "Kernel module `dummy_can` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dummy_can"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "dummy_can",
        "Virtual CAN interfaces."
    ))
    .with_fix(fix_disabled!("dummy_can"))
    .register(r);

    check::Check::new(
        "KMT_006",
        "Kernel module `dummy_irq` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dummy_irq"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("dummy_irq", "Fake IRQ generator."))
    .with_fix(fix_disabled!("dummy_irq"))
    .register(r);

    check::Check::new(
        "KMT_007",
        "Kernel module `dvb_dummy_fe` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dvb_dummy_fe"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("dvb_dummy_fe", "Dummy DVB frontend."))
    .with_fix(fix_disabled!("dvb_dummy_fe"))
    .register(r);

    check::Check::new(
        "KMT_008",
        "Kernel module `dwc3_haps` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dwc3_haps"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "dwc3_haps",
        "USB core on FPGA prototype.",
    ))
    .with_fix(fix_disabled!("dwc3_haps"))
    .register(r);

    check::Check::new(
        "KMT_009",
        "Kernel module `ehset` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ehset"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ehset",
        "USB compliance/test drivers.",
    ))
    .with_fix(fix_disabled!("ehset"))
    .register(r);

    check::Check::new(
        "KMT_010",
        "Kernel module `g_zero` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "g_zero"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "g_zero",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("g_zero"))
    .register(r);

    check::Check::new(
        "KMT_011",
        "Kernel module `gadgetfs` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "gadgetfs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "gadgetfs",
        "USB gadget test/userspace.",
    ))
    .with_fix(fix_disabled!("gadgetfs"))
    .register(r);

    check::Check::new(
        "KMT_012",
        "Kernel module `hangcheck_timer` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hangcheck_timer"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hangcheck_timer",
        "Legacy hang detector.",
    ))
    .with_fix(fix_disabled!("hangcheck_timer"))
    .register(r);

    check::Check::new(
        "KMT_013",
        "Kernel module `hci_vhci` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hci_vhci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("hci_vhci", "Virtual bluetooth HCI."))
    .with_fix(fix_disabled!("hci_vhci"))
    .register(r);

    check::Check::new(
        "KMT_014",
        "Kernel module `lvstest` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "lvstest"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "lvstest",
        "USB compliance/test drivers.",
    ))
    .with_fix(fix_disabled!("lvstest"))
    .register(r);

    check::Check::new(
        "KMT_015",
        "Kernel module `mac80211_hwsim` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mac80211_hwsim"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mac80211_hwsim",
        "Software wifi simulator.",
    ))
    .with_fix(fix_disabled!("mac80211_hwsim"))
    .register(r);

    check::Check::new(
        "KMT_016",
        "Kernel module `nfcsim` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nfcsim"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nfcsim", "NFC simulators."))
    .with_fix(fix_disabled!("nfcsim"))
    .register(r);

    check::Check::new(
        "KMT_017",
        "Kernel module `ni_routes_test` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ni_routes_test"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ni_routes_test", "Comedi tests."))
    .with_fix(fix_disabled!("ni_routes_test"))
    .register(r);

    check::Check::new(
        "KMT_018",
        "Kernel module `nosy` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nosy"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nosy", "FireWire traffic sniffer."))
    .with_fix(fix_disabled!("nosy"))
    .register(r);

    check::Check::new(
        "KMT_019",
        "Kernel module `null_blk` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "null_blk"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "null_blk",
        "Null/loop block test devices.",
    ))
    .with_fix(fix_disabled!("null_blk"))
    .register(r);

    check::Check::new(
        "KMT_020",
        "Kernel module `pkcs7_test_key` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pkcs7_test_key"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pkcs7_test_key",
        "Test key for PKCS#7 parser.",
    ))
    .with_fix(fix_disabled!("pkcs7_test_key"))
    .register(r);

    check::Check::new(
        "KMT_021",
        "Kernel module `pktgen` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pktgen"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pktgen",
        "Packet generator, root-only.",
    ))
    .with_fix(fix_disabled!("pktgen"))
    .register(r);

    check::Check::new(
        "KMT_022",
        "Kernel module `pretimeout_panic` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pretimeout_panic"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pretimeout_panic",
        "Watchdog pretimeout panic gov.",
    ))
    .with_fix(fix_disabled!("pretimeout_panic"))
    .register(r);

    check::Check::new(
        "KMT_023",
        "Kernel module `raw_gadget` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "raw_gadget"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "raw_gadget",
        "USB gadget test/userspace.",
    ))
    .with_fix(fix_disabled!("raw_gadget"))
    .register(r);

    check::Check::new(
        "KMT_024",
        "Kernel module `rc_loopback` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "rc_loopback"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("rc_loopback", "IR loopback test."))
    .with_fix(fix_disabled!("rc_loopback"))
    .register(r);

    check::Check::new(
        "KMT_025",
        "Kernel module `snd_aloop` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_aloop"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_aloop",
        "Audio loopback, virtual MIDI.",
    ))
    .with_fix(fix_disabled!("snd_aloop"))
    .register(r);

    check::Check::new(
        "KMT_026",
        "Kernel module `snd_dummy` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_dummy"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_dummy",
        "Dummy/test sound cards."
    ))
    .with_fix(fix_disabled!("snd_dummy"))
    .register(r);

    check::Check::new(
        "KMT_027",
        "Kernel module `snd_pcmtest` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_pcmtest"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_pcmtest",
        "Dummy/test sound cards.",
    ))
    .with_fix(fix_disabled!("snd_pcmtest"))
    .register(r);

    check::Check::new(
        "KMT_028",
        "Kernel module `snd_virmidi` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_virmidi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_virmidi",
        "Audio loopback, virtual MIDI.",
    ))
    .with_fix(fix_disabled!("snd_virmidi"))
    .register(r);

    check::Check::new(
        "KMT_029",
        "Kernel module `softdog` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "softdog"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("softdog", "Software watchdog, test."))
    .with_fix(fix_disabled!("softdog"))
    .register(r);

    check::Check::new(
        "KMT_030",
        "Kernel module `tcrypt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "tcrypt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("tcrypt", "Crypto speed/self test."))
    .with_fix(fix_disabled!("tcrypt"))
    .register(r);

    check::Check::new(
        "KMT_031",
        "Kernel module `usb_debug` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_debug"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("usb_debug", "USB debug gadget."))
    .with_fix(fix_disabled!("usb_debug"))
    .register(r);

    check::Check::new(
        "KMT_032",
        "Kernel module `usbip_core` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usbip_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usbip_core",
        "USB over IP, a network-exposed USB with repeated CVE history.",
    ))
    .with_fix(fix_disabled!("usbip_core"))
    .register(r);

    check::Check::new(
        "KMT_033",
        "Kernel module `usbip_host` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usbip_host"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usbip_host",
        "USB over IP, network-exposed USB with repeated CVE history.",
    ))
    .with_fix(fix_disabled!("usbip_host"))
    .register(r);

    check::Check::new(
        "KMT_034",
        "Kernel module `usbip_vudc` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usbip_vudc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usbip_vudc",
        "USB over IP, network-exposed USB with repeated CVE history.",
    ))
    .with_fix(fix_disabled!("usbip_vudc"))
    .register(r);

    check::Check::new(
        "KMT_035",
        "Kernel module `usbmon` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usbmon"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("usbmon", "USB traffic capture."))
    .with_fix(fix_disabled!("usbmon"))
    .register(r);

    check::Check::new(
        "KMT_036",
        "Kernel module `usbtest` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usbtest"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usbtest",
        "USB compliance/test drivers.",
    ))
    .with_fix(fix_disabled!("usbtest"))
    .register(r);

    check::Check::new(
        "KMT_037",
        "Kernel module `vcan` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "vcan"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vcan", "Virtual CAN interfaces."))
    .with_fix(fix_disabled!("vcan"))
    .register(r);

    check::Check::new(
        "KMT_038",
        "Kernel module `vhci_hcd` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "vhci_hcd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "vhci_hcd",
        "USB over IP, network-exposed USB with repeated CVE history.",
    ))
    .with_fix(fix_disabled!("vhci_hcd"))
    .register(r);

    check::Check::new(
        "KMT_039",
        "Kernel module `vicodec` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "vicodec"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "vicodec",
        "Virtual codec test driver.",
    ))
    .with_fix(fix_disabled!("vicodec"))
    .register(r);

    check::Check::new(
        "KMT_040",
        "Kernel module `vim2m` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "vim2m"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "vim2m",
        "Virtual mem2mem test driver.",
    ))
    .with_fix(fix_disabled!("vim2m"))
    .register(r);

    check::Check::new(
        "KMT_041",
        "Kernel module `vimc` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "vimc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "vimc",
        "Virtual media controller test.",
    ))
    .with_fix(fix_disabled!("vimc"))
    .register(r);

    check::Check::new(
        "KMT_042",
        "Kernel module `virtual_ncidev` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "virtual_ncidev"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("virtual_ncidev", "NFC simulators."))
    .with_fix(fix_disabled!("virtual_ncidev"))
    .register(r);

    check::Check::new(
        "KMT_043",
        "Kernel module `visl` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "visl"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "visl",
        "Stateless decoder test driver.",
    ))
    .with_fix(fix_disabled!("visl"))
    .register(r);

    check::Check::new(
        "KMT_044",
        "Kernel module `vivid` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "vivid"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vivid", "Virtual video test driver."))
    .with_fix(fix_disabled!("vivid"))
    .register(r);

    check::Check::new(
        "KMT_045",
        "Kernel module `vxcan` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "vxcan"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vxcan", "Virtual CAN interfaces."))
    .with_fix(fix_disabled!("vxcan"))
    .register(r);

    check::Check::new(
        "KMT_046",
        "Kernel module `zloop` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "zloop"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "zloop",
        "Null/loop block test devices.",
    ))
    .with_fix(fix_disabled!("zloop"))
    .register(r);

    // AF_ALG crypto userspace interface (KMC_)
    check::Check::new(
        "KMC_001",
        "Kernel module `af_alg` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "af_alg"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("af_alg", "`AF_ALG` core."))
    .with_fix(fix_disabled!("af_alg"))
    .register(r);

    check::Check::new(
        "KMC_002",
        "Kernel module `algif_hash` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "algif_hash"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "algif_hash",
        "`AF_ALG` hash interface."
    ))
    .with_fix(fix_disabled!("algif_hash"))
    .register(r);

    check::Check::new(
        "KMC_003",
        "Kernel module `algif_rng` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "algif_rng"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "algif_rng",
        "`AF_ALG RNG` interface."
    ))
    .with_fix(fix_disabled!("algif_rng"))
    .register(r);

    check::Check::new(
        "KMC_004",
        "Kernel module `algif_skcipher` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "algif_skcipher"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "algif_skcipher",
        "`AF_ALG` symmetric cipher iface.",
    ))
    .with_fix(fix_disabled!("algif_skcipher"))
    .register(r);

    check::Check::new(
        "KMC_005",
        "Kernel module `crypto_user` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "crypto_user"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "crypto_user",
        "Crypto config netlink, root-only.",
    ))
    .with_fix(fix_disabled!("crypto_user"))
    .register(r);

    // niche and legacy network protocols (KMN_)
    check::Check::new(
        "KMN_001",
        "Kernel module `6lowpan` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "6lowpan"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "6lowpan",
        "6LoWPAN header compression.",
    ))
    .with_fix(fix_disabled!("6lowpan"))
    .register(r);

    check::Check::new(
        "KMN_002",
        "Kernel module `6pack` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "6pack"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("6pack", "Ham radio port drivers."))
    .with_fix(fix_disabled!("6pack"))
    .register(r);

    check::Check::new(
        "KMN_003",
        "Kernel module `af_802154` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "af_802154"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("af_802154", "802.15.4 sockets."))
    .with_fix(fix_disabled!("af_802154"))
    .register(r);

    check::Check::new(
        "KMN_004",
        "Kernel module `af_key` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "af_key"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "af_key",
        "PF_KEY for IPsec keying, needed by strongSwan/IPsec.",
    ))
    .with_fix(fix_disabled!("af_key"))
    .register(r);

    check::Check::new(
        "KMN_005",
        "Kernel module `appletalk` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "appletalk"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("appletalk", "AppleTalk."))
    .with_fix(fix_disabled!("appletalk"))
    .register(r);

    check::Check::new(
        "KMN_006",
        "Kernel module `arc_rawmode` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "arc_rawmode"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("arc_rawmode", "ARCnet."))
    .with_fix(fix_disabled!("arc_rawmode"))
    .register(r);

    check::Check::new(
        "KMN_007",
        "Kernel module `arc_rimi` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "arc_rimi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("arc_rimi", "ARCnet."))
    .with_fix(fix_disabled!("arc_rimi"))
    .register(r);

    check::Check::new(
        "KMN_008",
        "Kernel module `arcnet` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "arcnet"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("arcnet", "ARCnet."))
    .with_fix(fix_disabled!("arcnet"))
    .register(r);

    check::Check::new(
        "KMN_009",
        "Kernel module `arp_tables` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "arp_tables"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("arp_tables", "Legacy iptables backend. Only safe to disable with nftables-only firewall, breaks Docker with iptables-legacy."))
    .with_fix(fix_disabled!("arp_tables"))
    .register(r);

    check::Check::new(
        "KMN_010",
        "Kernel module `arptable_filter` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "arptable_filter"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("arptable_filter", "Legacy iptables backend. Only safe to disable with nftables-only firewall, breaks Docker with iptables-legacy."))
    .with_fix(fix_disabled!("arptable_filter"))
    .register(r);

    check::Check::new(
        "KMN_011",
        "Kernel module `atm` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "atm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("atm", "ATM core."))
    .with_fix(fix_disabled!("atm"))
    .register(r);

    check::Check::new(
        "KMN_012",
        "Kernel module `avmfritz` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "avmfritz"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "avmfritz",
        "ISDN driver, legacy telephony.",
    ))
    .with_fix(fix_disabled!("avmfritz"))
    .register(r);

    check::Check::new(
        "KMN_013",
        "Kernel module `ax25` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ax25"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ax25", "AX.25 link layer."))
    .with_fix(fix_disabled!("ax25"))
    .register(r);

    check::Check::new(
        "KMN_014",
        "Kernel module `batman_adv` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "batman_adv"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("batman_adv", "B.A.T.M.A.N. mesh."))
    .with_fix(fix_disabled!("batman_adv"))
    .register(r);

    check::Check::new(
        "KMN_015",
        "Kernel module `baycom_par` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "baycom_par"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "baycom_par",
        "Ham radio port drivers.",
    ))
    .with_fix(fix_disabled!("baycom_par"))
    .register(r);

    check::Check::new(
        "KMN_016",
        "Kernel module `baycom_ser_fdx` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "baycom_ser_fdx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "baycom_ser_fdx",
        "Ham radio port drivers.",
    ))
    .with_fix(fix_disabled!("baycom_ser_fdx"))
    .register(r);

    check::Check::new(
        "KMN_017",
        "Kernel module `baycom_ser_hdx` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "baycom_ser_hdx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "baycom_ser_hdx",
        "Ham radio port drivers.",
    ))
    .with_fix(fix_disabled!("baycom_ser_hdx"))
    .register(r);

    check::Check::new(
        "KMN_018",
        "Kernel module `bpqether` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "bpqether"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("bpqether", "Ham radio port drivers."))
    .with_fix(fix_disabled!("bpqether"))
    .register(r);

    check::Check::new(
        "KMN_019",
        "Kernel module `br2684` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "br2684"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("br2684", "ATM protocols."))
    .with_fix(fix_disabled!("br2684"))
    .register(r);

    check::Check::new(
        "KMN_020",
        "Kernel module `c_can` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "c_can"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "c_can",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("c_can"))
    .register(r);

    check::Check::new(
        "KMN_021",
        "Kernel module `c_can_pci` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "c_can_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "c_can_pci",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("c_can_pci"))
    .register(r);

    check::Check::new(
        "KMN_022",
        "Kernel module `c_can_platform` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "c_can_platform"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "c_can_platform",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("c_can_platform"))
    .register(r);

    check::Check::new(
        "KMN_023",
        "Kernel module `caif` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "caif"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "caif",
        "ST-Ericsson modem protocol, autoloadable.",
    ))
    .with_fix(fix_disabled!("caif"))
    .register(r);

    check::Check::new(
        "KMN_024",
        "Kernel module `caif_socket` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "caif_socket"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "caif_socket",
        "ST-Ericsson modem protocol, autoloadable.",
    ))
    .with_fix(fix_disabled!("caif_socket"))
    .register(r);

    check::Check::new(
        "KMN_025",
        "Kernel module `caif_usb` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "caif_usb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "caif_usb",
        "ST-Ericsson modem protocol, autoloadable.",
    ))
    .with_fix(fix_disabled!("caif_usb"))
    .register(r);

    check::Check::new(
        "KMN_026",
        "Kernel module `can` is disabled",
        Severity::High,
        vec!["module", "STIG", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "can"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "can",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("can"))
    .register(r);

    check::Check::new(
        "KMN_027",
        "Kernel module `can327` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "can327"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "can327",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("can327"))
    .register(r);

    check::Check::new(
        "KMN_028",
        "Kernel module `can_bcm` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "can_bcm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "can_bcm",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("can_bcm"))
    .register(r);

    check::Check::new(
        "KMN_029",
        "Kernel module `can_dev` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "can_dev"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "can_dev",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("can_dev"))
    .register(r);

    check::Check::new(
        "KMN_030",
        "Kernel module `can_gw` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "can_gw"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "can_gw",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("can_gw"))
    .register(r);

    check::Check::new(
        "KMN_031",
        "Kernel module `can_isotp` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "can_isotp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "can_isotp",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("can_isotp"))
    .register(r);

    check::Check::new(
        "KMN_032",
        "Kernel module `can_j1939` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "can_j1939"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "can_j1939",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("can_j1939"))
    .register(r);

    check::Check::new(
        "KMN_033",
        "Kernel module `can_raw` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "can_raw"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "can_raw",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("can_raw"))
    .register(r);

    check::Check::new(
        "KMN_034",
        "Kernel module `capmode` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "capmode"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("capmode", "ARCnet."))
    .with_fix(fix_disabled!("capmode"))
    .register(r);

    check::Check::new(
        "KMN_035",
        "Kernel module `cc770` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cc770"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cc770",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("cc770"))
    .register(r);

    check::Check::new(
        "KMN_036",
        "Kernel module `cc770_isa` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cc770_isa"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cc770_isa",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("cc770_isa"))
    .register(r);

    check::Check::new(
        "KMN_037",
        "Kernel module `cc770_platform` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cc770_platform"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cc770_platform",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("cc770_platform"))
    .register(r);

    check::Check::new(
        "KMN_038",
        "Kernel module `chnl_net` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "chnl_net"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "chnl_net",
        "ST-Ericsson modem protocol, autoloadable.",
    ))
    .with_fix(fix_disabled!("chnl_net"))
    .register(r);

    check::Check::new(
        "KMN_039",
        "Kernel module `clip` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "clip"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("clip", "ATM protocols."))
    .with_fix(fix_disabled!("clip"))
    .register(r);

    check::Check::new(
        "KMN_040",
        "Kernel module `com20020` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "com20020"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("com20020", "ARCnet."))
    .with_fix(fix_disabled!("com20020"))
    .register(r);

    check::Check::new(
        "KMN_041",
        "Kernel module `com20020_cs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "com20020_cs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("com20020_cs", "ARCnet."))
    .with_fix(fix_disabled!("com20020_cs"))
    .register(r);

    check::Check::new(
        "KMN_042",
        "Kernel module `com20020_pci` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "com20020_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("com20020_pci", "ARCnet."))
    .with_fix(fix_disabled!("com20020_pci"))
    .register(r);

    check::Check::new(
        "KMN_043",
        "Kernel module `com90io` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "com90io"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("com90io", "ARCnet."))
    .with_fix(fix_disabled!("com90io"))
    .register(r);

    check::Check::new(
        "KMN_044",
        "Kernel module `com90xx` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "com90xx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("com90xx", "ARCnet."))
    .with_fix(fix_disabled!("com90xx"))
    .register(r);

    check::Check::new(
        "KMN_045",
        "Kernel module `ctucanfd` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ctucanfd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ctucanfd",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("ctucanfd"))
    .register(r);

    check::Check::new(
        "KMN_046",
        "Kernel module `ctucanfd_pci` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ctucanfd_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ctucanfd_pci",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("ctucanfd_pci"))
    .register(r);

    check::Check::new(
        "KMN_047",
        "Kernel module `cxacru` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cxacru"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("cxacru", "ADSL modem drivers."))
    .with_fix(fix_disabled!("cxacru"))
    .register(r);

    check::Check::new(
        "KMN_048",
        "Kernel module `dccp` is disabled",
        Severity::High,
        vec!["module", "CIS", "STIG", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dccp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "dccp",
        "DCCP transport, autoloadable. Removed from recent kernels.",
    ))
    .with_fix(fix_disabled!("dccp"))
    .register(r);

    check::Check::new(
        "KMN_049",
        "Kernel module `decnet` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "decnet"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "decnet",
        "Removed upstream, keep for old kernels.",
    ))
    .with_fix(fix_disabled!("decnet"))
    .register(r);

    check::Check::new(
        "KMN_050",
        "Kernel module `defxx` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "defxx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("defxx", "FDDI."))
    .with_fix(fix_disabled!("defxx"))
    .register(r);

    check::Check::new(
        "KMN_051",
        "Kernel module `dsa_core` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "dsa_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "dsa_core",
        "Switch chip offload, embedded.",
    ))
    .with_fix(fix_disabled!("dsa_core"))
    .register(r);

    check::Check::new(
        "KMN_052",
        "Kernel module `econet` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "econet"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "econet",
        "Removed upstream, keep for old kernels.",
    ))
    .with_fix(fix_disabled!("econet"))
    .register(r);

    check::Check::new(
        "KMN_053",
        "Kernel module `ems_pci` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ems_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ems_pci",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("ems_pci"))
    .register(r);

    check::Check::new(
        "KMN_054",
        "Kernel module `ems_pcmcia` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ems_pcmcia"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ems_pcmcia",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("ems_pcmcia"))
    .register(r);

    check::Check::new(
        "KMN_055",
        "Kernel module `ems_usb` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ems_usb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ems_usb",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("ems_usb"))
    .register(r);

    check::Check::new(
        "KMN_056",
        "Kernel module `eni` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "eni"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("eni", "ATM NIC drivers."))
    .with_fix(fix_disabled!("eni"))
    .register(r);

    check::Check::new(
        "KMN_057",
        "Kernel module `esd_402_pci` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "esd_402_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "esd_402_pci",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("esd_402_pci"))
    .register(r);

    check::Check::new(
        "KMN_058",
        "Kernel module `esd_usb` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "esd_usb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "esd_usb",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("esd_usb"))
    .register(r);

    check::Check::new(
        "KMN_059",
        "Kernel module `etas_es58x` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "etas_es58x"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "etas_es58x",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("etas_es58x"))
    .register(r);

    check::Check::new(
        "KMN_060",
        "Kernel module `f81601` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "f81601"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "f81601",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("f81601"))
    .register(r);

    check::Check::new(
        "KMN_061",
        "Kernel module `f81604` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "f81604"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "f81604",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("f81604"))
    .register(r);

    check::Check::new(
        "KMN_062",
        "Kernel module `farsync` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "farsync"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("farsync", "Synchronous WAN cards."))
    .with_fix(fix_disabled!("farsync"))
    .register(r);

    check::Check::new(
        "KMN_063",
        "Kernel module `fdp` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "fdp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("fdp", "NFC reader drivers."))
    .with_fix(fix_disabled!("fdp"))
    .register(r);

    check::Check::new(
        "KMN_064",
        "Kernel module `fdp_i2c` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "fdp_i2c"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("fdp_i2c", "NFC reader drivers."))
    .with_fix(fix_disabled!("fdp_i2c"))
    .register(r);

    check::Check::new(
        "KMN_065",
        "Kernel module `fore_200e` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "fore_200e"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("fore_200e", "ATM NIC drivers."))
    .with_fix(fix_disabled!("fore_200e"))
    .register(r);

    check::Check::new(
        "KMN_066",
        "Kernel module `fou` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "fou"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("fou", "Foo-over-UDP encapsulation."))
    .with_fix(fix_disabled!("fou"))
    .register(r);

    check::Check::new(
        "KMN_067",
        "Kernel module `fou6` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "fou6"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("fou6", "Foo-over-UDP encapsulation."))
    .with_fix(fix_disabled!("fou6"))
    .register(r);

    check::Check::new(
        "KMN_068",
        "Kernel module `gs_usb` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "gs_usb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "gs_usb",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("gs_usb"))
    .register(r);

    check::Check::new(
        "KMN_069",
        "Kernel module `hci` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hci",
        "NFC core, autoloadable via `socket(AF_NFC)`.",
    ))
    .with_fix(fix_disabled!("hci"))
    .register(r);

    check::Check::new(
        "KMN_070",
        "Kernel module `hdlc` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hdlc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("hdlc", "Synchronous WAN cards."))
    .with_fix(fix_disabled!("hdlc"))
    .register(r);

    check::Check::new(
        "KMN_071",
        "Kernel module `hdlc_cisco` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hdlc_cisco"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hdlc_cisco",
        "Synchronous WAN cards."
    ))
    .with_fix(fix_disabled!("hdlc_cisco"))
    .register(r);

    check::Check::new(
        "KMN_072",
        "Kernel module `hdlc_fr` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hdlc_fr"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("hdlc_fr", "Synchronous WAN cards."))
    .with_fix(fix_disabled!("hdlc_fr"))
    .register(r);

    check::Check::new(
        "KMN_073",
        "Kernel module `hdlc_ppp` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hdlc_ppp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("hdlc_ppp", "Synchronous WAN cards."))
    .with_fix(fix_disabled!("hdlc_ppp"))
    .register(r);

    check::Check::new(
        "KMN_074",
        "Kernel module `hdlc_raw` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hdlc_raw"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("hdlc_raw", "Synchronous WAN cards."))
    .with_fix(fix_disabled!("hdlc_raw"))
    .register(r);

    check::Check::new(
        "KMN_075",
        "Kernel module `hdlc_raw_eth` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hdlc_raw_eth"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hdlc_raw_eth",
        "Synchronous WAN cards.",
    ))
    .with_fix(fix_disabled!("hdlc_raw_eth"))
    .register(r);

    check::Check::new(
        "KMN_076",
        "Kernel module `hdlc_x25` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hdlc_x25"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("hdlc_x25", "Synchronous WAN cards."))
    .with_fix(fix_disabled!("hdlc_x25"))
    .register(r);

    check::Check::new(
        "KMN_077",
        "Kernel module `hdlcdrv` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hdlcdrv"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("hdlcdrv", "Ham radio port drivers."))
    .with_fix(fix_disabled!("hdlcdrv"))
    .register(r);

    check::Check::new(
        "KMN_078",
        "Kernel module `he` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "he"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("he", "ATM NIC drivers."))
    .with_fix(fix_disabled!("he"))
    .register(r);

    check::Check::new(
        "KMN_079",
        "Kernel module `hfcmulti` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hfcmulti"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hfcmulti",
        "ISDN driver, legacy telephony.",
    ))
    .with_fix(fix_disabled!("hfcmulti"))
    .register(r);

    check::Check::new(
        "KMN_080",
        "Kernel module `hfcpci` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hfcpci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hfcpci",
        "ISDN driver, legacy telephony.",
    ))
    .with_fix(fix_disabled!("hfcpci"))
    .register(r);

    check::Check::new(
        "KMN_081",
        "Kernel module `hfcsusb` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hfcsusb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hfcsusb",
        "ISDN driver, legacy telephony.",
    ))
    .with_fix(fix_disabled!("hfcsusb"))
    .register(r);

    check::Check::new(
        "KMN_082",
        "Kernel module `hi311x` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hi311x"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hi311x",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("hi311x"))
    .register(r);

    check::Check::new(
        "KMN_083",
        "Kernel module `hsr` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "hsr"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hsr",
        "IEC 62439-3 industrial redundancy.",
    ))
    .with_fix(fix_disabled!("hsr"))
    .register(r);

    check::Check::new(
        "KMN_084",
        "Kernel module `idt77252` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "idt77252"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("idt77252", "ATM NIC drivers."))
    .with_fix(fix_disabled!("idt77252"))
    .register(r);

    check::Check::new(
        "KMN_085",
        "Kernel module `ieee802154` is disabled",
        Severity::High,
        vec!["module", "STIG", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ieee802154"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ieee802154", "802.15.4 stack."))
    .with_fix(fix_disabled!("ieee802154"))
    .register(r);

    check::Check::new(
        "KMN_086",
        "Kernel module `ieee802154_6lowpan` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ieee802154_6lowpan"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ieee802154_6lowpan",
        "802.15.4 stack.",
    ))
    .with_fix(fix_disabled!("ieee802154_6lowpan"))
    .register(r);

    check::Check::new(
        "KMN_087",
        "Kernel module `ieee802154_socket` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ieee802154_socket"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ieee802154_socket",
        "802.15.4 stack."
    ))
    .with_fix(fix_disabled!("ieee802154_socket"))
    .register(r);

    check::Check::new(
        "KMN_088",
        "Kernel module `ife` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ife"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ife", "Inter-FE protocol."))
    .with_fix(fix_disabled!("ife"))
    .register(r);

    check::Check::new(
        "KMN_089",
        "Kernel module `ifi_canfd` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ifi_canfd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ifi_canfd",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("ifi_canfd"))
    .register(r);

    check::Check::new(
        "KMN_090",
        "Kernel module `ila` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ila"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ila",
        "IPv6 identifier-locator addressing.",
    ))
    .with_fix(fix_disabled!("ila"))
    .register(r);

    check::Check::new(
        "KMN_091",
        "Kernel module `ip_tables` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ip_tables"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ip_tables", "Legacy iptables backend. Only safe to disable with nftables-only firewall, breaks Docker with iptables-legacy."))
    .with_fix(fix_disabled!("ip_tables"))
    .register(r);

    check::Check::new(
        "KMN_092",
        "Kernel module `iphase` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "iphase"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("iphase", "ATM NIC drivers."))
    .with_fix(fix_disabled!("iphase"))
    .register(r);

    check::Check::new(
        "KMN_093",
        "Kernel module `ipx` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ipx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ipx",
        "Removed upstream, keep for old kernels.",
    ))
    .with_fix(fix_disabled!("ipx"))
    .register(r);

    check::Check::new(
        "KMN_094",
        "Kernel module `irda` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "irda"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "irda",
        "Removed upstream, keep for old kernels.",
    ))
    .with_fix(fix_disabled!("irda"))
    .register(r);

    check::Check::new(
        "KMN_095",
        "Kernel module `isdnhdlc` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "isdnhdlc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "isdnhdlc",
        "ISDN driver, legacy telephony.",
    ))
    .with_fix(fix_disabled!("isdnhdlc"))
    .register(r);

    check::Check::new(
        "KMN_096",
        "Kernel module `janz_ican3` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "janz_ican3"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "janz_ican3",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("janz_ican3"))
    .register(r);

    check::Check::new(
        "KMN_097",
        "Kernel module `kcm` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "kcm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "kcm",
        "Kernel Connection Multiplexor.",
    ))
    .with_fix(fix_disabled!("kcm"))
    .register(r);

    check::Check::new(
        "KMN_098",
        "Kernel module `kvaser_pci` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "kvaser_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "kvaser_pci",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("kvaser_pci"))
    .register(r);

    check::Check::new(
        "KMN_099",
        "Kernel module `kvaser_pciefd` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "kvaser_pciefd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "kvaser_pciefd",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("kvaser_pciefd"))
    .register(r);

    check::Check::new(
        "KMN_100",
        "Kernel module `kvaser_usb` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "kvaser_usb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "kvaser_usb",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("kvaser_usb"))
    .register(r);

    check::Check::new(
        "KMN_101",
        "Kernel module `l1oip` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "l1oip"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "l1oip",
        "ISDN driver, legacy telephony.",
    ))
    .with_fix(fix_disabled!("l1oip"))
    .register(r);

    check::Check::new(
        "KMN_102",
        "Kernel module `l2tp_core` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "l2tp_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "l2tp_core",
        "L2TP VPN, also ISP PPPoE tunnels.",
    ))
    .with_fix(fix_disabled!("l2tp_core"))
    .register(r);

    check::Check::new(
        "KMN_103",
        "Kernel module `l2tp_debugfs` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "l2tp_debugfs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "l2tp_debugfs",
        "L2TP VPN, also ISP PPPoE tunnels.",
    ))
    .with_fix(fix_disabled!("l2tp_debugfs"))
    .register(r);

    check::Check::new(
        "KMN_104",
        "Kernel module `l2tp_eth` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "l2tp_eth"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "l2tp_eth",
        "L2TP VPN, also ISP PPPoE tunnels.",
    ))
    .with_fix(fix_disabled!("l2tp_eth"))
    .register(r);

    check::Check::new(
        "KMN_105",
        "Kernel module `l2tp_ip` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "l2tp_ip"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "l2tp_ip",
        "L2TP VPN, also ISP PPPoE tunnels.",
    ))
    .with_fix(fix_disabled!("l2tp_ip"))
    .register(r);

    check::Check::new(
        "KMN_106",
        "Kernel module `l2tp_ip6` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "l2tp_ip6"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "l2tp_ip6",
        "L2TP VPN, also ISP PPPoE tunnels.",
    ))
    .with_fix(fix_disabled!("l2tp_ip6"))
    .register(r);

    check::Check::new(
        "KMN_107",
        "Kernel module `l2tp_netlink` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "l2tp_netlink"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "l2tp_netlink",
        "L2TP VPN, also ISP PPPoE tunnels.",
    ))
    .with_fix(fix_disabled!("l2tp_netlink"))
    .register(r);

    check::Check::new(
        "KMN_108",
        "Kernel module `l2tp_ppp` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "l2tp_ppp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "l2tp_ppp",
        "L2TP VPN, also ISP PPPoE tunnels.",
    ))
    .with_fix(fix_disabled!("l2tp_ppp"))
    .register(r);

    check::Check::new(
        "KMN_109",
        "Kernel module `lanai` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "lanai"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("lanai", "ATM NIC drivers."))
    .with_fix(fix_disabled!("lanai"))
    .register(r);

    check::Check::new(
        "KMN_110",
        "Kernel module `lapb` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "lapb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("lapb", "LAPB, X.25 layer 2."))
    .with_fix(fix_disabled!("lapb"))
    .register(r);

    check::Check::new(
        "KMN_111",
        "Kernel module `lapbether` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "lapbether"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("lapbether", "Synchronous WAN cards."))
    .with_fix(fix_disabled!("lapbether"))
    .register(r);

    check::Check::new(
        "KMN_112",
        "Kernel module `lec` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "lec"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("lec", "ATM protocols."))
    .with_fix(fix_disabled!("lec"))
    .register(r);

    check::Check::new(
        "KMN_113",
        "Kernel module `mISDN_core` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mISDN_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mISDN_core",
        "ISDN driver, legacy telephony.",
    ))
    .with_fix(fix_disabled!("mISDN_core"))
    .register(r);

    check::Check::new(
        "KMN_114",
        "Kernel module `mISDN_dsp` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mISDN_dsp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mISDN_dsp",
        "ISDN driver, legacy telephony.",
    ))
    .with_fix(fix_disabled!("mISDN_dsp"))
    .register(r);

    check::Check::new(
        "KMN_115",
        "Kernel module `mISDNinfineon` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mISDNinfineon"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mISDNinfineon",
        "ISDN driver, legacy telephony.",
    ))
    .with_fix(fix_disabled!("mISDNinfineon"))
    .register(r);

    check::Check::new(
        "KMN_116",
        "Kernel module `mISDNipac` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mISDNipac"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mISDNipac",
        "ISDN driver, legacy telephony.",
    ))
    .with_fix(fix_disabled!("mISDNipac"))
    .register(r);

    check::Check::new(
        "KMN_117",
        "Kernel module `mISDNisar` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mISDNisar"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mISDNisar",
        "ISDN driver, legacy telephony.",
    ))
    .with_fix(fix_disabled!("mISDNisar"))
    .register(r);

    check::Check::new(
        "KMN_118",
        "Kernel module `m_can` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "m_can"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "m_can",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("m_can"))
    .register(r);

    check::Check::new(
        "KMN_119",
        "Kernel module `m_can_pci` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "m_can_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "m_can_pci",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("m_can_pci"))
    .register(r);

    check::Check::new(
        "KMN_120",
        "Kernel module `m_can_platform` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "m_can_platform"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "m_can_platform",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("m_can_platform"))
    .register(r);

    check::Check::new(
        "KMN_121",
        "Kernel module `mac802154` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mac802154"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("mac802154", "802.15.4 stack."))
    .with_fix(fix_disabled!("mac802154"))
    .register(r);

    check::Check::new(
        "KMN_122",
        "Kernel module `mcba_usb` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mcba_usb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mcba_usb",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("mcba_usb"))
    .register(r);

    check::Check::new(
        "KMN_123",
        "Kernel module `mcp251xfd` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mcp251xfd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mcp251xfd",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("mcp251xfd"))
    .register(r);

    check::Check::new(
        "KMN_124",
        "Kernel module `mei_phy` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mei_phy"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("mei_phy", "NFC reader drivers."))
    .with_fix(fix_disabled!("mei_phy"))
    .register(r);

    check::Check::new(
        "KMN_125",
        "Kernel module `microread` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "microread"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("microread", "NFC reader drivers."))
    .with_fix(fix_disabled!("microread"))
    .register(r);

    check::Check::new(
        "KMN_126",
        "Kernel module `microread_i2c` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "microread_i2c"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "microread_i2c",
        "NFC reader drivers."
    ))
    .with_fix(fix_disabled!("microread_i2c"))
    .register(r);

    check::Check::new(
        "KMN_127",
        "Kernel module `microread_mei` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "microread_mei"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "microread_mei",
        "NFC reader drivers."
    ))
    .with_fix(fix_disabled!("microread_mei"))
    .register(r);

    check::Check::new(
        "KMN_128",
        "Kernel module `mkiss` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mkiss"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("mkiss", "Ham radio port drivers."))
    .with_fix(fix_disabled!("mkiss"))
    .register(r);

    check::Check::new(
        "KMN_129",
        "Kernel module `mpls_gso` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "mpls_gso"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("mpls_gso", "MPLS."))
    .with_fix(fix_disabled!("mpls_gso"))
    .register(r);

    check::Check::new(
        "KMN_130",
        "Kernel module `mpls_iptunnel` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "mpls_iptunnel"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("mpls_iptunnel", "MPLS."))
    .with_fix(fix_disabled!("mpls_iptunnel"))
    .register(r);

    check::Check::new(
        "KMN_131",
        "Kernel module `mpls_router` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "mpls_router"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("mpls_router", "MPLS."))
    .with_fix(fix_disabled!("mpls_router"))
    .register(r);

    check::Check::new(
        "KMN_132",
        "Kernel module `mpoa` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mpoa"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("mpoa", "ATM protocols."))
    .with_fix(fix_disabled!("mpoa"))
    .register(r);

    check::Check::new(
        "KMN_133",
        "Kernel module `n_gsm` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "n_gsm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "n_gsm",
        "GSM 07.10 mux line discipline, cellular modems.",
    ))
    .with_fix(fix_disabled!("n_gsm"))
    .register(r);

    check::Check::new(
        "KMN_134",
        "Kernel module `n_hdlc` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "n_hdlc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("n_hdlc", "HDLC line discipline."))
    .with_fix(fix_disabled!("n_hdlc"))
    .register(r);

    check::Check::new(
        "KMN_135",
        "Kernel module `nci` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nci",
        "NFC core, autoloadable via `socket(AF_NFC)`.",
    ))
    .with_fix(fix_disabled!("nci"))
    .register(r);

    check::Check::new(
        "KMN_136",
        "Kernel module `nci_spi` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nci_spi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nci_spi",
        "NFC core, autoloadable via `socket(AF_NFC)`.",
    ))
    .with_fix(fix_disabled!("nci_spi"))
    .register(r);

    check::Check::new(
        "KMN_137",
        "Kernel module `nci_uart` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nci_uart"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nci_uart",
        "NFC core, autoloadable via `socket(AF_NFC)`.",
    ))
    .with_fix(fix_disabled!("nci_uart"))
    .register(r);

    check::Check::new(
        "KMN_138",
        "Kernel module `nct6694_canfd` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nct6694_canfd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nct6694_canfd",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("nct6694_canfd"))
    .register(r);

    check::Check::new(
        "KMN_139",
        "Kernel module `netjet` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "netjet"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "netjet",
        "ISDN driver, legacy telephony.",
    ))
    .with_fix(fix_disabled!("netjet"))
    .register(r);

    check::Check::new(
        "KMN_140",
        "Kernel module `netrom` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "netrom"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("netrom", "NET/ROM."))
    .with_fix(fix_disabled!("netrom"))
    .register(r);

    check::Check::new(
        "KMN_141",
        "Kernel module `nfc` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nfc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nfc",
        "NFC core, autoloadable via `socket(AF_NFC)`.",
    ))
    .with_fix(fix_disabled!("nfc"))
    .register(r);

    check::Check::new(
        "KMN_142",
        "Kernel module `nfc_digital` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nfc_digital"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nfc_digital",
        "NFC core, autoloadable via `socket(AF_NFC)`.",
    ))
    .with_fix(fix_disabled!("nfc_digital"))
    .register(r);

    check::Check::new(
        "KMN_143",
        "Kernel module `nfcmrvl` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nfcmrvl"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nfcmrvl", "NFC reader drivers."))
    .with_fix(fix_disabled!("nfcmrvl"))
    .register(r);

    check::Check::new(
        "KMN_144",
        "Kernel module `nfcmrvl_i2c` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nfcmrvl_i2c"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nfcmrvl_i2c", "NFC reader drivers."))
    .with_fix(fix_disabled!("nfcmrvl_i2c"))
    .register(r);

    check::Check::new(
        "KMN_145",
        "Kernel module `nfcmrvl_spi` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nfcmrvl_spi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nfcmrvl_spi", "NFC reader drivers."))
    .with_fix(fix_disabled!("nfcmrvl_spi"))
    .register(r);

    check::Check::new(
        "KMN_146",
        "Kernel module `nfcmrvl_uart` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nfcmrvl_uart"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nfcmrvl_uart", "NFC reader drivers."))
    .with_fix(fix_disabled!("nfcmrvl_uart"))
    .register(r);

    check::Check::new(
        "KMN_147",
        "Kernel module `nfcmrvl_usb` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nfcmrvl_usb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nfcmrvl_usb", "NFC reader drivers."))
    .with_fix(fix_disabled!("nfcmrvl_usb"))
    .register(r);

    check::Check::new(
        "KMN_148",
        "Kernel module `nhc_dest` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nhc_dest"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nhc_dest",
        "6LoWPAN header compression.",
    ))
    .with_fix(fix_disabled!("nhc_dest"))
    .register(r);

    check::Check::new(
        "KMN_149",
        "Kernel module `nhc_fragment` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nhc_fragment"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nhc_fragment",
        "6LoWPAN header compression.",
    ))
    .with_fix(fix_disabled!("nhc_fragment"))
    .register(r);

    check::Check::new(
        "KMN_150",
        "Kernel module `nhc_hop` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nhc_hop"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nhc_hop",
        "6LoWPAN header compression.",
    ))
    .with_fix(fix_disabled!("nhc_hop"))
    .register(r);

    check::Check::new(
        "KMN_151",
        "Kernel module `nhc_ipv6` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nhc_ipv6"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nhc_ipv6",
        "6LoWPAN header compression.",
    ))
    .with_fix(fix_disabled!("nhc_ipv6"))
    .register(r);

    check::Check::new(
        "KMN_152",
        "Kernel module `nhc_mobility` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nhc_mobility"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nhc_mobility",
        "6LoWPAN header compression.",
    ))
    .with_fix(fix_disabled!("nhc_mobility"))
    .register(r);

    check::Check::new(
        "KMN_153",
        "Kernel module `nhc_routing` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nhc_routing"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nhc_routing",
        "6LoWPAN header compression.",
    ))
    .with_fix(fix_disabled!("nhc_routing"))
    .register(r);

    check::Check::new(
        "KMN_154",
        "Kernel module `nhc_udp` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nhc_udp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nhc_udp",
        "6LoWPAN header compression.",
    ))
    .with_fix(fix_disabled!("nhc_udp"))
    .register(r);

    check::Check::new(
        "KMN_155",
        "Kernel module `nicstar` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nicstar"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nicstar", "ATM NIC drivers."))
    .with_fix(fix_disabled!("nicstar"))
    .register(r);

    check::Check::new(
        "KMN_156",
        "Kernel module `nsh` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "nsh"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nsh", "Network Service Header, SFC."))
    .with_fix(fix_disabled!("nsh"))
    .register(r);

    check::Check::new(
        "KMN_157",
        "Kernel module `nxp_nci` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nxp_nci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nxp_nci", "NFC reader drivers."))
    .with_fix(fix_disabled!("nxp_nci"))
    .register(r);

    check::Check::new(
        "KMN_158",
        "Kernel module `nxp_nci_i2c` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nxp_nci_i2c"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nxp_nci_i2c", "NFC reader drivers."))
    .with_fix(fix_disabled!("nxp_nci_i2c"))
    .register(r);

    check::Check::new(
        "KMN_159",
        "Kernel module `openvswitch` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "openvswitch"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "openvswitch",
        "Open vSwitch, needed by some container/SDN setups.",
    ))
    .with_fix(fix_disabled!("openvswitch"))
    .register(r);

    check::Check::new(
        "KMN_160",
        "Kernel module `p8022` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "p8022"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "p8022",
        "Removed upstream, keep for old kernels.",
    ))
    .with_fix(fix_disabled!("p8022"))
    .register(r);

    check::Check::new(
        "KMN_161",
        "Kernel module `p8023` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "p8023"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "p8023",
        "Removed upstream, keep for old kernels.",
    ))
    .with_fix(fix_disabled!("p8023"))
    .register(r);

    check::Check::new(
        "KMN_162",
        "Kernel module `pc300too` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pc300too"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pc300too", "Synchronous WAN cards."))
    .with_fix(fix_disabled!("pc300too"))
    .register(r);

    check::Check::new(
        "KMN_163",
        "Kernel module `pci200syn` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pci200syn"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pci200syn", "Synchronous WAN cards."))
    .with_fix(fix_disabled!("pci200syn"))
    .register(r);

    check::Check::new(
        "KMN_164",
        "Kernel module `peak_pci` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "peak_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "peak_pci",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("peak_pci"))
    .register(r);

    check::Check::new(
        "KMN_165",
        "Kernel module `peak_pciefd` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "peak_pciefd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "peak_pciefd",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("peak_pciefd"))
    .register(r);

    check::Check::new(
        "KMN_166",
        "Kernel module `peak_usb` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "peak_usb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "peak_usb",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("peak_usb"))
    .register(r);

    check::Check::new(
        "KMN_167",
        "Kernel module `phonet` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "phonet"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "phonet",
        "Nokia modem protocol, autoloadable.",
    ))
    .with_fix(fix_disabled!("phonet"))
    .register(r);

    check::Check::new(
        "KMN_168",
        "Kernel module `phy_can_transceiver` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "phy_can_transceiver"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "phy_can_transceiver",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("phy_can_transceiver"))
    .register(r);

    check::Check::new(
        "KMN_169",
        "Kernel module `plip` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "plip"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("plip", "Parallel-port IP."))
    .with_fix(fix_disabled!("plip"))
    .register(r);

    check::Check::new(
        "KMN_170",
        "Kernel module `plx_pci` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "plx_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "plx_pci",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("plx_pci"))
    .register(r);

    check::Check::new(
        "KMN_171",
        "Kernel module `pn532_uart` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pn532_uart"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pn532_uart", "NFC reader drivers."))
    .with_fix(fix_disabled!("pn532_uart"))
    .register(r);

    check::Check::new(
        "KMN_172",
        "Kernel module `pn533` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pn533"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pn533", "NFC reader drivers."))
    .with_fix(fix_disabled!("pn533"))
    .register(r);

    check::Check::new(
        "KMN_173",
        "Kernel module `pn533_i2c` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pn533_i2c"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pn533_i2c", "NFC reader drivers."))
    .with_fix(fix_disabled!("pn533_i2c"))
    .register(r);

    check::Check::new(
        "KMN_174",
        "Kernel module `pn533_usb` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pn533_usb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pn533_usb", "NFC reader drivers."))
    .with_fix(fix_disabled!("pn533_usb"))
    .register(r);

    check::Check::new(
        "KMN_175",
        "Kernel module `pn544` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pn544"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pn544", "NFC reader drivers."))
    .with_fix(fix_disabled!("pn544"))
    .register(r);

    check::Check::new(
        "KMN_176",
        "Kernel module `pn544_i2c` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pn544_i2c"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pn544_i2c", "NFC reader drivers."))
    .with_fix(fix_disabled!("pn544_i2c"))
    .register(r);

    check::Check::new(
        "KMN_177",
        "Kernel module `pn544_mei` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pn544_mei"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pn544_mei", "NFC reader drivers."))
    .with_fix(fix_disabled!("pn544_mei"))
    .register(r);

    check::Check::new(
        "KMN_178",
        "Kernel module `pn_pep` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pn_pep"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pn_pep",
        "Nokia modem protocol, autoloadable.",
    ))
    .with_fix(fix_disabled!("pn_pep"))
    .register(r);

    check::Check::new(
        "KMN_179",
        "Kernel module `port100` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "port100"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("port100", "NFC reader drivers."))
    .with_fix(fix_disabled!("port100"))
    .register(r);

    check::Check::new(
        "KMN_180",
        "Kernel module `pppoatm` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pppoatm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pppoatm", "ATM protocols."))
    .with_fix(fix_disabled!("pppoatm"))
    .register(r);

    check::Check::new(
        "KMN_181",
        "Kernel module `psample` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "psample"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("psample", "Packet sampling."))
    .with_fix(fix_disabled!("psample"))
    .register(r);

    check::Check::new(
        "KMN_182",
        "Kernel module `psnap` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "psnap"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "psnap",
        "SNAP, only used by the dead protocols above.",
    ))
    .with_fix(fix_disabled!("psnap"))
    .register(r);

    check::Check::new(
        "KMN_183",
        "Kernel module `qrtr` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "qrtr"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "qrtr",
        "Qualcomm IPC router, autoloadable.",
    ))
    .with_fix(fix_disabled!("qrtr"))
    .register(r);

    check::Check::new(
        "KMN_184",
        "Kernel module `qrtr_mhi` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "qrtr_mhi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "qrtr_mhi",
        "Qualcomm IPC router, autoloadable.",
    ))
    .with_fix(fix_disabled!("qrtr_mhi"))
    .register(r);

    check::Check::new(
        "KMN_185",
        "Kernel module `qrtr_smd` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "qrtr_smd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "qrtr_smd",
        "Qualcomm IPC router, autoloadable.",
    ))
    .with_fix(fix_disabled!("qrtr_smd"))
    .register(r);

    check::Check::new(
        "KMN_186",
        "Kernel module `qrtr_tun` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "qrtr_tun"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "qrtr_tun",
        "Qualcomm IPC router, autoloadable.",
    ))
    .with_fix(fix_disabled!("qrtr_tun"))
    .register(r);

    check::Check::new(
        "KMN_187",
        "Kernel module `rds` is disabled",
        Severity::High,
        vec!["module", "CIS", "STIG", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "rds"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "rds",
        "RDS, Oracle RAC uses it, autoloadable, with repeated CVE history.",
    ))
    .with_fix(fix_disabled!("rds"))
    .register(r);

    check::Check::new(
        "KMN_188",
        "Kernel module `rds_rdma` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "rds_rdma"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "rds_rdma",
        "RDS, Oracle RAC uses it, autoloadable, with repeated CVE history.",
    ))
    .with_fix(fix_disabled!("rds_rdma"))
    .register(r);

    check::Check::new(
        "KMN_189",
        "Kernel module `rds_tcp` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "rds_tcp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "rds_tcp",
        "RDS, Oracle RAC uses it, autoloadable, with repeated CVE history.",
    ))
    .with_fix(fix_disabled!("rds_tcp"))
    .register(r);

    check::Check::new(
        "KMN_190",
        "Kernel module `rfc1051` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "rfc1051"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("rfc1051", "ARCnet."))
    .with_fix(fix_disabled!("rfc1051"))
    .register(r);

    check::Check::new(
        "KMN_191",
        "Kernel module `rfc1201` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "rfc1201"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("rfc1201", "ARCnet."))
    .with_fix(fix_disabled!("rfc1201"))
    .register(r);

    check::Check::new(
        "KMN_192",
        "Kernel module `rose` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "rose"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("rose", "ROSE."))
    .with_fix(fix_disabled!("rose"))
    .register(r);

    check::Check::new(
        "KMN_193",
        "Kernel module `s3fwrn5` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "s3fwrn5"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("s3fwrn5", "NFC reader drivers."))
    .with_fix(fix_disabled!("s3fwrn5"))
    .register(r);

    check::Check::new(
        "KMN_194",
        "Kernel module `s3fwrn5_i2c` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "s3fwrn5_i2c"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("s3fwrn5_i2c", "NFC reader drivers."))
    .with_fix(fix_disabled!("s3fwrn5_i2c"))
    .register(r);

    check::Check::new(
        "KMN_195",
        "Kernel module `s3fwrn82_uart` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "s3fwrn82_uart"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "s3fwrn82_uart",
        "NFC reader drivers."
    ))
    .with_fix(fix_disabled!("s3fwrn82_uart"))
    .register(r);

    check::Check::new(
        "KMN_196",
        "Kernel module `sctp` is disabled",
        Severity::High,
        vec!["module", "CIS", "STIG", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sctp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sctp",
        "SCTP a network protocol used mostly in telecom. Autoloadable. With LPE CVE history.",
    ))
    .with_fix(fix_disabled!("sctp"))
    .register(r);

    check::Check::new(
        "KMN_197",
        "Kernel module `sctp_diag` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sctp_diag"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sctp_diag",
        "SCTP, telecom. Autoloadable.",
    ))
    .with_fix(fix_disabled!("sctp_diag"))
    .register(r);

    check::Check::new(
        "KMN_198",
        "Kernel module `sja1000` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sja1000"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sja1000",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("sja1000"))
    .register(r);

    check::Check::new(
        "KMN_199",
        "Kernel module `sja1000_isa` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sja1000_isa"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sja1000_isa",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("sja1000_isa"))
    .register(r);

    check::Check::new(
        "KMN_200",
        "Kernel module `sja1000_platform` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sja1000_platform"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sja1000_platform",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("sja1000_platform"))
    .register(r);

    check::Check::new(
        "KMN_201",
        "Kernel module `skfp` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "skfp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("skfp", "FDDI."))
    .with_fix(fix_disabled!("skfp"))
    .register(r);

    check::Check::new(
        "KMN_202",
        "Kernel module `slcan` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "slcan"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "slcan",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("slcan"))
    .register(r);

    check::Check::new(
        "KMN_203",
        "Kernel module `smc` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "smc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "smc",
        "IBM Shared Memory Comm., autoloadable.",
    ))
    .with_fix(fix_disabled!("smc"))
    .register(r);

    check::Check::new(
        "KMN_204",
        "Kernel module `smc_diag` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "smc_diag"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "smc_diag",
        "IBM Shared Memory Comm., autoloadable.",
    ))
    .with_fix(fix_disabled!("smc_diag"))
    .register(r);

    check::Check::new(
        "KMN_205",
        "Kernel module `softing` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "softing"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "softing",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("softing"))
    .register(r);

    check::Check::new(
        "KMN_206",
        "Kernel module `softing_cs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "softing_cs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "softing_cs",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("softing_cs"))
    .register(r);

    check::Check::new(
        "KMN_207",
        "Kernel module `solos_pci` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "solos_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("solos_pci", "ATM NIC drivers."))
    .with_fix(fix_disabled!("solos_pci"))
    .register(r);

    check::Check::new(
        "KMN_208",
        "Kernel module `speedfax` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "speedfax"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "speedfax",
        "ISDN driver, legacy telephony.",
    ))
    .with_fix(fix_disabled!("speedfax"))
    .register(r);

    check::Check::new(
        "KMN_209",
        "Kernel module `speedtch` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "speedtch"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("speedtch", "ADSL modem drivers."))
    .with_fix(fix_disabled!("speedtch"))
    .register(r);

    check::Check::new(
        "KMN_210",
        "Kernel module `st21nfca_hci` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "st21nfca_hci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("st21nfca_hci", "NFC reader drivers."))
    .with_fix(fix_disabled!("st21nfca_hci"))
    .register(r);

    check::Check::new(
        "KMN_211",
        "Kernel module `st21nfca_i2c` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "st21nfca_i2c"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("st21nfca_i2c", "NFC reader drivers."))
    .with_fix(fix_disabled!("st21nfca_i2c"))
    .register(r);

    check::Check::new(
        "KMN_212",
        "Kernel module `st95hf` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "st95hf"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("st95hf", "NFC reader drivers."))
    .with_fix(fix_disabled!("st95hf"))
    .register(r);

    check::Check::new(
        "KMN_213",
        "Kernel module `st_nci` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "st_nci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("st_nci", "NFC reader drivers."))
    .with_fix(fix_disabled!("st_nci"))
    .register(r);

    check::Check::new(
        "KMN_214",
        "Kernel module `st_nci_i2c` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "st_nci_i2c"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("st_nci_i2c", "NFC reader drivers."))
    .with_fix(fix_disabled!("st_nci_i2c"))
    .register(r);

    check::Check::new(
        "KMN_215",
        "Kernel module `st_nci_spi` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "st_nci_spi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("st_nci_spi", "NFC reader drivers."))
    .with_fix(fix_disabled!("st_nci_spi"))
    .register(r);

    check::Check::new(
        "KMN_216",
        "Kernel module `suni` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "suni"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("suni", "ATM NIC drivers."))
    .with_fix(fix_disabled!("suni"))
    .register(r);

    check::Check::new(
        "KMN_217",
        "Kernel module `tcan4x5x` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "tcan4x5x"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "tcan4x5x",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("tcan4x5x"))
    .register(r);

    check::Check::new(
        "KMN_218",
        "Kernel module `tipc` is disabled",
        Severity::High,
        vec!["module", "CIS", "STIG", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "tipc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("tipc", "TIPC, autoloadable."))
    .with_fix(fix_disabled!("tipc"))
    .register(r);

    check::Check::new(
        "KMN_219",
        "Kernel module `tipc_diag` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "tipc_diag"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("tipc_diag", "TIPC, autoloadable."))
    .with_fix(fix_disabled!("tipc_diag"))
    .register(r);

    check::Check::new(
        "KMN_220",
        "Kernel module `tls` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "tls"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "tls",
        "KTLS offload. Apps transparently fall back to userspace TLS.",
    ))
    .with_fix(fix_disabled!("tls"))
    .register(r);

    check::Check::new(
        "KMN_221",
        "Kernel module `trf7970a` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "trf7970a"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("trf7970a", "NFC reader drivers."))
    .with_fix(fix_disabled!("trf7970a"))
    .register(r);

    check::Check::new(
        "KMN_222",
        "Kernel module `ucan` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ucan"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ucan",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("ucan"))
    .register(r);

    check::Check::new(
        "KMN_223",
        "Kernel module `ueagle_atm` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ueagle_atm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ueagle_atm", "USB ADSL modems."))
    .with_fix(fix_disabled!("ueagle_atm"))
    .register(r);

    check::Check::new(
        "KMN_224",
        "Kernel module `usb_8dev` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_8dev"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_8dev",
        "Controller Area Network CAN bus controller/vendor driver.",
    ))
    .with_fix(fix_disabled!("usb_8dev"))
    .register(r);

    check::Check::new(
        "KMN_225",
        "Kernel module `usbatm` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usbatm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("usbatm", "USB ADSL modems."))
    .with_fix(fix_disabled!("usbatm"))
    .register(r);

    check::Check::new(
        "KMN_226",
        "Kernel module `vport_geneve` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vport_geneve"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "vport_geneve",
        "Open vSwitch, needed by some container/SDN setups.",
    ))
    .with_fix(fix_disabled!("vport_geneve"))
    .register(r);

    check::Check::new(
        "KMN_227",
        "Kernel module `vport_gre` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vport_gre"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "vport_gre",
        "Open vSwitch, needed by some container/SDN setups.",
    ))
    .with_fix(fix_disabled!("vport_gre"))
    .register(r);

    check::Check::new(
        "KMN_228",
        "Kernel module `vport_vxlan` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vport_vxlan"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "vport_vxlan",
        "Open vSwitch, needed by some container/SDN setups.",
    ))
    .with_fix(fix_disabled!("vport_vxlan"))
    .register(r);

    check::Check::new(
        "KMN_229",
        "Kernel module `w6692` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w6692"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w6692",
        "ISDN driver, legacy telephony.",
    ))
    .with_fix(fix_disabled!("w6692"))
    .register(r);

    check::Check::new(
        "KMN_230",
        "Kernel module `wanxl` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "wanxl"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("wanxl", "Synchronous WAN cards."))
    .with_fix(fix_disabled!("wanxl"))
    .register(r);

    check::Check::new(
        "KMN_231",
        "Kernel module `x25` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "x25"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("x25", "X.25."))
    .with_fix(fix_disabled!("x25"))
    .register(r);

    check::Check::new(
        "KMN_232",
        "Kernel module `xusbatm` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "xusbatm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xusbatm", "USB ADSL modems."))
    .with_fix(fix_disabled!("xusbatm"))
    .register(r);

    check::Check::new(
        "KMN_233",
        "Kernel module `yam` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "yam"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("yam", "Ham radio port drivers."))
    .with_fix(fix_disabled!("yam"))
    .register(r);

    // legacy and uncommon filesystems (KMF_)
    check::Check::new(
        "KMF_001",
        "Kernel module `adfs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "adfs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("adfs", "Historic filesystems."))
    .with_fix(fix_disabled!("adfs"))
    .register(r);

    check::Check::new(
        "KMF_002",
        "Kernel module `affs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "affs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("affs", "Historic filesystems."))
    .with_fix(fix_disabled!("affs"))
    .register(r);

    check::Check::new(
        "KMF_003",
        "Kernel module `befs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "befs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("befs", "Historic filesystems."))
    .with_fix(fix_disabled!("befs"))
    .register(r);

    check::Check::new(
        "KMF_004",
        "Kernel module `bfs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "bfs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("bfs", "Historic filesystems."))
    .with_fix(fix_disabled!("bfs"))
    .register(r);

    check::Check::new(
        "KMF_005",
        "Kernel module `coda` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "coda"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("coda", "Exotic network fs."))
    .with_fix(fix_disabled!("coda"))
    .register(r);

    check::Check::new(
        "KMF_006",
        "Kernel module `cramfs` is disabled",
        Severity::Medium,
        vec!["module", "CIS", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "cramfs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cramfs",
        "Rare filesystems, udf/hfs, also optical/Mac media on workstations.",
    ))
    .with_fix(fix_disabled!("cramfs"))
    .register(r);

    check::Check::new(
        "KMF_007",
        "Kernel module `efs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "efs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("efs", "Historic filesystems."))
    .with_fix(fix_disabled!("efs"))
    .register(r);

    check::Check::new(
        "KMF_008",
        "Kernel module `erofs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "erofs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("erofs", "Maintained but rarely needed on x86 servers, f2fs: some SSDs. Erofs: some container/snap images."))
    .with_fix(fix_disabled!("erofs"))
    .register(r);

    check::Check::new(
        "KMF_009",
        "Kernel module `exfat` is disabled",
        Severity::Medium,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "exfat"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "exfat",
        "Same pattern as ntfs3, USB sticks.",
    ))
    .with_fix(fix_disabled!("exfat"))
    .register(r);

    check::Check::new(
        "KMF_010",
        "Kernel module `exofs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "exofs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("exofs", "Removed upstream."))
    .with_fix(fix_disabled!("exofs"))
    .register(r);

    check::Check::new(
        "KMF_011",
        "Kernel module `f2fs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "f2fs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("f2fs", "Maintained but rarely needed on x86 servers, f2fs: some SSDs. Erofs: some container/snap images."))
    .with_fix(fix_disabled!("f2fs"))
    .register(r);

    check::Check::new(
        "KMF_012",
        "Kernel module `freevxfs` is disabled",
        Severity::Medium,
        vec!["module", "CIS", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "freevxfs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "freevxfs",
        "Rare filesystems, udf/hfs*: also optical/Mac media on workstations.",
    ))
    .with_fix(fix_disabled!("freevxfs"))
    .register(r);

    check::Check::new(
        "KMF_013",
        "Kernel module `hfs` is disabled",
        Severity::Medium,
        vec!["module", "CIS", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "hfs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hfs",
        "Rare filesystems, udf/hfs*: also optical/Mac media on workstations.",
    ))
    .with_fix(fix_disabled!("hfs"))
    .register(r);

    check::Check::new(
        "KMF_014",
        "Kernel module `hfsplus` is disabled",
        Severity::Medium,
        vec!["module", "CIS", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "hfsplus"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hfsplus",
        "Rare filesystems, udf/hfs*: also optical/Mac media on workstations.",
    ))
    .with_fix(fix_disabled!("hfsplus"))
    .register(r);

    check::Check::new(
        "KMF_015",
        "Kernel module `hpfs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hpfs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("hpfs", "Historic filesystems."))
    .with_fix(fix_disabled!("hpfs"))
    .register(r);

    check::Check::new(
        "KMF_016",
        "Kernel module `jffs2` is disabled",
        Severity::Medium,
        vec!["module", "CIS", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "jffs2"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "jffs2",
        "Rare filesystems, udf/hfs*: also optical/Mac media on workstations.",
    ))
    .with_fix(fix_disabled!("jffs2"))
    .register(r);

    check::Check::new(
        "KMF_017",
        "Kernel module `jfs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "jfs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("jfs", "Maintained but rarely needed on x86 servers, f2fs: some SSDs. Erofs: some container/snap images."))
    .with_fix(fix_disabled!("jfs"))
    .register(r);

    check::Check::new(
        "KMF_018",
        "Kernel module `minix` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "minix"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("minix", "Historic filesystems."))
    .with_fix(fix_disabled!("minix"))
    .register(r);

    check::Check::new(
        "KMF_019",
        "Kernel module `mtd` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mtd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("mtd", "Raw flash, embedded."))
    .with_fix(fix_disabled!("mtd"))
    .register(r);

    check::Check::new(
        "KMF_020",
        "Kernel module `nilfs2` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nilfs2"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nilfs2", "Historic filesystems."))
    .with_fix(fix_disabled!("nilfs2"))
    .register(r);

    check::Check::new(
        "KMF_021",
        "Kernel module `ntfs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ntfs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ntfs", "Removed upstream."))
    .with_fix(fix_disabled!("ntfs"))
    .register(r);

    check::Check::new(
        "KMF_022",
        "Kernel module `ntfs3` is disabled",
        Severity::Medium,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "ntfs3"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ntfs3",
        "Modern NTFS. Workstations mounting NTFS USB drives need it.",
    ))
    .with_fix(fix_disabled!("ntfs3"))
    .register(r);

    check::Check::new(
        "KMF_023",
        "Kernel module `ocfs2_dlm` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ocfs2_dlm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ocfs2_dlm",
        "Legacy, uncommon or network filesystem module.",
    ))
    .with_fix(fix_disabled!("ocfs2_dlm"))
    .register(r);

    check::Check::new(
        "KMF_024",
        "Kernel module `ocfs2_dlmfs` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ocfs2_dlmfs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ocfs2_dlmfs",
        "Legacy, uncommon or network filesystem module.",
    ))
    .with_fix(fix_disabled!("ocfs2_dlmfs"))
    .register(r);

    check::Check::new(
        "KMF_025",
        "Kernel module `ocfs2_nodemanager` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ocfs2_nodemanager"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ocfs2_nodemanager",
        "Legacy, uncommon or network filesystem module.",
    ))
    .with_fix(fix_disabled!("ocfs2_nodemanager"))
    .register(r);

    check::Check::new(
        "KMF_026",
        "Kernel module `ocfs2_stack_o2cb` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ocfs2_stack_o2cb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ocfs2_stack_o2cb",
        "Legacy, uncommon or network filesystem module.",
    ))
    .with_fix(fix_disabled!("ocfs2_stack_o2cb"))
    .register(r);

    check::Check::new(
        "KMF_027",
        "Kernel module `ocfs2_stack_user` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ocfs2_stack_user"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ocfs2_stack_user",
        "Legacy, uncommon or network filesystem module.",
    ))
    .with_fix(fix_disabled!("ocfs2_stack_user"))
    .register(r);

    check::Check::new(
        "KMF_028",
        "Kernel module `ocfs2_stackglue` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ocfs2_stackglue"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ocfs2_stackglue",
        "Legacy, uncommon or network filesystem module.",
    ))
    .with_fix(fix_disabled!("ocfs2_stackglue"))
    .register(r);

    check::Check::new(
        "KMF_029",
        "Kernel module `omfs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "omfs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("omfs", "Historic filesystems."))
    .with_fix(fix_disabled!("omfs"))
    .register(r);

    check::Check::new(
        "KMF_030",
        "Kernel module `orangefs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "orangefs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("orangefs", "Exotic network fs."))
    .with_fix(fix_disabled!("orangefs"))
    .register(r);

    check::Check::new(
        "KMF_031",
        "Kernel module `pstore_blk` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pstore_blk"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pstore_blk",
        "Pstore on block/EFI vars. Keep ramoops/pstore for crash logs.",
    ))
    .with_fix(fix_disabled!("pstore_blk"))
    .register(r);

    check::Check::new(
        "KMF_032",
        "Kernel module `pstore_zone` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pstore_zone"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pstore_zone",
        "Pstore on block/EFI vars. Keep ramoops/pstore for crash logs.",
    ))
    .with_fix(fix_disabled!("pstore_zone"))
    .register(r);

    check::Check::new(
        "KMF_033",
        "Kernel module `qnx4` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "qnx4"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("qnx4", "Historic filesystems."))
    .with_fix(fix_disabled!("qnx4"))
    .register(r);

    check::Check::new(
        "KMF_034",
        "Kernel module `qnx6` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "qnx6"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("qnx6", "Historic filesystems."))
    .with_fix(fix_disabled!("qnx6"))
    .register(r);

    check::Check::new(
        "KMF_035",
        "Kernel module `reiserfs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "reiserfs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("reiserfs", "Removed upstream."))
    .with_fix(fix_disabled!("reiserfs"))
    .register(r);

    check::Check::new(
        "KMF_036",
        "Kernel module `romfs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "romfs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("romfs", "Embedded / zoned-block fs."))
    .with_fix(fix_disabled!("romfs"))
    .register(r);

    check::Check::new(
        "KMF_037",
        "Kernel module `squashfs` is disabled",
        Severity::Medium,
        vec!["module", "CIS", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "squashfs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "squashfs",
        "Needed for snap where built as a module.",
    ))
    .with_fix(fix_disabled!("squashfs"))
    .register(r);

    check::Check::new(
        "KMF_038",
        "Kernel module `sysv` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sysv"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("sysv", "Historic filesystems."))
    .with_fix(fix_disabled!("sysv"))
    .register(r);

    check::Check::new(
        "KMF_039",
        "Kernel module `ubifs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ubifs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ubifs", "Raw flash, embedded."))
    .with_fix(fix_disabled!("ubifs"))
    .register(r);

    check::Check::new(
        "KMF_040",
        "Kernel module `udf` is disabled",
        Severity::Medium,
        vec!["module", "CIS", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "udf"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "udf",
        "Rare filesystems, udf/hfs*: also optical/Mac media on workstations.",
    ))
    .with_fix(fix_disabled!("udf"))
    .register(r);

    check::Check::new(
        "KMF_041",
        "Kernel module `ufs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ufs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ufs", "Historic filesystems."))
    .with_fix(fix_disabled!("ufs"))
    .register(r);

    check::Check::new(
        "KMF_042",
        "Kernel module `vboxsf` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vboxsf"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "vboxsf",
        "VirtualBox shared folders."
    ))
    .with_fix(fix_disabled!("vboxsf"))
    .register(r);

    check::Check::new(
        "KMF_043",
        "Kernel module `zonefs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "zonefs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "zonefs",
        "Embedded / zoned-block fs."
    ))
    .with_fix(fix_disabled!("zonefs"))
    .register(r);

    // network filesystems and storage services (KMF_)
    check::Check::new(
        "KMF_060",
        "Kernel module `9p` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "9p"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("9p", "Plan9 sharing, qemu/VMM host-guest. Dev workstations running VMs may need 9pnet_virtio *in the guest*."))
    .with_fix(fix_disabled!("9p"))
    .register(r);

    check::Check::new(
        "KMF_061",
        "Kernel module `9pnet` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "9pnet"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("9pnet", "Plan9 sharing, qemu/VMM host-guest. Dev workstations running VMs may need 9pnet_virtio *in the guest*."))
    .with_fix(fix_disabled!("9pnet"))
    .register(r);

    check::Check::new(
        "KMF_062",
        "Kernel module `9pnet_fd` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "9pnet_fd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("9pnet_fd", "Plan9 sharing, qemu/VMM host-guest. Dev workstations running VMs may need 9pnet_virtio *in the guest*."))
    .with_fix(fix_disabled!("9pnet_fd"))
    .register(r);

    check::Check::new(
        "KMF_063",
        "Kernel module `9pnet_rdma` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "9pnet_rdma"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("9pnet_rdma", "Plan9 sharing, qemu/VMM host-guest. Dev workstations running VMs may need 9pnet_virtio *in the guest*."))
    .with_fix(fix_disabled!("9pnet_rdma"))
    .register(r);

    check::Check::new(
        "KMF_064",
        "Kernel module `9pnet_usbg` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "9pnet_usbg"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("9pnet_usbg", "Plan9 sharing, qemu/VMM host-guest. Dev workstations running VMs may need 9pnet_virtio *in the guest*."))
    .with_fix(fix_disabled!("9pnet_usbg"))
    .register(r);

    check::Check::new(
        "KMF_065",
        "Kernel module `9pnet_virtio` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "9pnet_virtio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("9pnet_virtio", "Plan9 sharing, qemu/VMM host-guest. Dev workstations running VMs may need 9pnet_virtio *in the guest*."))
    .with_fix(fix_disabled!("9pnet_virtio"))
    .register(r);

    check::Check::new(
        "KMF_066",
        "Kernel module `9pnet_xen` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "9pnet_xen"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("9pnet_xen", "Plan9 sharing, qemu/VMM host-guest. Dev workstations running VMs may need 9pnet_virtio *in the guest*."))
    .with_fix(fix_disabled!("9pnet_xen"))
    .register(r);

    check::Check::new(
        "KMF_067",
        "Kernel module `aoe` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "aoe"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "aoe",
        "ATA over Ethernet, dead protocol, with repeated CVE history.",
    ))
    .with_fix(fix_disabled!("aoe"))
    .register(r);

    check::Check::new(
        "KMF_068",
        "Kernel module `auth_rpcgss` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "auth_rpcgss"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "auth_rpcgss",
        "NFS/RPC dependencies. Disable together with NFS.",
    ))
    .with_fix(fix_disabled!("auth_rpcgss"))
    .register(r);

    check::Check::new(
        "KMF_069",
        "Kernel module `ceph` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ceph"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ceph", "Ceph fs/block client."))
    .with_fix(fix_disabled!("ceph"))
    .register(r);

    check::Check::new(
        "KMF_070",
        "Kernel module `cifs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "cifs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("cifs", "SMB client."))
    .with_fix(fix_disabled!("cifs"))
    .register(r);

    check::Check::new(
        "KMF_071",
        "Kernel module `cifs_arc4` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "cifs_arc4"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("cifs_arc4", "SMB client."))
    .with_fix(fix_disabled!("cifs_arc4"))
    .register(r);

    check::Check::new(
        "KMF_072",
        "Kernel module `cifs_md4` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "cifs_md4"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("cifs_md4", "SMB client."))
    .with_fix(fix_disabled!("cifs_md4"))
    .register(r);

    check::Check::new(
        "KMF_073",
        "Kernel module `cxgbit` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "cxgbit"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("cxgbit", "LIO storage target."))
    .with_fix(fix_disabled!("cxgbit"))
    .register(r);

    check::Check::new(
        "KMF_074",
        "Kernel module `dlm` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "dlm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("dlm", "Cluster filesystems."))
    .with_fix(fix_disabled!("dlm"))
    .register(r);

    check::Check::new(
        "KMF_075",
        "Kernel module `drbd` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "drbd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "drbd",
        "Network block devices / replication.",
    ))
    .with_fix(fix_disabled!("drbd"))
    .register(r);

    check::Check::new(
        "KMF_076",
        "Kernel module `gfs2` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "gfs2"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("gfs2", "Cluster filesystems."))
    .with_fix(fix_disabled!("gfs2"))
    .register(r);

    check::Check::new(
        "KMF_077",
        "Kernel module `grace` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "grace"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "grace",
        "NFS/RPC dependencies. Disable together with NFS.",
    ))
    .with_fix(fix_disabled!("grace"))
    .register(r);

    check::Check::new(
        "KMF_078",
        "Kernel module `iscsi_target_mod` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "iscsi_target_mod"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "iscsi_target_mod",
        "LIO storage target.",
    ))
    .with_fix(fix_disabled!("iscsi_target_mod"))
    .register(r);

    check::Check::new(
        "KMF_079",
        "Kernel module `iscsi_tcp` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "iscsi_tcp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("iscsi_tcp", "ISCSI initiator."))
    .with_fix(fix_disabled!("iscsi_tcp"))
    .register(r);

    check::Check::new(
        "KMF_080",
        "Kernel module `kafs` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "kafs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "kafs",
        "AFS filesystem/protocol, autoloadable via rxrpc socket.",
    ))
    .with_fix(fix_disabled!("kafs"))
    .register(r);

    check::Check::new(
        "KMF_081",
        "Kernel module `ksmbd` is disabled",
        Severity::Critical,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ksmbd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ksmbd",
        "In-kernel SMB server, has had serious pre-auth RCEs.",
    ))
    .with_fix(fix_disabled!("ksmbd"))
    .register(r);

    check::Check::new(
        "KMF_082",
        "Kernel module `libceph` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "libceph"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("libceph", "Ceph fs/block client."))
    .with_fix(fix_disabled!("libceph"))
    .register(r);

    check::Check::new(
        "KMF_083",
        "Kernel module `libiscsi` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "libiscsi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("libiscsi", "ISCSI initiator."))
    .with_fix(fix_disabled!("libiscsi"))
    .register(r);

    check::Check::new(
        "KMF_084",
        "Kernel module `lockd` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "lockd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "lockd",
        "NFS/RPC dependencies. Disable together with NFS.",
    ))
    .with_fix(fix_disabled!("lockd"))
    .register(r);

    check::Check::new(
        "KMF_085",
        "Kernel module `nbd` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "nbd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nbd",
        "Network block devices / replication.",
    ))
    .with_fix(fix_disabled!("nbd"))
    .register(r);

    check::Check::new(
        "KMF_086",
        "Kernel module `nfs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "nfs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nfs", "NFS client."))
    .with_fix(fix_disabled!("nfs"))
    .register(r);

    check::Check::new(
        "KMF_087",
        "Kernel module `nfs_acl` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "nfs_acl"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nfs_acl", "NFS client."))
    .with_fix(fix_disabled!("nfs_acl"))
    .register(r);

    check::Check::new(
        "KMF_088",
        "Kernel module `nfs_common` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "nfs_common"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nfs_common",
        "NFS/RPC dependencies. Disable together with NFS.",
    ))
    .with_fix(fix_disabled!("nfs_common"))
    .register(r);

    check::Check::new(
        "KMF_089",
        "Kernel module `nfs_layout_flexfiles` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "nfs_layout_flexfiles"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nfs_layout_flexfiles", "NFS client."))
    .with_fix(fix_disabled!("nfs_layout_flexfiles"))
    .register(r);

    check::Check::new(
        "KMF_090",
        "Kernel module `nfs_layout_nfsv41_files` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "nfs_layout_nfsv41_files"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nfs_layout_nfsv41_files",
        "NFS client.",
    ))
    .with_fix(fix_disabled!("nfs_layout_nfsv41_files"))
    .register(r);

    check::Check::new(
        "KMF_091",
        "Kernel module `nfsd` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "nfsd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nfsd", "NFS server."))
    .with_fix(fix_disabled!("nfsd"))
    .register(r);

    check::Check::new(
        "KMF_092",
        "Kernel module `nfsv2` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "nfsv2"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nfsv2", "NFS client."))
    .with_fix(fix_disabled!("nfsv2"))
    .register(r);

    check::Check::new(
        "KMF_093",
        "Kernel module `nfsv3` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "nfsv3"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nfsv3", "NFS client."))
    .with_fix(fix_disabled!("nfsv3"))
    .register(r);

    check::Check::new(
        "KMF_094",
        "Kernel module `nfsv4` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "nfsv4"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nfsv4", "NFS client."))
    .with_fix(fix_disabled!("nfsv4"))
    .register(r);

    check::Check::new(
        "KMF_095",
        "Kernel module `ocfs2` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ocfs2"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ocfs2", "Cluster filesystems."))
    .with_fix(fix_disabled!("ocfs2"))
    .register(r);

    check::Check::new(
        "KMF_096",
        "Kernel module `rbd` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "rbd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("rbd", "Ceph fs/block client."))
    .with_fix(fix_disabled!("rbd"))
    .register(r);

    check::Check::new(
        "KMF_097",
        "Kernel module `rnbd_client` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "rnbd_client"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "rnbd_client",
        "Network block devices / replication.",
    ))
    .with_fix(fix_disabled!("rnbd_client"))
    .register(r);

    check::Check::new(
        "KMF_098",
        "Kernel module `rnbd_server` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "rnbd_server"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "rnbd_server",
        "Network block devices / replication.",
    ))
    .with_fix(fix_disabled!("rnbd_server"))
    .register(r);

    check::Check::new(
        "KMF_099",
        "Kernel module `rpcrdma` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "rpcrdma"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "rpcrdma",
        "NFS/RPC dependencies. Disable together with NFS.",
    ))
    .with_fix(fix_disabled!("rpcrdma"))
    .register(r);

    check::Check::new(
        "KMF_100",
        "Kernel module `rpcsec_gss_krb5` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "rpcsec_gss_krb5"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "rpcsec_gss_krb5",
        "NFS/RPC dependencies. Disable together with NFS.",
    ))
    .with_fix(fix_disabled!("rpcsec_gss_krb5"))
    .register(r);

    check::Check::new(
        "KMF_101",
        "Kernel module `rxrpc` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "rxrpc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "rxrpc",
        "AFS filesystem/protocol, autoloadable via rxrpc socket.",
    ))
    .with_fix(fix_disabled!("rxrpc"))
    .register(r);

    check::Check::new(
        "KMF_102",
        "Kernel module `sbp_target` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "sbp_target"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("sbp_target", "LIO storage target."))
    .with_fix(fix_disabled!("sbp_target"))
    .register(r);

    check::Check::new(
        "KMF_103",
        "Kernel module `scsi_transport_iscsi` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "scsi_transport_iscsi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "scsi_transport_iscsi",
        "ISCSI initiator.",
    ))
    .with_fix(fix_disabled!("scsi_transport_iscsi"))
    .register(r);

    check::Check::new(
        "KMF_104",
        "Kernel module `sunrpc` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "sunrpc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sunrpc",
        "NFS/RPC dependencies. Disable together with NFS.",
    ))
    .with_fix(fix_disabled!("sunrpc"))
    .register(r);

    check::Check::new(
        "KMF_105",
        "Kernel module `target_core_file` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "target_core_file"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "target_core_file",
        "LIO storage target file backend.",
    ))
    .with_fix(fix_disabled!("target_core_file"))
    .register(r);

    check::Check::new(
        "KMF_106",
        "Kernel module `target_core_iblock` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "target_core_iblock"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "target_core_iblock",
        "LIO storage target block backend.",
    ))
    .with_fix(fix_disabled!("target_core_iblock"))
    .register(r);

    check::Check::new(
        "KMF_107",
        "Kernel module `target_core_mod` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "target_core_mod"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "target_core_mod",
        "LIO storage target.",
    ))
    .with_fix(fix_disabled!("target_core_mod"))
    .register(r);

    check::Check::new(
        "KMF_108",
        "Kernel module `target_core_pscsi` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "target_core_pscsi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "target_core_pscsi",
        "LIO storage target SCSI backend.",
    ))
    .with_fix(fix_disabled!("target_core_pscsi"))
    .register(r);

    check::Check::new(
        "KMF_109",
        "Kernel module `target_core_user` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "target_core_user"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "target_core_user",
        "LIO storage target userspace backend.",
    ))
    .with_fix(fix_disabled!("target_core_user"))
    .register(r);

    check::Check::new(
        "KMF_110",
        "Kernel module `tcm_fc` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "tcm_fc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "tcm_fc",
        "LIO Fibre-Channel target fabric.",
    ))
    .with_fix(fix_disabled!("tcm_fc"))
    .register(r);

    check::Check::new(
        "KMF_111",
        "Kernel module `tcm_loop` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "tcm_loop"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "tcm_loop",
        "LIO loopback SCSI target fabric.",
    ))
    .with_fix(fix_disabled!("tcm_loop"))
    .register(r);

    check::Check::new(
        "KMF_112",
        "Kernel module `virtiofs` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "virtiofs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "virtiofs",
        "Virtio shared fs, VM guests.",
    ))
    .with_fix(fix_disabled!("virtiofs"))
    .register(r);

    check::Check::new(
        "KMF_113",
        "Kernel module `overlay` is disabled",
        Severity::Medium,
        vec!["module", "CIS", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "overlay"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "overlay",
        "OverlayFS stacks filesystems and is reachable by unprivileged users through user namespaces, it has been the entry point of several local privilege escalations (CVE-2021-3493, CVE-2023-0386, CVE-2023-2640). Breaks the `overlay2` storage driver of Docker and Podman, containerd and live images.",
    ))
    .with_fix(fix_disabled!("overlay"))
    .register(r);

    check::Check::new(
        "KMF_114",
        "Kernel module `fuse` is disabled",
        Severity::Medium,
        vec!["module", "CIS", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "fuse"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "fuse",
        "Filesystems in userspace, mountable by unprivileged users through `fusermount`. Breaks sshfs, AppImage, Flatpak document portal, rootless containers with `fuse-overlayfs` and GVfs.",
    ))
    .with_fix(fix_disabled!("fuse"))
    .register(r);

    check::Check::new(
        "KMF_115",
        "Kernel module `fscache` is disabled",
        Severity::Medium,
        vec!["module", "CIS", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "fscache"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "fscache",
        "Local cache of network filesystems (NFS, CIFS, AFS, Ceph) used with `cachefilesd`.",
    ))
    .with_fix(fix_disabled!("fscache"))
    .register(r);

    check::Check::new(
        "KMF_116",
        "Kernel module `smbfs_common` is disabled",
        Severity::Medium,
        vec!["module", "CIS", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "smbfs_common"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "smbfs_common",
        "Code shared by the SMB client (`cifs`) and the in-kernel SMB server (`ksmbd`).",
    ))
    .with_fix(fix_disabled!("smbfs_common"))
    .register(r);

    // bluetooth (KMO_)
    check::Check::new(
        "KMO_001",
        "Kernel module `ath3k` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ath3k"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ath3k", "Additional vendor drivers."))
    .with_fix(fix_disabled!("ath3k"))
    .register(r);

    check::Check::new(
        "KMO_002",
        "Kernel module `bcm203x` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "bcm203x"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "bcm203x",
        "Additional vendor drivers.",
    ))
    .with_fix(fix_disabled!("bcm203x"))
    .register(r);

    check::Check::new(
        "KMO_003",
        "Kernel module `bfusb` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "bfusb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("bfusb", "Additional vendor drivers."))
    .with_fix(fix_disabled!("bfusb"))
    .register(r);

    check::Check::new(
        "KMO_004",
        "Kernel module `bluecard_cs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "bluecard_cs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "bluecard_cs",
        "Additional vendor drivers.",
    ))
    .with_fix(fix_disabled!("bluecard_cs"))
    .register(r);

    check::Check::new(
        "KMO_005",
        "Kernel module `bluetooth` is disabled",
        Severity::High,
        vec!["module", "STIG", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "bluetooth"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("bluetooth", "Core stack."))
    .with_fix(fix_disabled!("bluetooth"))
    .register(r);

    check::Check::new(
        "KMO_006",
        "Kernel module `bluetooth_6lowpan` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "bluetooth_6lowpan"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("bluetooth_6lowpan", "BLE 6LoWPAN."))
    .with_fix(fix_disabled!("bluetooth_6lowpan"))
    .register(r);

    check::Check::new(
        "KMO_007",
        "Kernel module `bnep` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "bnep"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "bnep",
        "BT network/serial/HID profiles, autoloadable via `socket(AF_BLUETOOTH)`.",
    ))
    .with_fix(fix_disabled!("bnep"))
    .register(r);

    check::Check::new(
        "KMO_008",
        "Kernel module `bpa10x` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "bpa10x"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "bpa10x",
        "Additional vendor drivers."
    ))
    .with_fix(fix_disabled!("bpa10x"))
    .register(r);

    check::Check::new(
        "KMO_009",
        "Kernel module `bt3c_cs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "bt3c_cs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("bt3c_cs", "Vendor HCI drivers."))
    .with_fix(fix_disabled!("bt3c_cs"))
    .register(r);

    check::Check::new(
        "KMO_010",
        "Kernel module `btbcm` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "btbcm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("btbcm", "Vendor HCI drivers."))
    .with_fix(fix_disabled!("btbcm"))
    .register(r);

    check::Check::new(
        "KMO_011",
        "Kernel module `btintel` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "btintel"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("btintel", "Vendor HCI drivers."))
    .with_fix(fix_disabled!("btintel"))
    .register(r);

    check::Check::new(
        "KMO_012",
        "Kernel module `btintel_pcie` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "btintel_pcie"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "btintel_pcie",
        "Additional vendor drivers.",
    ))
    .with_fix(fix_disabled!("btintel_pcie"))
    .register(r);

    check::Check::new(
        "KMO_013",
        "Kernel module `btmrvl` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "btmrvl"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("btmrvl", "Vendor HCI drivers."))
    .with_fix(fix_disabled!("btmrvl"))
    .register(r);

    check::Check::new(
        "KMO_014",
        "Kernel module `btmrvl_sdio` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "btmrvl_sdio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("btmrvl_sdio", "Vendor HCI drivers."))
    .with_fix(fix_disabled!("btmrvl_sdio"))
    .register(r);

    check::Check::new(
        "KMO_015",
        "Kernel module `btmtk` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "btmtk"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("btmtk", "Vendor HCI drivers."))
    .with_fix(fix_disabled!("btmtk"))
    .register(r);

    check::Check::new(
        "KMO_016",
        "Kernel module `btmtksdio` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "btmtksdio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("btmtksdio", "Vendor HCI drivers."))
    .with_fix(fix_disabled!("btmtksdio"))
    .register(r);

    check::Check::new(
        "KMO_017",
        "Kernel module `btmtkuart` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "btmtkuart"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("btmtkuart", "Vendor HCI drivers."))
    .with_fix(fix_disabled!("btmtkuart"))
    .register(r);

    check::Check::new(
        "KMO_018",
        "Kernel module `btnxpuart` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "btnxpuart"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("btnxpuart", "Vendor HCI drivers."))
    .with_fix(fix_disabled!("btnxpuart"))
    .register(r);

    check::Check::new(
        "KMO_019",
        "Kernel module `btqca` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "btqca"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("btqca", "Vendor HCI drivers."))
    .with_fix(fix_disabled!("btqca"))
    .register(r);

    check::Check::new(
        "KMO_020",
        "Kernel module `btrsi` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "btrsi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("btrsi", "Vendor HCI drivers."))
    .with_fix(fix_disabled!("btrsi"))
    .register(r);

    check::Check::new(
        "KMO_021",
        "Kernel module `btrtl` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "btrtl"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("btrtl", "Vendor HCI drivers."))
    .with_fix(fix_disabled!("btrtl"))
    .register(r);

    check::Check::new(
        "KMO_022",
        "Kernel module `btsdio` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "btsdio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("btsdio", "Vendor HCI drivers."))
    .with_fix(fix_disabled!("btsdio"))
    .register(r);

    check::Check::new(
        "KMO_023",
        "Kernel module `btusb` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "btusb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("btusb", "Vendor HCI drivers."))
    .with_fix(fix_disabled!("btusb"))
    .register(r);

    check::Check::new(
        "KMO_024",
        "Kernel module `dtl1_cs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dtl1_cs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "dtl1_cs",
        "Additional vendor drivers.",
    ))
    .with_fix(fix_disabled!("dtl1_cs"))
    .register(r);

    check::Check::new(
        "KMO_025",
        "Kernel module `hci_bcm4377` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hci_bcm4377"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hci_bcm4377",
        "Additional vendor drivers.",
    ))
    .with_fix(fix_disabled!("hci_bcm4377"))
    .register(r);

    check::Check::new(
        "KMO_026",
        "Kernel module `hci_nokia` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hci_nokia"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hci_nokia",
        "Additional vendor drivers.",
    ))
    .with_fix(fix_disabled!("hci_nokia"))
    .register(r);

    check::Check::new(
        "KMO_027",
        "Kernel module `hci_uart` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hci_uart"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hci_uart",
        "Additional vendor drivers.",
    ))
    .with_fix(fix_disabled!("hci_uart"))
    .register(r);

    check::Check::new(
        "KMO_028",
        "Kernel module `hidp` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hidp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hidp",
        "BT network/serial/HID profiles, autoloadable via `socket(AF_BLUETOOTH)`.",
    ))
    .with_fix(fix_disabled!("hidp"))
    .register(r);

    check::Check::new(
        "KMO_029",
        "Kernel module `rfcomm` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "rfcomm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "rfcomm",
        "BT network/serial/HID profiles, autoloadable via `socket(AF_BLUETOOTH)`.",
    ))
    .with_fix(fix_disabled!("rfcomm"))
    .register(r);

    check::Check::new(
        "KMO_030",
        "Kernel module `virtio_bt` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "virtio_bt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("virtio_bt", "Vendor HCI drivers."))
    .with_fix(fix_disabled!("virtio_bt"))
    .register(r);

    // wireless LAN (Wi-Fi) (KMO_)
    check::Check::new(
        "KMO_040",
        "Kernel module `cfg80211` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "cfg80211"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("cfg80211", "Wireless core."))
    .with_fix(fix_disabled!("cfg80211"))
    .register(r);

    check::Check::new(
        "KMO_041",
        "Kernel module `mac80211` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "mac80211"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("mac80211", "Soft-MAC layer."))
    .with_fix(fix_disabled!("mac80211"))
    .register(r);

    // USB (KMU_)
    check::Check::new(
        "KMU_001",
        "Kernel module `adutux` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "adutux"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "adutux",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("adutux"))
    .register(r);

    check::Check::new(
        "KMU_002",
        "Kernel module `apple_mfi_fastcharge` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "apple_mfi_fastcharge"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "apple_mfi_fastcharge",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("apple_mfi_fastcharge"))
    .register(r);

    check::Check::new(
        "KMU_003",
        "Kernel module `appledisplay` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "appledisplay"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "appledisplay",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("appledisplay"))
    .register(r);

    check::Check::new(
        "KMU_004",
        "Kernel module `aqc111` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "aqc111"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "aqc111",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("aqc111"))
    .register(r);

    check::Check::new(
        "KMU_005",
        "Kernel module `ark3116` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ark3116"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ark3116",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("ark3116"))
    .register(r);

    check::Check::new(
        "KMU_006",
        "Kernel module `asix` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "asix"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "asix",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("asix"))
    .register(r);

    check::Check::new(
        "KMU_007",
        "Kernel module `ax88179_178a` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ax88179_178a"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ax88179_178a",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("ax88179_178a"))
    .register(r);

    check::Check::new(
        "KMU_008",
        "Kernel module `bcma_hcd` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "bcma_hcd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "bcma_hcd",
        "Obsolete host controllers.",
    ))
    .with_fix(fix_disabled!("bcma_hcd"))
    .register(r);

    check::Check::new(
        "KMU_009",
        "Kernel module `belkin_sa` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "belkin_sa"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "belkin_sa",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("belkin_sa"))
    .register(r);

    check::Check::new(
        "KMU_010",
        "Kernel module `catc` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "catc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "catc",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("catc"))
    .register(r);

    check::Check::new(
        "KMU_011",
        "Kernel module `cdc_eem` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "cdc_eem"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cdc_eem",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("cdc_eem"))
    .register(r);

    check::Check::new(
        "KMU_012",
        "Kernel module `cdc_ether` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "cdc_ether"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cdc_ether",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("cdc_ether"))
    .register(r);

    check::Check::new(
        "KMU_013",
        "Kernel module `cdc_mbim` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "cdc_mbim"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cdc_mbim",
        "Laptops with LTE modems."
    ))
    .with_fix(fix_disabled!("cdc_mbim"))
    .register(r);

    check::Check::new(
        "KMU_014",
        "Kernel module `cdc_ncm` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "cdc_ncm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cdc_ncm",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("cdc_ncm"))
    .register(r);

    check::Check::new(
        "KMU_015",
        "Kernel module `cdc_wdm` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "cdc_wdm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("cdc_wdm", "Laptops with LTE modems."))
    .with_fix(fix_disabled!("cdc_wdm"))
    .register(r);

    check::Check::new(
        "KMU_016",
        "Kernel module `ch341` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ch341"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ch341",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("ch341"))
    .register(r);

    check::Check::new(
        "KMU_017",
        "Kernel module `ch9200` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ch9200"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ch9200",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("ch9200"))
    .register(r);

    check::Check::new(
        "KMU_018",
        "Kernel module `chaoskey` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "chaoskey"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "chaoskey",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("chaoskey"))
    .register(r);

    check::Check::new(
        "KMU_019",
        "Kernel module `cp210x` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "cp210x"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cp210x",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("cp210x"))
    .register(r);

    check::Check::new(
        "KMU_020",
        "Kernel module `cx82310_eth` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "cx82310_eth"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cx82310_eth",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("cx82310_eth"))
    .register(r);

    check::Check::new(
        "KMU_021",
        "Kernel module `cypress_cy7c63` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cypress_cy7c63"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cypress_cy7c63",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("cypress_cy7c63"))
    .register(r);

    check::Check::new(
        "KMU_022",
        "Kernel module `cypress_m8` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "cypress_m8"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cypress_m8",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("cypress_m8"))
    .register(r);

    check::Check::new(
        "KMU_023",
        "Kernel module `cytherm` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cytherm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cytherm",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("cytherm"))
    .register(r);

    check::Check::new(
        "KMU_024",
        "Kernel module `digi_acceleport` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "digi_acceleport"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "digi_acceleport",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("digi_acceleport"))
    .register(r);

    check::Check::new(
        "KMU_025",
        "Kernel module `dm9601` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "dm9601"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "dm9601",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("dm9601"))
    .register(r);

    check::Check::new(
        "KMU_026",
        "Kernel module `ehci_fsl` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ehci_fsl"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ehci_fsl",
        "Obsolete host controllers.",
    ))
    .with_fix(fix_disabled!("ehci_fsl"))
    .register(r);

    check::Check::new(
        "KMU_027",
        "Kernel module `emi26` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "emi26"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "emi26",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("emi26"))
    .register(r);

    check::Check::new(
        "KMU_028",
        "Kernel module `emi62` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "emi62"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "emi62",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("emi62"))
    .register(r);

    check::Check::new(
        "KMU_029",
        "Kernel module `ezusb` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ezusb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ezusb",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("ezusb"))
    .register(r);

    check::Check::new(
        "KMU_030",
        "Kernel module `f81232` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "f81232"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "f81232",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("f81232"))
    .register(r);

    check::Check::new(
        "KMU_031",
        "Kernel module `f81534` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "f81534"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "f81534",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("f81534"))
    .register(r);

    check::Check::new(
        "KMU_032",
        "Kernel module `fsl_mph_dr_of` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "fsl_mph_dr_of"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "fsl_mph_dr_of",
        "Obsolete host controllers.",
    ))
    .with_fix(fix_disabled!("fsl_mph_dr_of"))
    .register(r);

    check::Check::new(
        "KMU_033",
        "Kernel module `ftdi_sio` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ftdi_sio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ftdi_sio",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("ftdi_sio"))
    .register(r);

    check::Check::new(
        "KMU_034",
        "Kernel module `g_acm_ms` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "g_acm_ms"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "g_acm_ms",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("g_acm_ms"))
    .register(r);

    check::Check::new(
        "KMU_035",
        "Kernel module `g_audio` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "g_audio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "g_audio",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("g_audio"))
    .register(r);

    check::Check::new(
        "KMU_036",
        "Kernel module `g_cdc` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "g_cdc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "g_cdc",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("g_cdc"))
    .register(r);

    check::Check::new(
        "KMU_037",
        "Kernel module `g_dbgp` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "g_dbgp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "g_dbgp",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("g_dbgp"))
    .register(r);

    check::Check::new(
        "KMU_038",
        "Kernel module `g_ether` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "g_ether"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "g_ether",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("g_ether"))
    .register(r);

    check::Check::new(
        "KMU_039",
        "Kernel module `g_ffs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "g_ffs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "g_ffs",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("g_ffs"))
    .register(r);

    check::Check::new(
        "KMU_040",
        "Kernel module `g_hid` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "g_hid"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "g_hid",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("g_hid"))
    .register(r);

    check::Check::new(
        "KMU_041",
        "Kernel module `g_mass_storage` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "g_mass_storage"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "g_mass_storage",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("g_mass_storage"))
    .register(r);

    check::Check::new(
        "KMU_042",
        "Kernel module `g_midi` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "g_midi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "g_midi",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("g_midi"))
    .register(r);

    check::Check::new(
        "KMU_043",
        "Kernel module `g_ncm` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "g_ncm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "g_ncm",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("g_ncm"))
    .register(r);

    check::Check::new(
        "KMU_044",
        "Kernel module `g_nokia` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "g_nokia"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "g_nokia",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("g_nokia"))
    .register(r);

    check::Check::new(
        "KMU_045",
        "Kernel module `g_printer` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "g_printer"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "g_printer",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("g_printer"))
    .register(r);

    check::Check::new(
        "KMU_046",
        "Kernel module `g_serial` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "g_serial"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "g_serial",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("g_serial"))
    .register(r);

    check::Check::new(
        "KMU_047",
        "Kernel module `g_webcam` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "g_webcam"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "g_webcam",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("g_webcam"))
    .register(r);

    check::Check::new(
        "KMU_048",
        "Kernel module `gl620a` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "gl620a"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "gl620a",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("gl620a"))
    .register(r);

    check::Check::new(
        "KMU_049",
        "Kernel module `hso` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "hso"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("hso", "Laptops with LTE modems."))
    .with_fix(fix_disabled!("hso"))
    .register(r);

    check::Check::new(
        "KMU_050",
        "Kernel module `huawei_cdc_ncm` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "huawei_cdc_ncm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "huawei_cdc_ncm",
        "Laptops with LTE modems.",
    ))
    .with_fix(fix_disabled!("huawei_cdc_ncm"))
    .register(r);

    check::Check::new(
        "KMU_051",
        "Kernel module `idmouse` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "idmouse"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "idmouse",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("idmouse"))
    .register(r);

    check::Check::new(
        "KMU_052",
        "Kernel module `int51x1` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "int51x1"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "int51x1",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("int51x1"))
    .register(r);

    check::Check::new(
        "KMU_053",
        "Kernel module `io_edgeport` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "io_edgeport"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "io_edgeport",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("io_edgeport"))
    .register(r);

    check::Check::new(
        "KMU_054",
        "Kernel module `io_ti` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "io_ti"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "io_ti",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("io_ti"))
    .register(r);

    check::Check::new(
        "KMU_055",
        "Kernel module `iowarrior` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "iowarrior"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "iowarrior",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("iowarrior"))
    .register(r);

    check::Check::new(
        "KMU_056",
        "Kernel module `ipaq` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ipaq"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ipaq",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("ipaq"))
    .register(r);

    check::Check::new(
        "KMU_057",
        "Kernel module `ipheth` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ipheth"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ipheth",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("ipheth"))
    .register(r);

    check::Check::new(
        "KMU_058",
        "Kernel module `isight_firmware` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "isight_firmware"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "isight_firmware",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("isight_firmware"))
    .register(r);

    check::Check::new(
        "KMU_059",
        "Kernel module `isp116x_hcd` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "isp116x_hcd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "isp116x_hcd",
        "Obsolete host controllers.",
    ))
    .with_fix(fix_disabled!("isp116x_hcd"))
    .register(r);

    check::Check::new(
        "KMU_060",
        "Kernel module `isp1760` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "isp1760"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "isp1760",
        "Obsolete host controllers.",
    ))
    .with_fix(fix_disabled!("isp1760"))
    .register(r);

    check::Check::new(
        "KMU_061",
        "Kernel module `kalmia` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "kalmia"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("kalmia", "Laptops with LTE modems."))
    .with_fix(fix_disabled!("kalmia"))
    .register(r);

    check::Check::new(
        "KMU_062",
        "Kernel module `kaweth` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "kaweth"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "kaweth",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("kaweth"))
    .register(r);

    check::Check::new(
        "KMU_063",
        "Kernel module `keyspan` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "keyspan"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "keyspan",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("keyspan"))
    .register(r);

    check::Check::new(
        "KMU_064",
        "Kernel module `kl5kusb105` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "kl5kusb105"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "kl5kusb105",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("kl5kusb105"))
    .register(r);

    check::Check::new(
        "KMU_065",
        "Kernel module `lan78xx` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "lan78xx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "lan78xx",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("lan78xx"))
    .register(r);

    check::Check::new(
        "KMU_066",
        "Kernel module `ldusb` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ldusb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ldusb",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("ldusb"))
    .register(r);

    check::Check::new(
        "KMU_067",
        "Kernel module `legousbtower` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "legousbtower"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "legousbtower",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("legousbtower"))
    .register(r);

    check::Check::new(
        "KMU_068",
        "Kernel module `lg_vl6000` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "lg_vl6000"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "lg_vl6000",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("lg_vl6000"))
    .register(r);

    check::Check::new(
        "KMU_069",
        "Kernel module `libcomposite` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "libcomposite"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "libcomposite",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("libcomposite"))
    .register(r);

    check::Check::new(
        "KMU_070",
        "Kernel module `mcs7830` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "mcs7830"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mcs7830",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("mcs7830"))
    .register(r);

    check::Check::new(
        "KMU_071",
        "Kernel module `mct_u232` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "mct_u232"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mct_u232",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("mct_u232"))
    .register(r);

    check::Check::new(
        "KMU_072",
        "Kernel module `mdc800` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mdc800"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mdc800",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("mdc800"))
    .register(r);

    check::Check::new(
        "KMU_073",
        "Kernel module `metro_usb` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "metro_usb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "metro_usb",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("metro_usb"))
    .register(r);

    check::Check::new(
        "KMU_074",
        "Kernel module `mos7720` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "mos7720"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mos7720",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("mos7720"))
    .register(r);

    check::Check::new(
        "KMU_075",
        "Kernel module `mos7840` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "mos7840"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mos7840",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("mos7840"))
    .register(r);

    check::Check::new(
        "KMU_076",
        "Kernel module `mxuport` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "mxuport"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mxuport",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("mxuport"))
    .register(r);

    check::Check::new(
        "KMU_077",
        "Kernel module `navman` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "navman"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "navman",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("navman"))
    .register(r);

    check::Check::new(
        "KMU_078",
        "Kernel module `net1080` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "net1080"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "net1080",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("net1080"))
    .register(r);

    check::Check::new(
        "KMU_079",
        "Kernel module `omninet` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "omninet"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "omninet",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("omninet"))
    .register(r);

    check::Check::new(
        "KMU_080",
        "Kernel module `opticon` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "opticon"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "opticon",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("opticon"))
    .register(r);

    check::Check::new(
        "KMU_081",
        "Kernel module `option` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "option"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("option", "Laptops with LTE modems."))
    .with_fix(fix_disabled!("option"))
    .register(r);

    check::Check::new(
        "KMU_082",
        "Kernel module `oti6858` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "oti6858"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "oti6858",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("oti6858"))
    .register(r);

    check::Check::new(
        "KMU_083",
        "Kernel module `oxu210hp_hcd` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "oxu210hp_hcd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "oxu210hp_hcd",
        "Obsolete host controllers.",
    ))
    .with_fix(fix_disabled!("oxu210hp_hcd"))
    .register(r);

    check::Check::new(
        "KMU_084",
        "Kernel module `pegasus` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "pegasus"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pegasus",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("pegasus"))
    .register(r);

    check::Check::new(
        "KMU_085",
        "Kernel module `pl2303` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "pl2303"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pl2303",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("pl2303"))
    .register(r);

    check::Check::new(
        "KMU_086",
        "Kernel module `plusb` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "plusb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "plusb",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("plusb"))
    .register(r);

    check::Check::new(
        "KMU_087",
        "Kernel module `qmi_wwan` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "qmi_wwan"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "qmi_wwan",
        "Laptops with LTE modems."
    ))
    .with_fix(fix_disabled!("qmi_wwan"))
    .register(r);

    check::Check::new(
        "KMU_088",
        "Kernel module `quatech2` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "quatech2"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "quatech2",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("quatech2"))
    .register(r);

    check::Check::new(
        "KMU_089",
        "Kernel module `r8152` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "r8152"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "r8152",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("r8152"))
    .register(r);

    check::Check::new(
        "KMU_090",
        "Kernel module `r8153_ecm` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "r8153_ecm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "r8153_ecm",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("r8153_ecm"))
    .register(r);

    check::Check::new(
        "KMU_091",
        "Kernel module `r8a66597_hcd` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "r8a66597_hcd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "r8a66597_hcd",
        "Obsolete host controllers.",
    ))
    .with_fix(fix_disabled!("r8a66597_hcd"))
    .register(r);

    check::Check::new(
        "KMU_092",
        "Kernel module `rndis_host` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "rndis_host"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "rndis_host",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("rndis_host"))
    .register(r);

    check::Check::new(
        "KMU_093",
        "Kernel module `rtl8150` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "rtl8150"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "rtl8150",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("rtl8150"))
    .register(r);

    check::Check::new(
        "KMU_094",
        "Kernel module `safe_serial` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "safe_serial"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "safe_serial",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("safe_serial"))
    .register(r);

    check::Check::new(
        "KMU_095",
        "Kernel module `sierra` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "sierra"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("sierra", "Laptops with LTE modems."))
    .with_fix(fix_disabled!("sierra"))
    .register(r);

    check::Check::new(
        "KMU_096",
        "Kernel module `sierra_net` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "sierra_net"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sierra_net",
        "Laptops with LTE modems.",
    ))
    .with_fix(fix_disabled!("sierra_net"))
    .register(r);

    check::Check::new(
        "KMU_097",
        "Kernel module `sisusbvga` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sisusbvga"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sisusbvga",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("sisusbvga"))
    .register(r);

    check::Check::new(
        "KMU_098",
        "Kernel module `sl811_cs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sl811_cs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sl811_cs",
        "Obsolete host controllers.",
    ))
    .with_fix(fix_disabled!("sl811_cs"))
    .register(r);

    check::Check::new(
        "KMU_099",
        "Kernel module `sl811_hcd` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sl811_hcd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sl811_hcd",
        "Obsolete host controllers.",
    ))
    .with_fix(fix_disabled!("sl811_hcd"))
    .register(r);

    check::Check::new(
        "KMU_100",
        "Kernel module `smsc75xx` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "smsc75xx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "smsc75xx",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("smsc75xx"))
    .register(r);

    check::Check::new(
        "KMU_101",
        "Kernel module `smsc95xx` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "smsc95xx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "smsc95xx",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("smsc95xx"))
    .register(r);

    check::Check::new(
        "KMU_102",
        "Kernel module `spcp8x5` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "spcp8x5"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "spcp8x5",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("spcp8x5"))
    .register(r);

    check::Check::new(
        "KMU_103",
        "Kernel module `sr9700` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "sr9700"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sr9700",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("sr9700"))
    .register(r);

    check::Check::new(
        "KMU_104",
        "Kernel module `sr9800` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "sr9800"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sr9800",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("sr9800"))
    .register(r);

    check::Check::new(
        "KMU_105",
        "Kernel module `ssb_hcd` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ssb_hcd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ssb_hcd",
        "Obsolete host controllers.",
    ))
    .with_fix(fix_disabled!("ssb_hcd"))
    .register(r);

    check::Check::new(
        "KMU_106",
        "Kernel module `ssu100` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ssu100"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ssu100",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("ssu100"))
    .register(r);

    check::Check::new(
        "KMU_107",
        "Kernel module `symbolserial` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "symbolserial"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "symbolserial",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("symbolserial"))
    .register(r);

    check::Check::new(
        "KMU_108",
        "Kernel module `tcm_usb_gadget` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "tcm_usb_gadget"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "tcm_usb_gadget",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("tcm_usb_gadget"))
    .register(r);

    check::Check::new(
        "KMU_109",
        "Kernel module `ti_usb_3410_5052` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ti_usb_3410_5052"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ti_usb_3410_5052",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("ti_usb_3410_5052"))
    .register(r);

    check::Check::new(
        "KMU_110",
        "Kernel module `trancevibrator` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "trancevibrator"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "trancevibrator",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("trancevibrator"))
    .register(r);

    check::Check::new(
        "KMU_111",
        "Kernel module `uas` is disabled",
        Severity::High,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "uas"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("uas", "USB attached SCSI, modern USB disks use this instead of `usb_storage`. Disabling only `usb_storage` leaves the door open."))
    .with_fix(fix_disabled!("uas"))
    .register(r);

    check::Check::new(
        "KMU_112",
        "Kernel module `udc_core` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "udc_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "udc_core",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("udc_core"))
    .register(r);

    check::Check::new(
        "KMU_113",
        "Kernel module `ums_alauda` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ums_alauda"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ums_alauda",
        "Exotic card-reader sub-drivers of usb-storage.",
    ))
    .with_fix(fix_disabled!("ums_alauda"))
    .register(r);

    check::Check::new(
        "KMU_114",
        "Kernel module `ums_cypress` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ums_cypress"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ums_cypress",
        "Exotic card-reader sub-drivers of usb-storage.",
    ))
    .with_fix(fix_disabled!("ums_cypress"))
    .register(r);

    check::Check::new(
        "KMU_115",
        "Kernel module `ums_datafab` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ums_datafab"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ums_datafab",
        "Exotic card-reader sub-drivers of usb-storage.",
    ))
    .with_fix(fix_disabled!("ums_datafab"))
    .register(r);

    check::Check::new(
        "KMU_116",
        "Kernel module `ums_eneub6250` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ums_eneub6250"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ums_eneub6250",
        "Exotic card-reader sub-drivers of usb-storage.",
    ))
    .with_fix(fix_disabled!("ums_eneub6250"))
    .register(r);

    check::Check::new(
        "KMU_117",
        "Kernel module `ums_freecom` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ums_freecom"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ums_freecom",
        "Exotic card-reader sub-drivers of usb-storage.",
    ))
    .with_fix(fix_disabled!("ums_freecom"))
    .register(r);

    check::Check::new(
        "KMU_118",
        "Kernel module `ums_isd200` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ums_isd200"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ums_isd200",
        "Exotic card-reader sub-drivers of usb-storage.",
    ))
    .with_fix(fix_disabled!("ums_isd200"))
    .register(r);

    check::Check::new(
        "KMU_119",
        "Kernel module `ums_jumpshot` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ums_jumpshot"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ums_jumpshot",
        "Exotic card-reader sub-drivers of usb-storage.",
    ))
    .with_fix(fix_disabled!("ums_jumpshot"))
    .register(r);

    check::Check::new(
        "KMU_120",
        "Kernel module `ums_karma` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ums_karma"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ums_karma",
        "Exotic card-reader sub-drivers of usb-storage.",
    ))
    .with_fix(fix_disabled!("ums_karma"))
    .register(r);

    check::Check::new(
        "KMU_121",
        "Kernel module `ums_onetouch` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ums_onetouch"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ums_onetouch",
        "Exotic card-reader sub-drivers of usb-storage.",
    ))
    .with_fix(fix_disabled!("ums_onetouch"))
    .register(r);

    check::Check::new(
        "KMU_122",
        "Kernel module `ums_realtek` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ums_realtek"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ums_realtek",
        "Exotic card-reader sub-drivers of usb-storage.",
    ))
    .with_fix(fix_disabled!("ums_realtek"))
    .register(r);

    check::Check::new(
        "KMU_123",
        "Kernel module `ums_sddr09` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ums_sddr09"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ums_sddr09",
        "Exotic card-reader sub-drivers of usb-storage.",
    ))
    .with_fix(fix_disabled!("ums_sddr09"))
    .register(r);

    check::Check::new(
        "KMU_124",
        "Kernel module `ums_sddr55` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ums_sddr55"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ums_sddr55",
        "Exotic card-reader sub-drivers of usb-storage.",
    ))
    .with_fix(fix_disabled!("ums_sddr55"))
    .register(r);

    check::Check::new(
        "KMU_125",
        "Kernel module `usb_f_acm` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_acm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_acm",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_acm"))
    .register(r);

    check::Check::new(
        "KMU_126",
        "Kernel module `usb_f_ecm` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_ecm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_ecm",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_ecm"))
    .register(r);

    check::Check::new(
        "KMU_127",
        "Kernel module `usb_f_ecm_subset` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_ecm_subset"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_ecm_subset",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_ecm_subset"))
    .register(r);

    check::Check::new(
        "KMU_128",
        "Kernel module `usb_f_eem` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_eem"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_eem",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_eem"))
    .register(r);

    check::Check::new(
        "KMU_129",
        "Kernel module `usb_f_ffs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_ffs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_ffs",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_ffs"))
    .register(r);

    check::Check::new(
        "KMU_130",
        "Kernel module `usb_f_fs` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_fs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_fs",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_fs"))
    .register(r);

    check::Check::new(
        "KMU_131",
        "Kernel module `usb_f_hid` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_hid"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_hid",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_hid"))
    .register(r);

    check::Check::new(
        "KMU_132",
        "Kernel module `usb_f_mass_storage` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_mass_storage"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_mass_storage",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_mass_storage"))
    .register(r);

    check::Check::new(
        "KMU_133",
        "Kernel module `usb_f_midi` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_midi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_midi",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_midi"))
    .register(r);

    check::Check::new(
        "KMU_134",
        "Kernel module `usb_f_midi2` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_midi2"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_midi2",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_midi2"))
    .register(r);

    check::Check::new(
        "KMU_135",
        "Kernel module `usb_f_ncm` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_ncm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_ncm",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_ncm"))
    .register(r);

    check::Check::new(
        "KMU_136",
        "Kernel module `usb_f_obex` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_obex"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_obex",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_obex"))
    .register(r);

    check::Check::new(
        "KMU_137",
        "Kernel module `usb_f_phonet` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_phonet"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_phonet",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_phonet"))
    .register(r);

    check::Check::new(
        "KMU_138",
        "Kernel module `usb_f_printer` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_printer"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_printer",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_printer"))
    .register(r);

    check::Check::new(
        "KMU_139",
        "Kernel module `usb_f_rndis` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_rndis"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_rndis",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_rndis"))
    .register(r);

    check::Check::new(
        "KMU_140",
        "Kernel module `usb_f_serial` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_serial"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_serial",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_serial"))
    .register(r);

    check::Check::new(
        "KMU_141",
        "Kernel module `usb_f_ss_lb` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_ss_lb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_ss_lb",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_ss_lb"))
    .register(r);

    check::Check::new(
        "KMU_142",
        "Kernel module `usb_f_tcm` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_tcm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_tcm",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_tcm"))
    .register(r);

    check::Check::new(
        "KMU_143",
        "Kernel module `usb_f_uac1` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_uac1"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_uac1",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_uac1"))
    .register(r);

    check::Check::new(
        "KMU_144",
        "Kernel module `usb_f_uac1_legacy` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_uac1_legacy"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_uac1_legacy",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_uac1_legacy"))
    .register(r);

    check::Check::new(
        "KMU_145",
        "Kernel module `usb_f_uac2` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_uac2"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_uac2",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_uac2"))
    .register(r);

    check::Check::new(
        "KMU_146",
        "Kernel module `usb_f_uvc` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_f_uvc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_f_uvc",
        "USB gadget function driver, makes the host present itself as a USB device.",
    ))
    .with_fix(fix_disabled!("usb_f_uvc"))
    .register(r);

    check::Check::new(
        "KMU_147",
        "Kernel module `usb_storage` is disabled",
        Severity::High,
        vec!["module", "CIS", "STIG", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_storage"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("usb_storage", "USB mass storage."))
    .with_fix(fix_disabled!("usb_storage"))
    .register(r);

    check::Check::new(
        "KMU_148",
        "Kernel module `usb_wwan` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_wwan"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_wwan",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("usb_wwan"))
    .register(r);

    check::Check::new(
        "KMU_149",
        "Kernel module `usbio` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usbio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usbio",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("usbio"))
    .register(r);

    check::Check::new(
        "KMU_150",
        "Kernel module `usblcd` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usblcd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usblcd",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("usblcd"))
    .register(r);

    check::Check::new(
        "KMU_151",
        "Kernel module `usblp` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "usblp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("usblp", "USB printers."))
    .with_fix(fix_disabled!("usblp"))
    .register(r);

    check::Check::new(
        "KMU_152",
        "Kernel module `usbnet` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "usbnet"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usbnet",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("usbnet"))
    .register(r);

    check::Check::new(
        "KMU_153",
        "Kernel module `usbserial` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "usbserial"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usbserial",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("usbserial"))
    .register(r);

    check::Check::new(
        "KMU_154",
        "Kernel module `usbsevseg` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usbsevseg"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usbsevseg",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("usbsevseg"))
    .register(r);

    check::Check::new(
        "KMU_155",
        "Kernel module `usbtmc` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usbtmc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("usbtmc", "USB test & measurement."))
    .with_fix(fix_disabled!("usbtmc"))
    .register(r);

    check::Check::new(
        "KMU_156",
        "Kernel module `uss720` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "uss720"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "uss720",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("uss720"))
    .register(r);

    check::Check::new(
        "KMU_157",
        "Kernel module `visor` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "visor"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "visor",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("visor"))
    .register(r);

    check::Check::new(
        "KMU_158",
        "Kernel module `whiteheat` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "whiteheat"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "whiteheat",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("whiteheat"))
    .register(r);

    check::Check::new(
        "KMU_159",
        "Kernel module `xr_serial` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "xr_serial"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "xr_serial",
        "Dev boards, UPS, ham radio, serial consoles, common on workstations/dev servers.",
    ))
    .with_fix(fix_disabled!("xr_serial"))
    .register(r);

    check::Check::new(
        "KMU_160",
        "Kernel module `yurex` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "yurex"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "yurex",
        "Gadgets, LED signs, firmware loaders...",
    ))
    .with_fix(fix_disabled!("yurex"))
    .register(r);

    check::Check::new(
        "KMU_161",
        "Kernel module `zaurus` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "zaurus"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "zaurus",
        "USB NIC dongles are common even on servers, verify before disabling.",
    ))
    .with_fix(fix_disabled!("zaurus"))
    .register(r);

    // fireWire (IEEE 1394) (KMK_)
    check::Check::new(
        "KMK_001",
        "Kernel module `dv1394` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dv1394"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "dv1394",
        "Removed upstream, old stack.",
    ))
    .with_fix(fix_disabled!("dv1394"))
    .register(r);

    check::Check::new(
        "KMK_002",
        "Kernel module `firewire_core` is disabled",
        Severity::High,
        vec!["module", "STIG", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "firewire_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("firewire_core", "Core stack."))
    .with_fix(fix_disabled!("firewire_core"))
    .register(r);

    check::Check::new(
        "KMK_003",
        "Kernel module `firewire_net` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "firewire_net"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("firewire_net", "Core stack."))
    .with_fix(fix_disabled!("firewire_net"))
    .register(r);

    check::Check::new(
        "KMK_004",
        "Kernel module `firewire_ohci` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "firewire_ohci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("firewire_ohci", "Core stack."))
    .with_fix(fix_disabled!("firewire_ohci"))
    .register(r);

    check::Check::new(
        "KMK_005",
        "Kernel module `firewire_sbp2` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "firewire_sbp2"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("firewire_sbp2", "Core stack."))
    .with_fix(fix_disabled!("firewire_sbp2"))
    .register(r);

    check::Check::new(
        "KMK_006",
        "Kernel module `ohci1394` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ohci1394"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ohci1394",
        "Removed upstream, old stack.",
    ))
    .with_fix(fix_disabled!("ohci1394"))
    .register(r);

    check::Check::new(
        "KMK_007",
        "Kernel module `raw1394` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "raw1394"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "raw1394",
        "Removed upstream, old stack.",
    ))
    .with_fix(fix_disabled!("raw1394"))
    .register(r);

    check::Check::new(
        "KMK_008",
        "Kernel module `sbp2` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sbp2"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sbp2",
        "Removed upstream, old stack."
    ))
    .with_fix(fix_disabled!("sbp2"))
    .register(r);

    check::Check::new(
        "KMK_009",
        "Kernel module `video1394` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "video1394"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "video1394",
        "Removed upstream, old stack.",
    ))
    .with_fix(fix_disabled!("video1394"))
    .register(r);

    // thunderbolt (KMJ_)
    check::Check::new(
        "KMJ_001",
        "Kernel module `intel_wmi_thunderbolt` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "intel_wmi_thunderbolt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "intel_wmi_thunderbolt",
        "WMI force-power interface.",
    ))
    .with_fix(fix_disabled!("intel_wmi_thunderbolt"))
    .register(r);

    check::Check::new(
        "KMJ_002",
        "Kernel module `thunderbolt` is disabled",
        Severity::High,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "thunderbolt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("thunderbolt", "Core driver."))
    .with_fix(fix_disabled!("thunderbolt"))
    .register(r);

    check::Check::new(
        "KMJ_003",
        "Kernel module `thunderbolt_net` is disabled",
        Severity::High,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "thunderbolt_net"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("thunderbolt_net", "TB networking."))
    .with_fix(fix_disabled!("thunderbolt_net"))
    .register(r);

    check::Check::new(
        "KMJ_004",
        "Kernel module `typec_thunderbolt` is disabled",
        Severity::High,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "typec_thunderbolt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "typec_thunderbolt",
        "USB-C alt-mode entry for TB.",
    ))
    .with_fix(fix_disabled!("typec_thunderbolt"))
    .register(r);

    // GPS / GNSS (KMH_)
    check::Check::new(
        "KMH_001",
        "Kernel module `garmin_gps` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "garmin_gps"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "garmin_gps",
        "GPS/GNSS receiver driver, autoloaded when a USB GPS is plugged.",
    ))
    .with_fix(fix_disabled!("garmin_gps"))
    .register(r);

    check::Check::new(
        "KMH_002",
        "Kernel module `gnss` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "gnss"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "gnss",
        "GPS/GNSS receiver driver, autoloaded when a USB GPS is plugged.",
    ))
    .with_fix(fix_disabled!("gnss"))
    .register(r);

    check::Check::new(
        "KMH_003",
        "Kernel module `gnss_mtk` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "gnss_mtk"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "gnss_mtk",
        "GPS/GNSS receiver driver, autoloaded when a USB GPS is plugged.",
    ))
    .with_fix(fix_disabled!("gnss_mtk"))
    .register(r);

    check::Check::new(
        "KMH_004",
        "Kernel module `gnss_serial` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "gnss_serial"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "gnss_serial",
        "GPS/GNSS receiver driver, autoloaded when a USB GPS is plugged.",
    ))
    .with_fix(fix_disabled!("gnss_serial"))
    .register(r);

    check::Check::new(
        "KMH_005",
        "Kernel module `gnss_sirf` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "gnss_sirf"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "gnss_sirf",
        "GPS/GNSS receiver driver, autoloaded when a USB GPS is plugged.",
    ))
    .with_fix(fix_disabled!("gnss_sirf"))
    .register(r);

    check::Check::new(
        "KMH_006",
        "Kernel module `gnss_ubx` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "gnss_ubx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "gnss_ubx",
        "GPS/GNSS receiver driver, autoloaded when a USB GPS is plugged.",
    ))
    .with_fix(fix_disabled!("gnss_ubx"))
    .register(r);

    check::Check::new(
        "KMH_007",
        "Kernel module `gnss_usb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "gnss_usb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "gnss_usb",
        "GPS/GNSS receiver driver, autoloaded when a USB GPS is plugged.",
    ))
    .with_fix(fix_disabled!("gnss_usb"))
    .register(r);

    // optical, floppy and legacy removable media (KMP_)
    check::Check::new(
        "KMP_001",
        "Kernel module `alcor_pci` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "alcor_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "alcor_pci",
        "SD/MMC card readers, workstation laptops often need these. Servers don't.",
    ))
    .with_fix(fix_disabled!("alcor_pci"))
    .register(r);

    check::Check::new(
        "KMP_002",
        "Kernel module `cb710` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "cb710"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cb710",
        "SD/MMC card readers, workstation laptops often need these. Servers don't.",
    ))
    .with_fix(fix_disabled!("cb710"))
    .register(r);

    check::Check::new(
        "KMP_003",
        "Kernel module `floppy` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "floppy"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("floppy", "FDD."))
    .with_fix(fix_disabled!("floppy"))
    .register(r);

    check::Check::new(
        "KMP_004",
        "Kernel module `jmb38x_ms` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "jmb38x_ms"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "jmb38x_ms",
        "Sony MemoryStick readers, old laptops.",
    ))
    .with_fix(fix_disabled!("jmb38x_ms"))
    .register(r);

    check::Check::new(
        "KMP_005",
        "Kernel module `memstick` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "memstick"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "memstick",
        "Sony MemoryStick readers, old laptops.",
    ))
    .with_fix(fix_disabled!("memstick"))
    .register(r);

    check::Check::new(
        "KMP_006",
        "Kernel module `ms_block` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ms_block"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ms_block",
        "Sony MemoryStick readers, old laptops.",
    ))
    .with_fix(fix_disabled!("ms_block"))
    .register(r);

    check::Check::new(
        "KMP_007",
        "Kernel module `mspro_block` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "mspro_block"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mspro_block",
        "Sony MemoryStick readers, old laptops.",
    ))
    .with_fix(fix_disabled!("mspro_block"))
    .register(r);

    check::Check::new(
        "KMP_008",
        "Kernel module `r592` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "r592"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "r592",
        "Sony MemoryStick readers, old laptops.",
    ))
    .with_fix(fix_disabled!("r592"))
    .register(r);

    check::Check::new(
        "KMP_009",
        "Kernel module `rtsx_pci` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "rtsx_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "rtsx_pci",
        "SD/MMC card readers, workstation laptops often need these. Servers don't.",
    ))
    .with_fix(fix_disabled!("rtsx_pci"))
    .register(r);

    check::Check::new(
        "KMP_010",
        "Kernel module `rtsx_usb` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "rtsx_usb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "rtsx_usb",
        "SD/MMC card readers, workstation laptops often need these. Servers don't.",
    ))
    .with_fix(fix_disabled!("rtsx_usb"))
    .register(r);

    check::Check::new(
        "KMP_011",
        "Kernel module `rtsx_usb_ms` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "rtsx_usb_ms"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "rtsx_usb_ms",
        "Sony MemoryStick readers, old laptops.",
    ))
    .with_fix(fix_disabled!("rtsx_usb_ms"))
    .register(r);

    check::Check::new(
        "KMP_012",
        "Kernel module `tifm_7xx1` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "tifm_7xx1"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "tifm_7xx1",
        "SD/MMC card readers, workstation laptops often need these. Servers don't.",
    ))
    .with_fix(fix_disabled!("tifm_7xx1"))
    .register(r);

    check::Check::new(
        "KMP_013",
        "Kernel module `tifm_core` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "tifm_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "tifm_core",
        "SD/MMC card readers, workstation laptops often need these. Servers don't.",
    ))
    .with_fix(fix_disabled!("tifm_core"))
    .register(r);

    check::Check::new(
        "KMP_014",
        "Kernel module `tifm_ms` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "tifm_ms"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "tifm_ms",
        "Sony MemoryStick readers, old laptops.",
    ))
    .with_fix(fix_disabled!("tifm_ms"))
    .register(r);

    // audio and PC speaker (KMA_)
    check::Check::new(
        "KMA_001",
        "Kernel module `ac97` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ac97"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ac97",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("ac97"))
    .register(r);

    check::Check::new(
        "KMA_002",
        "Kernel module `ac97_codec` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ac97_codec"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ac97_codec",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("ac97_codec"))
    .register(r);

    check::Check::new(
        "KMA_003",
        "Kernel module `ac97_plugin_ad1980` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ac97_plugin_ad1980"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ac97_plugin_ad1980",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("ac97_plugin_ad1980"))
    .register(r);

    check::Check::new(
        "KMA_004",
        "Kernel module `ac97_plugin_wm97xx` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ac97_plugin_wm97xx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ac97_plugin_wm97xx",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("ac97_plugin_wm97xx"))
    .register(r);

    check::Check::new(
        "KMA_005",
        "Kernel module `ad1816` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ad1816"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ad1816",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("ad1816"))
    .register(r);

    check::Check::new(
        "KMA_006",
        "Kernel module `ad1848` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ad1848"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ad1848",
        "Removed from upstream long ago.",
    ))
    .with_fix(fix_disabled!("ad1848"))
    .register(r);

    check::Check::new(
        "KMA_007",
        "Kernel module `ad1889` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ad1889"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ad1889",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("ad1889"))
    .register(r);

    check::Check::new(
        "KMA_008",
        "Kernel module `adlib_card` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "adlib_card"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "adlib_card",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("adlib_card"))
    .register(r);

    check::Check::new(
        "KMA_009",
        "Kernel module `aedsp16` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "aedsp16"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "aedsp16",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("aedsp16"))
    .register(r);

    check::Check::new(
        "KMA_010",
        "Kernel module `ali5455` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ali5455"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ali5455",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("ali5455"))
    .register(r);

    check::Check::new(
        "KMA_011",
        "Kernel module `audio` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "audio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "audio",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("audio"))
    .register(r);

    check::Check::new(
        "KMA_012",
        "Kernel module `awe_wave` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "awe_wave"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "awe_wave",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("awe_wave"))
    .register(r);

    check::Check::new(
        "KMA_013",
        "Kernel module `btaudio` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "btaudio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "btaudio",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("btaudio"))
    .register(r);

    check::Check::new(
        "KMA_014",
        "Kernel module `cmpci` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cmpci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cmpci",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("cmpci"))
    .register(r);

    check::Check::new(
        "KMA_015",
        "Kernel module `cs4232` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cs4232"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cs4232",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("cs4232"))
    .register(r);

    check::Check::new(
        "KMA_016",
        "Kernel module `cs4281` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cs4281"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cs4281",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("cs4281"))
    .register(r);

    check::Check::new(
        "KMA_017",
        "Kernel module `cs461x` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cs461x"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cs461x",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("cs461x"))
    .register(r);

    check::Check::new(
        "KMA_018",
        "Kernel module `cs46xx` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cs46xx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cs46xx",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("cs46xx"))
    .register(r);

    check::Check::new(
        "KMA_019",
        "Kernel module `dmasound_core` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dmasound_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "dmasound_core",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("dmasound_core"))
    .register(r);

    check::Check::new(
        "KMA_020",
        "Kernel module `dmasound_pmac` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dmasound_pmac"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "dmasound_pmac",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("dmasound_pmac"))
    .register(r);

    check::Check::new(
        "KMA_021",
        "Kernel module `emu10k1` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "emu10k1"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "emu10k1",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("emu10k1"))
    .register(r);

    check::Check::new(
        "KMA_022",
        "Kernel module `es1370` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "es1370"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "es1370",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("es1370"))
    .register(r);

    check::Check::new(
        "KMA_023",
        "Kernel module `es1371` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "es1371"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "es1371",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("es1371"))
    .register(r);

    check::Check::new(
        "KMA_024",
        "Kernel module `esssolo1` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "esssolo1"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "esssolo1",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("esssolo1"))
    .register(r);

    check::Check::new(
        "KMA_025",
        "Kernel module `forte` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "forte"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "forte",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("forte"))
    .register(r);

    check::Check::new(
        "KMA_026",
        "Kernel module `gus` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "gus"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "gus",
        "Removed from upstream long ago.",
    ))
    .with_fix(fix_disabled!("gus"))
    .register(r);

    check::Check::new(
        "KMA_027",
        "Kernel module `harmony` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "harmony"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "harmony",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("harmony"))
    .register(r);

    check::Check::new(
        "KMA_028",
        "Kernel module `i810_audio` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "i810_audio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "i810_audio",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("i810_audio"))
    .register(r);

    check::Check::new(
        "KMA_029",
        "Kernel module `kahlua` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "kahlua"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "kahlua",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("kahlua"))
    .register(r);

    check::Check::new(
        "KMA_030",
        "Kernel module `mad16` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mad16"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mad16",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("mad16"))
    .register(r);

    check::Check::new(
        "KMA_031",
        "Kernel module `maestro` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "maestro"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "maestro",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("maestro"))
    .register(r);

    check::Check::new(
        "KMA_032",
        "Kernel module `maestro3` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "maestro3"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "maestro3",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("maestro3"))
    .register(r);

    check::Check::new(
        "KMA_033",
        "Kernel module `maui` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "maui"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "maui",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("maui"))
    .register(r);

    check::Check::new(
        "KMA_034",
        "Kernel module `mpu401` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mpu401"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mpu401",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("mpu401"))
    .register(r);

    check::Check::new(
        "KMA_035",
        "Kernel module `nm256_audio` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nm256_audio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nm256_audio",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("nm256_audio"))
    .register(r);

    check::Check::new(
        "KMA_036",
        "Kernel module `opl3` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "opl3"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "opl3",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("opl3"))
    .register(r);

    check::Check::new(
        "KMA_037",
        "Kernel module `opl3sa` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "opl3sa"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "opl3sa",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("opl3sa"))
    .register(r);

    check::Check::new(
        "KMA_038",
        "Kernel module `opl3sa2` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "opl3sa2"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "opl3sa2",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("opl3sa2"))
    .register(r);

    check::Check::new(
        "KMA_039",
        "Kernel module `pas2` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pas2"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pas2",
        "Removed from upstream long ago.",
    ))
    .with_fix(fix_disabled!("pas2"))
    .register(r);

    check::Check::new(
        "KMA_040",
        "Kernel module `pcspkr` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pcspkr"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pcspkr", "PC speaker beep."))
    .with_fix(fix_disabled!("pcspkr"))
    .register(r);

    check::Check::new(
        "KMA_041",
        "Kernel module `pss` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pss"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pss",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("pss"))
    .register(r);

    check::Check::new(
        "KMA_042",
        "Kernel module `rme96xx` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "rme96xx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "rme96xx",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("rme96xx"))
    .register(r);

    check::Check::new(
        "KMA_043",
        "Kernel module `sb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sb",
        "Removed from upstream long ago.",
    ))
    .with_fix(fix_disabled!("sb"))
    .register(r);

    check::Check::new(
        "KMA_044",
        "Kernel module `sb_lib` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sb_lib"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sb_lib",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("sb_lib"))
    .register(r);

    check::Check::new(
        "KMA_045",
        "Kernel module `sequencer` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sequencer"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sequencer",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("sequencer"))
    .register(r);

    check::Check::new(
        "KMA_046",
        "Kernel module `sgalaxy` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sgalaxy"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sgalaxy",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("sgalaxy"))
    .register(r);

    check::Check::new(
        "KMA_047",
        "Kernel module `snd` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "snd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd",
        "ALSA cores, disabling blocks all audio.",
    ))
    .with_fix(fix_disabled!("snd"))
    .register(r);

    check::Check::new(
        "KMA_048",
        "Kernel module `snd_hda_core` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_hda_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_hda_core",
        "ALSA cores, disabling blocks all audio.",
    ))
    .with_fix(fix_disabled!("snd_hda_core"))
    .register(r);

    check::Check::new(
        "KMA_049",
        "Kernel module `snd_mixer_oss` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_mixer_oss"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("snd_mixer_oss", "OSS emulation."))
    .with_fix(fix_disabled!("snd_mixer_oss"))
    .register(r);

    check::Check::new(
        "KMA_050",
        "Kernel module `snd_mpu401` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_mpu401"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_mpu401",
        "Legacy MIDI/synth ports.",
    ))
    .with_fix(fix_disabled!("snd_mpu401"))
    .register(r);

    check::Check::new(
        "KMA_051",
        "Kernel module `snd_mpu401_uart` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_mpu401_uart"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_mpu401_uart",
        "Legacy MIDI/synth ports.",
    ))
    .with_fix(fix_disabled!("snd_mpu401_uart"))
    .register(r);

    check::Check::new(
        "KMA_052",
        "Kernel module `snd_mts64` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_mts64"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_mts64",
        "Legacy MIDI/synth ports.",
    ))
    .with_fix(fix_disabled!("snd_mts64"))
    .register(r);

    check::Check::new(
        "KMA_053",
        "Kernel module `snd_opl3_lib` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_opl3_lib"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_opl3_lib",
        "Legacy MIDI/synth ports.",
    ))
    .with_fix(fix_disabled!("snd_opl3_lib"))
    .register(r);

    check::Check::new(
        "KMA_054",
        "Kernel module `snd_opl3_synth` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_opl3_synth"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_opl3_synth",
        "Legacy MIDI/synth ports.",
    ))
    .with_fix(fix_disabled!("snd_opl3_synth"))
    .register(r);

    check::Check::new(
        "KMA_055",
        "Kernel module `snd_pcm` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_pcm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_pcm",
        "ALSA cores, disabling blocks all audio.",
    ))
    .with_fix(fix_disabled!("snd_pcm"))
    .register(r);

    check::Check::new(
        "KMA_056",
        "Kernel module `snd_pcm_oss` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_pcm_oss"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_pcm_oss",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("snd_pcm_oss"))
    .register(r);

    check::Check::new(
        "KMA_057",
        "Kernel module `snd_portman2x4` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_portman2x4"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_portman2x4",
        "Legacy MIDI/synth ports.",
    ))
    .with_fix(fix_disabled!("snd_portman2x4"))
    .register(r);

    check::Check::new(
        "KMA_058",
        "Kernel module `snd_seq` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_seq"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_seq",
        "ALSA cores, disabling blocks all audio.",
    ))
    .with_fix(fix_disabled!("snd_seq"))
    .register(r);

    check::Check::new(
        "KMA_059",
        "Kernel module `snd_seq_device` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_seq_device"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_seq_device",
        "ALSA sequencer device layer.",
    ))
    .with_fix(fix_disabled!("snd_seq_device"))
    .register(r);

    check::Check::new(
        "KMA_060",
        "Kernel module `snd_serial_u16550` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_serial_u16550"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_serial_u16550",
        "Legacy MIDI/synth ports.",
    ))
    .with_fix(fix_disabled!("snd_serial_u16550"))
    .register(r);

    check::Check::new(
        "KMA_061",
        "Kernel module `snd_timer` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_timer"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_timer",
        "ALSA cores, disabling blocks all audio.",
    ))
    .with_fix(fix_disabled!("snd_timer"))
    .register(r);

    check::Check::new(
        "KMA_062",
        "Kernel module `snd_vx_lib` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_vx_lib"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "snd_vx_lib",
        "Legacy MIDI/synth ports.",
    ))
    .with_fix(fix_disabled!("snd_vx_lib"))
    .register(r);

    check::Check::new(
        "KMA_063",
        "Kernel module `sonicvibes` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sonicvibes"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sonicvibes",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("sonicvibes"))
    .register(r);

    check::Check::new(
        "KMA_064",
        "Kernel module `sound` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sound"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sound",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("sound"))
    .register(r);

    check::Check::new(
        "KMA_065",
        "Kernel module `soundcard` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "soundcard"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "soundcard",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("soundcard"))
    .register(r);

    check::Check::new(
        "KMA_066",
        "Kernel module `soundcore` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "soundcore"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "soundcore",
        "ALSA cores, disabling blocks all audio.",
    ))
    .with_fix(fix_disabled!("soundcore"))
    .register(r);

    check::Check::new(
        "KMA_067",
        "Kernel module `sscape` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sscape"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sscape",
        "Removed from upstream long ago.",
    ))
    .with_fix(fix_disabled!("sscape"))
    .register(r);

    check::Check::new(
        "KMA_068",
        "Kernel module `trident` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "trident"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "trident",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("trident"))
    .register(r);

    check::Check::new(
        "KMA_069",
        "Kernel module `trix` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "trix"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "trix",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("trix"))
    .register(r);

    check::Check::new(
        "KMA_070",
        "Kernel module `uart401` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "uart401"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "uart401",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("uart401"))
    .register(r);

    check::Check::new(
        "KMA_071",
        "Kernel module `uart6850` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "uart6850"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "uart6850",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("uart6850"))
    .register(r);

    check::Check::new(
        "KMA_072",
        "Kernel module `usb_midi` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "usb_midi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "usb_midi",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("usb_midi"))
    .register(r);

    check::Check::new(
        "KMA_073",
        "Kernel module `v_midi` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "v_midi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "v_midi",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("v_midi"))
    .register(r);

    check::Check::new(
        "KMA_074",
        "Kernel module `via82cxxx_audio` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "via82cxxx_audio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "via82cxxx_audio",
        "Legacy OSS/ISA audio driver, removed upstream. Kept for old-kernel coverage.",
    ))
    .with_fix(fix_disabled!("via82cxxx_audio"))
    .register(r);

    check::Check::new(
        "KMA_075",
        "Kernel module `wavefront` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "wavefront"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "wavefront",
        "Removed from upstream long ago.",
    ))
    .with_fix(fix_disabled!("wavefront"))
    .register(r);

    check::Check::new(
        "KMA_076",
        "Kernel module `ymfpci` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ymfpci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ymfpci",
        "Removed from upstream long ago.",
    ))
    .with_fix(fix_disabled!("ymfpci"))
    .register(r);

    // legacy framebuffers (fbdev) (KMR_)
    check::Check::new(
        "KMR_001",
        "Kernel module `arcfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "arcfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "arcfb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("arcfb"))
    .register(r);

    check::Check::new(
        "KMR_002",
        "Kernel module `arkfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "arkfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "arkfb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("arkfb"))
    .register(r);

    check::Check::new(
        "KMR_003",
        "Kernel module `aty128fb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "aty128fb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "aty128fb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("aty128fb"))
    .register(r);

    check::Check::new(
        "KMR_004",
        "Kernel module `atyfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "atyfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "atyfb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("atyfb"))
    .register(r);

    check::Check::new(
        "KMR_005",
        "Kernel module `carminefb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "carminefb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "carminefb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("carminefb"))
    .register(r);

    check::Check::new(
        "KMR_006",
        "Kernel module `cirrusfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cirrusfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cirrusfb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("cirrusfb"))
    .register(r);

    check::Check::new(
        "KMR_007",
        "Kernel module `cyber2000fb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cyber2000fb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cyber2000fb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("cyber2000fb"))
    .register(r);

    check::Check::new(
        "KMR_008",
        "Kernel module `cyblafb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cyblafb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cyblafb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("cyblafb"))
    .register(r);

    check::Check::new(
        "KMR_009",
        "Kernel module `fb_ddc` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "fb_ddc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "fb_ddc",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("fb_ddc"))
    .register(r);

    check::Check::new(
        "KMR_010",
        "Kernel module `g450_pll` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "g450_pll"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "g450_pll",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("g450_pll"))
    .register(r);

    check::Check::new(
        "KMR_011",
        "Kernel module `gx1fb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "gx1fb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "gx1fb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("gx1fb"))
    .register(r);

    check::Check::new(
        "KMR_012",
        "Kernel module `hecubafb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hecubafb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hecubafb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("hecubafb"))
    .register(r);

    check::Check::new(
        "KMR_013",
        "Kernel module `hgafb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hgafb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hgafb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("hgafb"))
    .register(r);

    check::Check::new(
        "KMR_014",
        "Kernel module `i2c_matroxfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "i2c_matroxfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "i2c_matroxfb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("i2c_matroxfb"))
    .register(r);

    check::Check::new(
        "KMR_015",
        "Kernel module `i740fb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "i740fb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "i740fb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("i740fb"))
    .register(r);

    check::Check::new(
        "KMR_016",
        "Kernel module `i810fb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "i810fb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "i810fb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("i810fb"))
    .register(r);

    check::Check::new(
        "KMR_017",
        "Kernel module `intel_agp` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "intel_agp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "intel_agp",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("intel_agp"))
    .register(r);

    check::Check::new(
        "KMR_018",
        "Kernel module `intelfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "intelfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "intelfb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("intelfb"))
    .register(r);

    check::Check::new(
        "KMR_019",
        "Kernel module `kyrofb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "kyrofb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "kyrofb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("kyrofb"))
    .register(r);

    check::Check::new(
        "KMR_020",
        "Kernel module `lxfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "lxfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "lxfb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("lxfb"))
    .register(r);

    check::Check::new(
        "KMR_021",
        "Kernel module `macmodes` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "macmodes"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "macmodes",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("macmodes"))
    .register(r);

    check::Check::new(
        "KMR_022",
        "Kernel module `matroxfb_DAC1064` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "matroxfb_DAC1064"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "matroxfb_DAC1064",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("matroxfb_DAC1064"))
    .register(r);

    check::Check::new(
        "KMR_023",
        "Kernel module `matroxfb_Ti3026` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "matroxfb_Ti3026"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "matroxfb_Ti3026",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("matroxfb_Ti3026"))
    .register(r);

    check::Check::new(
        "KMR_024",
        "Kernel module `matroxfb_accel` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "matroxfb_accel"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "matroxfb_accel",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("matroxfb_accel"))
    .register(r);

    check::Check::new(
        "KMR_025",
        "Kernel module `matroxfb_base` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "matroxfb_base"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "matroxfb_base",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("matroxfb_base"))
    .register(r);

    check::Check::new(
        "KMR_026",
        "Kernel module `matroxfb_bases` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "matroxfb_bases"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "matroxfb_bases",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("matroxfb_bases"))
    .register(r);

    check::Check::new(
        "KMR_027",
        "Kernel module `matroxfb_crtc2` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "matroxfb_crtc2"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "matroxfb_crtc2",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("matroxfb_crtc2"))
    .register(r);

    check::Check::new(
        "KMR_028",
        "Kernel module `matroxfb_g450` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "matroxfb_g450"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "matroxfb_g450",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("matroxfb_g450"))
    .register(r);

    check::Check::new(
        "KMR_029",
        "Kernel module `matroxfb_maven` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "matroxfb_maven"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "matroxfb_maven",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("matroxfb_maven"))
    .register(r);

    check::Check::new(
        "KMR_030",
        "Kernel module `matroxfb_misc` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "matroxfb_misc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "matroxfb_misc",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("matroxfb_misc"))
    .register(r);

    check::Check::new(
        "KMR_031",
        "Kernel module `mb862xxfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mb862xxfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mb862xxfb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("mb862xxfb"))
    .register(r);

    check::Check::new(
        "KMR_032",
        "Kernel module `metronomefb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "metronomefb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "metronomefb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("metronomefb"))
    .register(r);

    check::Check::new(
        "KMR_033",
        "Kernel module `n411` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "n411"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "n411",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("n411"))
    .register(r);

    check::Check::new(
        "KMR_034",
        "Kernel module `neofb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "neofb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "neofb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("neofb"))
    .register(r);

    check::Check::new(
        "KMR_035",
        "Kernel module `nvidiafb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nvidiafb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nvidiafb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("nvidiafb"))
    .register(r);

    check::Check::new(
        "KMR_036",
        "Kernel module `ocfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ocfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ocfb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("ocfb"))
    .register(r);

    check::Check::new(
        "KMR_037",
        "Kernel module `pm2fb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pm2fb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pm2fb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("pm2fb"))
    .register(r);

    check::Check::new(
        "KMR_038",
        "Kernel module `pm3fb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pm3fb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pm3fb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("pm3fb"))
    .register(r);

    check::Check::new(
        "KMR_039",
        "Kernel module `radeonfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "radeonfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "radeonfb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("radeonfb"))
    .register(r);

    check::Check::new(
        "KMR_040",
        "Kernel module `rivafb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "rivafb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "rivafb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("rivafb"))
    .register(r);

    check::Check::new(
        "KMR_041",
        "Kernel module `s1d13xxxfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "s1d13xxxfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "s1d13xxxfb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("s1d13xxxfb"))
    .register(r);

    check::Check::new(
        "KMR_042",
        "Kernel module `s3fb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "s3fb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "s3fb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("s3fb"))
    .register(r);

    check::Check::new(
        "KMR_043",
        "Kernel module `savagefb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "savagefb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "savagefb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("savagefb"))
    .register(r);

    check::Check::new(
        "KMR_044",
        "Kernel module `sis_agp` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sis_agp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sis_agp",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("sis_agp"))
    .register(r);

    check::Check::new(
        "KMR_045",
        "Kernel module `sisfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sisfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sisfb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("sisfb"))
    .register(r);

    check::Check::new(
        "KMR_046",
        "Kernel module `sm501fb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sm501fb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sm501fb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("sm501fb"))
    .register(r);

    check::Check::new(
        "KMR_047",
        "Kernel module `sm712fb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sm712fb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sm712fb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("sm712fb"))
    .register(r);

    check::Check::new(
        "KMR_048",
        "Kernel module `smscufx` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "smscufx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "smscufx",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("smscufx"))
    .register(r);

    check::Check::new(
        "KMR_049",
        "Kernel module `ssd1307fb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ssd1307fb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ssd1307fb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("ssd1307fb"))
    .register(r);

    check::Check::new(
        "KMR_050",
        "Kernel module `sstfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sstfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sstfb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("sstfb"))
    .register(r);

    check::Check::new(
        "KMR_051",
        "Kernel module `svgalib` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "svgalib"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "svgalib",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("svgalib"))
    .register(r);

    check::Check::new(
        "KMR_052",
        "Kernel module `tdfxfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "tdfxfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "tdfxfb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("tdfxfb"))
    .register(r);

    check::Check::new(
        "KMR_053",
        "Kernel module `tridentfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "tridentfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "tridentfb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("tridentfb"))
    .register(r);

    check::Check::new(
        "KMR_054",
        "Kernel module `udlfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "udlfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "udlfb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("udlfb"))
    .register(r);

    check::Check::new(
        "KMR_055",
        "Kernel module `uvesafb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "uvesafb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "uvesafb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("uvesafb"))
    .register(r);

    check::Check::new(
        "KMR_056",
        "Kernel module `vesafb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "vesafb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "vesafb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("vesafb"))
    .register(r);

    check::Check::new(
        "KMR_057",
        "Kernel module `vfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "vfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "vfb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("vfb"))
    .register(r);

    check::Check::new(
        "KMR_058",
        "Kernel module `vga16fb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "vga16fb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "vga16fb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("vga16fb"))
    .register(r);

    check::Check::new(
        "KMR_059",
        "Kernel module `viafb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "viafb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "viafb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("viafb"))
    .register(r);

    check::Check::new(
        "KMR_060",
        "Kernel module `vt8623fb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "vt8623fb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "vt8623fb",
        "Legacy PCI framebuffer fbdev driver, superseded by DRM/KMS.",
    ))
    .with_fix(fix_disabled!("vt8623fb"))
    .register(r);

    // media capture, DVB, infrared (KME_)
    check::Check::new(
        "KME_001",
        "Kernel module `ati_remote` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ati_remote"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ati_remote", "Infrared/remotes."))
    .with_fix(fix_disabled!("ati_remote"))
    .register(r);

    check::Check::new(
        "KME_002",
        "Kernel module `cx2341x` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cx2341x"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cx2341x",
        "Legacy TV capture support.",
    ))
    .with_fix(fix_disabled!("cx2341x"))
    .register(r);

    check::Check::new(
        "KME_003",
        "Kernel module `cypress_firmware` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cypress_firmware"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cypress_firmware",
        "Legacy TV capture support.",
    ))
    .with_fix(fix_disabled!("cypress_firmware"))
    .register(r);

    check::Check::new(
        "KME_004",
        "Kernel module `dsbr100` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dsbr100"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("dsbr100", "FM radio USB sticks."))
    .with_fix(fix_disabled!("dsbr100"))
    .register(r);

    check::Check::new(
        "KME_005",
        "Kernel module `dvb_core` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "dvb_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("dvb_core", "Digital TV."))
    .with_fix(fix_disabled!("dvb_core"))
    .register(r);

    check::Check::new(
        "KME_006",
        "Kernel module `dvb_pll` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "dvb_pll"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("dvb_pll", "Digital TV."))
    .with_fix(fix_disabled!("dvb_pll"))
    .register(r);

    check::Check::new(
        "KME_007",
        "Kernel module `ene_ir` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ene_ir"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ene_ir", "Infrared/remotes."))
    .with_fix(fix_disabled!("ene_ir"))
    .register(r);

    check::Check::new(
        "KME_008",
        "Kernel module `fintek_cir` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "fintek_cir"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("fintek_cir", "Infrared/remotes."))
    .with_fix(fix_disabled!("fintek_cir"))
    .register(r);

    check::Check::new(
        "KME_009",
        "Kernel module `firedtv` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "firedtv"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "firedtv",
        "Legacy TV capture support.",
    ))
    .with_fix(fix_disabled!("firedtv"))
    .register(r);

    check::Check::new(
        "KME_010",
        "Kernel module `igorplugusb` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "igorplugusb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("igorplugusb", "Infrared/remotes."))
    .with_fix(fix_disabled!("igorplugusb"))
    .register(r);

    check::Check::new(
        "KME_011",
        "Kernel module `iguanair` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "iguanair"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("iguanair", "Infrared/remotes."))
    .with_fix(fix_disabled!("iguanair"))
    .register(r);

    check::Check::new(
        "KME_012",
        "Kernel module `imon` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "imon"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("imon", "Infrared/remotes."))
    .with_fix(fix_disabled!("imon"))
    .register(r);

    check::Check::new(
        "KME_013",
        "Kernel module `ir_toy` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ir_toy"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ir_toy", "Infrared/remotes."))
    .with_fix(fix_disabled!("ir_toy"))
    .register(r);

    check::Check::new(
        "KME_014",
        "Kernel module `ite_cir` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ite_cir"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ite_cir", "Infrared/remotes."))
    .with_fix(fix_disabled!("ite_cir"))
    .register(r);

    check::Check::new(
        "KME_015",
        "Kernel module `m2m_deinterlace` is disabled",
        Severity::Medium,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "m2m_deinterlace"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "m2m_deinterlace",
        "V4L2 cores, blocks all 700+ media drivers.",
    ))
    .with_fix(fix_disabled!("m2m_deinterlace"))
    .register(r);

    check::Check::new(
        "KME_016",
        "Kernel module `mc` is disabled",
        Severity::Medium,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "mc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mc",
        "V4L2 cores, blocks all 700+ media drivers.",
    ))
    .with_fix(fix_disabled!("mc"))
    .register(r);

    check::Check::new(
        "KME_017",
        "Kernel module `mceusb` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "mceusb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("mceusb", "Infrared/remotes."))
    .with_fix(fix_disabled!("mceusb"))
    .register(r);

    check::Check::new(
        "KME_018",
        "Kernel module `nuvoton_cir` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "nuvoton_cir"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nuvoton_cir", "Infrared/remotes."))
    .with_fix(fix_disabled!("nuvoton_cir"))
    .register(r);

    check::Check::new(
        "KME_019",
        "Kernel module `radio_shark` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "radio_shark"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("radio_shark", "FM radio USB sticks."))
    .with_fix(fix_disabled!("radio_shark"))
    .register(r);

    check::Check::new(
        "KME_020",
        "Kernel module `rc_core` is disabled",
        Severity::Medium,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "rc_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("rc_core", "Infrared/remotes."))
    .with_fix(fix_disabled!("rc_core"))
    .register(r);

    check::Check::new(
        "KME_021",
        "Kernel module `redrat3` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "redrat3"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("redrat3", "Infrared/remotes."))
    .with_fix(fix_disabled!("redrat3"))
    .register(r);

    check::Check::new(
        "KME_022",
        "Kernel module `serial_ir` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "serial_ir"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("serial_ir", "Infrared/remotes."))
    .with_fix(fix_disabled!("serial_ir"))
    .register(r);

    check::Check::new(
        "KME_023",
        "Kernel module `shark2` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "shark2"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("shark2", "FM radio USB sticks."))
    .with_fix(fix_disabled!("shark2"))
    .register(r);

    check::Check::new(
        "KME_024",
        "Kernel module `streamzap` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "streamzap"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("streamzap", "Infrared/remotes."))
    .with_fix(fix_disabled!("streamzap"))
    .register(r);

    check::Check::new(
        "KME_025",
        "Kernel module `tea575x` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "tea575x"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("tea575x", "FM radio USB sticks."))
    .with_fix(fix_disabled!("tea575x"))
    .register(r);

    check::Check::new(
        "KME_026",
        "Kernel module `ttpci_eeprom` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ttpci_eeprom"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ttpci_eeprom",
        "Legacy TV capture support.",
    ))
    .with_fix(fix_disabled!("ttpci_eeprom"))
    .register(r);

    check::Check::new(
        "KME_027",
        "Kernel module `ttusbir` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ttusbir"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ttusbir", "Infrared/remotes."))
    .with_fix(fix_disabled!("ttusbir"))
    .register(r);

    check::Check::new(
        "KME_028",
        "Kernel module `tuner` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "tuner"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("tuner", "Legacy TV capture support."))
    .with_fix(fix_disabled!("tuner"))
    .register(r);

    check::Check::new(
        "KME_029",
        "Kernel module `tveeprom` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "tveeprom"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "tveeprom",
        "Legacy TV capture support.",
    ))
    .with_fix(fix_disabled!("tveeprom"))
    .register(r);

    check::Check::new(
        "KME_030",
        "Kernel module `uvcvideo` is disabled",
        Severity::Medium,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "uvcvideo"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("uvcvideo", "USB webcams."))
    .with_fix(fix_disabled!("uvcvideo"))
    .register(r);

    check::Check::new(
        "KME_031",
        "Kernel module `v4l2_async` is disabled",
        Severity::Medium,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "v4l2_async"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "v4l2_async",
        "V4L2 cores, blocks all 700+ media drivers.",
    ))
    .with_fix(fix_disabled!("v4l2_async"))
    .register(r);

    check::Check::new(
        "KME_032",
        "Kernel module `v4l2_cci` is disabled",
        Severity::Medium,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "v4l2_cci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "v4l2_cci",
        "V4L2 cores, blocks all 700+ media drivers.",
    ))
    .with_fix(fix_disabled!("v4l2_cci"))
    .register(r);

    check::Check::new(
        "KME_033",
        "Kernel module `v4l2_common` is disabled",
        Severity::Medium,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "v4l2_common"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "v4l2_common",
        "V4L2 cores, blocks all 700+ media drivers.",
    ))
    .with_fix(fix_disabled!("v4l2_common"))
    .register(r);

    check::Check::new(
        "KME_034",
        "Kernel module `v4l2_dv_timings` is disabled",
        Severity::Medium,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "v4l2_dv_timings"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "v4l2_dv_timings",
        "V4L2 cores, blocks all 700+ media drivers.",
    ))
    .with_fix(fix_disabled!("v4l2_dv_timings"))
    .register(r);

    check::Check::new(
        "KME_035",
        "Kernel module `v4l2_flash_led_class` is disabled",
        Severity::Medium,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "v4l2_flash_led_class"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "v4l2_flash_led_class",
        "V4L2 cores, blocks all 700+ media drivers.",
    ))
    .with_fix(fix_disabled!("v4l2_flash_led_class"))
    .register(r);

    check::Check::new(
        "KME_036",
        "Kernel module `v4l2_fwnode` is disabled",
        Severity::Medium,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "v4l2_fwnode"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "v4l2_fwnode",
        "V4L2 cores, blocks all 700+ media drivers.",
    ))
    .with_fix(fix_disabled!("v4l2_fwnode"))
    .register(r);

    check::Check::new(
        "KME_037",
        "Kernel module `v4l2_mem2mem` is disabled",
        Severity::Medium,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "v4l2_mem2mem"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "v4l2_mem2mem",
        "V4L2 cores, blocks all 700+ media drivers.",
    ))
    .with_fix(fix_disabled!("v4l2_mem2mem"))
    .register(r);

    check::Check::new(
        "KME_038",
        "Kernel module `videodev` is disabled",
        Severity::Medium,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "videodev"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "videodev",
        "V4L2 cores, blocks all 700+ media drivers.",
    ))
    .with_fix(fix_disabled!("videodev"))
    .register(r);

    check::Check::new(
        "KME_039",
        "Kernel module `winbond_cir` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "winbond_cir"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("winbond_cir", "Infrared/remotes."))
    .with_fix(fix_disabled!("winbond_cir"))
    .register(r);

    check::Check::new(
        "KME_040",
        "Kernel module `xbox_remote` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "xbox_remote"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xbox_remote", "Infrared/remotes."))
    .with_fix(fix_disabled!("xbox_remote"))
    .register(r);

    // input and gaming (KMG_)
    check::Check::new(
        "KMG_001",
        "Kernel module `emu10k1_gp` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "emu10k1_gp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("emu10k1_gp", "Game ports."))
    .with_fix(fix_disabled!("emu10k1_gp"))
    .register(r);

    check::Check::new(
        "KMG_002",
        "Kernel module `fm801_gp` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "fm801_gp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("fm801_gp", "Game ports."))
    .with_fix(fix_disabled!("fm801_gp"))
    .register(r);

    check::Check::new(
        "KMG_003",
        "Kernel module `gameport` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "gameport"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("gameport", "Game ports."))
    .with_fix(fix_disabled!("gameport"))
    .register(r);

    check::Check::new(
        "KMG_004",
        "Kernel module `joydev` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "joydev"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "joydev",
        "Joystick/gamepad input layer.",
    ))
    .with_fix(fix_disabled!("joydev"))
    .register(r);

    check::Check::new(
        "KMG_005",
        "Kernel module `mousedev` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "mousedev"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mousedev",
        "PS/2 mouse. Workstations with PS/2 touchpads, older ThinkPads, need psmouse.",
    ))
    .with_fix(fix_disabled!("mousedev"))
    .register(r);

    check::Check::new(
        "KMG_006",
        "Kernel module `psmouse` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "psmouse"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "psmouse",
        "PS/2 mouse. Workstations with PS/2 touchpads, older ThinkPads, need psmouse.",
    ))
    .with_fix(fix_disabled!("psmouse"))
    .register(r);

    check::Check::new(
        "KMG_007",
        "Kernel module `xpad` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "xpad"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xpad", "Xbox controllers."))
    .with_fix(fix_disabled!("xpad"))
    .register(r);

    // watchdogs (KMW_)
    check::Check::new(
        "KMW_001",
        "Kernel module `acquirewdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "acquirewdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "acquirewdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("acquirewdt"))
    .register(r);

    check::Check::new(
        "KMW_002",
        "Kernel module `advantech_ec_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "advantech_ec_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "advantech_ec_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("advantech_ec_wdt"))
    .register(r);

    check::Check::new(
        "KMW_003",
        "Kernel module `advantechwdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "advantechwdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "advantechwdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("advantechwdt"))
    .register(r);

    check::Check::new(
        "KMW_004",
        "Kernel module `alim1535_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "alim1535_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "alim1535_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("alim1535_wdt"))
    .register(r);

    check::Check::new(
        "KMW_005",
        "Kernel module `alim7101_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "alim7101_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "alim7101_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("alim7101_wdt"))
    .register(r);

    check::Check::new(
        "KMW_006",
        "Kernel module `cadence_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cadence_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cadence_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("cadence_wdt"))
    .register(r);

    check::Check::new(
        "KMW_007",
        "Kernel module `cgbc_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cgbc_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cgbc_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("cgbc_wdt"))
    .register(r);

    check::Check::new(
        "KMW_008",
        "Kernel module `cpu5wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cpu5wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cpu5wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("cpu5wdt"))
    .register(r);

    check::Check::new(
        "KMW_009",
        "Kernel module `cros_ec_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cros_ec_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "cros_ec_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("cros_ec_wdt"))
    .register(r);

    check::Check::new(
        "KMW_010",
        "Kernel module `da9052_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "da9052_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "da9052_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("da9052_wdt"))
    .register(r);

    check::Check::new(
        "KMW_011",
        "Kernel module `da9055_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "da9055_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "da9055_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("da9055_wdt"))
    .register(r);

    check::Check::new(
        "KMW_012",
        "Kernel module `da9062_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "da9062_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "da9062_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("da9062_wdt"))
    .register(r);

    check::Check::new(
        "KMW_013",
        "Kernel module `da9063_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "da9063_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "da9063_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("da9063_wdt"))
    .register(r);

    check::Check::new(
        "KMW_014",
        "Kernel module `dw_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dw_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "dw_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("dw_wdt"))
    .register(r);

    check::Check::new(
        "KMW_015",
        "Kernel module `ebc_c384_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ebc_c384_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ebc_c384_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("ebc_c384_wdt"))
    .register(r);

    check::Check::new(
        "KMW_016",
        "Kernel module `eurotechwdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "eurotechwdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "eurotechwdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("eurotechwdt"))
    .register(r);

    check::Check::new(
        "KMW_017",
        "Kernel module `exar_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "exar_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "exar_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("exar_wdt"))
    .register(r);

    check::Check::new(
        "KMW_018",
        "Kernel module `f71808e_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "f71808e_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "f71808e_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("f71808e_wdt"))
    .register(r);

    check::Check::new(
        "KMW_019",
        "Kernel module `hpwdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hpwdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hpwdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("hpwdt"))
    .register(r);

    check::Check::new(
        "KMW_020",
        "Kernel module `i6300esb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "i6300esb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "i6300esb",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("i6300esb"))
    .register(r);

    check::Check::new(
        "KMW_021",
        "Kernel module `iTCO_vendor_support` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "iTCO_vendor_support"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "iTCO_vendor_support",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("iTCO_vendor_support"))
    .register(r);

    check::Check::new(
        "KMW_022",
        "Kernel module `iTCO_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "iTCO_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "iTCO_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("iTCO_wdt"))
    .register(r);

    check::Check::new(
        "KMW_023",
        "Kernel module `ib700wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ib700wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ib700wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("ib700wdt"))
    .register(r);

    check::Check::new(
        "KMW_024",
        "Kernel module `ibmasr` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ibmasr"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ibmasr",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("ibmasr"))
    .register(r);

    check::Check::new(
        "KMW_025",
        "Kernel module `ie6xx_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ie6xx_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ie6xx_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("ie6xx_wdt"))
    .register(r);

    check::Check::new(
        "KMW_026",
        "Kernel module `intel_oc_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "intel_oc_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "intel_oc_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("intel_oc_wdt"))
    .register(r);

    check::Check::new(
        "KMW_027",
        "Kernel module `it8712f_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "it8712f_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "it8712f_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("it8712f_wdt"))
    .register(r);

    check::Check::new(
        "KMW_028",
        "Kernel module `it87_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "it87_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "it87_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("it87_wdt"))
    .register(r);

    check::Check::new(
        "KMW_029",
        "Kernel module `kempld_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "kempld_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "kempld_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("kempld_wdt"))
    .register(r);

    check::Check::new(
        "KMW_030",
        "Kernel module `lenovo_se10_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "lenovo_se10_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "lenovo_se10_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("lenovo_se10_wdt"))
    .register(r);

    check::Check::new(
        "KMW_031",
        "Kernel module `lenovo_se30_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "lenovo_se30_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "lenovo_se30_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("lenovo_se30_wdt"))
    .register(r);

    check::Check::new(
        "KMW_032",
        "Kernel module `machzwd` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "machzwd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "machzwd",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("machzwd"))
    .register(r);

    check::Check::new(
        "KMW_033",
        "Kernel module `max63xx_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "max63xx_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "max63xx_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("max63xx_wdt"))
    .register(r);

    check::Check::new(
        "KMW_034",
        "Kernel module `mei_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mei_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mei_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("mei_wdt"))
    .register(r);

    check::Check::new(
        "KMW_035",
        "Kernel module `mena21_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mena21_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mena21_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("mena21_wdt"))
    .register(r);

    check::Check::new(
        "KMW_036",
        "Kernel module `menf21bmc_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "menf21bmc_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "menf21bmc_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("menf21bmc_wdt"))
    .register(r);

    check::Check::new(
        "KMW_037",
        "Kernel module `menz69_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "menz69_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "menz69_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("menz69_wdt"))
    .register(r);

    check::Check::new(
        "KMW_038",
        "Kernel module `mlx_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mlx_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mlx_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("mlx_wdt"))
    .register(r);

    check::Check::new(
        "KMW_039",
        "Kernel module `nct6694_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nct6694_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nct6694_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("nct6694_wdt"))
    .register(r);

    check::Check::new(
        "KMW_040",
        "Kernel module `ni903x_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ni903x_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ni903x_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("ni903x_wdt"))
    .register(r);

    check::Check::new(
        "KMW_041",
        "Kernel module `nic7018_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nic7018_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nic7018_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("nic7018_wdt"))
    .register(r);

    check::Check::new(
        "KMW_042",
        "Kernel module `nv_tco` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "nv_tco"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nv_tco",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("nv_tco"))
    .register(r);

    check::Check::new(
        "KMW_043",
        "Kernel module `of_xilinx_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "of_xilinx_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "of_xilinx_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("of_xilinx_wdt"))
    .register(r);

    check::Check::new(
        "KMW_044",
        "Kernel module `pc87413_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pc87413_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pc87413_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("pc87413_wdt"))
    .register(r);

    check::Check::new(
        "KMW_045",
        "Kernel module `pcwd_pci` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pcwd_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pcwd_pci",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("pcwd_pci"))
    .register(r);

    check::Check::new(
        "KMW_046",
        "Kernel module `pcwd_usb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pcwd_usb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pcwd_usb",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("pcwd_usb"))
    .register(r);

    check::Check::new(
        "KMW_047",
        "Kernel module `rave_sp_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "rave_sp_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "rave_sp_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("rave_sp_wdt"))
    .register(r);

    check::Check::new(
        "KMW_048",
        "Kernel module `retu_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "retu_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "retu_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("retu_wdt"))
    .register(r);

    check::Check::new(
        "KMW_049",
        "Kernel module `sbc60xxwdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sbc60xxwdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sbc60xxwdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("sbc60xxwdt"))
    .register(r);

    check::Check::new(
        "KMW_050",
        "Kernel module `sbc_epx_c3` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sbc_epx_c3"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sbc_epx_c3",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("sbc_epx_c3"))
    .register(r);

    check::Check::new(
        "KMW_051",
        "Kernel module `sbc_fitpc2_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sbc_fitpc2_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sbc_fitpc2_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("sbc_fitpc2_wdt"))
    .register(r);

    check::Check::new(
        "KMW_052",
        "Kernel module `sc1200wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sc1200wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sc1200wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("sc1200wdt"))
    .register(r);

    check::Check::new(
        "KMW_053",
        "Kernel module `sch311x_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sch311x_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sch311x_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("sch311x_wdt"))
    .register(r);

    check::Check::new(
        "KMW_054",
        "Kernel module `simatic_ipc_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "simatic_ipc_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "simatic_ipc_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("simatic_ipc_wdt"))
    .register(r);

    check::Check::new(
        "KMW_055",
        "Kernel module `smsc37b787_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "smsc37b787_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "smsc37b787_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("smsc37b787_wdt"))
    .register(r);

    check::Check::new(
        "KMW_056",
        "Kernel module `sp5100_tco` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sp5100_tco"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sp5100_tco",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("sp5100_tco"))
    .register(r);

    check::Check::new(
        "KMW_057",
        "Kernel module `tqmx86_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "tqmx86_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "tqmx86_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("tqmx86_wdt"))
    .register(r);

    check::Check::new(
        "KMW_058",
        "Kernel module `twl4030_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "twl4030_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "twl4030_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("twl4030_wdt"))
    .register(r);

    check::Check::new(
        "KMW_059",
        "Kernel module `via_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "via_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "via_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("via_wdt"))
    .register(r);

    check::Check::new(
        "KMW_060",
        "Kernel module `w83627hf_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w83627hf_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w83627hf_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("w83627hf_wdt"))
    .register(r);

    check::Check::new(
        "KMW_061",
        "Kernel module `w83877f_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w83877f_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w83877f_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("w83877f_wdt"))
    .register(r);

    check::Check::new(
        "KMW_062",
        "Kernel module `w83977f_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w83977f_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w83977f_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("w83977f_wdt"))
    .register(r);

    check::Check::new(
        "KMW_063",
        "Kernel module `wafer5823wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "wafer5823wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "wafer5823wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("wafer5823wdt"))
    .register(r);

    check::Check::new(
        "KMW_064",
        "Kernel module `wdat_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "wdat_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "wdat_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("wdat_wdt"))
    .register(r);

    check::Check::new(
        "KMW_065",
        "Kernel module `wdt_pci` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "wdt_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "wdt_pci",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("wdt_pci"))
    .register(r);

    check::Check::new(
        "KMW_066",
        "Kernel module `wm831x_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "wm831x_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "wm831x_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("wm831x_wdt"))
    .register(r);

    check::Check::new(
        "KMW_067",
        "Kernel module `wm8350_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "wm8350_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "wm8350_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("wm8350_wdt"))
    .register(r);

    check::Check::new(
        "KMW_068",
        "Kernel module `ziirave_wdt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ziirave_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ziirave_wdt",
        "Hardware watchdog timer driver.",
    ))
    .with_fix(fix_disabled!("ziirave_wdt"))
    .register(r);

    // platform management (Intel ME, PMT, MSR) (KMM_)
    check::Check::new(
        "KMM_001",
        "Kernel module `applicom` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "applicom"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "applicom",
        "HPC/vendor server-management legacy, SGI, IBM ASM, HP iLO passthrough, Siemens PLC cards.",
    ))
    .with_fix(fix_disabled!("applicom"))
    .register(r);

    check::Check::new(
        "KMM_002",
        "Kernel module `cpuid` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "cpuid"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("cpuid", "Raw MSR/CPUID access. Root-only, but MSRs can undo mitigations; tools like thermald, intel-microcode, cpuid may need them."))
    .with_fix(fix_disabled!("cpuid"))
    .register(r);

    check::Check::new(
        "KMM_003",
        "Kernel module `dca` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dca"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "dca",
        "HPC/vendor server-management legacy, SGI, IBM ASM, HP iLO passthrough, Siemens PLC cards.",
    ))
    .with_fix(fix_disabled!("dca"))
    .register(r);

    check::Check::new(
        "KMM_004",
        "Kernel module `genwqe_card` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "genwqe_card"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "genwqe_card",
        "HPC/vendor server-management legacy, SGI, IBM ASM, HP iLO passthrough, Siemens PLC cards.",
    ))
    .with_fix(fix_disabled!("genwqe_card"))
    .register(r);

    check::Check::new(
        "KMM_005",
        "Kernel module `gru` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "gru"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "gru",
        "HPC/vendor server-management legacy, SGI, IBM ASM, HP iLO passthrough, Siemens PLC cards.",
    ))
    .with_fix(fix_disabled!("gru"))
    .register(r);

    check::Check::new(
        "KMM_006",
        "Kernel module `hpilo` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hpilo"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hpilo",
        "HPC/vendor server-management legacy, SGI, IBM ASM, HP iLO passthrough, Siemens PLC cards.",
    ))
    .with_fix(fix_disabled!("hpilo"))
    .register(r);

    check::Check::new(
        "KMM_007",
        "Kernel module `ibmasm` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ibmasm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ibmasm",
        "HPC/vendor server-management legacy, SGI, IBM ASM, HP iLO passthrough, Siemens PLC cards.",
    ))
    .with_fix(fix_disabled!("ibmasm"))
    .register(r);

    check::Check::new(
        "KMM_008",
        "Kernel module `pmt_class` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pmt_class"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pmt_class", "Intel PMT telemetry."))
    .with_fix(fix_disabled!("pmt_class"))
    .register(r);

    check::Check::new(
        "KMM_009",
        "Kernel module `pmt_crashlog` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pmt_crashlog"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pmt_crashlog",
        "Intel PMT telemetry."
    ))
    .with_fix(fix_disabled!("pmt_crashlog"))
    .register(r);

    check::Check::new(
        "KMM_010",
        "Kernel module `pmt_discovery` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pmt_discovery"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pmt_discovery",
        "Intel PMT discovery.",
    ))
    .with_fix(fix_disabled!("pmt_discovery"))
    .register(r);

    check::Check::new(
        "KMM_011",
        "Kernel module `pmt_telemetry` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pmt_telemetry"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pmt_telemetry",
        "Intel PMT telemetry.",
    ))
    .with_fix(fix_disabled!("pmt_telemetry"))
    .register(r);

    check::Check::new(
        "KMM_012",
        "Kernel module `uv_mmtimer` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "uv_mmtimer"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "uv_mmtimer",
        "HPC/vendor server-management legacy, SGI, IBM ASM, HP iLO passthrough, Siemens PLC cards.",
    ))
    .with_fix(fix_disabled!("uv_mmtimer"))
    .register(r);

    check::Check::new(
        "KMM_013",
        "Kernel module `xp` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "xp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "xp",
        "HPC/vendor server-management legacy, SGI, IBM ASM, HP iLO passthrough, Siemens PLC cards.",
    ))
    .with_fix(fix_disabled!("xp"))
    .register(r);

    check::Check::new(
        "KMM_014",
        "Kernel module `xpc` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "xpc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "xpc",
        "HPC/vendor server-management legacy, SGI, IBM ASM, HP iLO passthrough, Siemens PLC cards.",
    ))
    .with_fix(fix_disabled!("xpc"))
    .register(r);

    check::Check::new(
        "KMM_015",
        "Kernel module `xpnet` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "xpnet"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "xpnet",
        "HPC/vendor server-management legacy, SGI, IBM ASM, HP iLO passthrough, Siemens PLC cards.",
    ))
    .with_fix(fix_disabled!("xpnet"))
    .register(r);

    // industrial, embedded and exotic buses (KMI_)
    check::Check::new(
        "KMI_001",
        "Kernel module `104_quad_8` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "104_quad_8"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("104_quad_8", "Counter subsystem."))
    .with_fix(fix_disabled!("104_quad_8"))
    .register(r);

    check::Check::new(
        "KMI_002",
        "Kernel module `altera_cvp` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "altera_cvp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("altera_cvp", "FPGA."))
    .with_fix(fix_disabled!("altera_cvp"))
    .register(r);

    check::Check::new(
        "KMI_003",
        "Kernel module `altera_freeze_bridge` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "altera_freeze_bridge"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("altera_freeze_bridge", "FPGA."))
    .with_fix(fix_disabled!("altera_freeze_bridge"))
    .register(r);

    check::Check::new(
        "KMI_004",
        "Kernel module `altera_pr_ip_core` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "altera_pr_ip_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("altera_pr_ip_core", "FPGA."))
    .with_fix(fix_disabled!("altera_pr_ip_core"))
    .register(r);

    check::Check::new(
        "KMI_005",
        "Kernel module `altera_ps_spi` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "altera_ps_spi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("altera_ps_spi", "FPGA."))
    .with_fix(fix_disabled!("altera_ps_spi"))
    .register(r);

    check::Check::new(
        "KMI_006",
        "Kernel module `altera_stapl` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "altera_stapl"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "altera_stapl",
        "Misc PCIe appliances.",
    ))
    .with_fix(fix_disabled!("altera_stapl"))
    .register(r);

    check::Check::new(
        "KMI_007",
        "Kernel module `amd_axi_w1` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "amd_axi_w1"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "amd_axi_w1",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("amd_axi_w1"))
    .register(r);

    check::Check::new(
        "KMI_008",
        "Kernel module `bcm_vk` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "bcm_vk"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("bcm_vk", "Misc PCIe appliances."))
    .with_fix(fix_disabled!("bcm_vk"))
    .register(r);

    check::Check::new(
        "KMI_009",
        "Kernel module `cfag12864b` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cfag12864b"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("cfag12864b", "Auxiliary displays."))
    .with_fix(fix_disabled!("cfag12864b"))
    .register(r);

    check::Check::new(
        "KMI_010",
        "Kernel module `cfag12864bfb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "cfag12864bfb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("cfag12864bfb", "Auxiliary displays."))
    .with_fix(fix_disabled!("cfag12864bfb"))
    .register(r);

    check::Check::new(
        "KMI_011",
        "Kernel module `charlcd` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "charlcd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("charlcd", "Auxiliary displays."))
    .with_fix(fix_disabled!("charlcd"))
    .register(r);

    check::Check::new(
        "KMI_012",
        "Kernel module `comedi` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "comedi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("comedi", "Data acquisition, comedi."))
    .with_fix(fix_disabled!("comedi"))
    .register(r);

    check::Check::new(
        "KMI_013",
        "Kernel module `comedi_8254` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "comedi_8254"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "comedi_8254",
        "Data acquisition, comedi.",
    ))
    .with_fix(fix_disabled!("comedi_8254"))
    .register(r);

    check::Check::new(
        "KMI_014",
        "Kernel module `comedi_8255` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "comedi_8255"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "comedi_8255",
        "Data acquisition, comedi.",
    ))
    .with_fix(fix_disabled!("comedi_8255"))
    .register(r);

    check::Check::new(
        "KMI_015",
        "Kernel module `comedi_bond` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "comedi_bond"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "comedi_bond",
        "Data acquisition, comedi.",
    ))
    .with_fix(fix_disabled!("comedi_bond"))
    .register(r);

    check::Check::new(
        "KMI_016",
        "Kernel module `comedi_isadma` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "comedi_isadma"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "comedi_isadma",
        "Data acquisition, comedi.",
    ))
    .with_fix(fix_disabled!("comedi_isadma"))
    .register(r);

    check::Check::new(
        "KMI_017",
        "Kernel module `comedi_parport` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "comedi_parport"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "comedi_parport",
        "Data acquisition, comedi.",
    ))
    .with_fix(fix_disabled!("comedi_parport"))
    .register(r);

    check::Check::new(
        "KMI_018",
        "Kernel module `comedi_pci` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "comedi_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "comedi_pci",
        "Data acquisition, comedi.",
    ))
    .with_fix(fix_disabled!("comedi_pci"))
    .register(r);

    check::Check::new(
        "KMI_019",
        "Kernel module `comedi_pcmcia` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "comedi_pcmcia"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "comedi_pcmcia",
        "Data acquisition, comedi.",
    ))
    .with_fix(fix_disabled!("comedi_pcmcia"))
    .register(r);

    check::Check::new(
        "KMI_020",
        "Kernel module `comedi_usb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "comedi_usb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "comedi_usb",
        "Data acquisition, comedi.",
    ))
    .with_fix(fix_disabled!("comedi_usb"))
    .register(r);

    check::Check::new(
        "KMI_021",
        "Kernel module `counter` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "counter"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("counter", "Counter subsystem."))
    .with_fix(fix_disabled!("counter"))
    .register(r);

    check::Check::new(
        "KMI_022",
        "Kernel module `dfl` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dfl"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("dfl", "FPGA."))
    .with_fix(fix_disabled!("dfl"))
    .register(r);

    check::Check::new(
        "KMI_023",
        "Kernel module `dfl_afu` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dfl_afu"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("dfl_afu", "FPGA."))
    .with_fix(fix_disabled!("dfl_afu"))
    .register(r);

    check::Check::new(
        "KMI_024",
        "Kernel module `dfl_fme` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dfl_fme"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("dfl_fme", "FPGA."))
    .with_fix(fix_disabled!("dfl_fme"))
    .register(r);

    check::Check::new(
        "KMI_025",
        "Kernel module `dfl_fme_br` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dfl_fme_br"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("dfl_fme_br", "FPGA."))
    .with_fix(fix_disabled!("dfl_fme_br"))
    .register(r);

    check::Check::new(
        "KMI_026",
        "Kernel module `dfl_fme_mgr` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dfl_fme_mgr"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("dfl_fme_mgr", "FPGA."))
    .with_fix(fix_disabled!("dfl_fme_mgr"))
    .register(r);

    check::Check::new(
        "KMI_027",
        "Kernel module `dfl_fme_region` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dfl_fme_region"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("dfl_fme_region", "FPGA."))
    .with_fix(fix_disabled!("dfl_fme_region"))
    .register(r);

    check::Check::new(
        "KMI_028",
        "Kernel module `dfl_n3000_nios` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dfl_n3000_nios"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("dfl_n3000_nios", "FPGA."))
    .with_fix(fix_disabled!("dfl_n3000_nios"))
    .register(r);

    check::Check::new(
        "KMI_029",
        "Kernel module `dfl_pci` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dfl_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("dfl_pci", "FPGA."))
    .with_fix(fix_disabled!("dfl_pci"))
    .register(r);

    check::Check::new(
        "KMI_030",
        "Kernel module `ds2482` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ds2482"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ds2482",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("ds2482"))
    .register(r);

    check::Check::new(
        "KMI_031",
        "Kernel module `ds2490` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ds2490"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ds2490",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("ds2490"))
    .register(r);

    check::Check::new(
        "KMI_032",
        "Kernel module `dummy_stm` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "dummy_stm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "dummy_stm",
        "Intel TH / STM tracing."
    ))
    .with_fix(fix_disabled!("dummy_stm"))
    .register(r);

    check::Check::new(
        "KMI_033",
        "Kernel module `dw_xdata_pcie` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "dw_xdata_pcie"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "dw_xdata_pcie",
        "Misc PCIe appliances.",
    ))
    .with_fix(fix_disabled!("dw_xdata_pcie"))
    .register(r);

    check::Check::new(
        "KMI_034",
        "Kernel module `enclosure` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "enclosure"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("enclosure", "Misc PCIe appliances."))
    .with_fix(fix_disabled!("enclosure"))
    .register(r);

    check::Check::new(
        "KMI_035",
        "Kernel module `fpga_bridge` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "fpga_bridge"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("fpga_bridge", "FPGA."))
    .with_fix(fix_disabled!("fpga_bridge"))
    .register(r);

    check::Check::new(
        "KMI_036",
        "Kernel module `fpga_mgr` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "fpga_mgr"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("fpga_mgr", "FPGA."))
    .with_fix(fix_disabled!("fpga_mgr"))
    .register(r);

    check::Check::new(
        "KMI_037",
        "Kernel module `fpga_region` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "fpga_region"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("fpga_region", "FPGA."))
    .with_fix(fix_disabled!("fpga_region"))
    .register(r);

    check::Check::new(
        "KMI_038",
        "Kernel module `gb_beagleplay` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "gb_beagleplay"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("gb_beagleplay", "Greybus."))
    .with_fix(fix_disabled!("gb_beagleplay"))
    .register(r);

    check::Check::new(
        "KMI_039",
        "Kernel module `gb_es2` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "gb_es2"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("gb_es2", "Greybus."))
    .with_fix(fix_disabled!("gb_es2"))
    .register(r);

    check::Check::new(
        "KMI_040",
        "Kernel module `greybus` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "greybus"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("greybus", "Greybus."))
    .with_fix(fix_disabled!("greybus"))
    .register(r);

    check::Check::new(
        "KMI_041",
        "Kernel module `hd44780` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hd44780"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("hd44780", "Auxiliary displays."))
    .with_fix(fix_disabled!("hd44780"))
    .register(r);

    check::Check::new(
        "KMI_042",
        "Kernel module `hd44780_common` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "hd44780_common"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hd44780_common",
        "Auxiliary displays.",
    ))
    .with_fix(fix_disabled!("hd44780_common"))
    .register(r);

    check::Check::new(
        "KMI_043",
        "Kernel module `ht16k33` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ht16k33"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ht16k33", "Auxiliary displays."))
    .with_fix(fix_disabled!("ht16k33"))
    .register(r);

    check::Check::new(
        "KMI_044",
        "Kernel module `i82092` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "i82092"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("i82092", "PCMCIA."))
    .with_fix(fix_disabled!("i82092"))
    .register(r);

    check::Check::new(
        "KMI_045",
        "Kernel module `i8254` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "i8254"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("i8254", "Counter subsystem."))
    .with_fix(fix_disabled!("i8254"))
    .register(r);

    check::Check::new(
        "KMI_046",
        "Kernel module `idt_89hpesx` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "idt_89hpesx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "idt_89hpesx",
        "Misc PCIe appliances."
    ))
    .with_fix(fix_disabled!("idt_89hpesx"))
    .register(r);

    check::Check::new(
        "KMI_047",
        "Kernel module `idt_gen2` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "idt_gen2"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("idt_gen2", "RapidIO."))
    .with_fix(fix_disabled!("idt_gen2"))
    .register(r);

    check::Check::new(
        "KMI_048",
        "Kernel module `idt_gen3` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "idt_gen3"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("idt_gen3", "RapidIO."))
    .with_fix(fix_disabled!("idt_gen3"))
    .register(r);

    check::Check::new(
        "KMI_049",
        "Kernel module `idtcps` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "idtcps"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("idtcps", "RapidIO."))
    .with_fix(fix_disabled!("idtcps"))
    .register(r);

    check::Check::new(
        "KMI_050",
        "Kernel module `img_ascii_lcd` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "img_ascii_lcd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "img_ascii_lcd",
        "Auxiliary displays."
    ))
    .with_fix(fix_disabled!("img_ascii_lcd"))
    .register(r);

    check::Check::new(
        "KMI_051",
        "Kernel module `industrialio` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "industrialio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("industrialio", "IIO sensors."))
    .with_fix(fix_disabled!("industrialio"))
    .register(r);

    check::Check::new(
        "KMI_052",
        "Kernel module `intel_qep` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "intel_qep"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("intel_qep", "Counter subsystem."))
    .with_fix(fix_disabled!("intel_qep"))
    .register(r);

    check::Check::new(
        "KMI_053",
        "Kernel module `intel_th` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "intel_th"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("intel_th", "Intel TH / STM tracing."))
    .with_fix(fix_disabled!("intel_th"))
    .register(r);

    check::Check::new(
        "KMI_054",
        "Kernel module `intel_th_acpi` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "intel_th_acpi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "intel_th_acpi",
        "Intel TH / STM tracing.",
    ))
    .with_fix(fix_disabled!("intel_th_acpi"))
    .register(r);

    check::Check::new(
        "KMI_055",
        "Kernel module `intel_th_gth` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "intel_th_gth"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "intel_th_gth",
        "Intel TH / STM tracing.",
    ))
    .with_fix(fix_disabled!("intel_th_gth"))
    .register(r);

    check::Check::new(
        "KMI_056",
        "Kernel module `intel_th_msu` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "intel_th_msu"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "intel_th_msu",
        "Intel TH / STM tracing.",
    ))
    .with_fix(fix_disabled!("intel_th_msu"))
    .register(r);

    check::Check::new(
        "KMI_057",
        "Kernel module `intel_th_msu_sink` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "intel_th_msu_sink"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "intel_th_msu_sink",
        "Intel TH / STM tracing.",
    ))
    .with_fix(fix_disabled!("intel_th_msu_sink"))
    .register(r);

    check::Check::new(
        "KMI_058",
        "Kernel module `intel_th_pci` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "intel_th_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "intel_th_pci",
        "Intel TH / STM tracing.",
    ))
    .with_fix(fix_disabled!("intel_th_pci"))
    .register(r);

    check::Check::new(
        "KMI_059",
        "Kernel module `intel_th_pti` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "intel_th_pti"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "intel_th_pti",
        "Intel TH / STM tracing.",
    ))
    .with_fix(fix_disabled!("intel_th_pti"))
    .register(r);

    check::Check::new(
        "KMI_060",
        "Kernel module `intel_th_sth` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "intel_th_sth"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "intel_th_sth",
        "Intel TH / STM tracing.",
    ))
    .with_fix(fix_disabled!("intel_th_sth"))
    .register(r);

    check::Check::new(
        "KMI_061",
        "Kernel module `interrupt_cnt` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "interrupt_cnt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("interrupt_cnt", "Counter subsystem."))
    .with_fix(fix_disabled!("interrupt_cnt"))
    .register(r);

    check::Check::new(
        "KMI_062",
        "Kernel module `ipack` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ipack"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ipack", "IPACK."))
    .with_fix(fix_disabled!("ipack"))
    .register(r);

    check::Check::new(
        "KMI_063",
        "Kernel module `ipoctal` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ipoctal"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ipoctal", "IPACK."))
    .with_fix(fix_disabled!("ipoctal"))
    .register(r);

    check::Check::new(
        "KMI_064",
        "Kernel module `kcomedilib` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "kcomedilib"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "kcomedilib",
        "Data acquisition, comedi.",
    ))
    .with_fix(fix_disabled!("kcomedilib"))
    .register(r);

    check::Check::new(
        "KMI_065",
        "Kernel module `ks0108` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ks0108"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ks0108", "Auxiliary displays."))
    .with_fix(fix_disabled!("ks0108"))
    .register(r);

    check::Check::new(
        "KMI_066",
        "Kernel module `lattice_ecp3_config` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "lattice_ecp3_config"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "lattice_ecp3_config",
        "Misc PCIe appliances.",
    ))
    .with_fix(fix_disabled!("lattice_ecp3_config"))
    .register(r);

    check::Check::new(
        "KMI_067",
        "Kernel module `lattice_sysconfig` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "lattice_sysconfig"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("lattice_sysconfig", "FPGA."))
    .with_fix(fix_disabled!("lattice_sysconfig"))
    .register(r);

    check::Check::new(
        "KMI_068",
        "Kernel module `lattice_sysconfig_spi` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "lattice_sysconfig_spi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("lattice_sysconfig_spi", "FPGA."))
    .with_fix(fix_disabled!("lattice_sysconfig_spi"))
    .register(r);

    check::Check::new(
        "KMI_069",
        "Kernel module `lcd2s` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "lcd2s"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("lcd2s", "Auxiliary displays."))
    .with_fix(fix_disabled!("lcd2s"))
    .register(r);

    check::Check::new(
        "KMI_070",
        "Kernel module `line_display` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "line_display"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("line_display", "Auxiliary displays."))
    .with_fix(fix_disabled!("line_display"))
    .register(r);

    check::Check::new(
        "KMI_071",
        "Kernel module `lp` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "lp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("lp", "Parallel port."))
    .with_fix(fix_disabled!("lp"))
    .register(r);

    check::Check::new(
        "KMI_072",
        "Kernel module `machxo2_spi` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "machxo2_spi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("machxo2_spi", "FPGA."))
    .with_fix(fix_disabled!("machxo2_spi"))
    .register(r);

    check::Check::new(
        "KMI_073",
        "Kernel module `matrox_w1` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "matrox_w1"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "matrox_w1",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("matrox_w1"))
    .register(r);

    check::Check::new(
        "KMI_074",
        "Kernel module `max6959` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "max6959"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("max6959", "Auxiliary displays."))
    .with_fix(fix_disabled!("max6959"))
    .register(r);

    check::Check::new(
        "KMI_075",
        "Kernel module `mcb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mcb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("mcb", "MEN Chameleon."))
    .with_fix(fix_disabled!("mcb"))
    .register(r);

    check::Check::new(
        "KMI_076",
        "Kernel module `mcb_lpc` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mcb_lpc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("mcb_lpc", "MEN Chameleon."))
    .with_fix(fix_disabled!("mcb_lpc"))
    .register(r);

    check::Check::new(
        "KMI_077",
        "Kernel module `mcb_pci` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mcb_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("mcb_pci", "MEN Chameleon."))
    .with_fix(fix_disabled!("mcb_pci"))
    .register(r);

    check::Check::new(
        "KMI_078",
        "Kernel module `mchp_pci1xxxx_gp` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "mchp_pci1xxxx_gp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mchp_pci1xxxx_gp",
        "Misc PCIe appliances.",
    ))
    .with_fix(fix_disabled!("mchp_pci1xxxx_gp"))
    .register(r);

    check::Check::new(
        "KMI_079",
        "Kernel module `mchp_pci1xxxx_gpio` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "mchp_pci1xxxx_gpio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mchp_pci1xxxx_gpio",
        "Misc PCIe appliances.",
    ))
    .with_fix(fix_disabled!("mchp_pci1xxxx_gpio"))
    .register(r);

    check::Check::new(
        "KMI_080",
        "Kernel module `mchp_pci1xxxx_otpe2p` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "mchp_pci1xxxx_otpe2p"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mchp_pci1xxxx_otpe2p",
        "Misc PCIe appliances.",
    ))
    .with_fix(fix_disabled!("mchp_pci1xxxx_otpe2p"))
    .register(r);

    check::Check::new(
        "KMI_081",
        "Kernel module `microchip_spi` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "microchip_spi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("microchip_spi", "FPGA."))
    .with_fix(fix_disabled!("microchip_spi"))
    .register(r);

    check::Check::new(
        "KMI_082",
        "Kernel module `most_cdev` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "most_cdev"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("most_cdev", "MOST, automotive."))
    .with_fix(fix_disabled!("most_cdev"))
    .register(r);

    check::Check::new(
        "KMI_083",
        "Kernel module `most_core` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "most_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("most_core", "MOST, automotive."))
    .with_fix(fix_disabled!("most_core"))
    .register(r);

    check::Check::new(
        "KMI_084",
        "Kernel module `most_snd` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "most_snd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("most_snd", "MOST, automotive."))
    .with_fix(fix_disabled!("most_snd"))
    .register(r);

    check::Check::new(
        "KMI_085",
        "Kernel module `most_usb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "most_usb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("most_usb", "MOST, automotive."))
    .with_fix(fix_disabled!("most_usb"))
    .register(r);

    check::Check::new(
        "KMI_086",
        "Kernel module `nsm` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "nsm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("nsm", "Misc PCIe appliances."))
    .with_fix(fix_disabled!("nsm"))
    .register(r);

    check::Check::new(
        "KMI_087",
        "Kernel module `ntb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ntb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ntb", "Non-transparent bridge."))
    .with_fix(fix_disabled!("ntb"))
    .register(r);

    check::Check::new(
        "KMI_088",
        "Kernel module `ntb_msi_test` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ntb_msi_test"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ntb_msi_test",
        "Non-transparent bridge.",
    ))
    .with_fix(fix_disabled!("ntb_msi_test"))
    .register(r);

    check::Check::new(
        "KMI_089",
        "Kernel module `ntb_netdev` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ntb_netdev"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ntb_netdev",
        "Non-transparent bridge.",
    ))
    .with_fix(fix_disabled!("ntb_netdev"))
    .register(r);

    check::Check::new(
        "KMI_090",
        "Kernel module `ntb_perf` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ntb_perf"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ntb_perf", "Non-transparent bridge."))
    .with_fix(fix_disabled!("ntb_perf"))
    .register(r);

    check::Check::new(
        "KMI_091",
        "Kernel module `ntb_pingpong` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ntb_pingpong"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ntb_pingpong",
        "Non-transparent bridge.",
    ))
    .with_fix(fix_disabled!("ntb_pingpong"))
    .register(r);

    check::Check::new(
        "KMI_092",
        "Kernel module `ntb_tool` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ntb_tool"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ntb_tool", "Non-transparent bridge."))
    .with_fix(fix_disabled!("ntb_tool"))
    .register(r);

    check::Check::new(
        "KMI_093",
        "Kernel module `ntb_transport` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ntb_transport"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ntb_transport",
        "Non-transparent bridge.",
    ))
    .with_fix(fix_disabled!("ntb_transport"))
    .register(r);

    check::Check::new(
        "KMI_094",
        "Kernel module `panel` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "panel"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("panel", "Auxiliary displays."))
    .with_fix(fix_disabled!("panel"))
    .register(r);

    check::Check::new(
        "KMI_095",
        "Kernel module `parport` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "parport"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("parport", "Parallel port."))
    .with_fix(fix_disabled!("parport"))
    .register(r);

    check::Check::new(
        "KMI_096",
        "Kernel module `parport_cs` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "parport_cs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("parport_cs", "Parallel port."))
    .with_fix(fix_disabled!("parport_cs"))
    .register(r);

    check::Check::new(
        "KMI_097",
        "Kernel module `parport_pc` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "parport_pc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("parport_pc", "Parallel port."))
    .with_fix(fix_disabled!("parport_pc"))
    .register(r);

    check::Check::new(
        "KMI_098",
        "Kernel module `parport_serial` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "parport_serial"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("parport_serial", "Parallel port."))
    .with_fix(fix_disabled!("parport_serial"))
    .register(r);

    check::Check::new(
        "KMI_099",
        "Kernel module `pcmcia` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pcmcia"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pcmcia", "PCMCIA."))
    .with_fix(fix_disabled!("pcmcia"))
    .register(r);

    check::Check::new(
        "KMI_100",
        "Kernel module `pcmcia_core` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pcmcia_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pcmcia_core", "PCMCIA."))
    .with_fix(fix_disabled!("pcmcia_core"))
    .register(r);

    check::Check::new(
        "KMI_101",
        "Kernel module `pcmcia_rsrc` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pcmcia_rsrc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pcmcia_rsrc", "PCMCIA."))
    .with_fix(fix_disabled!("pcmcia_rsrc"))
    .register(r);

    check::Check::new(
        "KMI_102",
        "Kernel module `pd6729` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pd6729"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pd6729", "PCMCIA."))
    .with_fix(fix_disabled!("pd6729"))
    .register(r);

    check::Check::new(
        "KMI_103",
        "Kernel module `phantom` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "phantom"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("phantom", "Misc PCIe appliances."))
    .with_fix(fix_disabled!("phantom"))
    .register(r);

    check::Check::new(
        "KMI_104",
        "Kernel module `ppdev` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ppdev"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ppdev", "Parallel port."))
    .with_fix(fix_disabled!("ppdev"))
    .register(r);

    check::Check::new(
        "KMI_105",
        "Kernel module `rio_cm` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "rio_cm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("rio_cm", "RapidIO."))
    .with_fix(fix_disabled!("rio_cm"))
    .register(r);

    check::Check::new(
        "KMI_106",
        "Kernel module `rio_mport_cdev` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "rio_mport_cdev"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("rio_mport_cdev", "RapidIO."))
    .with_fix(fix_disabled!("rio_mport_cdev"))
    .register(r);

    check::Check::new(
        "KMI_107",
        "Kernel module `rio_scan` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "rio_scan"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("rio_scan", "RapidIO."))
    .with_fix(fix_disabled!("rio_scan"))
    .register(r);

    check::Check::new(
        "KMI_108",
        "Kernel module `seg_led_gpio` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "seg_led_gpio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("seg_led_gpio", "Auxiliary displays."))
    .with_fix(fix_disabled!("seg_led_gpio"))
    .register(r);

    check::Check::new(
        "KMI_109",
        "Kernel module `sgi_w1` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "sgi_w1"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sgi_w1",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("sgi_w1"))
    .register(r);

    check::Check::new(
        "KMI_110",
        "Kernel module `siox_bus_gpio` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "siox_bus_gpio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("siox_bus_gpio", "SIOX."))
    .with_fix(fix_disabled!("siox_bus_gpio"))
    .register(r);

    check::Check::new(
        "KMI_111",
        "Kernel module `siox_core` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "siox_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("siox_core", "SIOX."))
    .with_fix(fix_disabled!("siox_core"))
    .register(r);

    check::Check::new(
        "KMI_112",
        "Kernel module `slimbus` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "slimbus"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("slimbus", "SLIMbus."))
    .with_fix(fix_disabled!("slimbus"))
    .register(r);

    check::Check::new(
        "KMI_113",
        "Kernel module `smpro_errmon` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "smpro_errmon"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "smpro_errmon",
        "Misc PCIe appliances.",
    ))
    .with_fix(fix_disabled!("smpro_errmon"))
    .register(r);

    check::Check::new(
        "KMI_114",
        "Kernel module `smpro_misc` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "smpro_misc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("smpro_misc", "Misc PCIe appliances."))
    .with_fix(fix_disabled!("smpro_misc"))
    .register(r);

    check::Check::new(
        "KMI_115",
        "Kernel module `stm_console` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "stm_console"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "stm_console",
        "Intel TH / STM tracing.",
    ))
    .with_fix(fix_disabled!("stm_console"))
    .register(r);

    check::Check::new(
        "KMI_116",
        "Kernel module `stm_core` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "stm_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("stm_core", "Intel TH / STM tracing."))
    .with_fix(fix_disabled!("stm_core"))
    .register(r);

    check::Check::new(
        "KMI_117",
        "Kernel module `stm_ftrace` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "stm_ftrace"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "stm_ftrace",
        "Intel TH / STM tracing.",
    ))
    .with_fix(fix_disabled!("stm_ftrace"))
    .register(r);

    check::Check::new(
        "KMI_118",
        "Kernel module `stm_heartbeat` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "stm_heartbeat"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "stm_heartbeat",
        "Intel TH / STM tracing.",
    ))
    .with_fix(fix_disabled!("stm_heartbeat"))
    .register(r);

    check::Check::new(
        "KMI_119",
        "Kernel module `stm_p_basic` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "stm_p_basic"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "stm_p_basic",
        "Intel TH / STM tracing.",
    ))
    .with_fix(fix_disabled!("stm_p_basic"))
    .register(r);

    check::Check::new(
        "KMI_120",
        "Kernel module `stm_p_sys_t` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "stm_p_sys_t"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "stm_p_sys_t",
        "Intel TH / STM tracing.",
    ))
    .with_fix(fix_disabled!("stm_p_sys_t"))
    .register(r);

    check::Check::new(
        "KMI_121",
        "Kernel module `tpci200` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "tpci200"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("tpci200", "IPACK."))
    .with_fix(fix_disabled!("tpci200"))
    .register(r);

    check::Check::new(
        "KMI_122",
        "Kernel module `tps6594_esm` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "tps6594_esm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "tps6594_esm",
        "Misc PCIe appliances."
    ))
    .with_fix(fix_disabled!("tps6594_esm"))
    .register(r);

    check::Check::new(
        "KMI_123",
        "Kernel module `tps6594_pfsm` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "tps6594_pfsm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "tps6594_pfsm",
        "Misc PCIe appliances.",
    ))
    .with_fix(fix_disabled!("tps6594_pfsm"))
    .register(r);

    check::Check::new(
        "KMI_124",
        "Kernel module `tsi721_mport` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "tsi721_mport"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("tsi721_mport", "RapidIO."))
    .with_fix(fix_disabled!("tsi721_mport"))
    .register(r);

    check::Check::new(
        "KMI_125",
        "Kernel module `uio` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "uio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "uio",
        "UIO, DPDK/SPDK userspace drivers.",
    ))
    .with_fix(fix_disabled!("uio"))
    .register(r);

    check::Check::new(
        "KMI_126",
        "Kernel module `uio_aec` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "uio_aec"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "uio_aec",
        "UIO, DPDK/SPDK userspace drivers.",
    ))
    .with_fix(fix_disabled!("uio_aec"))
    .register(r);

    check::Check::new(
        "KMI_127",
        "Kernel module `uio_cif` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "uio_cif"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "uio_cif",
        "UIO, DPDK/SPDK userspace drivers.",
    ))
    .with_fix(fix_disabled!("uio_cif"))
    .register(r);

    check::Check::new(
        "KMI_128",
        "Kernel module `uio_dfl` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "uio_dfl"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "uio_dfl",
        "UIO, DPDK/SPDK userspace drivers.",
    ))
    .with_fix(fix_disabled!("uio_dfl"))
    .register(r);

    check::Check::new(
        "KMI_129",
        "Kernel module `uio_dmem_genirq` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "uio_dmem_genirq"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "uio_dmem_genirq",
        "UIO, DPDK/SPDK userspace drivers.",
    ))
    .with_fix(fix_disabled!("uio_dmem_genirq"))
    .register(r);

    check::Check::new(
        "KMI_130",
        "Kernel module `uio_hv_generic` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "uio_hv_generic"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "uio_hv_generic",
        "UIO, DPDK/SPDK userspace drivers.",
    ))
    .with_fix(fix_disabled!("uio_hv_generic"))
    .register(r);

    check::Check::new(
        "KMI_131",
        "Kernel module `uio_mf624` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "uio_mf624"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "uio_mf624",
        "UIO, DPDK/SPDK userspace drivers.",
    ))
    .with_fix(fix_disabled!("uio_mf624"))
    .register(r);

    check::Check::new(
        "KMI_132",
        "Kernel module `uio_netx` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "uio_netx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "uio_netx",
        "UIO, DPDK/SPDK userspace drivers.",
    ))
    .with_fix(fix_disabled!("uio_netx"))
    .register(r);

    check::Check::new(
        "KMI_133",
        "Kernel module `uio_pci_generic` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "uio_pci_generic"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "uio_pci_generic",
        "UIO, DPDK/SPDK userspace drivers.",
    ))
    .with_fix(fix_disabled!("uio_pci_generic"))
    .register(r);

    check::Check::new(
        "KMI_134",
        "Kernel module `uio_pci_generic_sva` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "uio_pci_generic_sva"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "uio_pci_generic_sva",
        "UIO, DPDK/SPDK userspace drivers.",
    ))
    .with_fix(fix_disabled!("uio_pci_generic_sva"))
    .register(r);

    check::Check::new(
        "KMI_135",
        "Kernel module `uio_pdrv_genirq` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "uio_pdrv_genirq"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "uio_pdrv_genirq",
        "UIO, DPDK/SPDK userspace drivers.",
    ))
    .with_fix(fix_disabled!("uio_pdrv_genirq"))
    .register(r);

    check::Check::new(
        "KMI_136",
        "Kernel module `uio_sercos3` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "uio_sercos3"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "uio_sercos3",
        "UIO, DPDK/SPDK userspace drivers.",
    ))
    .with_fix(fix_disabled!("uio_sercos3"))
    .register(r);

    check::Check::new(
        "KMI_137",
        "Kernel module `vfio` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vfio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vfio", "VFIO."))
    .with_fix(fix_disabled!("vfio"))
    .register(r);

    check::Check::new(
        "KMI_138",
        "Kernel module `vfio_iommu_type1` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vfio_iommu_type1"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vfio_iommu_type1", "VFIO."))
    .with_fix(fix_disabled!("vfio_iommu_type1"))
    .register(r);

    check::Check::new(
        "KMI_139",
        "Kernel module `vfio_pci` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vfio_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vfio_pci", "VFIO."))
    .with_fix(fix_disabled!("vfio_pci"))
    .register(r);

    check::Check::new(
        "KMI_140",
        "Kernel module `vmk80xx` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "vmk80xx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "vmk80xx",
        "Data acquisition, comedi."
    ))
    .with_fix(fix_disabled!("vmk80xx"))
    .register(r);

    check::Check::new(
        "KMI_141",
        "Kernel module `w1_ds2405` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_ds2405"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_ds2405",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_ds2405"))
    .register(r);

    check::Check::new(
        "KMI_142",
        "Kernel module `w1_ds2406` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_ds2406"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_ds2406",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_ds2406"))
    .register(r);

    check::Check::new(
        "KMI_143",
        "Kernel module `w1_ds2408` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_ds2408"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_ds2408",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_ds2408"))
    .register(r);

    check::Check::new(
        "KMI_144",
        "Kernel module `w1_ds2413` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_ds2413"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_ds2413",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_ds2413"))
    .register(r);

    check::Check::new(
        "KMI_145",
        "Kernel module `w1_ds2423` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_ds2423"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_ds2423",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_ds2423"))
    .register(r);

    check::Check::new(
        "KMI_146",
        "Kernel module `w1_ds2430` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_ds2430"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_ds2430",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_ds2430"))
    .register(r);

    check::Check::new(
        "KMI_147",
        "Kernel module `w1_ds2431` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_ds2431"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_ds2431",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_ds2431"))
    .register(r);

    check::Check::new(
        "KMI_148",
        "Kernel module `w1_ds2433` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_ds2433"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_ds2433",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_ds2433"))
    .register(r);

    check::Check::new(
        "KMI_149",
        "Kernel module `w1_ds2438` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_ds2438"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_ds2438",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_ds2438"))
    .register(r);

    check::Check::new(
        "KMI_150",
        "Kernel module `w1_ds250x` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_ds250x"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_ds250x",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_ds250x"))
    .register(r);

    check::Check::new(
        "KMI_151",
        "Kernel module `w1_ds2780` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_ds2780"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_ds2780",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_ds2780"))
    .register(r);

    check::Check::new(
        "KMI_152",
        "Kernel module `w1_ds2781` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_ds2781"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_ds2781",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_ds2781"))
    .register(r);

    check::Check::new(
        "KMI_153",
        "Kernel module `w1_ds2805` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_ds2805"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_ds2805",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_ds2805"))
    .register(r);

    check::Check::new(
        "KMI_154",
        "Kernel module `w1_ds28e04` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_ds28e04"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_ds28e04",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_ds28e04"))
    .register(r);

    check::Check::new(
        "KMI_155",
        "Kernel module `w1_ds28e17` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_ds28e17"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_ds28e17",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_ds28e17"))
    .register(r);

    check::Check::new(
        "KMI_156",
        "Kernel module `w1_gpio` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_gpio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_gpio",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_gpio"))
    .register(r);

    check::Check::new(
        "KMI_157",
        "Kernel module `w1_smem` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_smem"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_smem",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_smem"))
    .register(r);

    check::Check::new(
        "KMI_158",
        "Kernel module `w1_therm` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_therm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_therm",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_therm"))
    .register(r);

    check::Check::new(
        "KMI_159",
        "Kernel module `w1_uart` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "w1_uart"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "w1_uart",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("w1_uart"))
    .register(r);

    check::Check::new(
        "KMI_160",
        "Kernel module `wire` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "wire"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "wire",
        "1-Wire bus / slave-device driver.",
    ))
    .with_fix(fix_disabled!("wire"))
    .register(r);

    check::Check::new(
        "KMI_161",
        "Kernel module `xilinx_core` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "xilinx_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xilinx_core", "FPGA."))
    .with_fix(fix_disabled!("xilinx_core"))
    .register(r);

    check::Check::new(
        "KMI_162",
        "Kernel module `xilinx_pr_decoupler` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "xilinx_pr_decoupler"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xilinx_pr_decoupler", "FPGA."))
    .with_fix(fix_disabled!("xilinx_pr_decoupler"))
    .register(r);

    check::Check::new(
        "KMI_163",
        "Kernel module `xilinx_selectmap` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "xilinx_selectmap"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xilinx_selectmap", "FPGA."))
    .with_fix(fix_disabled!("xilinx_selectmap"))
    .register(r);

    check::Check::new(
        "KMI_164",
        "Kernel module `xilinx_spi` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "xilinx_spi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xilinx_spi", "FPGA."))
    .with_fix(fix_disabled!("xilinx_spi"))
    .register(r);

    check::Check::new(
        "KMI_165",
        "Kernel module `xillybus_class` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "xillybus_class"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xillybus_class", "Xillybus."))
    .with_fix(fix_disabled!("xillybus_class"))
    .register(r);

    check::Check::new(
        "KMI_166",
        "Kernel module `xillybus_core` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "xillybus_core"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xillybus_core", "Xillybus."))
    .with_fix(fix_disabled!("xillybus_core"))
    .register(r);

    check::Check::new(
        "KMI_167",
        "Kernel module `xillybus_pcie` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "xillybus_pcie"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xillybus_pcie", "Xillybus."))
    .with_fix(fix_disabled!("xillybus_pcie"))
    .register(r);

    check::Check::new(
        "KMI_168",
        "Kernel module `xillyusb` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "xillyusb"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xillyusb", "Xillybus."))
    .with_fix(fix_disabled!("xillyusb"))
    .register(r);

    check::Check::new(
        "KMI_169",
        "Kernel module `yenta_socket` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "yenta_socket"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("yenta_socket", "PCMCIA."))
    .with_fix(fix_disabled!("yenta_socket"))
    .register(r);

    // virtualization-platform-specific modules (KMV_)
    check::Check::new(
        "KMV_001",
        "Kernel module `acrn` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "acrn"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("acrn", "Guest helpers."))
    .with_fix(fix_disabled!("acrn"))
    .register(r);

    check::Check::new(
        "KMV_002",
        "Kernel module `efi_secret` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "efi_secret"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "efi_secret",
        "Confidential computing guests.",
    ))
    .with_fix(fix_disabled!("efi_secret"))
    .register(r);

    check::Check::new(
        "KMV_003",
        "Kernel module `hv_balloon` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "hv_balloon"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("hv_balloon", "Hyper-V."))
    .with_fix(fix_disabled!("hv_balloon"))
    .register(r);

    check::Check::new(
        "KMV_004",
        "Kernel module `hv_netvsc` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "hv_netvsc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("hv_netvsc", "Hyper-V."))
    .with_fix(fix_disabled!("hv_netvsc"))
    .register(r);

    check::Check::new(
        "KMV_005",
        "Kernel module `hv_sock` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "hv_sock"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("hv_sock", "Hyper-V."))
    .with_fix(fix_disabled!("hv_sock"))
    .register(r);

    check::Check::new(
        "KMV_006",
        "Kernel module `hv_storvsc` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "hv_storvsc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("hv_storvsc", "Hyper-V."))
    .with_fix(fix_disabled!("hv_storvsc"))
    .register(r);

    check::Check::new(
        "KMV_007",
        "Kernel module `hv_utils` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "hv_utils"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("hv_utils", "Hyper-V."))
    .with_fix(fix_disabled!("hv_utils"))
    .register(r);

    check::Check::new(
        "KMV_008",
        "Kernel module `hv_vmbus` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "hv_vmbus"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("hv_vmbus", "Hyper-V."))
    .with_fix(fix_disabled!("hv_vmbus"))
    .register(r);

    check::Check::new(
        "KMV_009",
        "Kernel module `kvm` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "kvm"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("kvm", "Host-side."))
    .with_fix(fix_disabled!("kvm"))
    .register(r);

    check::Check::new(
        "KMV_010",
        "Kernel module `kvm_amd` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "kvm_amd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("kvm_amd", "Host-side."))
    .with_fix(fix_disabled!("kvm_amd"))
    .register(r);

    check::Check::new(
        "KMV_011",
        "Kernel module `kvm_intel` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "kvm_intel"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("kvm_intel", "Host-side."))
    .with_fix(fix_disabled!("kvm_intel"))
    .register(r);

    check::Check::new(
        "KMV_012",
        "Kernel module `mshv_root` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "mshv_root"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("mshv_root", "Hyper-V."))
    .with_fix(fix_disabled!("mshv_root"))
    .register(r);

    check::Check::new(
        "KMV_013",
        "Kernel module `nitro_enclaves` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "nitro_enclaves"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "nitro_enclaves",
        "Confidential computing guests.",
    ))
    .with_fix(fix_disabled!("nitro_enclaves"))
    .register(r);

    check::Check::new(
        "KMV_014",
        "Kernel module `pvcalls_front` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "pvcalls_front"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pvcalls_front", "Xen."))
    .with_fix(fix_disabled!("pvcalls_front"))
    .register(r);

    check::Check::new(
        "KMV_015",
        "Kernel module `pvpanic` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "pvpanic"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pvpanic", "Guest helpers."))
    .with_fix(fix_disabled!("pvpanic"))
    .register(r);

    check::Check::new(
        "KMV_016",
        "Kernel module `pvpanic_mmio` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "pvpanic_mmio"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("pvpanic_mmio", "Guest helpers."))
    .with_fix(fix_disabled!("pvpanic_mmio"))
    .register(r);

    check::Check::new(
        "KMV_017",
        "Kernel module `sev_guest` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "sev_guest"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "sev_guest",
        "Confidential computing guests.",
    ))
    .with_fix(fix_disabled!("sev_guest"))
    .register(r);

    check::Check::new(
        "KMV_018",
        "Kernel module `snd_xen_front` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "snd_xen_front"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("snd_xen_front", "Xen."))
    .with_fix(fix_disabled!("snd_xen_front"))
    .register(r);

    check::Check::new(
        "KMV_019",
        "Kernel module `tdx_guest` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "tdx_guest"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "tdx_guest",
        "Confidential computing guests.",
    ))
    .with_fix(fix_disabled!("tdx_guest"))
    .register(r);

    check::Check::new(
        "KMV_020",
        "Kernel module `tsm_report` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "tsm_report"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "tsm_report",
        "Confidential computing guests.",
    ))
    .with_fix(fix_disabled!("tsm_report"))
    .register(r);

    check::Check::new(
        "KMV_021",
        "Kernel module `vboxguest` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vboxguest"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vboxguest", "VirtualBox."))
    .with_fix(fix_disabled!("vboxguest"))
    .register(r);

    check::Check::new(
        "KMV_022",
        "Kernel module `vboxvideo` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vboxvideo"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vboxvideo", "VirtualBox."))
    .with_fix(fix_disabled!("vboxvideo"))
    .register(r);

    check::Check::new(
        "KMV_023",
        "Kernel module `vhost` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vhost"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vhost", "Host-side."))
    .with_fix(fix_disabled!("vhost"))
    .register(r);

    check::Check::new(
        "KMV_024",
        "Kernel module `vhost_net` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vhost_net"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vhost_net", "Host-side."))
    .with_fix(fix_disabled!("vhost_net"))
    .register(r);

    check::Check::new(
        "KMV_025",
        "Kernel module `vhost_scsi` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vhost_scsi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vhost_scsi", "Host-side."))
    .with_fix(fix_disabled!("vhost_scsi"))
    .register(r);

    check::Check::new(
        "KMV_026",
        "Kernel module `vhost_vsock` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vhost_vsock"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vhost_vsock", "Vsock."))
    .with_fix(fix_disabled!("vhost_vsock"))
    .register(r);

    check::Check::new(
        "KMV_027",
        "Kernel module `vmgenid` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vmgenid"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vmgenid", "Guest helpers."))
    .with_fix(fix_disabled!("vmgenid"))
    .register(r);

    check::Check::new(
        "KMV_028",
        "Kernel module `vmw_balloon` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vmw_balloon"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vmw_balloon", "VMware."))
    .with_fix(fix_disabled!("vmw_balloon"))
    .register(r);

    check::Check::new(
        "KMV_029",
        "Kernel module `vmw_vmci` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vmw_vmci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vmw_vmci", "VMware."))
    .with_fix(fix_disabled!("vmw_vmci"))
    .register(r);

    check::Check::new(
        "KMV_030",
        "Kernel module `vmw_vsock_virtio_transport` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vmw_vsock_virtio_transport"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "vmw_vsock_virtio_transport",
        "Vsock."
    ))
    .with_fix(fix_disabled!("vmw_vsock_virtio_transport"))
    .register(r);

    check::Check::new(
        "KMV_031",
        "Kernel module `vmw_vsock_virtio_transport_common` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vmw_vsock_virtio_transport_common"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "vmw_vsock_virtio_transport_common",
        "Vsock.",
    ))
    .with_fix(fix_disabled!("vmw_vsock_virtio_transport_common"))
    .register(r);

    check::Check::new(
        "KMV_032",
        "Kernel module `vmw_vsock_vmci_transport` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vmw_vsock_vmci_transport"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vmw_vsock_vmci_transport", "VMware."))
    .with_fix(fix_disabled!("vmw_vsock_vmci_transport"))
    .register(r);

    check::Check::new(
        "KMV_033",
        "Kernel module `vmwgfx` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vmwgfx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vmwgfx", "VMware."))
    .with_fix(fix_disabled!("vmwgfx"))
    .register(r);

    check::Check::new(
        "KMV_034",
        "Kernel module `vsock` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "vsock"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("vsock", "Vsock."))
    .with_fix(fix_disabled!("vsock"))
    .register(r);

    check::Check::new(
        "KMV_035",
        "Kernel module `xen_blkback` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "xen_blkback"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xen_blkback", "Xen."))
    .with_fix(fix_disabled!("xen_blkback"))
    .register(r);

    check::Check::new(
        "KMV_036",
        "Kernel module `xen_evtchn` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "xen_evtchn"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xen_evtchn", "Xen."))
    .with_fix(fix_disabled!("xen_evtchn"))
    .register(r);

    check::Check::new(
        "KMV_037",
        "Kernel module `xen_fbfront` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "xen_fbfront"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xen_fbfront", "Xen."))
    .with_fix(fix_disabled!("xen_fbfront"))
    .register(r);

    check::Check::new(
        "KMV_038",
        "Kernel module `xen_front_pgdir_shbuf` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "xen_front_pgdir_shbuf"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xen_front_pgdir_shbuf", "Xen."))
    .with_fix(fix_disabled!("xen_front_pgdir_shbuf"))
    .register(r);

    check::Check::new(
        "KMV_039",
        "Kernel module `xen_gntalloc` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "xen_gntalloc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xen_gntalloc", "Xen."))
    .with_fix(fix_disabled!("xen_gntalloc"))
    .register(r);

    check::Check::new(
        "KMV_040",
        "Kernel module `xen_gntdev` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "xen_gntdev"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xen_gntdev", "Xen."))
    .with_fix(fix_disabled!("xen_gntdev"))
    .register(r);

    check::Check::new(
        "KMV_041",
        "Kernel module `xen_hcd` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "xen_hcd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xen_hcd", "Xen."))
    .with_fix(fix_disabled!("xen_hcd"))
    .register(r);

    check::Check::new(
        "KMV_042",
        "Kernel module `xen_netback` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "xen_netback"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xen_netback", "Xen."))
    .with_fix(fix_disabled!("xen_netback"))
    .register(r);

    check::Check::new(
        "KMV_043",
        "Kernel module `xen_pciback` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "xen_pciback"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xen_pciback", "Xen."))
    .with_fix(fix_disabled!("xen_pciback"))
    .register(r);

    check::Check::new(
        "KMV_044",
        "Kernel module `xen_privcmd` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "xen_privcmd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xen_privcmd", "Xen."))
    .with_fix(fix_disabled!("xen_privcmd"))
    .register(r);

    check::Check::new(
        "KMV_045",
        "Kernel module `xen_scsiback` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "xen_scsiback"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xen_scsiback", "Xen."))
    .with_fix(fix_disabled!("xen_scsiback"))
    .register(r);

    check::Check::new(
        "KMV_046",
        "Kernel module `xen_tpmfront` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "xen_tpmfront"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xen_tpmfront", "Xen."))
    .with_fix(fix_disabled!("xen_tpmfront"))
    .register(r);

    check::Check::new(
        "KMV_047",
        "Kernel module `xen_wdt` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "xen_wdt"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xen_wdt", "Xen."))
    .with_fix(fix_disabled!("xen_wdt"))
    .register(r);

    check::Check::new(
        "KMV_048",
        "Kernel module `xenfs` is disabled",
        Severity::Medium,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "xenfs"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("xenfs", "Xen."))
    .with_fix(fix_disabled!("xenfs"))
    .register(r);

    // legacy NICs and replaced drivers (KML_)
    check::Check::new(
        "KML_001",
        "Kernel module `asus_acpi` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "asus_acpi"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "asus_acpi",
        "Asus_wmi, removed upstream.",
    ))
    .with_fix(fix_disabled!("asus_acpi"))
    .register(r);

    check::Check::new(
        "KML_002",
        "Kernel module `ath_pci` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ath_pci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ath_pci", "Ath5k/ath9k."))
    .with_fix(fix_disabled!("ath_pci"))
    .register(r);

    check::Check::new(
        "KML_003",
        "Kernel module `bcm43xx` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "bcm43xx"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "bcm43xx",
        "B43/brcm*, removed upstream.",
    ))
    .with_fix(fix_disabled!("bcm43xx"))
    .register(r);

    check::Check::new(
        "KML_004",
        "Kernel module `de4x5` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "de4x5"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("de4x5", "Tulip, removed upstream."))
    .with_fix(fix_disabled!("de4x5"))
    .register(r);

    check::Check::new(
        "KML_005",
        "Kernel module `eepro100` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "eepro100"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("eepro100", "E100, removed upstream."))
    .with_fix(fix_disabled!("eepro100"))
    .register(r);

    check::Check::new(
        "KML_006",
        "Kernel module `eth1394` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "eth1394"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "eth1394",
        "Firewire_net, removed upstream.",
    ))
    .with_fix(fix_disabled!("eth1394"))
    .register(r);

    check::Check::new(
        "KML_007",
        "Kernel module `prism54` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "prism54"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("prism54", "P54, removed upstream."))
    .with_fix(fix_disabled!("prism54"))
    .register(r);

    // miscellaneous (KMS_)
    check::Check::new(
        "KMS_001",
        "Kernel module `apds9802als` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "apds9802als"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "apds9802als",
        "Misc i2c sensors/EEPROMs, low risk, disable on servers as a batch.",
    ))
    .with_fix(fix_disabled!("apds9802als"))
    .register(r);

    check::Check::new(
        "KMS_002",
        "Kernel module `apds990x` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "apds990x"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "apds990x",
        "Misc i2c sensors/EEPROMs, low risk, disable on servers as a batch.",
    ))
    .with_fix(fix_disabled!("apds990x"))
    .register(r);

    check::Check::new(
        "KMS_003",
        "Kernel module `at24` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "at24"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "at24",
        "Misc i2c sensors/EEPROMs, low risk, disable on servers as a batch.",
    ))
    .with_fix(fix_disabled!("at24"))
    .register(r);

    check::Check::new(
        "KMS_004",
        "Kernel module `at25` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "at25"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "at25",
        "Misc i2c sensors/EEPROMs, low risk, disable on servers as a batch.",
    ))
    .with_fix(fix_disabled!("at25"))
    .register(r);

    check::Check::new(
        "KMS_005",
        "Kernel module `bh1770glc` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "bh1770glc"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "bh1770glc",
        "Misc i2c sensors/EEPROMs, low risk, disable on servers as a batch.",
    ))
    .with_fix(fix_disabled!("bh1770glc"))
    .register(r);

    check::Check::new(
        "KMS_006",
        "Kernel module `brd` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "brd"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("brd", "RAM block device."))
    .with_fix(fix_disabled!("brd"))
    .register(r);

    check::Check::new(
        "KMS_007",
        "Kernel module `ds1682` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "ds1682"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ds1682",
        "Misc i2c sensors/EEPROMs, low risk, disable on servers as a batch.",
    ))
    .with_fix(fix_disabled!("ds1682"))
    .register(r);

    check::Check::new(
        "KMS_008",
        "Kernel module `ee1004` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "ee1004"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ee1004",
        "Misc i2c sensors/EEPROMs, low risk, disable on servers as a batch.",
    ))
    .with_fix(fix_disabled!("ee1004"))
    .register(r);

    check::Check::new(
        "KMS_009",
        "Kernel module `fwctl` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "fwctl"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "fwctl",
        "Device firmware control interface, new subsystem.",
    ))
    .with_fix(fix_disabled!("fwctl"))
    .register(r);

    check::Check::new(
        "KMS_010",
        "Kernel module `hmc6352` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "hmc6352"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "hmc6352",
        "Misc i2c sensors/EEPROMs, low risk, disable on servers as a batch.",
    ))
    .with_fix(fix_disabled!("hmc6352"))
    .register(r);

    check::Check::new(
        "KMS_011",
        "Kernel module `ics932s401` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "ics932s401"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ics932s401",
        "Misc i2c sensors/EEPROMs, low risk, disable on servers as a batch.",
    ))
    .with_fix(fix_disabled!("ics932s401"))
    .register(r);

    check::Check::new(
        "KMS_012",
        "Kernel module `isl29003` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "isl29003"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "isl29003",
        "Misc i2c sensors/EEPROMs, low risk, disable on servers as a batch.",
    ))
    .with_fix(fix_disabled!("isl29003"))
    .register(r);

    check::Check::new(
        "KMS_013",
        "Kernel module `isl29020` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "isl29020"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "isl29020",
        "Misc i2c sensors/EEPROMs, low risk, disable on servers as a batch.",
    ))
    .with_fix(fix_disabled!("isl29020"))
    .register(r);

    check::Check::new(
        "KMS_014",
        "Kernel module `ks8995` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "ks8995"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ks8995",
        "SPI ethernet/switch chips, embedded.",
    ))
    .with_fix(fix_disabled!("ks8995"))
    .register(r);

    check::Check::new(
        "KMS_015",
        "Kernel module `lan9252` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "lan9252"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "lan9252",
        "SPI ethernet/switch chips, embedded.",
    ))
    .with_fix(fix_disabled!("lan9252"))
    .register(r);

    check::Check::new(
        "KMS_016",
        "Kernel module `lis3lv02d` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "lis3lv02d"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "lis3lv02d",
        "Misc i2c sensors/EEPROMs, low risk, disable on servers as a batch.",
    ))
    .with_fix(fix_disabled!("lis3lv02d"))
    .register(r);

    check::Check::new(
        "KMS_017",
        "Kernel module `m24lr` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "m24lr"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "m24lr",
        "Misc i2c sensors/EEPROMs, low risk, disable on servers as a batch.",
    ))
    .with_fix(fix_disabled!("m24lr"))
    .register(r);

    check::Check::new(
        "KMS_018",
        "Kernel module `max6875` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "max6875"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "max6875",
        "Misc i2c sensors/EEPROMs, low risk, disable on servers as a batch.",
    ))
    .with_fix(fix_disabled!("max6875"))
    .register(r);

    check::Check::new(
        "KMS_019",
        "Kernel module `mcp251x` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mcp251x"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mcp251x",
        "SPI ethernet/switch chips, embedded.",
    ))
    .with_fix(fix_disabled!("mcp251x"))
    .register(r);

    check::Check::new(
        "KMS_020",
        "Kernel module `mctp` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "mctp"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mctp",
        "Management Component Transport, BMC traffic.",
    ))
    .with_fix(fix_disabled!("mctp"))
    .register(r);

    check::Check::new(
        "KMS_021",
        "Kernel module `microcode` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "microcode"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "microcode",
        "Late CPU microcode loader. Deprecated, modern systems load microcode early from initrd.",
    ))
    .with_fix(fix_disabled!("microcode"))
    .register(r);

    check::Check::new(
        "KMS_022",
        "Kernel module `mlx5_fwctl` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "mlx5_fwctl"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "mlx5_fwctl",
        "Device firmware control interface, new subsystem.",
    ))
    .with_fix(fix_disabled!("mlx5_fwctl"))
    .register(r);

    check::Check::new(
        "KMS_023",
        "Kernel module `ntsync` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "ntsync"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "ntsync",
        "Wine NT-sync primitive. Gaming workstations may want it, servers never.",
    ))
    .with_fix(fix_disabled!("ntsync"))
    .register(r);

    check::Check::new(
        "KMS_024",
        "Kernel module `pds_fwctl` is disabled",
        Severity::Low,
        vec!["module", "server", "workstation"],
        |ctx| modprobe::check_module_disabled(ctx, "pds_fwctl"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "pds_fwctl",
        "Device firmware control interface, new subsystem.",
    ))
    .with_fix(fix_disabled!("pds_fwctl"))
    .register(r);

    check::Check::new(
        "KMS_025",
        "Kernel module `peci` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "peci"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("peci", "Intel PECI monitoring."))
    .with_fix(fix_disabled!("peci"))
    .register(r);

    check::Check::new(
        "KMS_026",
        "Kernel module `peci_cpu` is disabled",
        Severity::Low,
        vec!["module", "server", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "peci_cpu"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("peci_cpu", "Intel PECI monitoring."))
    .with_fix(fix_disabled!("peci_cpu"))
    .register(r);

    check::Check::new(
        "KMS_027",
        "Kernel module `tsl2550` is disabled",
        Severity::Low,
        vec!["module", "server"],
        |ctx| modprobe::check_module_disabled(ctx, "tsl2550"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!(
        "tsl2550",
        "Misc i2c sensors/EEPROMs, low risk, disable on servers as a batch.",
    ))
    .with_fix(fix_disabled!("tsl2550"))
    .register(r);

    check::Check::new(
        "KMS_028",
        "Kernel module `ublk_drv` is disabled",
        Severity::Low,
        vec!["module", "conditional"],
        |ctx| modprobe::check_module_disabled(ctx, "ublk_drv"),
        vec![modprobe::init_modprobe],
    )
    .with_description(description_disabled!("ublk_drv", "Userspace block driver."))
    .with_fix(fix_disabled!("ublk_drv"))
    .register(r);
}
