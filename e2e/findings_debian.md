# Findings from the Debian QEMU tests

Bugs, false positives/negatives and platform limitations found while adding the
Debian VMs (`debian_12`, bookworm, kernel `6.1.0-56` = Debian `6.1.192-2`, and
`debian_13`, trixie, kernel `6.12.117+deb13` = Debian `6.12.117-1`) to the QEMU
e2e tests, see [README.md](README.md). They complement
[findings.md](findings.md) (`1`..`24`) and
[findings_ubuntu.md](findings_ubuntu.md) (`U<n>`); this file numbers its
findings `D1`..`D6`.

**D1..D4 are open raudit findings**, the Debian baselines in
`e2e/qemu/debian_*/expected/` record the current behavior. D5 and D6 are about
the e2e harness itself, D5 is fixed.

Every finding was reproduced in a VM booted by the harness with the profile
applied and the same static musl binary installed, then inspected over SSH
(`raudit --format json --no-time --filters <ids>`); the cloud images themselves were
inspected read-only with `qemu-nbd -r` (`/etc/modprobe.d`, `/boot/config-*`).

## Summary

| #                                                                   | Area                   | Checks                                      | Type                          | Status          |
| ------------------------------------------------------------------- | ---------------------- | ------------------------------------------- | ----------------------------- | --------------- |
| [D1](#d1-syk_041-warns-when-the-kernel-has-no-uevent-helper-at-all) | `kernel.hotplug`       | SYK_041                                     | false warning                 | open            |
| [D2](#d2-exp_001-reports-patched-distro-kernels-as-vulnerable)      | CopyFail kernel range  | EXP_001                                     | false fail (Critical)         | open            |
| [D3](#d3-sysctl-checks-have-no-kernel-version-gating)               | sysctl kernel versions | SYK_017, SYK_028, SYK_030, SYV_008, SYE_002 | warning noise / inconsistency | open            |
| [D4](#d4-syk_029-can-only-pass-on-ubuntu-kernels)                   | Ubuntu-only sysctl     | SYK_029                                     | platform gap                  | open            |
| [D5](#d5-syt_010-raced-the-ntp-client-in-the-e2e-runs)              | e2e harness timing     | SYT_010                                     | flaky baseline                | fixed (harness) |
| [D6](#d6-the-insecure-profiles-break-apt)                           | e2e insecure profile   | -                                           | harness note                  | open            |

## rAudit findings

### D1. SYK_041 warns when the kernel has no uevent helper at all

- Check: `SYK_041` "Ensure sysctl `kernel.hotplug = `",
  `crates/rules/src/sysctl.rs:617`, built on `check_sysctl` whose missing-key
  branch returns `Warning "missing key"` (`crates/modules/src/sysctl.rs:94`).

- `kernel.hotplug` only exists when the kernel is built with
  `CONFIG_UEVENT_HELPER`. Both Debian cloud kernels are built without it, the
  Ubuntu ones with it and an empty path:

  ```console
  $ grep CONFIG_UEVENT_HELPER /boot/config-*      # in the cloud images
  config-6.1.0-56-cloud-amd64:        # CONFIG_UEVENT_HELPER is not set
  config-6.12.117+deb13-cloud-amd64:  # CONFIG_UEVENT_HELPER is not set
  config-6.8.0-147-generic:           CONFIG_UEVENT_HELPER=y
                                      CONFIG_UEVENT_HELPER_PATH=""
  $ ls /proc/sys/kernel/hotplug                   # debian_12 / debian_13
  ls: cannot access '/proc/sys/kernel/hotplug': No such file or directory
  $ raudit --format json --filters SYK_041
  SYK_041 Unknown 'missing key `kernel.hotplug`'
  ```

- The description says why the key matters: "A set value executes as root on
  hotplug events". Without `CONFIG_UEVENT_HELPER` there is no helper the kernel
  could execute, which is strictly better than the empty value the check asks
  for, yet the host gets a warning it cannot act on (the key cannot be created).
  Every hardened and insecure Debian baseline records it.

- Fix: treat a missing `kernel.hotplug` as `Pass` ("kernel built without
  `CONFIG_UEVENT_HELPER`"), e.g. a dedicated closure instead of
  `add_sysctl_check!`; the same reasoning applies to any other sysctl whose
  absence removes the risk instead of the protection (see D3 for the opposite
  case).

### D2. EXP_001 reports patched distro kernels as vulnerable

- Check: `EXP_001` "Ensure CopyFail (CVE-2026-31431) is mitigated", Critical,
  `crates/rules/src/exploit.rs:10`, skipped by
  `kernel::skip_not_vulnerable_copyfail` (`crates/modules/src/kernel.rs:240`)
  when the running kernel is outside `4.14.0..=6.19.12`.

- Both Debian kernels are fixed, according to the Debian security tracker
  (`security-tracker.debian.org/tracker/CVE-2026-31431`): bookworm is fixed
  since `6.1.176-1` (the VM runs `6.1.192-2`), trixie since `6.12.107-1` (the VM
  runs `6.12.117-1`). raudit still runs the check and, without an `algif_aead`
  `install` directive, fails it:

  ```console
  $ uname -r; uname -v                            # debian_12 insecure
  6.1.0-56-cloud-amd64
  #1 SMP PREEMPT_DYNAMIC Debian 6.1.192-2 (2026-11-16)
  $ raudit --format json --filters EXP_001
  EXP_001 New 'module not disabled'
  ```

- Two separate problems:
  - the range only encodes the mainline fix (`6.19.13`): the fix was also
    backported to the stable branches (Debian's `6.1.176` and `6.12.107` are
    upstream stable releases), so even a vanilla `6.1.y`/`6.12.y` kernel past
    the backport is reported vulnerable;
  - the version is read from `/proc/sys/kernel/osrelease`
    (`crates/modules/src/kernel.rs:26`), which Debian (and Ubuntu, `6.8.0-147`)
    pins to the ABI name: raudit sees `6.1.0` on a `6.1.192` kernel, so it could
    not compare against stable fix versions anyway. The real version is only in
    `uname -v` / `/proc/version` (`Debian 6.1.192-2`) or, on Ubuntu,
    `/proc/version_signature`.

- Not caught by the Ubuntu VMs: noble's cloud image already ships
  `/etc/modprobe.d/disable-algif_aead.conf` (`install algif_aead /bin/false`,
  "due to CVE-2026-31431"), so its hardened profile passed for that reason.

- Impact: a Critical failure on every up to date Debian (and likely Ubuntu)
  host, the remediation (disabling the module) is harmless but the report claims
  an exploitable kernel. The hardened e2e profiles now disable `algif_aead` on
  every distro, so the baselines only show the failure in the insecure profiles.

- Fix: either drop the version gate and present the check as a defense in depth
  mitigation (lower severity, a description that does not claim the kernel is
  vulnerable), or add per-branch fixed versions (`6.1.y >= 6.1.176`,
  `6.12.y >= 6.12.107`, ...) and read the distro's real upstream version from
  `/proc/version` (`Debian x.y.z-n`) / `/proc/version_signature` before falling
  back to `osrelease`. The same `osrelease` limitation applies to every
  `skip_kernel_before`/`skip_kernel_since` gate with a non-zero patch level
  (none today besides CopyFail).

### D3. sysctl checks have no kernel version gating

- Checks, all warn `missing key` on bookworm's 6.1 kernel:

  | check                                        | key                                                | first kernel                | 6.1     | 6.12      |
  | -------------------------------------------- | -------------------------------------------------- | --------------------------- | ------- | --------- |
  | `SYK_017` (`crates/rules/src/sysctl.rs:310`) | `kernel.io_uring_disabled`                         | 6.6                         | warning | pass/fail |
  | `SYK_028` (`:469`)                           | `kernel.io_uring_group`                            | 6.6                         | warning | pass/fail |
  | `SYK_030` (`:506`)                           | `kernel.apparmor_restrict_unprivileged_unconfined` | after 6.1 (present in 6.12) | warning | pass/fail |
  | `SYV_008` (`:820`)                           | `vm.memfd_noexec`                                  | 6.3                         | warning | pass/fail |
  | `SYE_002` (`:860`)                           | `dev.tty.legacy_tiocsti`                           | 6.2                         | warning | pass/fail |

  ```console
  $ raudit --format json --filters SYK_017,SYK_028,SYK_030,SYV_008,SYE_002   # debian_12
  SYK_017 Unknown 'missing key `kernel.io_uring_disabled`'
  SYK_028 Unknown 'missing key `kernel.io_uring_group`'
  SYK_030 Unknown 'missing key `kernel.apparmor_restrict_unprivileged_unconfined`'
  SYV_008 Unknown 'missing key `vm.memfd_noexec`'
  SYE_002 Unknown 'missing key `dev.tty.legacy_tiocsti`'
  ```

- Inconsistent with the rest of raudit: the kconfig and kernel command line
  families gate on the running kernel ~150 times with
  `.skip_when(|| kernel::skip_kernel_before(...))`
  (`crates/rules/src/kconfig.rs`, `crates/rules/src/kernel.rs`), the sysctl
  family never does, even when its own description states the requirement
  (`SYK_017`: "Applicable when using Linux kernel >= 6.6").

- Not a plain false warning: unlike D1, a missing key here means the
  *protection* is missing (TIOCSTI is always allowed before 6.2, io_uring cannot
  be turned off before 6.6, memfds are executable before 6.3), so a silent skip
  would hide a real gap. The current generic message does not say that either:
  "missing key" reads like a configuration error the operator can fix by adding
  the key, which `sysctl -w` rejects on these kernels (the Debian insecure setup
  script needs `sysctl -e --system` because its `dev.tty.legacy_tiocsti` line
  aborts `sysctl --system` on 6.1).

- Fix: gate them like the kconfig checks and decide the outcome explicitly, e.g.
  a `Fail`/`Warning` with "requires kernel >= 6.6, the running kernel cannot
  disable io_uring" for the protection-missing keys, instead of the generic
  `missing key`.

### D4. SYK_029 can only pass on Ubuntu kernels

- Check: `SYK_029` "Ensure sysctl
  `kernel.apparmor_restrict_unprivileged_userns = 1`",
  `crates/rules/src/sysctl.rs:495`. **Platform gap.**

- The key comes from an Ubuntu kernel patch (SAUCE), mainline AppArmor never
  merged it: trixie's 6.12 has `apparmor_restrict_unprivileged_unconfined` and
  `unprivileged_userns_apparmor_policy` but no
  `apparmor_restrict_unprivileged_userns`, so the check warns on every Debian
  host (and every non-Ubuntu one), hardened or not:

  ```console
  $ sudo ls /proc/sys/kernel | grep -i apparmor   # debian_13 hardened
  apparmor_display_secid_mode
  apparmor_restrict_unprivileged_unconfined
  unprivileged_userns_apparmor_policy
  $ raudit --format json --filters SYK_029,SYK_030
  SYK_029 Unknown 'missing key `kernel.apparmor_restrict_unprivileged_userns`'
  SYK_030 Resolved
  ```

- Same class as finding 1 and U3: the host is as hardened as its kernel allows.
  The closest knobs elsewhere are `user.max_user_namespaces = 0` (mainline,
  disables user namespaces entirely) and `kernel.unprivileged_userns_clone = 0`
  (Debian kernel patch).

- Fix: skip it when the kernel is not an Ubuntu one (or when AppArmor lacks the
  knob), and mention the mainline alternatives in the description.

## Test infrastructure

### D5. SYT_010 raced the NTP client in the e2e runs

- Check: `SYT_010` (clock synchronized, `crates/modules/src/ntp.rs`), reads the
  kernel `adjtimex` state. **Not a raudit bug**, the check was right every time.

- The insecure Debian VMs keep the stock `systemd-timesyncd`, whose first
  exchange lands ~40s after boot; the insecure setup is short, so raudit ran
  before it:

  ```console
  $ journalctl -o short-iso -u systemd-timesyncd ; journalctl _COMM=sudo  # debian_12
  15:24:14 Started systemd-timesyncd.service
  15:24:25 COMMAND=/usr/bin/bash /tmp/insecure-setup.sh
  15:24:41 COMMAND=/usr/bin/install ... /usr/local/bin/raudit   # raudit runs now
  15:24:53 Initial clock synchronization
  ```

  The first Debian insecure baselines recorded `SYT_010 New` for both releases,
  while the Ubuntu ones and the hardened ones (chrony, installed early in a much
  longer setup) recorded `Resolved`: the result depended on how long the setup
  took compared to the first NTP exchange.

- Fixed: `wait_for_clock_sync` in `e2e/qemu_test.py` polls the same kernel state
  for up to `TIMEOUT_CLOCK_SYNC` seconds before the audit, by running the
  installed raudit unprivileged with `--filters SYT_010`; a profile without NTP
  client simply times out and then fails deterministically. The Debian baselines
  were regenerated, `SYT_010` is now `Resolved` in the insecure ones too (the
  wait took 0 to 15s there depending on the run, 0s in the hardened VMs, which
  shows the race).

- Gotcha met while fixing it, worth knowing for any future harness probe: the
  first version polled `timedatectl show -p NTPSynchronized`. `timedatectl`
  activates `systemd-timedated` over D-Bus, a `PrivateTmp=yes` service, and
  starting it pulls in `tmp.mount`/`var-tmp.mount`: the tmpfs entries the
  hardened profile writes in fstab (only meant to apply after a reboot) got
  mounted, and `MNT_002`, `MNT_007`, `MNT_031`..`MNT_033`, `MNT_043`..`MNT_045`
  flipped to `Resolved` in the hardened baselines. Harness probes must not start
  services in the guest; raudit itself (read-only, unprivileged for this check)
  is the safe way to read the state.

### D6. The insecure profiles break apt

- Every insecure setup script (Ubuntu and Debian) writes `Dir "/etc/apt/";` to
  `/etc/apt/apt.conf`, which re-roots apt under `/etc/apt`: afterwards apt looks
  for `/etc/apt/etc/apt/sources.list` and cannot resolve any package
  (`E: Unable to locate package ...`).
- No raudit check reads `Dir`, so the line exercises nothing; it only makes the
  insecure VMs unusable for apt-based debugging (`apt-get changelog` needs
  `-o Dir=/`). The `apt.conf` file itself is still needed for the permission
  checks (`APT_10x`).
- Fix: write a harmless key to `apt.conf` instead, or an insecure value one of
  the `APT_*` checks looks at.
- Also met while porting the scripts, fixed in place and documented in the
  README: `openssh-server-gssapi` exists in bookworm-backports tied to openssh
  10, and bookworm's openssh 9.2 rejects the duplicate `Subsystem sftp` of the
  hardening drop-in.
