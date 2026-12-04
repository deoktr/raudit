# Findings from the AlmaLinux QEMU tests

Bugs, false positives/negatives and platform limitations found while adding the
AlmaLinux VMs (`almalinux_8`, `almalinux_9`, `almalinux_10`, RHEL rebuilds) to
the QEMU e2e tests, see [README.md](README.md). They complement
[findings.md](findings.md) (`1`..`24`), [findings_ubuntu.md](findings_ubuntu.md)
(`U1`..`U8`) and [findings_debian.md](findings_debian.md) (`D1`..`D6`); this
file numbers its findings `A1`..`A16`.

The messages quoted below are copied from the baselines in
`e2e/qemu/almalinux_{8,9,10}/expected/*.json`, generated from the same setup
scripts on the three releases. Where a finding only shows on some releases, the
releases are named.

Most of them share one cause: paths, groups and modes that are Debian
conventions are treated as the only correct ones.

## Summary

| #                                                                     | Area                                 | Checks                                          | Type              | Status |
| --------------------------------------------------------------------- | ------------------------------------ | ----------------------------------------------- | ----------------- | ------ |
| [A3](#a3-ssh_054ssh_056-reject-the-ssh_keys-group)                    | sshd host keys                       | SSH_054, SSH_056                                | false fail (High) | open   |
| [A5](#a5-cron-periodic-checks-regressed-findings-6-and-7)             | cron.hourly, cron.yearly             | CRN_009..CRN_025                                | regression        | open   |
| [A6](#a6-syk_040-rejects-usrsbinmodprobe)                             | `kernel.modprobe`                    | SYK_040                                         | false fail        | open   |
| [A8](#a8-pam_002-ignores-pwqualityconf)                               | pam_pwquality                        | PAM_002                                         | warning noise     | open   |
| [A9](#a9-pam_003-does-not-accept-the-sufficient-control-for-pam_unix) | pam_unix control                     | PAM_003                                         | false fail        | open   |
| [A13](#a13-platform-limitations-recorded-in-the-baselines)            | RHEL kernel / openssh / shadow-utils | SYN_002, SSH_038, LDF_001, USR_006, SY*_, KNC_* | platform          | n/a    |
| [A15](#a15-insecure-profile-coverage)                                 | insecure profile                     | SYK_012, SYK_035, SYN_400, AUD_001              | harness gap       | n/a    |
| [A16](#a16-harness-notes)                                             | e2e harness, EL8 boot entries        | -                                               | note              | n/a    |

## rAudit findings

### A3. SSH_054/SSH_056 reject the ssh_keys group

Before EL10, RHEL keeps the private host keys in the `ssh_keys` group, which is
what lets `ssh-keysign` read them:

- AlmaLinux 8: `0640 root:ssh_keys`, `SSH_054` fails with `wanted \`600\` or
  stricter got \`640\`` and `SSH_056` with `wanted \`0:0\` got \`0:996\``.
- AlmaLinux 9: `0600 root:ssh_keys`, `SSH_056` fails with `wanted \`0:0\` got
  \`0:101\``.
- AlmaLinux 10 creates them `0600 root:root`, both checks pass.

sshd itself accepts that combination (it only rejects group or world access for
a group other than `ssh_keys`).

- Fix: accept the `ssh_keys` group for the private keys, with `0640` at most and
  no world bits.

### A5. Cron periodic checks regressed (findings 6 and 7)

[Finding 6](findings.md#6-cron-periodic-scripts-must-be-644-but-run-parts-needs-them-executable)
and [finding 7](findings.md#7-missing-cron-directories-are-not-a-problem) are
marked fixed, but `crates/rules/src/cron.rs` uses
`base::check_dir_files_permission(..., 0o644)` again for `CRN_009`, `CRN_013`,
`CRN_017`, `CRN_021` and `CRN_025`: an exact match, and no ignore-missing
variant. On AlmaLinux:

- `CRN_009` fails on the stock cronie `0anacron` (`wanted \`644\` got
  \`755\``), all releases. `run-parts` only runs executable files, `0644` would disable it. AlmaLinux 8 also fails `CRN_013` on `/etc/cron.daily/logrotate`.
- `CRN_025` warns `failed to open directory /etc/cron.yearly/`: cronie has no
  `cron.yearly`.

This is not RHEL specific: the Debian and Ubuntu baselines record the same
regression (`CRN_013` `file \`/etc/cron.daily/dpkg\` permission: wanted \`644\`
got
\`755\`` on `debian_13`, `cron.daily/man-db` on `debian_12`), and so does the `cron/ubuntu`
container baseline that finding 6 used as its regression guard. The "fixed"
status of findings 6 and 7 is out of date.

- Fix: restore the "not group/world writable, owned by root" rule and the
  ignore-missing variants for the five periodic directories.

### A6. SYK_040 rejects /usr/sbin/modprobe

`SYK_040` "Ensure sysctl `kernel.modprobe = /sbin/modprobe`" fails on AlmaLinux
9 and 10 (`\`/usr/sbin/modprobe\` !=
\`/sbin/modprobe\``), whose kernel default is `/usr/sbin/modprobe` (merged `/usr`, `/sbin` is a symlink to `usr/sbin`). AlmaLinux 8 (kernel 4.18) still uses `/sbin/modprobe` and passes. The check exists to detect a hijacked helper path. The hardened profile sets `kernel.modprobe =
/sbin/modprobe` explicitly and passes, the insecure one keeps the stock value
and fails.

- Fix: accept both paths, or canonicalize the value and compare it with the
  canonicalized `/sbin/modprobe`.

### A8. PAM_002 ignores pwquality.conf

The RHEL way to configure password quality is `/etc/security/pwquality.conf`:
authselect generates `pam_pwquality.so` without arguments. With `minlen = 14`
set there (hardened profile), `PAM_002` still warns `no \`minlen\` flag,
\`/etc/security/pwquality.conf\` or the module default (8) decides`, on all
three releases. The message names the file without reading it.

- Fix: read `minlen` from `pwquality.conf` (and `pwquality.conf.d/*.conf`) when
  the PAM rule has no flag. Module arguments still win over the file.

### A9. PAM_003 does not accept the sufficient control for pam_unix

`PAM_003` "Ensure PAM service `passwd` hashes new passwords with yescrypt" looks
up `password required pam_unix` and reports `rule not found` on all three
releases. The authselect stacks use
`password sufficient pam_unix.so ... use_authtok` followed by
`password required pam_deny.so`, which behaves the same way. `control_matches`
(`crates/modules/src/pam.rs`) only accepts `requisite` and the bracketed forms
in place of `required`, so the rule is never found, whatever hash it sets. On
AlmaLinux 8 and 9 the check would still fail afterwards (no yescrypt, see A13),
but for the right reason.

- Fix: accept `sufficient` for `pam_unix` in the `password` stack when it is
  followed by a `required`/`requisite` `pam_deny`, or look the rule up by module
  only for this check (it audits the hash, not the control).

## Platform limitations and harness notes

### A13. Platform limitations recorded in the baselines

These hardened checks cannot pass on the stock RHEL kernel, openssh or
shadow-utils. They are recorded as-is, not as findings:

- `SYN_002` (`net.core.bpf_jit_enable = 0`, `1 != 0`): the RHEL kernels are
  built with `CONFIG_BPF_JIT_ALWAYS_ON`, so the JIT cannot be turned off. The
  kernel rejects the key, the hardened sysctl file carries it commented out
  (`# rejected by kernel <release>`).
- `SSH_038` (`KexAlgorithms`): the hardened drop-in does not set the key, the
  crypto policy decides. AlmaLinux 8 (openssh 8.0) and 9 (8.7) have neither
  `mlkem768x25519-sha256` (9.9) nor `sntrup761x25519-sha512` without the
  `@openssh.com` suffix. AlmaLinux 10 (9.9) has `mlkem768x25519-sha256`, but its
  `DEFAULT` crypto policy also enables `mlkem768nistp256`, `mlkem1024nistp384`
  and the DH group exchange, so the exact list differs.
- `LDF_001` (`YESCRYPT != SHA512`) and `USR_006` on AlmaLinux 8 and 9: their
  shadow-utils has no yescrypt (on EL9 libxcrypt has it, but
  `chpasswd -c YESCRYPT` is rejected and `YESCRYPT_COST_FACTOR` is an unknown
  item), the hardened profile uses `SHA512`.
- Sysctl keys the kernel does not have, `missing key` warnings (the hardened
  sysctl files carry them commented out, `# not available on kernel <release>`):
  `SYK_015` (Debian-only `unprivileged_userns_clone`), `SYK_029`/`SYK_030`
  (AppArmor), `SYK_041` (`kernel.hotplug`, no `CONFIG_UEVENT_HELPER`), `SYF_007`
  (`fs.verity.require_signatures`) on all three releases; on AlmaLinux 9 also
  `SYN_233`/`SYN_234` (`accept_untracked_na`) and `SYN_259`/`SYN_260`
  (`ioam6_enabled`); on AlmaLinux 8 (kernel 4.18) about 25 keys, from
  `kernel.io_uring_disabled` to `dev.tty.legacy_tiocsti` and `vm.memfd_noexec`.
- Kernel build config checks (`KNC_*`) and compiled-in modules (`EXP_001`,
  `KMT_022`, `KMT_035`, `KMC_001`, ...): they differ from the Debian and Ubuntu
  kernels.
- Modules the hardened profile disables but cannot unload because they are in
  use: `cdrom` (`KMB_002`) and `sunrpc` (`KMF_104`) on all three releases,
  `vsock`/`vmw_vsock_virtio_transport_common` (`KMV_034`/`KMV_031`) on AlmaLinux
  10.
- `MNT_002`/`MNT_031`/`MNT_032`: as on the other distros, the hardened `fstab`
  only applies after a reboot.

### A15. Insecure profile coverage

Some checks that the Debian insecure profile fails pass on AlmaLinux insecure,
because RHEL's own defaults are already safe and the profile does not override
them: `SYK_012` (`kernel.panic_on_oops`), `SYK_035` (`kernel.hardlockup_panic`),
`SYN_400` (`net.mptcp.enabled`), `AUD_001` (auditd is enabled in the cloud
image), `SYK_017` on AlmaLinux 9 and 10, and the cron directory checks for the
empty `cron.weekly`/`cron.monthly`. These are gaps in the profile, not false
negatives.

### A16. Harness notes

- EL8 BLS entries read `options $kernelopts` from `grubenv`, a fixed 1 KiB block
  the hardened command line does not fit in
  (`grub2-editenv: error: environment block too small`). The hardened script
  expands the variable in `/boot/loader/entries/*.conf` instead and keeps the
  stock `GRUB_CMDLINE_LINUX`. rAudit should keep this in mind when it reads the
  configured command line on EL8: the arguments can be in the BLS entries, in
  `grubenv` or in both.
- The `command-line line 0: Unsupported option "gssapiauthentication"` lines in
  the runs come from the host's `scp` client and the `GSSAPIAuthentication=no`
  option of the harness, not from the guests. They are harmless.
