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
| [A13](#a13-platform-limitations-recorded-in-the-baselines)            | RHEL kernel                          | SY*_, KNC_*, KM*_, MNT_*                        | platform          | n/a    |
| [A15](#a15-insecure-profile-coverage)                                 | insecure profile                     | SYK_012, SYK_035, SYN_400, AUD_001              | harness gap       | n/a    |
| [A16](#a16-harness-notes)                                             | e2e harness, EL8 boot entries        | -                                               | note              | n/a    |

## Platform limitations and harness notes

### A13. Platform limitations recorded in the baselines

These hardened checks cannot pass on the stock RHEL kernel. They are recorded
as-is, not as findings:

- Sysctl keys added in a newer kernel than the running one fail with
  `missing key ..., requires kernel >= X.Y` (`SYK_017`, `SYK_020`, `SYK_021`,
  `SYK_036`, `SYV_001`, `SYV_008`, `SYE_001`, `SYE_002`, `SYN_005`, `SYN_206`,
  `SYN_223`, `SYN_224`, `SYN_248` on AlmaLinux 8): the protection does not
  exist there. Keys whose absence removes the risk pass (`SYF_007`,
  `SYN_233`/`SYN_234`, `SYN_257`..`SYN_260`, `SYN_351`, `SYN_355`), and
  `SYK_015` (Debian patch) and `SYK_030` (AppArmor) are skipped.
- Kernel build config checks (`KNC_*`) and compiled-in modules (`KMT_022`,
  `KMT_035`, `KMC_001`, ...): they differ from the Debian and Ubuntu kernels.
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
