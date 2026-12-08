# Findings from the Debian QEMU tests

Bugs, false positives/negatives and platform limitations found while adding the
Debian VMs (`debian_12`, bookworm, kernel `6.1.0-56` = Debian `6.1.192-2`, and
`debian_13`, trixie, kernel `6.12.117+deb13` = Debian `6.12.117-1`) to the QEMU
e2e tests, see [README.md](README.md). They complement
[findings.md](findings.md) (`1`..`24`) and
[findings_ubuntu.md](findings_ubuntu.md) (`U<n>`); this file numbers its
findings `D1`..`D6`.

D6 is about the e2e harness itself. Fixed findings are removed, so the numbers
have gaps.

Every finding was reproduced in a VM booted by the harness with the profile
applied and the same static musl binary installed, then inspected over SSH
(`raudit --format json --no-time --filters <ids>`); the cloud images themselves
were inspected read-only with `qemu-nbd -r` (`/etc/modprobe.d`,
`/boot/config-*`).

## Summary

| #                                                                   | Area                   | Checks                                      | Type                          | Status          |
| ------------------------------------------------------------------- | ---------------------- | ------------------------------------------- | ----------------------------- | --------------- |
| [D6](#d6-the-insecure-profiles-break-apt)                           | e2e insecure profile   | -                                           | harness note                  | open            |

## Test infrastructure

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
