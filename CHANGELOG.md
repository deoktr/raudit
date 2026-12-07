# Changelog

All notable changes to this project will be documented in this file.

This project adheres to [Semantic Versioning](https://semver.org).

<!--
Note: In this file, do not use the hard wrap in the middle of a sentence for compatibility with GitHub comment style markdown rendering.
-->

## [Unreleased]

### Changed

- Removed `Ensure ` from every check titles

## [0.42.0] - 2026-12-07

Cleaned OpenSSH server checks, added OpenSSH client checks, and support scanning a user's configuration.

### Added

- Add OpenSSH client checks `SSC_001` to `SSC_005`
- Add `pqc` variant of `SSC_003`
- Add OpenSSH client version detection (`ssh -V`) and a `skip_ssh_before` helper
- Add `pqc` variants of `SSH_040` and `SSC_004`
- Add `--user` flag (`AUDIT_USERS`): OpenSSH client checks `SSC_001` to `SSC_005` audit the effective configuration of users (`~/.ssh/config` and its `Include`, then `/etc/ssh/ssh_config`), resolved by running `ssh -G` as that user, so a weak system default fixed in the user configuration passes; defaults to `$SUDO_USER` under sudo, or the current user when not root
- Add `SSH_059` and `SSC_008`

### Changed

- Lower `SSH_040` and `SSC_004` (`MACs`) severity to Medium, and fix their description: encrypt-and-MAC MACs are accepted, and MACs are unused with AEAD ciphers
- Add the `crypto` tag to `SSH_039` and `SSH_040`
- Add the `openssh-server` tag to sshd checks, client checks use `openssh-client` instead of `client`
- Allow post-quantum `ssh-mldsa44-ed25519` host keys (and certificates) in `SSC_002`
- Add `pqc` variant of `SSC_002`, pinning the client `HostKeyAlgorithms` to post-quantum ML-DSA-44 + Ed25519 only (`--variant pqc`), skipped before OpenSSH 10.6

### Fixed

- Fix sshd options unsupported by the build (Kerberos, GSSAPI, `UsePAM`, `PrintLastLog`) failing without a message when absent from `sshd -T` (Alpine), they now warn, other absent options fail with a message (`SSH_037`)
- Fix `SSH_054` and `SSH_056` rejecting RHEL private host keys in the `ssh_keys` group (the earlier entry was not implemented)
- Fix `SSH_055` failing on public host keys stricter than `0644`

## [0.41.0] - 2026-12-04

### Added

- Add `--output` support for every format, including the human readable text report (written without colors)
- Add check variants: mutually exclusive alternatives sharing one ID, the first registered being the default, selected with `--variant` (env `VARIANT`, no value lists them)
- Add `pqc` variant of `SSH_038`, pinning `KexAlgorithms` to post-quantum algorithms only (`--variant pqc`)
- Add `SYT_010` check to ensure the system clock is synchronized with NTP, using the kernel `adjtimex` state so it works with any NTP client

### Changed

- Add disk encryption results on check
- Replace `--json` and `--html` with `--format text|json|html` (env `FORMAT`), default `text`

### Fixed

- Fix apt boolean checks rejecting values apt accepts (`yes`/`no`, `on`/`off`, `with`/`without`, `enable`/`disable`, any case)
- Fix `APT_103` and `APT_107` tagged `cron` instead of `apt`
- Fix `USR_101`, `USR_103`, `GRP_103` and `GRP_105` failing on stricter modes
- Fix shadow file checks (`USR_100`..`USR_103`, `GRP_102`..`GRP_105`) to expect the distro family default: Debian `root:shadow` `0640`, RHEL `root:root` `0000`, others `root:root` `0600`
- Fix `GRP_102`..`GRP_105` titles promising `root:root` on Debian
- Fix `GRP_006` and `DCK_031` warning when the group does not exist, a missing group is empty and passes
- Fix `GRB_001` only reading `/boot/grub/grub.cfg`, now also reads `/boot/grub2/grub.cfg` and accepts a `GRUB2_PASSWORD` in `user.cfg` (RHEL `grub2-setpassword`)
- Fix `SYT_001` reboot detection being Debian-only, now also asks `needs-restarting -r` (or `dnf needs-restarting -r`) on RHEL and Fedora
- Fix `AUD_010` never passing, `auditd.conf` is now parsed as `key = value` (spaces optional) and values are compared case-insensitively like auditd
- Fix `CRN_001` and `CRN_002` only looking for `cron.service`, now also `crond.service` (cronie, RHEL)
- Fix systemd unit file lookup returning an empty path for a unit that does not exist, the unit checks warned `No such file or directory` instead of `service file not found`
- Fix `SSH_054` and `SSH_056` rejecting RHEL private host keys in the `ssh_keys` group, now `root:ssh_keys` with `0640` or stricter is accepted
- Skip apt checks when apt is not installed (no `apt-config` binary or no `/etc/apt`)
- Skip `CRN_200` and `CRN_201` when there is no `anacron.service`, ex: cronie-anacron starts anacron from `/etc/cron.hourly/0anacron`

## [0.40.1] - 2026-11-15

### Added

- Add per-host checks and failed-by-severity statistics to the HTML host list

### Changed

- Update source organization, place crates inside `crates/` dir
- Update JSON output to OCSF schema 1.9.0, with finding `type_name` and affected `resources`
- Move audit details out of the OCSF metadata object and use `metadata.reporter` for the hostname

## [0.40.0] - 2026-11-15

### Added

- Add HTML report generator written in Rust, with `--html` to output it directly
- Add `--convert` to combine OCSF JSON reports from multiple hosts into one HTML report
- Add audit `hostname`, `start_time`, `end_time`, `elapsed`, and `username` to report metadata and the HTML report

### Removed

- Remove the Python HTML report generator

## [0.39.0] - 2026-11-15

### Added

- Add AppArmor profile
- Add OpenSSH version detection and version based `skip_when` helpers for sshd checks
- Add pam checks `PAM_003` to `PAM_005`
- Add sudo checks `SUD_017` and `SUD_018`

### Changed

- Update source to split into crates

### Fixed

- Fix pam module bugs
- Fix pam rules

## [0.38.0] - 2026-10-28

### Added

- Add tag intersection to `--tags` and `--tags-exclude`, `+` joins the tags of a group
- Add an extended guide to `raudit --help`
- Add sudo checks `SUD_012`, `SUD_204`, and `SUD_205`
- Add kconfig checks `KNC_206` and `KNC_364`
- Add kernel checks `KNP_200` and `KNP_228`
- Add cron checks `CRN_027` and `CRN_028`
- Add anacron checks `CRN_200` and `CRN_201`

### Changed

- Update IDs for some sudo file-system checks
- Update the human readable output to highlight commands and files
- Add helper function to kconfig for fixes
- Update all kconfig checks descriptions
- Update all kconfig checks IDs

### Fixed

- Ignore some kconfig checks based on arch or kernel version instead of a warning or fail

## [0.37.0] - 2026-10-24

### Added

- Add `check::State` for host state collected as dependency that keeps the reason of its failure to add to warnings in checks

### Changed

- Update init error messages to be more accurate

## [0.36.1] - 2026-10-22

### Added

- Add sysctl checks `SYS_106` to `SYS_217`

### Changed

- Update ID, description, and severity of some existing sysctl rules

### Fixed

- Fix error in sysctl rules where some max values did not have min, add range

## [0.36.0] - 2026-10-21

### Added

- Add modprobe checks `KMD_001` to `KMD_004` for `/etc/modprobe.d` directory and files ownership and permissions
- Add warning on modprobe rules when a module is compiled in the kernel, and thus cannot be blacklisted or disabled
- Add kernel build config fallback sources `/boot/config-$(uname -r)` and `/proc/config.gz`

### Changed

- Update all the rules of modprobe, don't use a macro to generate them so they have consistent IDs
- Small refactor, removed `pub` from struct in modules

### Fixed

- Fix modprobe module, complete refactor, now work the way modprobe parses the config files, including glob pattern (?/*)
- Fix the kernel boot params `/proc/cmdline` parser

## [0.35.3] - 2026-10-20

### Added

- Add `base` helpers form permission checks with `_or_stricter` suffix to allow for stricter permissions

### Fixed

- Fixed permission checks on some rules

## [0.35.2] - 2026-10-19

### Added

- Add release CI support for musl
- Add release CI support for ARM

### Changed

- Update CI to pin actions version with commit hash

## [0.35.1] - 2026-10-19

### Added

- Add user checks `USR_017` and `USR_018`
- Add login_defs checks `LDF_013`

### Changed

- Changed the format for the human readable output
- Change `SHL_001` timeout script
- Optimized the release build for size

### Fixed

- Fixed a bug where mount file was missing character escaping
- Fixed a parsing error on hosts file

## [0.35.0] - 2026-10-14

### Added

- Add Systemd check `systemd_unit_active`
- Add Secure Boot module
- Add Secure Boot check `SCB_001`
- Add LUKS check `MNT_100`
- Add descriptions to kernel params checks

### Changed

- Updated severity level of some checks
- Skip systemd checks when not used

### Fixed

- Fixed apt checks for boolean values
- Fixed status on some checks with valid defaults instead of error

## [0.34.0] - 2026-10-10

### Added

- Add SSH checks `SSH_054` to `SSH_056`
- Add user checks `USR_012` to `USR_016`
- Add system checks `SYT_002` to `SYT_009`
- Add audit checks `AUD_101` to `AUD_108`
- Add skip condition for `EXP_001`

### Fixed

- Fixed end-to-end tests
- Fixed checks `APT_100` to `APT_103`
- Fixed duplicate check ID `KNP_063`

## [0.33.0] - 2026-09-17

- Add checks `CNT_032` and `CNT_507`
- Add or improve checks descriptions
- Add KSPP tags
- Update some severity levels
- Remove duplicate checks

## [0.32.3] - 2026-05-08

- Update Docker checks to verify from `docker info` directly
- Fix check for socket files permissions and owner not working
- Internal refactoring, update checks

## [0.32.2] - 2026-05-06

- Add rules `HST_003` to `HST_007`
- Add rule `EXP_001`
- Add exploit mitigation rules
- Add descriptions to rules
- Update some rules levels
- Add UID/GID resolution helper function
- Internal refactoring, update project layout

## [0.32.1] - 2026-05-01

- Add `--no-skip` CLI flag to disable automatic check skipping

[0.42.0]: https://github.com/deoktr/raudit/releases/tag/v0.42.0
[0.41.0]: https://github.com/deoktr/raudit/releases/tag/v0.41.0
[0.40.1]: https://github.com/deoktr/raudit/releases/tag/v0.40.1
[0.40.0]: https://github.com/deoktr/raudit/releases/tag/v0.40.0
[0.39.0]: https://github.com/deoktr/raudit/releases/tag/v0.39.0
[0.38.0]: https://github.com/deoktr/raudit/releases/tag/v0.38.0
[0.37.0]: https://github.com/deoktr/raudit/releases/tag/v0.37.0
[0.36.1]: https://github.com/deoktr/raudit/releases/tag/v0.36.1
[0.36.0]: https://github.com/deoktr/raudit/releases/tag/v0.36.0
[0.35.3]: https://github.com/deoktr/raudit/releases/tag/v0.35.3
[0.35.2]: https://github.com/deoktr/raudit/releases/tag/v0.35.2
[0.35.1]: https://github.com/deoktr/raudit/releases/tag/v0.35.1
[0.35.0]: https://github.com/deoktr/raudit/releases/tag/v0.35.0
[0.34.0]: https://github.com/deoktr/raudit/releases/tag/v0.34.0
[0.33.0]: https://github.com/deoktr/raudit/releases/tag/v0.33.0
[0.32.3]: https://github.com/deoktr/raudit/releases/tag/v0.32.3
[0.32.2]: https://github.com/deoktr/raudit/releases/tag/v0.32.2
[0.32.1]: https://github.com/deoktr/raudit/releases/tag/v0.32.1
