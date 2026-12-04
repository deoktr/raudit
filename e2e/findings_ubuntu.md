# Findings from the Ubuntu container tests

Bugs, false positives/negatives and platform limitations found while building
and running the Ubuntu images (`ubuntu:24.04`, noble, the release the QEMU VMs
run) under `e2e/container/<app>/ubuntu/`. They complement
[findings.md](findings.md), which collects what the QEMU VMs and the Alpine
containers found: that file numbers its findings `1`..`24`, this one numbers
them `U<n>` and refers to the other file as "finding N".

**Every finding below is still open**: a finding is removed from this file once
it is fixed, so the numbers have gaps (`U1` and `U8` were fixed). The Ubuntu
baselines in `e2e/container/<app>/ubuntu/expected/` therefore record the current
(buggy) behavior: regenerate them with `just e2e_container_update` after a fix,
the entries say which baselines move.

Each one was reproduced inside a container built by the e2e harness, running the
same static musl binary it uploads
(`target/x86_64-unknown-linux-musl/release/raudit`):

```bash
just e2e_container_ubuntu                      # build every ubuntu image
docker run -d --name probe raudit-e2e-user-ubuntu hardened
docker cp target/x86_64-unknown-linux-musl/release/raudit probe:/usr/local/bin/raudit
docker exec probe raudit --format json --filters USR_101
```

## Summary

| #                                                                             | Area                | Checks                                                       | Type           | Debian-only         |
| ----------------------------------------------------------------------------- | ------------------- | ------------------------------------------------------------ | -------------- | ------------------- |
| [U3](#u3-ssh_038-pins-a-kexalgorithms-list-that-only-recent-openssh-provides) | sshd KexAlgorithms  | SSH_038                                                      | version gap    | no (noble shows it) |
| [U4](#u4-stricter-permissions-on-opasswd-and-the-host-keys-are-failures)      | file mode checks    | USR_105, SSH_054, SSH_055                                    | false positive | no                  |
| [U5](#u5-ldf_009-allows-login_retries-up-to-10-while-its-title-says--3)       | login.defs range    | LDF_009                                                      | false pass     | no                  |
| [U6](#u6-logindefs-failure-messages-print-expected--actual)                   | login.defs messages | LDF_001, LDF_008, LDF_012, ...                               | UX             | no                  |
| [U7](#u7-thirteen-checks-fail-without-a-message-in-a-container)               | messages            | AUD_001, HST_002/003/007, LIB_001, MNT_001..MNT_007, SCB_001 | UX             | no                  |

## Debian/Ubuntu family only

These need `os::is_debian()` to be true, so the Alpine containers and their
baselines cannot show them at all.

### U3. SSH_038 pins a KexAlgorithms list that only recent openssh provides

- Check: `SSH_038`, `src/rules/sshd.rs:549`.
  **Version gap, not fixable by configuration.**

- The check compares the `kexalgorithms` value of `sshd -T` against one exact
  list starting with `mlkem768x25519-sha256`, and the comment above it says "for
  OpenSSH 10+" (the previous exact list is kept commented out at
  `src/rules/sshd.rs:536`). That post-quantum hybrid — and the un-suffixed
  `sntrup761x25519-sha512` name next to it — only exist in recent openssh
  releases, Ubuntu 24.04 ships `OpenSSH_9.6p1`, so no configuration of a noble
  host can satisfy the check. Writing the expected value is rejected outright:

  ```console
  $ sshd -t -f /tmp/k.conf   # KexAlgorithms mlkem768x25519-sha256,curve25519-sha256
  Unsupported KEX algorithm "mlkem768x25519-sha256"
  /tmp/k.conf line 1: Bad SSH2 KexAlgorithms 'mlkem768x25519-sha256,curve25519-sha256'.
  ```

  and the 9.6 default list, reported verbatim as the failure message, has
  neither (`sntrup761x25519-sha512@openssh.com,curve25519-sha256,...` plus the
  `diffie-hellman-group1*` entries openssh 10 dropped).

- Evidence: `e2e/container/openssh/ubuntu/expected/hardened.json` records
  `SSH_038` as `New` while the 48 other checks of the hardened profile pass; the
  Alpine image (`openssh 10.0_p1`) passes it with the defaults
  (`e2e/container/openssh/alpine/expected/hardened.json`).

- Like finding 1 a correctly hardened host fails because of its package version,
  not its configuration, and unlike finding 1 there is no warning to fall back
  on: the key *is* reported, it just cannot hold the expected value.

- Fix: make the expectation version aware — the TODO right above the
  commented-out list ("make skip it depending based on version") asks for the
  same thing. Either accept the post-quantum hybrids the running openssh
  supports, or keep a per-version list and warn (like `BUILD_OPTIONAL_KEYS`
  does) when the running sshd is too old for the recommended one.

## Not Ubuntu-specific, surfaced by the Ubuntu runs

Reproducible on Alpine or on any distro, but the Debian defaults are what made
them visible: noble ships the values that trip them.

### U4. Stricter permissions on opasswd and the host keys are failures

- Checks: `USR_105` (`/etc/security/opasswd`), `SSH_054` (private host keys),
  `SSH_055` (public host keys).

- They call `base::check_file_permission[_ignore_missing]`, i.e.
  `ModeMatch::Exact` (`crates/modules/src/base.rs`), so a *stricter* mode is
  reported as a failure — the class finding 18 fixed for `SUD_200`/`SUD_202`/
  `SUD_205`, the cron directories and the shadow family (`USR_101`, `USR_103`,
  `GRP_103`, `GRP_105`), which now use the `_or_stricter` variants.

  | change                            | result                                  |
  | --------------------------------- | --------------------------------------- |
  | `ssh_host_ed25519_key` `0400`     | `SSH_054` fails, wanted `600` got `400` |
  | `ssh_host_ed25519_key.pub` `0600` | `SSH_055` fails, wanted `644` got `600` |

- Not affected on purpose: `USR_106` (`/etc/passwd`) and `GRP_101`
  (`/etc/group`), whose descriptions explain that tighter than `0644` breaks
  name resolution for unprivileged tools. `SSH_050`/`SSH_053` already use the
  or-stricter variants and pass with `0600`.

- Other exact call sites worth reviewing at the same time:
  `/etc/audit/auditd.conf` and `/etc/audit/audit.rules` (`0640`,
  `crates/rules/src/audit.rs`), `/etc/apt/sources.list`, `/etc/apt/apt.conf` and
  their `.d` directories (`0644`, `crates/rules/src/apt.rs`), `/etc/hostname`,
  `/etc/hosts`, `/etc/resolv.conf` (`0644`) and `/etc/machine-id` (`0444`,
  `crates/rules/src/system.rs`), and the systemd unit files of sshd, cron,
  anacron and docker (`0644`). None of them is reachable from a container (no
  systemd, no auditd), they would need the QEMU VMs or a dedicated probe.

- Fix: switch the three checks above to
  `base::check_file_permission_or_stricter[_ignore_missing]`.

### U5. LDF_009 allows LOGIN_RETRIES up to 10 while its title says <= 3

- Check: `LDF_009`, `src/rules/login_defs.rs:197`.

- Title: "Ensure that login.defs `LOGIN_RETRIES` <= 3", fix text: "Set
  `LOGIN_RETRIES 3` or lower", but the closure hardcodes `const VAL: i32 = 10`
  and passes anything `<= 10` (`src/rules/login_defs.rs:202`).

- A stock Ubuntu 24.04 sits exactly in the gap and is reported compliant with a
  control it does not meet:

  ```console
  $ docker run -d --name probe docker.io/ubuntu:24.04 sleep 600
  $ docker exec probe grep LOGIN_RETRIES /etc/login.defs
  LOGIN_RETRIES		5
  $ docker exec probe raudit --format json --tags login_defs
  LDF_009 Resolved '5'      # "Ensure that login.defs `LOGIN_RETRIES` <= 3"
  LDF_004 New '0 < 1'       # the neighbouring checks do report the real values
  ```

- False negative, worse than a wrong message: the report says the control is
  satisfied. The `login_defs` tag was not exercised by any container when this
  was found (the pam containers only run `LDF_002`, which is tagged `pam`),
  which is why neither the Alpine nor the QEMU baselines caught it. The
  `login_defs` container now records it: its ubuntu weak profile keeps the stock
  `LOGIN_RETRIES 5`, and `LDF_009` is the only `Resolved` finding of
  `e2e/container/login_defs/ubuntu/expected/weak.json`.

- Fix: `const VAL: i32 = 3` (the title and the fix text agree on 3, and the
  missing-key branch of the same check already says "default is 5" is too much),
  then regenerate the login_defs ubuntu weak baseline (`LDF_009` becomes
  `New '5 > 3'`).

### U6. login.defs failure messages print `<expected> != <actual>`

- Checks: every `LDF_*` built on `login_defs::check_login_defs`
  (`src/modules/login_defs.rs:71`): `format!("{} != {}", value, conf_value)`
  where `value` is the *expected* one.

- The message therefore reads as if the found value came first, the opposite of
  the truth, and unlike every other family it does not say which is which
  (`base.rs` prints an explicit "wanted X got Y" pair, sshd prints the offending
  value or "not reported by `sshd -T`"):

  ```console
  $ docker exec probe raudit --format json --tags login_defs    # stock ubuntu:24.04
  LDF_001 New 'YESCRYPT != SHA512'   # login.defs has ENCRYPT_METHOD SHA512
  LDF_008 New '077 != 022'           # login.defs has UMASK 022
  LDF_012 New 'yes != no'            # login.defs has LOG_OK_LOGINS no
  ```

  `077 != 022` reads as "raudit found 077 and wants 022"; the host actually has
  `022` and raudit wants `077`.

- Reproduced on a stock Ubuntu because that is where a fresh install differs
  from the hardened expectations on several keys at once; the code path is
  distro independent.

- Same class as finding 22 (failed checks without a usable message).

- Fix: build the same "wanted/got" pair the other families use:

  ```rust
  Some(format!("wanted `{}` got `{}`", value, conf_value))
  ```

  `LDF_009`'s and `LDF_002`'s range messages (`5 > 3`, `3 not in [5..11]`)
  already read correctly and can stay.

### U7. Thirteen checks fail without a message in a container

- A full run (`raudit --format json`, no tag filter) in any e2e container reports these
  `New` findings with `"message": null`:

  | check                           | title                                                                                               |
  | ------------------------------- | --------------------------------------------------------------------------------------------------- |
  | `AUD_001`                       | Ensure `auditd` is running                                                                          |
  | `HST_002`, `HST_003`, `HST_007` | hosts file entries (`localhost.localdomain`, `local`, `0.0.0.0`)                                    |
  | `LIB_001`                       | Ensure `scudo` hardened malloc is used system wide                                                  |
  | `MNT_001`..`MNT_007`            | Ensure mount point `/boot`, `/tmp`, `/home`, `/var`, `/var/log`, `/var/log/audit`, `/var/tmp` exist |
  | `SCB_001`                       | Ensure Secure Boot is enabled                                                                       |

  ```console
  docker exec probe raudit --format json          # raudit-e2e-user-ubuntu, 1585 findings
  # 13 findings with status New and no message
  docker exec probe-alpine raudit --format json   # raudit-e2e-user-alpine: same 13
  ```

- Not Ubuntu-specific: the Alpine user container reports the identical 13 uids.
  Finding 22 fixed this for the sshd directives and `USR_018`, these families
  were not covered.

- Two distinct problems, both worth fixing:
  - a `Fail` without a message leaves the operator nothing to act on (which
    hosts entry is missing, which mount point, what the malloc setting is);
  - several of them can never pass in a container at all (`SCB_001` needs
    EFI/firmware access, `MNT_001` needs a `/boot`, `AUD_001` needs auditd,
    which cannot run unprivileged, see finding 4). They should warn or skip like
    the systemd unit checks of finding 4 do, instead of failing: a container
    report full of unfixable `Fail`s hides the real ones.
