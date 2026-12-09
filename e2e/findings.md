# Findings from the end-to-end tests

Bugs, false positives/negatives and platform limitations found while building
and running the e2e tests (QEMU VMs and the per-app containers under
`e2e/container/`). Every finding lists the affected checks, how it was observed
(baseline file or reproduction) and where the behavior comes from in the code.

Fixed findings are removed from this file, so the numbers have gaps; their
history is in git. The entries left are platform limitations, partial fixes,
coverage notes and harness notes.

The containers are built on two distros (Alpine and Ubuntu, see
[e2e/README.md](README.md)): most findings reproduce on both, the ones that
depend on a package build or version are marked with the distro that shows them.
What the Ubuntu images surfaced on top of this list — the Debian-only checks,
and the version gaps of noble's packages — is collected in
[findings_ubuntu.md](findings_ubuntu.md), numbered `U<n>`; those are still open.

In the JSON baselines, `Pass` is recorded as status `Resolved`, `Fail` as `New`
and `Warning` as `Unknown`.

## Summary

| #                                                                             | Area                       | Checks                                                        | Type                    | Status                  |
| ----------------------------------------------------------------------------- | -------------------------- | ------------------------------------------------------------- | ----------------------- | ----------------------- |
| [23](#23-clamav-coverage)                                                     | clamav                     | CAV_001                                                       | coverage note           | open                    |
| [24](#24-test-infrastructure-notes)                                           | e2e harness                | -                                                             | infra notes             | handled                 |

## rAudit bugs

### 23. ClamAV coverage

- `CAV_001` is the only clamav check (and is tagged `useless`,
  `src/rules/clamav.rs`): it just probes `clamscan` in `PATH`. The daemon state,
  database freshness (`freshclam`), socket/scan directories and permissions are
  not audited, so the clamav container can only exercise
  installed/not-installed. **Open**: adding those checks is a feature, out of
  scope of this bug-fix pass.

## Test infrastructure

### 24. Test infrastructure notes

- **Pinning `alpine:3.22` does not pin package revisions.** `apk add` at build
  time floats within the 3.22 repository. A stale locally cached openssh image
  (same Containerfile) had an openssh build whose `sshd -T` reported
  `kerberos*`/`gssapi*`/`usepam`; the current build
  (`openssh-server 10.0_p1-r10`) reports none of them, flipping
  `SSH_016`..`SSH_020`/`SSH_044` between states with otherwise identical
  sources. Expect baseline drift when Alpine updates a package that feeds a
  check (`sshd -T`, `nginx -T`, defaults...), review and regenerate with
  `just e2e_container_update`. Truly pinning would require package versions
  (`apk add openssh-server=10.0_p1-r10`) or image digests. *Handled by
  documenting; sshd options missing from the build are reported as warnings with
  clear messages instead of silent failures.* The same applies to the Ubuntu
  contexts: `ubuntu:24.04` plus `apt-get install` floats inside noble (openssh
  `9.6p1-3ubuntu13.20` and nginx `1.24.0-2ubuntu7.19` at the time of writing),
  pinning would need `apt-get install pkg=version` or image digests.
- **Quad9 refuses queries from some networks**
  (`Prohibited: Service unavailable due to French legal constraints`), the
  hardened QEMU profiles use Cloudflare for DNS over TLS.
- **Host AppArmor profiles attach inside rootless containers.** A host with the
  extra AppArmor profiles (`apparmor-profiles`, Ubuntu) attaches its `proftpd`
  profile to any process executing `/usr/sbin/proftpd`, also inside an
  unconfined rootless podman container. It denies `/etc/proftpd.conf` (the RHEL
  path) and `/etc/pki/tls/openssl.cnf`, and the signals of `crun`: such a
  container can no longer be stopped by podman, only by root. The proftpd images
  run a copy of the binary from `/opt/raudit/proftpd`, which no host profile
  matches.
- **Every app has one build context per distro.**
  `e2e/container/<app>/{alpine,ubuntu}/` each hold a `Containerfile`, an
  `entrypoint.sh`, the profile data and their own `expected/` baselines, and
  `container_test.py` selects them with `--distro` (default `all`). The contexts
  are self-contained on purpose: the profile files that are not distro specific
  (pam.d, sudoers, the cron jobs, `profile.d/timeout.sh`) are duplicated
  verbatim instead of shared, so a distro can always diverge where its
  conventions differ. *Handled by documenting; keep the copies in sync when a
  shared profile changes.*
- **The Ubuntu weak clamav profile purges at runtime.** The profiles are
  selected by the entrypoint argument in one image, so "ClamAV not installed" is
  produced with `apt-get -y purge clamav clamav-daemon clamav-base` (dpkg only,
  no network needed), the mirror of `apk del clamav` on Alpine.
- **dcron cannot be PID 1.** `crond -f` calls `setpgid(0,0)` at startup, which
  fails with `EPERM` for the container PID 1 (session leader):
  `setpgid: Operation not permitted`.
  *Handled: the cron entrypoint runs crond as a child and `wait`s on it.*
- **clamd needs a database.** clamd refuses to start with an empty database
  directory and `freshclam` needs network access. *Handled: the hardened clamav
  profile seeds a minimal offline signature database (a one-line `.hdb` file,
  `md5:size:name` of a 1-byte file).* The Ubuntu image needs one more step:
  `/run/clamav` is created by tmpfiles.d on a real boot, the entrypoint creates
  it and hands it to the `clamav` user, and Debian's `clamd.conf` puts the
  socket at `/run/clamav/clamd.ctl` (Alpine uses `clamd.sock`).
- **Readiness probes need stdout.** The harness only considers a container ready
  when the probe returns 0 *and* prints something (`e2e/container_test.py`,
  `start_container`). *Handled: configuration-only apps use
  `sh -c 'test -e /run/app-ready && echo ready'` (`READY_FILE_CMD`).*
- **The pam container also runs `LDF_002`.** `LDF_002` (`YESCRYPT_COST_FACTOR`,
  `src/rules/login_defs.rs`) is intentionally tagged `pam`, so `--tags pam`
  includes this login.defs check; both pam profiles ship an `/etc/login.defs` to
  keep it deterministic.
- **Ubuntu has no init system in the container either.** The openssh entrypoint
  creates the `/run/sshd` privilege separation directory (tmpfiles.d would do it
  on a real boot) and creates the `sshusers` group of `AllowGroups` with
  `groupadd --system` instead of Alpine's `addgroup -S`; sshd then runs fine as
  PID 1 with `-D -e`.
