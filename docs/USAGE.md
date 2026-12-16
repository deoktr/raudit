# rAudit user guide

This guide covers running the `raudit` CLI by hand and automating it. For every
flag, run `raudit --help`, which also prints an extended guide.

- [Running an audit](#running-an-audit)
- [Selecting checks](#selecting-checks)
- [Reports](#reports)
- [Exit codes](#exit-codes)
- [Automation](#automation)
  - [Scheduled audit with systemd](#scheduled-audit-with-systemd)
  - [Running under AppArmor](#running-under-apparmor)
  - [Auditing backups and images with `--root`](#auditing-backups-and-images-with---root)
  - [Collecting reports from many hosts](#collecting-reports-from-many-hosts)

## Running an audit

```bash
sudo raudit
```

Every check runs by default. Many checks read root-only files (`/etc/shadow`,
`/var/log/audit`...) so run it as root. Running it through `sudo` also audits
the per-user configuration (`~/.ssh/config`) of the user who ran `sudo`; use
`--user alice,bob` to pick the users explicitly.

Checks that cannot apply to the host (for example nginx checks when nginx is not
installed) are skipped and hidden; `--no-skip` shows them.

For a short output that lists only problems:

```bash
sudo raudit --no-print-passed --no-print-description
```

## Selecting checks

All selection flags combine with AND. Each flag prints the values it accepts
when given no value (`raudit --tags`, `raudit --filters`, `raudit --variant`,
`raudit --severity-exact`).

| Flag                | Selects                                  | Example                        |
| ------------------- | ---------------------------------------- | ------------------------------ |
| `--tags`            | checks with a tag; `,` is OR, `+` is AND | `--tags sysctl+server,sshd`    |
| `--tags-exclude`    | drops checks with every tag of a group   | `--tags-exclude slow,paranoid` |
| `--filters`         | checks whose ID starts with a prefix     | `--filters SSH,SYK_00`         |
| `--filters-exclude` | drops checks by ID prefix                | `--filters-exclude KCF`        |
| `--severity`        | that level and above                     | `--severity high`              |
| `--severity-exact`  | exactly these levels                     | `--severity-exact medium,high` |
| `--variant`         | an alternative version of some checks    | `--variant pqc`                |

Recommended starting points:

```bash
# server
sudo raudit --tags server --tags-exclude paranoid,bin,clamav,modprobe,kconfig,mount_option,sysctl,audit,kernel
# workstation
sudo raudit --tags workstation --tags-exclude paranoid,bin,clamav,modprobe,kconfig,mount_option,sysctl,audit,kernel
```

Every flag has an environment variable with the same name in upper case (`TAGS`,
`SEVERITY`, `FORMAT`, `ROOT`, `OUTPUT`...; `--user` is `AUDIT_USERS`). This is
the simplest way to configure scheduled runs:

```bash
TAGS=server SEVERITY=medium FORMAT=json raudit > report.json
```

The rules are documented per module in [docs/rules](rules/).

## Reports

| Format           | Use                                                                                          |
| ---------------- | -------------------------------------------------------------------------------------------- |
| `text` (default) | reading in a terminal, colored unless `--no-colors` or written to a file                     |
| `json`           | machines: [OCSF Compliance Finding](https://schema.ocsf.io/1.9.0/classes/compliance_finding) |
| `html`           | sharing: one self-contained file, works offline                                              |

```bash
sudo raudit --format json -o report.json
sudo raudit --format html -o report.html
# combine JSON reports from several hosts into one HTML report
raudit --convert web1.json web2.json db1.json -o fleet.html
```

Useful JSON fields:

- `.stats`: totals, and `fail_critical` / `fail_high` / ... counts.
- `.findings[]`: one per check, with `.finding_info.uid` (check ID),
  `.finding_info.title`, `.severity` and `.compliance.status` (`Pass`, `Fail`,
  `Warning`, `Unknown`).
- `.metadata.reporter.hostname` and `.audit` (start, end, duration, user).

```bash
# list the failed checks
jq -r '.findings[] | select(.compliance.status == "Fail")
       | "\(.finding_info.uid) \(.severity) \(.finding_info.title)"' report.json
```

`took: ...` is printed on stderr, so it never pollutes a report written to
stdout; `--no-time` removes it.

## Exit codes

| Code | Meaning                                                          |
| ---- | ---------------------------------------------------------------- |
| `0`  | the audit ran, and no check failed at the `--fail-on` level      |
| `1`  | runtime error (cannot write the report, invalid input report...) |
| `2`  | invalid arguments (including an invalid `--root` directory)      |
| `3`  | `--fail-on LEVEL` is set and a check of `LEVEL` or above failed  |

Without `--fail-on`, failed checks do not change the exit code. `--fail-on`
takes the same levels as `--severity` and is evaluated after the report is
written, so the report is complete either way:

```bash
# CI or cron: fail the job on any high or critical finding
raudit --format json --fail-on high > report.json
```

## Automation

### Scheduled audit with systemd

[`extras/systemd`](../extras/systemd) contains a service and a timer that run a
daily audit and keep the latest JSON report in `/var/lib/raudit/report.json`:

```bash
sudo install -m 0644 extras/systemd/raudit.service extras/systemd/raudit.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now raudit.timer

# run now, and check the result
sudo systemctl start raudit.service
journalctl -u raudit.service
jq .stats /var/lib/raudit/report.json
```

The checks are selected with `Environment=` lines; change them with an override
instead of editing the unit:

```bash
sudo systemctl edit raudit.service
```

```ini
[Service]
Environment=TAGS=workstation
Environment=FAIL_ON=medium
```

Notes:

- The report is written by systemd (`StandardOutput=truncate:...`), not by
  rAudit, so the unit keeps working under the read-only AppArmor profile.

- The unit is sandboxed (`ProtectSystem=strict`, `PrivateNetwork=yes`...).
  `ProtectHome=read-only` keeps home directories readable so that per-user
  checks still work. Do not add `ProtectKernelTunables=` or `PrivateDevices=`:
  they would change what the sysctl and mount checks observe.

- The unit sets `FAIL_ON=high`: the run is marked failed when a high or critical
  check fails (exit code `3`). React to it with `OnFailure=` (mail, webhook,
  monitoring...), and `systemctl --failed` shows it until the next clean run:

  ```ini
  [Unit]
  OnFailure=notify-admin@%n.service
  ```

- To keep a history instead of the latest report, write to a dated file from a
  small wrapper, or ship the report somewhere (next sections).

### Running under AppArmor

The [AppArmor profile](../extras/apparmor/raudit) confines rAudit to read-only
access with no network. It attaches automatically to `raudit` installed in
`/usr/bin`, `/usr/sbin`, `/usr/local/bin` or `/usr/local/sbin`:

```bash
sudo install -m 0644 extras/apparmor/raudit /etc/apparmor.d/raudit
sudo apparmor_parser -r /etc/apparmor.d/raudit
sudo aa-status | grep raudit
```

Because rAudit may not write any file under the profile:

- write reports through stdout (`raudit --format json > report.json`, or systemd
  `StandardOutput=`), **not** with `-o`/`--output`;
- `--convert` builds HTML from JSON reports and does not need the audit
  privileges: run it unconfined, on another machine, or from a binary outside
  the attached paths.

Start in complain mode to look for denials on your distribution before
enforcing:

```bash
sudo aa-complain raudit
sudo systemctl start raudit.service
sudo journalctl -k | grep 'apparmor=.*profile="raudit'
sudo aa-enforce raudit
```

A denied read makes the affected check report an error, so review the denials
before trusting a report. A binary from another location runs under the profile
with `sudo aa-exec -p raudit -- ./raudit`.

### Auditing backups and images with `--root`

`--root DIR` audits the files under `DIR` instead of the running host: a
restored backup, a mounted disk or VM image, an extracted container image. This
lets you check a backup before restoring it, or a golden image before shipping
it.

```bash
# restored file-level backup
sudo raudit --root /srv/restore/web1 --format json > web1-backup.json

# disk image, mounted read-only
sudo mkdir -p /mnt/image
sudo mount -o ro,loop,offset=$((2048*512)) disk.img /mnt/image
sudo raudit --root /mnt/image
sudo umount /mnt/image

# container image
mkdir rootfs && docker export "$(docker create my/image)" | tar -x -C rootfs
raudit --root rootfs
```

What to expect:

- File-based checks (`/etc/...`, permissions, PAM, sudoers, `login_defs`...)
  read `DIR/etc/...` and work as on a live host.
- Checks that need the running system (`sshd -T`, `systemctl`, loaded kernel
  modules, mounts, running containers) cannot run and report an error. Exclude
  them for a cleaner report, for example with
  `--tags-exclude kernel,kconfig,modprobe,mount_option`.
- sysctl values are read from `DIR/proc/sys`, which a backup usually lacks.
- Only the backed-up files are audited: a backup that skips `/etc/shadow` or
  home directories also skips the matching checks.
- Mount images read-only (`-o ro`) and audit a copy of a backup, never the only
  one.
- The AppArmor profile only grants reads on the live system paths, so an audit
  of another root is denied under it. Run `--root` audits with a binary outside
  the attached paths (for example `/opt/raudit/raudit`), ideally on a dedicated
  machine that only has the backup mounted read-only.

Audit every nightly backup with a systemd template, one instance per host:

```ini
# /etc/systemd/system/raudit-backup@.service
[Unit]
Description=rAudit of the %i backup

[Service]
Type=oneshot
StateDirectory=raudit/backup
StandardOutput=truncate:/var/lib/raudit/backup/%i.json
Environment=FORMAT=json NO_TIME=1 LOG_LEVEL=error
Environment=TAGS_EXCLUDE=kernel,kconfig,modprobe,mount_option
# outside the AppArmor attached paths, see above
ExecStart=/opt/raudit/raudit --root /srv/backup/%i/latest
ProtectSystem=strict
PrivateNetwork=yes
NoNewPrivileges=yes
```

```bash
sudo systemctl start raudit-backup@web1.service raudit-backup@db1.service
raudit --convert /var/lib/raudit/backup/*.json -o backups.html
```

### Collecting reports from many hosts

Run the JSON audit on each host, collect the files, then build one HTML report:

```bash
for host in web1 web2 db1; do
    ssh "$host" sudo raudit --format json --no-time > "$host.json"
done
raudit --convert web1.json web2.json db1.json -o fleet.html
```

The HTML report groups the findings by hostname, taken from each JSON report.
With the systemd timer installed on every host, collect
`/var/lib/raudit/report.json` instead of running the audit over SSH.
