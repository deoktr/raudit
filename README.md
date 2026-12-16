# rAudit

rAudit is a Linux security audit tool to help you create your own security audit
checks.

Goals:

- Fast and reliable audits.
- Easy to extend and create your own checks.
- Easy to maintain.
- Work for both servers and workstations.
- Human readable,
  [OCSF Compliance Finding](https://schema.ocsf.io/1.9.0/classes/compliance_finding)
  JSON, or HTML output.

## Install

Install from pre-compiled Github release.

First select the target based on your host, check releases for the full list:

```bash
# Linux x86_64
export TARGET="raudit-x86_64-unknown-linux-gnu"
# macOS AArch64
export TARGET="raudit-aarch64-apple-darwin"
```

Download and install:

```bash
# download the binary
curl -fsSL -O "https://github.com/deoktr/raudit/releases/latest/download/${TARGET}"

# install system wide
sudo install -m 0755 "${TARGET}" /usr/local/bin/raudit

# test install
raudit --version
```

### Verify a release

Release binaries carry a
[SLSA build provenance](https://slsa.dev/spec/v1.0/provenance) attestation,
signed keyless via [Sigstore](https://www.sigstore.dev/) and recorded in
GitHub's attestation store. This proves the binary was built by this repo's CI
inside GitHub Actions, and matches it to the exact build.

After downloading a binary, verify it with the GitHub CLI:

```bash
gh attestation verify "${TARGET}" --owner deoktr
```

A successful check prints `Verification succeeded` and confirms the artifact was
built by the `deoktr/raudit` GitHub Actions workflow.

## Usage

> [!NOTE]
> Some checks requires root permissions to run.

By default, all checks are running, you can reduce the number by filtering for
your specific needs, and for cleaner outputs do not print checks that passed:

Workstation:

```bash
raudit --tags workstation --tags-exclude paranoid,bin,clamav,modprobe,kconfig,mount_option,sysctl,audit,kernel
```

Server:

```bash
raudit --tags server --tags-exclude paranoid,bin,clamav,modprobe,kconfig,mount_option,sysctl,audit,kernel
```

Comma-separated tags are a union, `+` intersects the tags of a group:

```bash
# every sysctl check, plus every workstation check (union)
raudit --tags sysctl,workstation

# only the sysctl checks that also apply to workstations (intersection)
raudit --tags sysctl+workstation

# (sysctl AND workstation) OR (kernel AND server)
raudit --tags sysctl+workstation,kernel+server
```

`--tags-exclude` takes the same grammar, and only drops the checks carrying
every tag of a group:

```bash
# drop the slow checks, but keep the ones that do not target servers
raudit --tags workstation --tags-exclude slow+server
```

Generate JSON report following
[OCSF Compliance Finding (class 2003, schema 1.9.0)](https://schema.ocsf.io/1.9.0/classes/compliance_finding):

```bash
raudit --format json > report.json
```

> [!NOTE]
> You can also use env vars to control CLI flags:
>
> ```bash
> FORMAT=json raudit > report.json
> ```

<details>

<summary>Example JSON output:</summary>

```bash
raudit --format json --filters USR_001
```

```json
{
  "findings": [
    {
      "activity_id": 1,
      "activity_name": "Create",
      "category_uid": 2,
      "category_name": "Findings",
      "class_uid": 2003,
      "class_name": "Compliance Finding",
      "type_uid": 200301,
      "type_name": "Compliance Finding: Create",
      "finding_info": {
        "uid": "USR_001",
        "title": "Root is the only user with UID 0",
        "desc": "Multiple accounts with UID 0 have unrestricted root-level access, making it impossible to trace privileged actions to a specific user."
      },
      "compliance": {
        "standards": [
          "rAudit"
        ],
        "status_id": 1,
        "status": "Pass"
      },
      "metadata": {
        "version": "1.9.0",
        "product": {
          "name": "raudit",
          "version": "0.30.0"
        }
      },
      "resources": [
        {
          "name": "workstation",
          "hostname": "workstation",
          "type": "host"
        }
      ],
      "severity_id": 5,
      "severity": "Critical",
      "status_id": 4,
      "status": "Resolved",
      "time": 1773777067196
    }
  ],
  "stats": {
    "total": 1,
    "pass": 1,
    "fail": 0,
    "warning": 0,
    "unknown": 0,
    "fail_critical": 0,
    "fail_high": 0,
    "fail_medium": 0,
    "fail_low": 0,
    "fail_informational": 0
  },
  "metadata": {
    "version": "1.9.0",
    "product": {
      "name": "raudit",
      "version": "0.30.0"
    },
    "reporter": {
      "name": "workstation",
      "hostname": "workstation"
    }
  },
  "audit": {
    "start_time": 1773777067012,
    "end_time": 1773777068450,
    "duration": 1438,
    "username": "root"
  }
}
```

`start_time` and `end_time` are epoch milliseconds, `duration` is the audit
duration in milliseconds, and `username` is the user that started the audit. The
audit details live outside the OCSF `metadata` object, which only contains valid
OCSF metadata attributes.

</details>

Generate a self-contained HTML report, with every style and script embedded so
it works offline:

```bash
raudit --format html -o report.html
```

The report can also be built from existing JSON, one file per host. This
combines several hosts into a single document, with an overall summary and a
detailed section per host:

```bash
raudit --convert host1.json host2.json -o report.html
```

The hostname collected by the audit is stored in the OCSF `metadata.reporter`
object and in the affected resources of each finding, and is used to label the
sections and filter the findings. The report `audit` object records the audit
start and end time, its duration, and the user that started it, which the HTML
report shows for each host.

See the [user guide](docs/USAGE.md) for automation: systemd timer, `--fail-on`,
AppArmor, and auditing backups or images with `--root`.

### Full usage

Usage `raudit -h`:

```text
Audit Linux systems security configurations

Usage: raudit [OPTIONS]

Options:
      --tags [<TAGS>...]
          Comma-separated list of tags to include, '+' requires all tags of a group [env: TAGS=]
      --tags-exclude [<TAGS_EXCLUDE>...]
          Comma-separated list of tags to exclude, '+' requires all tags of a group [env: TAGS_EXCLUDE=]
      --variant [<VARIANT>...]
          Comma-separated list of check variants to select (e.g. pqc) [env: VARIANT=]
      --filters [<FILTERS>...]
          Comma-separated list of ID prefixes to include [env: FILTERS=]
      --filters-exclude [<FILTERS_EXCLUDE>...]
          Comma-separated list of ID prefixes to exclude [env: FILTERS_EXCLUDE=]
      --severity <SEVERITY>
          Minimum severity level to include (includes specified level and above) [env: SEVERITY=]
      --severity-exact [<SEVERITY_EXACT>...]
          Comma-separated list of exact severity levels to include [env: SEVERITY_EXACT=]
      --fail-on <LEVEL>
          Exit with code 3 when a check of LEVEL or above failed [env: FAIL_ON=]
      --log-level <LOG_LEVEL>
          Log level [env: LOG_LEVEL=] [default: info] [possible values: error, warn, info, debug, trace]
      --no-parallelization
          Disable multi-threading parallelization [env: NO_PARALLELIZATION=]
      --no-print-checks
          Disable print of individual checks [env: NO_PRINT_CHECKS=]
      --no-print-passed
          Disable print of passed checks [env: NO_PRINT_PASSED=]
      --no-print-description
          Disable print of check description [env: NO_PRINT_DESCRIPTION=]
      --no-print-fix
          Disable print of check fix if it failed [env: NO_PRINT_FIX=]
      --no-stats
          Disable print of stats [env: NO_STATS=]
      --no-colors
          Disable colored output [env: NO_COLORS=]
      --no-time
          Disable timer [env: NO_TIME=]
      --no-skip
          Disable automatic skipping of rules [env: NO_SKIP=]
      --user <USER>
          Comma-separated list of users whose own configuration is audited (e.g. `~/.ssh/config`), defaults to `$SUDO_USER` or the current user [env: AUDIT_USERS=]
      --root <DIR>
          Audit the filesystem under DIR instead of the running host (mounted disk, extracted image, test fixture). Checks needing the running host (commands such as `sshd -T` or `sysctl`) report an error [env: ROOT=]
      --format <FORMAT>
          Output format: text (human readable), json (OCSF) or html [env: FORMAT=] [default: text] [possible values: text, json, html]
      --convert <FILE>...
          Convert one or more OCSF JSON reports to a single HTML report [env: CONVERT=]
  -o, --output <FILE>
          Write the report to FILE instead of stdout [env: OUTPUT=]
  -h, --help
          Print help (see more with '--help')
  -V, --version
          Print version
```

> [!NOTE]
> You can get the list of tags and filters, by using their corresponding flags
> without any value.

> [!NOTE]
> `--root DIR` audits the files under `DIR` (a mounted disk, an extracted image)
> instead of the running host. Checks that need the running host, such as
> `sshd -T` or `systemctl`, report an error; sysctl values are read from
> `DIR/proc/sys`.

> [!NOTE]
> `raudit --help` prints the same options followed by an extended guide, which
> explains how selection flags combine, and what tags, filters and severities
> are.

## Using rAudit as a library

The `raudit` crate runs audits from your own program, for example an agent
auditing the host on a schedule and sending the OCSF findings to a server. It is
a plain library: no runtime files, no global state, no output on stdout or
stderr, and it builds statically for `x86_64-unknown-linux-musl`.

```toml
[dependencies]
raudit = { git = "https://github.com/deoktr/raudit" }
```

```rust
use raudit::{Audit, Severity, Status, TagSelector};

let audit = Audit::builder()
    .root("/")                                   // default, the running host
    .tags(TagSelector::parse("ssh,sysctl+server")?)
    .exclude_ids(["SSH_0"])
    .min_severity(Severity::Medium)
    .build()?;

// every run audits the system again, from scratch
let report = audit.run();
let failed = report.findings().iter().filter(|f| f.status() == Status::Fail).count();
let ocsf_json = report.to_ocsf_json(started_ms, &hostname)?; // same as `raudit --format json`
let html = report.to_html(started_ms, &hostname);
```

- Several audits, with different roots or selections, can run in the same
  process, one after the other or concurrently: each run keeps the state it
  collects (parsed files, command outputs) to itself.
- Messages go through the [`log`](https://docs.rs/log) facade, install a logger
  to see them.
- `raudit::available_tags()`, `available_id_prefixes()` and
  `available_variants()` list the selection vocabulary.
- Only `raudit` follows semantic versioning, `raudit-core`, `raudit-modules` and
  `raudit-rules` are internal.

See [`crates/raudit/examples/embed.rs`](crates/raudit/examples/embed.rs), and
`cargo doc -p raudit --open` for the API.

## Rules

Default builtin rules are based on various sources including KSPP, CIS, STIG,
Mozilla, ArchLinux wiki. You should customize them to suit your own needs.

Some modules help with specific configuration checks.

What is supported:

- Mounts including options.
- LUKS disk encryption.
- Kernel params.
- Kernel compilation params.
- Sysctl params.
- Docker and Podman.
- Login.defs configuration.
- Modprobe including blacklisted and disabled modules.
- PAM rules.
- OpenSSH server configuration.
- OpenSSH client configuration.
- Sudo configuration.
- Users and groups.
- Uptime.
- Systemd configuration.
- Processes.
- Audit rules and configuration.
- Grub configuration.
- GDM configuration.
- Shell configuration.
- APT package manager configuration.
- DNF and YUM package manager configuration.
- SELinux.
- System-wide crypto policies.
- Hosts configuration.
- AppArmor.
- Bin.
- Cron service and configuration.
- nftables.
- USBGuard.
- systemd-resolved.
- systemd-journald.
- systemd-coredump and core dump limits.
- Login banners (`/etc/issue`, `/etc/issue.net`, `/etc/motd`).
- chrony.
- systemd-timesyncd.
- rsyslog.
- Log files permissions and logrotate.
- Unneeded services (Avahi, CUPS, rpcbind, NFS, Samba, SNMP, telnet...).
- Apache.
- HAProxy.
- Nginx.
- OpenVPN.
- PostgreSQL.
- ProFTPD.
- Dovecot.
- Postfix.
- BIND.
- Unbound.
- IPsec (strongSwan and Libreswan).
- WireGuard (wg-quick and systemd-networkd).
- NetworkManager connection profiles.
- vsftpd.
- MySQL and MariaDB.
- Redis.
- Squid.

Support planned:

- Systemd units.
- Firejail.
- Containerd kube
- Fail2ban
- firewalld
- ufw
- iptables
- samba
- timesyncd
- Postfix
- Exim
- Unbound
- Firefox
- Display manager: LightDM, SDDM, GDM

## Build Locally

Build from source with `cargo`:

```bash
cargo build --release
```

Will generate executable in `./target/release/raudit`.

## Develop

Test:

```bash
cargo test
```

Run locally:

```bash
cargo run -- -h
```

The project is a Cargo workspace:

- `raudit` (`raudit`) the public library API, the only crate following semver.
- `cli` (`raudit-cli`) command line entry point, builds the `raudit` binary on
  top of the `raudit` crate only, owns all printing and colors.
- `core` (`raudit-core`) check engine, run context, OCSF and HTML reporting.
- `modules` (`raudit-modules`) host data collection, one module per subsystem.
- `rules` (`raudit-rules`) the security checks, built on top of the modules.
- `xtask` development tasks (`cargo xtask <task>`), never shipped.

See the [developer guide](docs/DEVELOPMENT.md) for the architecture, how to add
checks and how to test them.

### Before committing

The rules documentation in [`docs/rules`](docs/rules/) is generated from the
checks. Regenerate it before every commit that adds, removes or changes a check,
and commit the result with it:

```bash
just docs
```

## Security

[cargo-audit](https://github.com/RustSec/rustsec/tree/main/cargo-audit) is used
to audit dependencies for crates with security vulnerabilities, the check is
made in Github CI.

You can also manually run the audit:

```bash
cargo install cargo-audit --locked
cargo audit
```

### AppArmor

rAudit runs as root but only needs to read the system. The AppArmor profile in
`extras/apparmor/raudit` confines it to read-only access, with no network, and
runs each external command (`sshd -T`, `sysctl`, `nginx -T`, `docker`...) in its
own child profile.

Install the profile with:

```bash
sudo install -m 0644 extras/apparmor/raudit /etc/apparmor.d/raudit
sudo apparmor_parser -r /etc/apparmor.d/raudit
```

The profile attaches to `raudit` installed in `/usr/bin`, `/usr/sbin`,
`/usr/local/bin` or `/usr/local/sbin`. To run a binary from another location
under it:

```bash
sudo aa-exec -p raudit -- ./target/release/raudit
```

## Sources

- [Linux self-protection.rst](https://github.com/torvalds/linux/blob/master/Documentation/security/self-protection.rst)
- [Tails kernel_hardening](https://tails.net/contribute/design/kernel_hardening/)
- [Kicksecure/security-misc](https://github.com/Kicksecure/security-misc)
- [ArchLinux Security](https://wiki.archlinux.org/title/Security)

## Alternatives

- [lynis](https://github.com/CISOfy/lynis)
- [kernel-hardening-checker](https://github.com/a13xp0p0v/kernel-hardening-checker)
- [konstruktoid/hardening](https://github.com/konstruktoid/hardening)

## TODO

- Reduce dependencies
- Add an agent mode, and a small collection server, the agent must be able to
  sign the result using it's OpenSSH key, or another key. The agent must be
  configured from a config file in YAML. Write logs to `/var/log/raudit.log` by
  default (can be configured in config). Must send logs to server via SSH.
- Add version based skips for every checks that would require it
- Give much more detailed logs of the error
- Give the user's the ability to specify config paths, with globing
- Check permissions on startup (root or not) and warn user if needed
- Use [OPA](https://www.openpolicyagent.org/) to define rules?
- Work on performance, convert to String to &str
- Add documentation, both user and dev
- Add check timeout, if they take too long just stop them, maybe even with
  ctrl+c?
- Add configurations for whitelist on some rules, for example whitelist trusted
  users in a docker group, instead of failing the check that would force admins
  to create config
- Fix all TODO and FIXME in code
- Improve documentation
- Add a language/prose/grammar linter

Rules:

- Add runas checks
- Add OpenRC checks
- Run `systemd-analyze security ...` on all systemd services and raise errors
  based on results
- Ensure LSM is configured at boot with either AppArmor or SELinux
- Ensure AppArmor profiles are used for some processes
- Ensure systemd services are hardened (with sandboxing options) `systemctl cat`

## License

rAudit is licensed under [GPLv3](./LICENSE).
