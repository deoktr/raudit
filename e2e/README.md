# End-to-end tests

Two kinds of e2e tests, both compare raudit JSON output against lists of
expected check statuses:

- **QEMU VM**: full-system audit of hardened and insecure Ubuntu, Debian and
  AlmaLinux VMs.
- **Container**: single-application audit inside a docker/podman container
  (OpenSSH server and client, ClamAV, cron, apt, groups, login.defs, HAProxy,
  nginx, PAM, Redis, shell timeout, sudo, users, chrony, rsyslog, ProFTPD,
  vsftpd, systemd-coredump/journald/resolved, DNF, crypto-policies, SELinux...),
  built once on Alpine, Ubuntu, Debian and AlmaLinux (apt on Ubuntu and Debian
  only, the systemd components without Alpine, DNF, crypto-policies and SELinux
  on AlmaLinux only). USBGuard needs real USB devices, it is only covered by the
  QEMU VMs.

Bugs and limitations found by these tests are collected in
[findings.md](findings.md), the ones the Ubuntu container images surfaced in
[findings_ubuntu.md](findings_ubuntu.md) (still open), the ones the Debian VMs
surfaced in [findings_debian.md](findings_debian.md), the ones the AlmaLinux VMs
surfaced in [findings_almalinux.md](findings_almalinux.md).

## QEMU VM tests

```bash
just e2e_install_deps   # install QEMU and dependencies
just e2e_hardened       # test hardened VM against its expected list
just e2e_insecure       # test insecure VM against its expected list
just e2e_all            # test both VMs against their expected lists
just e2e_update         # test both VMs and review proposed lists
```

Or directly:

```bash
python3 e2e/qemu_test.py hardened
python3 e2e/qemu_test.py insecure
python3 e2e/qemu_test.py all
python3 e2e/qemu_test.py all --distro ubuntu_server_24
python3 e2e/qemu_test.py all --update-baselines
```

Each distro has one directory under `e2e/qemu/<distro>/`, with its setup scripts
(`hardened-setup.sh`, `insecure-setup.sh`), its generated SSH keys (`keys/`) and
its expected check lists (`expected/`):

| distro             | release         | cloud image                                     | notes                                                   |
| ------------------ | --------------- | ----------------------------------------------- | ------------------------------------------------------- |
| `ubuntu_server_24` | noble           | `noble-server-cloudimg-amd64.img`               | classic sudo                                            |
| `ubuntu_server_26` | resolute        | `resolute-server-cloudimg-amd64.img`            | sudo-rs, no `logfile`/`lecture_file`                    |
| `debian_12`        | bookworm (LTS)  | `debian-12-genericcloud-amd64.qcow2`            | kernel 6.1, openssh 9.2                                 |
| `debian_13`        | trixie (stable) | `debian-13-genericcloud-amd64.qcow2`            | openssh 10, Kerberos/GSS-API in `openssh-server-gssapi` |
| `almalinux_8`      | 8 (until 2029)  | `AlmaLinux-8-GenericCloud-latest.x86_64.qcow2`  | kernel 4.18, openssh 8.0 (no `Include`), no yescrypt    |
| `almalinux_9`      | 9 (until 2032)  | `AlmaLinux-9-GenericCloud-latest.x86_64.qcow2`  | kernel 5.14, openssh 8.7, no yescrypt in shadow-utils   |
| `almalinux_10`     | 10 (until 2035) | `AlmaLinux-10-GenericCloud-latest.x86_64.qcow2` | kernel 6.12, openssh 9.9                                |

The Debian scripts are identical for both releases and derive from the Ubuntu 24
ones, with the Debian differences handled in place: `cron` is installed (the
cloud images do not ship it), the `debian` account drives the test, the stock
`PARTUUID` root and ESP entries are kept in the hardened `fstab` (there is no
`/boot` partition), and Ubuntu-only files (`apport`,
`/etc/modprobe.d/blacklist.conf`, the legacy `sources.list`) are not assumed.
`openssh-server-gssapi` is only installed with openssh 10 (trixie): bookworm's
openssh 9.2 still has GSS-API built in, and its backports package would pull
openssh 10. The hardened profile also comments out the stock `Subsystem sftp` of
`sshd_config`: bookworm's openssh 9.2 rejects the duplicate definition of the
hardening drop-in, newer releases keep the first one.

Hardened Debian checks that cannot pass because of the platform: `MNT_001` (no
`/boot` partition), `SYK_029` (`kernel.apparmor_restrict_unprivileged_userns` is
an Ubuntu kernel patch) and the kernel build config checks (`KM*`, `KNC_*`) that
differ from the Ubuntu kernels. On bookworm also `SSH_038` (openssh 9.2 has no
`mlkem768x25519-sha256`), `MNT_002`/`MNT_031`/`MNT_032` (`/tmp` is not a tmpfs
by default and the hardened `fstab` entry only applies after a reboot, like on
Ubuntu) and warnings for the sysctl keys kernel 6.1 does not have (`SYE_002`,
`SYK_017`, `SYK_028`, `SYK_030`, `SYV_008`).

The AlmaLinux VMs (RHEL rebuild, free cloud images, binary compatible with RHEL)
cover every supported major release, AlmaLinux has no separate LTS track. Their
scripts are identical for the three releases and derive from the Debian ones,
with the RHEL equivalents: `dnf` (and a `dnf.conf` hardening, `DNF_*`), SELinux
kept enforcing (permissive in the insecure profile) instead of AppArmor,
`cronie`, the `nobody` group instead of `nogroup`, root-only shadow files. PAM
is hardened the RHEL way: `authselect` (`local` profile, or `minimal`/`sssd`
when missing) with `with-faillock`, `with-pwhistory` and `without-nullok`, the
values going to `/etc/security/faillock.conf`, `pwhistory.conf` and
`pwquality.conf`. The kernel command line is set with `grubby` (BLS entries) and
`/etc/default/grub`, `grub.cfg` is `/boot/grub2/grub.cfg`. The stock
`nginx.conf` is replaced, it defines its own port 80 server. The release
differences handled in place: openssh 8.0 on AlmaLinux 8 has no `Include`, the
hardening is prepended to `sshd_config`, and its crypto policy is disabled in
`/etc/sysconfig/sshd` (it passes the ciphers as `-o` options), `ENCRYPT_METHOD`
is `SHA512` on AlmaLinux 8 and 9 (no yescrypt in their shadow-utils, the EL9
libxcrypt has it but `chpasswd -c YESCRYPT` is rejected). The insecure profile
keeps the group of the private host keys (`ssh_keys`), sshd refuses them
otherwise, and adds `test` to `wheel` as there is no `shadow` group.

```bash
python3 e2e/qemu_test.py all --distro debian_12
python3 e2e/qemu_test.py all --distro debian_13 --update-baselines
```

The hardened scripts are not tuned per distro: they harden as far as the system
allows, so the expected lists show which measures rAudit sees as effective.
Every hardened profile:

- configures the OpenSSH client (`SSC_*`) in
  `/etc/ssh/ssh_config.d/00-hardening.conf` (prepended to `ssh_config` without
  `Include`), with the key exchanges the installed `ssh -Q kex` offers:
  post-quantum hybrids only when `mlkem768x25519-sha256` is there. The insecure
  profile re-enables legacy algorithms in `00-insecure.conf`. raudit runs under
  `sudo`, so the client checks audit the login user (`$SUDO_USER`), who has no
  `~/.ssh/config` and uses the system configuration.
- blacklists or disables every module the `KM*` checks cover (the lists come
  from `crates/rules/src/modprobe.rs`, plus `algif_aead` for CopyFail,
  `CVE-2026-31431`), and unloads the ones already loaded at the end of the
  setup. A module still in use stays loaded and is reported.
- configures chrony with NTS sources only, rsyslog (log files `0640`, forwarding
  to a log server), systemd-coredump (`Storage=none`, `ProcessSizeMax=0`),
  systemd-journald (persistent, compressed, forwarded), systemd-resolved (DNSSEC
  and DNS over TLS to Cloudflare, no LLMNR/mDNS, no fallback servers), ProFTPD
  (TLS 1.2+ required, self-signed certificate, users jailed) and USBGuard
  (generated policy for the devices present, implicit `block`, IPC restricted to
  root), installing the missing packages. On AlmaLinux also the `DEFAULT:PQ`
  crypto policy (`DEFAULT` on EL8, which has no `PQ` sub-policy) and ProFTPD
  from EPEL (CRB/PowerTools for libmemcached). The insecure profile installs the
  same components with weak settings (unauthenticated chrony serving NTP to
  anyone, rsyslog network inputs and disabled, volatile journal, LLMNR/mDNS, an
  open ProFTPD with anonymous login, a disabled USBGuard allowing everything,
  the `LEGACY` crypto policy and `selinux=0` on the RHEL kernel command line).
- writes every sysctl key the `SY*` checks cover to
  `/etc/sysctl.d/zz-hardened-*.conf`, then comments out the keys the running
  kernel does not have (`# not available on kernel <release>`) or refuses
  (`# rejected by kernel <release>`, e.g. `net.core.bpf_jit_enable` with
  `CONFIG_BPF_JIT_ALWAYS_ON`, or the read-only `mc_forwarding`). The same files
  apply cleanly on kernel 4.18 and 6.x, and show what a kernel cannot do. rAudit
  still warns `missing key` for the keys the kernel lacks.

### How it works

1. Downloads the distro cloud image (cached in `target/qemu-cache/`)
2. Creates copy-on-write disk images in `target/qemu-work/`
3. Generates cloud-init ISOs
4. Boots QEMU VMs with KVM acceleration (if available)
5. Waits for SSH
6. Applies hardening or insecure configuration via SSH
7. Uploads raudit (built for the musl target, so it is fully static and does not
   depend on the guest libc), waits for the NTP client to synchronize the clock
   (so `SYT_010` does not race it), then runs it
8. Collects JSON output
9. Shuts down VMs
10. Compares the check statuses against the expected lists in
    `e2e/qemu/<distro>/expected/`

### Requirements

- `qemu-system-x86` (QEMU emulator)
- `qemu-utils` (disk image tools)
- `cloud-image-utils` (cloud-init ISO creation)
- `genisoimage` (ISO creation)
- `sshpass` (non-interactive SSH password)
- `rustup` (to add the musl target; raudit is built static for musl like in the
  release CI, so the same binary runs in every guest)
- KVM support (`/dev/kvm`) recommended for performance

### Expected lists

Each profile has a hand-checked list of the checks raudit must report and their
status, `e2e/qemu/<distro>/expected/<profile>.txt` (`hardened.txt`,
`insecure.txt`), one check per line:

```text
# id  status  reason (why the check does not pass)
SSH_001  pass
SSH_038  fail     openssh 9.2 has no mlkem768x25519-sha256
```

The status is `pass`, `fail` or `warning`, the optional reason documents why a
check does not pass. Only the status is compared, not messages, titles,
severities or order. A test fails on a wrong status, on a check reported but not
listed (a new check must be added on purpose) and on a listed check that is no
longer reported.

To review the lists after intentional changes:

```bash
just e2e_update
```

`--update-baselines` shows the diff between each list and the one the new output
gives (keeping the reasons of the checks whose status did not change) and asks
before writing it. Check every changed status against the setup scripts before
accepting.

### Adding a new distro

1. Create `e2e/qemu/<distro>/` with one setup script per profile
   (`hardened-setup.sh`, `insecure-setup.sh`).
2. Register it in the `DISTROS` dict of `e2e/qemu_test.py` (release, cloud image
   URL and file name, SSH user and password).
3. Generate the expected lists:
   `python3 e2e/qemu_test.py all --distro <distro> --update-baselines`, they are
   saved in `e2e/qemu/<distro>/expected/`. Check every status against the setup
   scripts and give a reason for each check that does not pass.

## Container tests (single application)

Audit a single application running inside a container. Each application has one
build context per distro, `e2e/container/<app>/<distro>/` (`alpine`, `ubuntu`,
`debian` and `almalinux`), built as a minimal image that runs the app with one
of several profiles (`hardened`, `weak`). raudit is uploaded into the container
and runs only the checks targeting that app (e.g. `--tags openssh-server` for
OpenSSH). The expected lists live next to the distro Containerfile, in
`e2e/container/<app>/<distro>/expected/<profile>.txt`, same format as the QEMU
ones.

Apps listing `variants` in `APPS` are also audited with `--variant <variant>` in
the same container, lists `expected/<profile>-<variant>.txt` (e.g.
`hardened-pqc.txt`). Apps can pass extra raudit arguments per profile with
`args` (the OpenSSH client `user` profile runs with `--user alice,bob`), and
extra container runtime arguments with `run_args`.

The container engines (`docker`, `podman`, Debian only) run nested: the test
container starts with `--privileged` and an anonymous volume on the engine root
directory (no overlay on overlay, and the directory is a mount point), and the
entrypoint starts one inner container from a minimal image imported from
`busybox-static`, no registry needed. Container ids in the messages of `DCK_*`
and `PDM_*` findings are replaced by `<container>` when comparing. Works with a
rootless podman as outer runtime.

| app               | tags                         | profiles             | notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| ----------------- | ---------------------------- | -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `openssh`         | `openssh-server`             | hardened, weak       | sshd runs in the foreground, also run with `--variant pqc`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `openssh_client`  | `openssh-client`             | hardened, weak, user | `ssh -G`, no daemon; also run with `--variant pqc`. `user`: weak system config, `alice` fixes it in `~/.ssh/config` (with an `Include`), `bob` has none, run with `--user alice,bob`                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `clamav`          | `clamav`                     | hardened, weak       | hardened runs clamd with a minimal offline signature DB, weak uninstalls ClamAV                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `cron`            | `cron`                       | hardened, weak       | Debian-style `/etc/cron.*` layout, dcron on Alpine and Vixie cron on Ubuntu                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `apt`             | `apt`                        | hardened, weak       | Ubuntu only, `apt-config dump` keys and `/etc/apt` file permissions                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `group`           | `group`                      | hardened, weak       | static group/gshadow databases and file permissions                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `login_defs`      | `login_defs`                 | hardened, weak       | `/etc/login.defs`, the Alpine weak profile is the stock image without the file                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `haproxy`         | `haproxy`                    | hardened, weak       | TLS frontends with a self-signed cert, weak `setup.sh` loosens the config and key file permissions; PQC checks pass on Alpine (OpenSSL 3.5) and fail on noble (OpenSSL 3.0) even in hardened                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `nginx`           | `nginx`                      | hardened, weak       | hardened serves HTTPS behind a redirect with a self-signed cert                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `redis`           | `redis`                      | hardened, weak       | TLS listener with a self-signed cert; PQC checks pass on Alpine (OpenSSL 3.5) and fail on noble (OpenSSL 3.0) even in hardened                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `mysql`           | `mysql`                      | hardened, weak       | MariaDB on Alpine, Oracle MySQL 8.0 on Ubuntu, datadir initialized at build, TLS with a self-signed cert, weak `setup.sh` loosens the option file ownership and permissions; `MYS_006` passes in weak on noble (MySQL refuses TLSv1/TLSv1.1)                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `postgresql`      | `postgresql`                 | hardened, weak       | cluster initialized at build (Alpine PG 17, noble PG 16 Debian `16/main` layout), SSL with a self-signed cert, weak `setup.sh` loosens the config file ownership and permissions; `PGS_005` fails even in hardened (needs PostgreSQL 18)                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `apache`          | `apache`                     | hardened, weak       | hardened serves HTTPS behind a redirect with a self-signed cert (Debian `sites-enabled` layout on Ubuntu); weak enables legacy TLS, weak ciphers and an unverified proxy, `setup.sh` loosens config and key permissions; `APA_005` passes in weak (Apache refuses to run as root)                                                                                                                                                                                                                                                                                                                                                                                |
| `squid`           | `squid`                      | hardened, weak       | `https_port` with a self-signed cert (`squid-openssl` on Debian and Ubuntu), hardened includes `conf.d/*.conf`; weak is an open proxy with relaxed TLS (no TLS 1.3, a port forcing `prime256v1`), `setup.sh` loosens the config file permissions; PQC checks pass on Alpine and Debian (OpenSSL 3.5) and fail on noble (OpenSSL 3.0) even in hardened                                                                                                                                                                                                                                                                                                            |
| `openvpn`         | `openvpn`                    | hardened, weak       | configuration only (no `/dev/net/tun`): server, client and static-key configs with a build-time PKI, checked for option errors; weak `setup.sh` inlines a key and loosens permissions; `OVP_017` passes on Alpine (OpenSSL 3.5) and fails on noble (OpenSSL 3.0) even in hardened                                                                                                                                                                                                                                                                                                                                                                                |
| `pam`             | `pam`                        | hardened, weak       | hardened reproduces the stock Debian `@include` layout, also runs `LDF_002` (tagged `pam`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `shell`           | `shell`                      | hardened, weak       | `TMOUT` in `/etc/profile.d/`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `sudo`            | `sudo`                       | hardened, weak       | sudoers drop-ins validated with `visudo -c`, hardened keeps a distro-style `README` and a dot-file drop-in as parser regression guards                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `user`            | `user`                       | hardened, weak       | static passwd/shadow databases, home directories and file permissions (`USR_100`..`USR_107`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `chrony`          | `chrony`                     | hardened, weak       | configuration only (chronyd needs `CAP_SYS_TIME`); hardened: NTS servers and a key authenticated peer, command port on loopback, keyfile `0640`; weak: plain NTP, `allow all`, `cmdallow all`, `bindcmdaddress 0.0.0.0`, `user root`, world-writable configuration                                                                                                                                                                                                                                                                                                                                                                                               |
| `rsyslog`         | `rsyslog`                    | hardened, weak       | configuration only, a drop-in on the stock `rsyslog.conf`; hardened: `$FileCreateMode 0640`, omfwd forwarding, service enabled (OpenRC runlevel link on Alpine, systemd wants link elsewhere); weak: `0644`, UDP and TCP listeners, no forwarding, service not enabled. The stock AlmaLinux `imjournal` `FileCreateMode` (its state file) is not counted by `RSL_002`                                                                                                                                                                                                                                                                                            |
| `proftpd`         | `proftpd`                    | hardened, weak       | proftpd in the foreground with a self-signed cert and a `<VirtualHost>`; hardened: TLS 1.2+ required, `DefaultRoot ~`, `RootLogin off`, custom `ServerIdent`, all in `<Global>` with the TLS settings in an included file; weak: optional legacy TLS, weak ciphers, root and anonymous login, the virtual host does not inherit the server config, world-writable configuration. mod_tls from `proftpd-mod-crypto` (Debian, Ubuntu), `proftpd-mod_tls` (Alpine), built in (EPEL, AlmaLinux). PQC checks fail on noble (OpenSSL 3.0) even in hardened. The binary runs from `/opt/raudit/proftpd` (host AppArmor, [24](findings.md#24-test-infrastructure-notes)) |
| `systemd`         | `coredump,journald,resolved` | hardened, weak       | Ubuntu, Debian and AlmaLinux; systemd installed but not running, `coredump.conf.d`, `journald.conf.d` and `resolved.conf.d` drop-ins, systemd-resolved enabled by a wants link. Weak overrides `DNSSEC` in a later drop-in and masks the Debian vendor `journald.conf.d/syslog.conf` by name; on AlmaLinux `CDM_002` reports the stock `ProcessSizeMax=1G`                                                                                                                                                                                                                                                                                                       |
| `dnf`             | `dnf`                        | hardened, weak       | AlmaLinux only; `dnf.conf` `[main]` and `yum.repos.d` repositories, weak keeps a disabled `gpgcheck=0` repository that `DNF_002` ignores                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `crypto_policies` | `crypto+rhel`                | hardened, weak       | AlmaLinux only; hardened `FUTURE:PQ`, weak `LEGACY:SHA1`, set with `update-crypto-policies`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `selinux`         | `selinux`                    | hardened, weak       | AlmaLinux only, no policy loaded; `/etc/selinux/config`, `/etc/default/grub` and a BLS entry; weak: `permissive`, `minimum`, `selinux=0` and `enforcing=0` on the command lines                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `docker`          | `docker`                     | hardened, weak       | Docker in Docker, `dockerd` without systemd (`vfs` driver, cgroup v2 nesting as in `docker:dind`); hardened `daemon.json` plus one locked-down container, weak daemon (TCP without TLS, debug, insecure registry) plus a privileged root container with the socket mounted. Hardened runs `"bridge": "none"`: `icc: false` needs `br_netfilter`, not loadable from a rootless container. Unit file checks pass without systemd, audit rule checks (`DCK_1xx`) and the containerd socket checks (`DCK_028`, `DCK_029`, embedded containerd) warn, userns remap and rootless (`DCK_042`, `DCK_043`) and authorization plugin (`DCK_011`) fail in both profiles     |
| `podman`          | `podman`                     | hardened, weak       | rootful podman (`vfs`, host network, cgroups disabled), hardened: one read-only, non-root container with all capabilities dropped; weak: a privileged root container. AppArmor checks (`PDM_005`, `PDM_006`) fail in both profiles (no AppArmor in the container)                                                                                                                                                                                                                                                                                                                                                                                                |

### Why both distros

The same profiles are applied on both, but the two families exercise different
check paths, which is the point of running both:

|                                                | alpine                                                                                                  | ubuntu                                                                                                                                                                         |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| base image                                     | `alpine:3.22` (musl)                                                                                    | `ubuntu:24.04`, noble, the release the QEMU VMs run                                                                                                                            |
| cron daemon                                    | dcron, `crond`                                                                                          | Vixie cron, `cron`                                                                                                                                                             |
| `SSH_016`..`SSH_020`, `SSH_036`, `SSH_044`     | warn, the Alpine openssh build does not report those options (finding 1)                                | configured by both profiles: they pass in hardened and fail in weak                                                                                                            |
| `SSH_001` (`FingerprintHash`)                  | the weak profile cannot set `md5`, openssh rejects it                                                   | the weak profile sets `md5` and fails                                                                                                                                          |
| `SSH_038` (`KexAlgorithms`)                    | passes with the openssh 10.0 defaults, fails with `--variant pqc` (classical key exchanges kept)        | checked against the pre-9.9 list (no mlkem), the hardened profile pins it; skipped with `--variant pqc`                                                                        |
| `SSH_042` (sftp-server path)                   | needs a `/usr/lib/openssh/sftp-server` symlink                                                          | native path                                                                                                                                                                    |
| `GRP_006` (`shadow` group)                     | skipped, Alpine is not Debian                                                                           | runs: empty in hardened, one member in weak                                                                                                                                    |
| `/etc/shadow`, `/etc/gshadow`, `/etc/gshadow-` | `root:root` `0600`, the hardened profile has no gshadow at all                                          | `root:shadow` `0640`, gshadow populated with locked entries                                                                                                                    |
| `USR_016` (root disabled)                      | root shell is `/sbin/nologin`                                                                           | root keeps `/bin/bash` with a locked (`*`) shadow entry                                                                                                                        |
| `USR_005` (system account shells)              | the stock `/sbin/shutdown` and `/sbin/halt` accounts                                                    | the stock `/usr/sbin/nologin` set and `sync`                                                                                                                                   |
| periodic cron scripts                          | none, dcron ships nothing                                                                               | the stock `0755` scripts are kept, regression guard for finding 6                                                                                                              |
| `--tags cron` findings                         | 26                                                                                                      | 26                                                                                                                                                                             |
| `--tags group` findings                        | 11                                                                                                      | 12 (`GRP_006`)                                                                                                                                                                 |
| `--tags apt` findings                          | not built, Alpine has no apt                                                                            | 19                                                                                                                                                                             |
| `/etc/login.defs`                              | not shipped: the hardened profile adds a minimal one, the weak profile has none and every `LDF_*` warns | the stock noble file with keys edited; in weak, `LDF_009` passes `LOGIN_RETRIES 5` ([U5](findings_ubuntu.md#u5-ldf_009-allows-login_retries-up-to-10-while-its-title-says--3)) |

### Debian and AlmaLinux

`debian` is `debian:13` (trixie, the current stable) and `almalinux` is
`almalinux:9`, the RHEL 9 rebuild (RHEL 10 replaced Redis with Valkey, which the
`redis` checks do not detect). ClamAV and OpenVPN come from EPEL on AlmaLinux,
its images also install `procps-ng` for the `pidof` probes. Each Containerfile
header lists its distro differences, the main ones:

|                                  | debian                                                                                                | almalinux                                                                                                                               |
| -------------------------------- | ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| OpenSSH                          | 10.0p2: `SSH_038` passes with the defaults, fails with `--variant pqc`; `SSH_202`/`SSC_202` need 10.6 | 9.9p1: has mlkem (default from 10.0), the hardened profile pins it; `SSH_038` fails with `--variant pqc`, `SSH_202`/`SSC_202` need 10.6 |
| OpenSSL / PQC checks             | 3.5, pass in hardened                                                                                 | 3.5, pass in hardened                                                                                                                   |
| MySQL                            | MariaDB 11.8                                                                                          | MySQL 8.0 (AppStream), `setcap -r` on `mysqld`: rootless podman refuses its file capability                                             |
| PostgreSQL                       | 17, `17/main` layout                                                                                  | 13, config in `/var/lib/pgsql/data`, plain `initdb` (no systemd)                                                                        |
| Apache / nginx / HAProxy / Redis | 2.4 / 1.26 / 3.0 / 8.0                                                                                | 2.4 (`/etc/httpd`, `mod_ssl`) / 1.20 / 2.8 / 6.2                                                                                        |
| cron                             | Vixie `cron`                                                                                          | cronie: `/etc/anacrontab` adds `CRN_202`/`CRN_203` (28 findings)                                                                        |
| PAM                              | Debian `common-*` layout                                                                              | `system-auth`/`password-auth` with `include`/`substack`; the stock `sufficient pam_unix` hashing rule (`PAM_003`)                       |
| groups, shadow                   | same as Ubuntu                                                                                        | no `shadow`/`nogroup` groups (`nobody`), shadow and gshadow `root:root` `0000`                                                          |
| login.defs                       | stock trixie file (YESCRYPT default, no `UMASK`), keys appended                                       | stock minimal RHEL file, `SHA512`; `LDF_001` warns: shadow-utils 4.9 has no yescrypt                                                    |
| apt                              | no legacy `sources.list` (deb822 only): `APT_100`/`APT_101` pass                                      | not built                                                                                                                               |
| sudo                             | `sudoers.d/README` is `0440`                                                                          | no `README` in `sudoers.d`                                                                                                              |

Profile files that are not distro specific (`pam.d`, the sudoers files, the cron
jobs, `profile.d/timeout.sh`) are duplicated verbatim in every context, so each
context stays self-contained and buildable on its own; keep the copies in sync
when a profile changes.

```bash
just e2e_container_hardened   # hardened OpenSSH containers, every distro
just e2e_container_weak       # weak OpenSSH containers, every distro
just e2e_container_alpine     # every app and profile on Alpine
just e2e_container_ubuntu     # every app and profile on Ubuntu
just e2e_container_debian     # every app and profile on Debian
just e2e_container_almalinux  # every app and profile on AlmaLinux
just e2e_container_all        # every app, profile and distro vs expected lists
just e2e_container_update     # review proposed expected lists
```

Or directly:

```bash
python3 e2e/container_test.py openssh hardened
python3 e2e/container_test.py nginx weak --distro ubuntu
python3 e2e/container_test.py all all
python3 e2e/container_test.py all all --distro alpine --update-baselines
python3 e2e/container_test.py openssh all --runtime podman
```

### How it works

1. Auto-detects a working runtime (`docker`, then `podman`, override with
   `--runtime`)
2. Builds one image per app and distro from
   `e2e/container/<app>/<distro>/Containerfile`
3. Starts one container per profile, waits until the app is running (a daemon
   probe like `pidof sshd`, or the `/run/app-ready` marker for apps that are
   pure configuration)
4. Copies the release raudit binary into the container
5. Runs `raudit --format json --tags <app tags>` inside it
6. Compares the check statuses against the expected lists in
   `e2e/container/<app>/<distro>/expected/` (`<profile>.txt`)

### Requirements

- `docker` or `podman` (with a running daemon for docker)
- `rustup` (to add the musl target; raudit is built static for musl like in the
  release CI, so one binary runs on Alpine without a glibc compatibility layer
  and on Ubuntu whatever its glibc version is)

### Checks that cannot pass in containers

Some checks can never reach `Pass` inside a container, they are recorded as
such, with their reason, in the expected lists (see [findings.md](findings.md)
and [findings_ubuntu.md](findings_ubuntu.md) for the details):

- OpenSSH on Alpine: `SSH_016`..`SSH_020` (Kerberos/GSSAPI), `SSH_044` (PAM) and
  `SSH_036` (`PrintLastLog`, no wtmp/lastlog on musl) warn because the current
  Alpine `openssh-server` build does not report those options in `sshd -T`. On
  Ubuntu those seven are configured and pass. `SSH_045`/`SSH_046` (systemd unit
  files) are skipped on both.
- cron: `CRN_001`/`CRN_002` (systemd unit files) and `CRN_200`..`CRN_203`
  (anacron, not installed) are skipped on every distro (AlmaLinux ships
  `/etc/anacrontab`, `CRN_202`/`CRN_203` run there).
- sudo: `SUD_900` warns without auditctl, auditd cannot run in an unprivileged
  container.
- docker: `DCK_011` (no authorization plugin), `DCK_042`/`DCK_043` (userns
  remap, rootless) fail with Docker in Docker, `DCK_028`/`DCK_029` (embedded
  containerd, no socket) and the audit rules `DCK_1xx` (no auditctl) warn.
- podman: `PDM_006` fails, the image has no AppArmor profile while `PDM_005`
  follows the host (AppArmor enabled on the host kernel).
- dnf: `DNF_007` runs `dnf check-update --security` and depends on the network
  and on the updates published when the test runs.
- post-quantum key exchange: the OpenSSL 3.0 of Ubuntu 24.04 has no ML-KEM
  (`APA_017`, `NGX_007`, `HAP_004`, `SQD_014`, `PFT_011`, `VSF_015`, `OVP_017`,
  `MYS_012`, `PGS_013`, `RDS_009`...), PostgreSQL older than 18 takes a single
  `ssl_ecdh_curve` (`PGS_005`), openssh older than 10.6 has no ML-DSA
  (`SSH_202`, `SSC_202`).

The expected lists give the reason of every hardened check that does not pass.

### Adding a new application

1. Create `e2e/container/<app>/<distro>/` for every distro of `DISTROS`, each
   with a `Containerfile` that runs the app in the foreground and accepts the
   profile name as argument. For apps without a daemon, apply the profile,
   `touch /run/app-ready` and `exec sleep infinity`.
2. Register it in the `APPS` dict of `e2e/container_test.py` (raudit tags,
   profiles, readiness probe command of each distro). An app that only exists on
   some distros (apt) creates only those contexts and lists them in `distros`.
   Optionally `variants` (extra runs with `--variant`) and per-profile `args`.
3. Generate the expected lists:
   `python3 e2e/container_test.py <app> all --update-baselines`, they are saved
   in `e2e/container/<app>/<distro>/expected/`. Check every status against the
   Containerfile and entrypoint and give a reason for each check that does not
   pass.

## TODO

- Install Podman or Docker on hardened and insecure and run containers
- Add e2e test on the following plateforms: oracle linux, rockylinux, aws linux
  bazzite, arch, vanillaos, tinycore, tails, pureos, proxmox-ve, popos, mint,
  opensuse, manjaro, nixos, guix, gentoo, fedora, endless, endeavouros, void,
  zorin, azurelinux, zorin, centos, elementary, cachyos, and if possible all the
  major cloud Linux OS like AWSLinux
