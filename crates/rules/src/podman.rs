//! Podman container engine.
//!
//! Checks the Podman configuration and the running containers: privileges,
//! capabilities, users, isolation and storage.

use raudit_core::check;
use raudit_core::check::Severity;
use raudit_modules::{mount, podman};

pub fn add_checks() {
    check::Check::new(
        "PDM_001",
        "Podman containers are not started with the `--privileged` flag",
        Severity::High,
        vec!["container", "podman", "server", "workstation"],
        podman::podman_not_privileged,
        vec![podman::init_containers_inspect],
    )
    .skip_when(podman::skip_no_podman)
    .with_description("Privileged containers have full access to the host system, effectively disabling all security isolation (seccomp/AppArmor/SELinux) and allowing container escape to root on the host.")
    .with_fix("Run containers without `--privileged`. If specific capabilities or devices are needed, grant them individually via `--cap-add`/`--device`.")
    .register();

    check::Check::new(
        "PDM_002",
        "Podman containers drop all capabilities",
        Severity::High,
        vec!["container", "podman", "server", "workstation"],
        podman::podman_cap_drop,
        vec![podman::init_containers_inspect],
    )
    .skip_when(podman::skip_no_podman)
    .with_description("Dropping Linux capabilities reduces the kernel attack surface available to a compromised container, limiting the damage an attacker can do if they gain code execution. May break containers that require specific capabilities (e.g. `NET_BIND_SERVICE` for binding to low ports, `SYS_PTRACE` for debugging, `NET_RAW` for raw sockets).")
    .with_fix("Start containers with flag `--cap-drop all`")
    .register();

    check::Check::new(
        "PDM_003",
        "Podman containers run as a specified user",
        Severity::High,
        vec!["container", "podman", "server", "workstation"],
        podman::podman_user,
        vec![podman::init_containers_inspect],
    )
    .skip_when(podman::skip_no_podman)
    .with_description("Containers running as root inside the namespace can exploit any kernel bug, capability loophole, or shared mount to escape the container. Running as a non-root UID forces an attacker to find an additional escalation primitive first. Limit impact of a container process compromise and follow principle of least privilege.")
    .with_fix("Set `USER` in the Dockerfile to a non-root UID, or pass `--user <uid>` at run time.")
    .register();

    check::Check::new(
        "PDM_004",
        "Podman storage is a separate mount point",
        Severity::Medium,
        vec!["container", "podman", "mount", "server", "workstation"],
        podman::check_storage_mount,
        vec![podman::init_podman_info, mount::init_mounts],
    )
    .skip_when(podman::skip_no_podman)
    .with_description("A separate filesystem for the Podman storage (`podman info -f '{{ .Store.GraphRoot }}'`, usually `/var/lib/containers/storage`, or its parent `/var/lib/containers`) lets the operator apply hardened mount options (e.g. nodev, quotas) to container storage and prevents a runaway container from filling the root filesystem and breaking host services.")
    .with_fix("Mount `/var/lib/containers` as a dedicated filesystem in `/etc/fstab`, consider `nodev` and disk quotas.")
    .register();

    check::Check::new(
        "PDM_005",
        "AppArmor is enabled for podman",
        Severity::Medium,
        vec!["container", "podman", "apparmor", "server", "workstation"],
        || {
            podman::check_podman_info(
                "/host/security/apparmorEnabled",
                serde_json::Value::Bool(true),
            )
        },
        vec![podman::init_podman_info],
    )
    .skip_when(podman::skip_no_podman)
    .with_description("AppArmor confines container processes via mandatory access control. With it disabled, a compromised container relies only on namespaces and capabilities for isolation, removing a defence-in-depth layer that has historically blocked container escapes.")
    .with_fix("Install and enable AppArmor host-side, ensure podman picks up the default container profile.")
    .register();

    check::Check::new(
        "PDM_006",
        "Podman containers are started with an AppArmor profile",
        Severity::Medium,
        vec!["container", "podman", "apparmor", "server", "workstation"],
        podman::podman_apparmor,
        vec![podman::init_containers_inspect],
    )
    .skip_when(podman::skip_no_podman)
    .with_description("Even with AppArmor enabled host-side, a container started with `--security-opt apparmor=unconfined` runs without the profile, per-container confirmation ensures every container actually inherits the profile.")
    .with_fix("Start containers without `--security-opt apparmor=unconfined`, the default profile applies automatically when AppArmor is enabled.")
    .register();

    check::Check::new(
        "PDM_007",
        "Podman containers mount their root filesystem read-only",
        Severity::High,
        vec!["container", "podman", "server", "workstation"],
        podman::podman_readonly_rootfs,
        vec![podman::init_containers_inspect],
    )
    .skip_when(podman::skip_no_podman)
    .with_description("Read-only root filesystems prevent attackers from writing malicious binaries, modifying system files, or tampering with container contents after compromise. Forces explicit volume mounts for writable data, improving security posture and making containers more immutable.")
    .with_fix("Start containers with `--read-only` flag, or set `\"ReadonlyRootfs\": true` in container config. Use `--tmpfs` or named volumes for directories that need write access.")
    .register();
}
