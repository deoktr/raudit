//! Docker container engine.
//!
//! Checks the Docker daemon configuration and the running containers:
//! privileges, capabilities, users, isolation, logging and storage.

use serde_json::Value;

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::{audit, base, docker, group, mount, ps, systemd};

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "DCK_001",
        "Docker containers are not started with the `--privileged` flag",
        Severity::Critical,
        vec!["container", "docker", "server", "workstation"],
        docker::docker_not_privileged,
        vec![docker::init_containers_inspect],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Privileged containers have full access to the host system, effectively disabling all security isolation and allowing container escape to root on the host.")
    .with_fix("Remove `--privileged` (or `privileged: true` in compose) and grant only the specific capabilities and devices the container needs.")
    .register(r);

    check::Check::new(
        "DCK_002",
        "Docker containers drop all capabilities",
        Severity::High,
        vec!["container", "docker", "server", "workstation"],
        docker::docker_cap_drop,
        vec![docker::init_containers_inspect],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Dropping Linux capabilities reduces the kernel attack surface available to a compromised container, limiting the damage an attacker can do if they gain code execution. May break containers that require specific capabilities (e.g. `NET_BIND_SERVICE` for binding to low ports, `SYS_PTRACE` for debugging, `NET_RAW` for raw sockets).")
    .with_fix("Run containers with `--cap-drop=ALL` and add back only the needed capabilities with `--cap-add`.")
    .register(r);

    check::Check::new(
        "DCK_003",
        "Docker containers run as a specified user",
        Severity::High,
        vec!["container", "docker", "server", "workstation"],
        docker::docker_container_user,
        vec![docker::init_containers_inspect],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Containers running as root inside the namespace can exploit any kernel bug, capability loophole, or shared mount to escape the container. Running as a non-root UID forces an attacker to find an additional escalation primitive first. Limit impact of a container process compromise and follow principle of least privilege.")
    .with_fix("Set `USER` in the Dockerfile to a non-root UID, or pass `--user <uid>` at run time.")
    .register(r);

    check::Check::new(
        "DCK_004",
        "Docker root directory is a separate mount point",
        Severity::Medium,
        vec!["container", "docker", "mount", "CIS", "server"], // CIS Docker 1.1.1
        docker::check_root_dir_mount,
        vec![docker::init_docker_info, mount::init_mounts],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("A separate filesystem for the Docker root directory (`docker info -f '{{ .DockerRootDir }}'`, usually `/var/lib/docker`) lets the operator apply hardened mount options (e.g. nodev, quotas) to container storage and prevents a runaway container from filling the root filesystem and breaking host services.")
    .with_fix("Mount the Docker root directory (usually `/var/lib/docker`) as a dedicated filesystem in `/etc/fstab`, consider `nodev` and disk quotas.")
    .with_link("https://docs.docker.com/reference/cli/dockerd/")
    .register(r);

    check::Check::new(
        "DCK_005",
        "Docker network traffic is restricted between containers on the default bridge",
        Severity::Medium,
        vec!["container", "docker", "ps", "CIS", "server", "workstation"], // CIS Docker 2.2
        |ctx| docker::check_daemon_option(ctx, &["--icc"], true, "icc", "true", "false"),
        vec![ps::init_proc, docker::init_daemon_config],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("By default all containers on the default bridge can communicate freely, which allows lateral movement if one container is compromised. Restricting inter-container communication limits blast radius. Breaks legitimate inter-container communication on the default bridge network; use custom networks with explicit links if containers need to communicate.")
    .with_link("https://docs.docker.com/reference/cli/dockerd/")
    .with_fix("In `/etc/docker/daemon.json` set `{\"icc\": false}`, or start the daemon with `--icc=false`, then restart docker.")
    .register(r);

    check::Check::new(
        "DCK_006",
        "Docker logging level is set to info",
        Severity::Medium,
        vec!["container", "docker", "ps", "CIS", "server", "workstation"], // CIS Docker 2.3
        |ctx| docker::check_daemon_option(ctx, &["--log-level", "-l"], false, "log-level", "info", "info"),
        vec![ps::init_proc, docker::init_daemon_config],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Setting the log level to info ensures that security-relevant events are captured without excessive noise, enabling effective incident detection and forensic analysis.")
    .with_fix("In `/etc/docker/daemon.json` add `{\"log-level\": \"info\"}`, or start the daemon with `--log-level info`.")
    .register(r);

    check::Check::new(
        "DCK_007",
        "Docker is allowed to make changes to iptables",
        Severity::High,
        vec!["container", "docker", "ps", "CIS", "server", "workstation"], // CIS Docker 2.4
        |ctx| docker::check_daemon_option(ctx, &["--iptables"], true, "iptables", "true", "true"),
        vec![ps::init_proc, docker::init_daemon_config],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Docker manages container networking by inserting iptables rules. Disabling this breaks port publishing and network isolation, leaving containers exposed or unreachable.")
    .with_fix("In `/etc/docker/daemon.json` remove `\"iptables\": false`, or remove `--iptables=false` from the daemon flags, then restart docker.")
    .register(r);

    check::Check::new(
        "DCK_008",
        "Docker does not allow insecure registries",
        Severity::High,
        vec!["container", "docker", "ps", "CIS", "server", "workstation"], // CIS Docker 2.5
        |ctx| docker::check_daemon_option_not(ctx, &["--insecure-registry"], false, "insecure-registries", |_| true),
        vec![ps::init_proc, docker::init_daemon_config],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Insecure registries allow unencrypted and unauthenticated communication, exposing image pulls and pushes to man-in-the-middle attacks and credential theft.")
    .with_link("https://docs.docker.com/reference/cli/dockerd/")
    .with_fix("In `/etc/docker/daemon.json` remove `insecure-registries`, or remove `--insecure-registry` from the daemon flags, and serve registries over TLS.")
    .register(r);

    // TODO: could remove since this driver is no longer supported
    check::Check::new(
        "DCK_009",
        "Docker storage driver is not aufs",
        Severity::Medium,
        vec!["container", "docker", "ps", "CIS", "server", "workstation"], // CIS Docker 2.6
        |ctx| docker::check_docker_info_ne(ctx, "/Driver", Value::String("aufs".to_string())),
        vec![docker::init_docker_info],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("The aufs storage driver is deprecated and has known security issues including incomplete layer isolation. Using a supported driver reduces the risk of container filesystem leaks.")
    .with_link("https://docs.docker.com/reference/cli/dockerd/")
    .with_fix("In `/etc/docker/daemon.json` set `{\"storage-driver\": \"overlay2\"}` instead of `aufs`, then restart docker.")
    .register(r);

    check::Check::new(
        "DCK_010",
        "Docker storage option `dm.basesize` is not set",
        Severity::Medium,
        vec!["container", "docker", "ps", "CIS", "server", "workstation"], // CIS Docker 2.10
        |ctx| docker::check_daemon_option_not(ctx, &["--storage-opt"], false, "storage-opts", |v| v.starts_with("dm.basesize")),
        vec![ps::init_proc, docker::init_daemon_config],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Setting dm.basesize caps the root filesystem size of new containers using the devicemapper driver. Growing it beyond the default increases disk consumption per container and can exhaust the thin-pool. Most workloads do not need to change it.")
    .with_link("https://docs.docker.com/reference/cli/dockerd/")
    .with_fix("Remove `dm.basesize` from `storage-opts` in `/etc/docker/daemon.json` or from the daemon `--storage-opt` flags, then restart docker.")
    .register(r);

    check::Check::new(
        "DCK_011",
        "Docker uses an authorization plugin",
        Severity::High,
        vec!["container", "docker", "ps", "CIS", "server"], // CIS Docker 2.12
        |ctx| docker::check_docker_info_ne(ctx, "/Plugins/Authorization", Value::Null),
        vec![docker::init_docker_info],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Without an authorization plugin, any user with access to the Docker daemon can execute any Docker command, including privileged operations that could compromise the host. Some attackers use containers to evade security tools like EDR.")
    .with_fix("Start Docker daemon with `--authorization-plugin ...` flag.")
    .with_link("https://docs.docker.com/engine/extend/plugins_authorization/")
    .with_link("https://docs.docker.com/reference/cli/dockerd/")
    .register(r);

    check::Check::new(
        "DCK_012",
        "Docker containers cannot acquire new privileges",
        Severity::High,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 2.14
        |ctx| docker::check_docker_info_contains(ctx, "/SecurityOptions", Value::String("name=no-new-privileges".to_string())),
        vec![docker::init_docker_info],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Set no-new-privileges by default for new containers. Prevents processes inside containers from gaining additional privileges via setuid/setgid binaries or filesystem capabilities. Breaks containers that rely on privilege escalation (e.g. some init systems, sudo within containers).")
    .with_fix("In `/etc/docker/daemon.json` add `{\"no-new-privileges\": true}`, or start the daemon with `--no-new-privileges` flag.")
    .with_link("https://docs.docker.com/reference/cli/dockerd/")
    .register(r);

    check::Check::new(
        "DCK_013",
        "Docker live restore is enabled",
        Severity::Low,
        vec!["container", "docker", "ps", "CIS", "server", "workstation"], // CIS Docker 2.15
        |ctx| docker::check_docker_info(ctx, "/LiveRestoreEnabled", Value::Bool(true)),
        vec![docker::init_docker_info],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Live restore keeps containers running during daemon downtime, preventing denial of service during Docker daemon updates or restarts.")
    .with_link("https://docs.docker.com/engine/daemon/live-restore/")
    .with_link("https://docs.docker.com/reference/cli/dockerd/")
    .with_fix("In `/etc/docker/daemon.json` set `{\"live-restore\": true}`, or start the daemon with `--live-restore`, then restart docker.")
    .register(r);

    check::Check::new(
        "DCK_014",
        "Docker userland proxy is disabled",
        Severity::Medium,
        vec!["container", "docker", "ps", "CIS", "server", "workstation"], // CIS Docker 2.16
        |ctx| docker::check_daemon_option(ctx, &["--userland-proxy"], true, "userland-proxy", "true", "false"),
        vec![ps::init_proc, docker::init_daemon_config],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("The userland proxy bypasses iptables filtering rules, which means network-based security policies are not enforced on proxied traffic, weakening network segmentation. Disabling it may break port publishing on systems where the kernel does not support hairpin NAT or when using the default bridge network on some platforms.")
    .with_fix("In `/etc/docker/daemon.json` set `{\"userland-proxy\": false}`, or start the daemon with `--userland-proxy=false`.")
    .with_link("https://docs.docker.com/reference/cli/dockerd/")
    .register(r);

    check::Check::new(
        "DCK_015",
        "Docker runs without experimental features",
        Severity::Medium,
        vec!["container", "docker", "ps", "CIS", "server", "workstation"], // CIS Docker 2.18
        |ctx| docker::check_docker_info(ctx, "/ExperimentalBuild", Value::Bool(false)),
        vec![docker::init_docker_info],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Experimental features are not fully tested and may contain security vulnerabilities or unexpected behaviors that could be exploited to compromise the Docker host.")
    .with_link("https://docs.docker.com/reference/cli/dockerd/")
    .with_fix("In `/etc/docker/daemon.json` remove `\"experimental\": true`, or remove `--experimental` from the daemon flags, then restart docker.")
    .register(r);

    check::Check::new(
        "DCK_016",
        "Docker service file is owned by root",
        Severity::High,
        vec![
            "container",
            "docker",
            "systemd",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 3.1
        |ctx| match systemd::get_service_file(ctx, "docker") {
            Some(path) => base::check_file_owner_id(ctx, &path, 0, 0),
            None => (
                check::CheckState::Warning,
                Some("systemd docker service file not found".to_string()),
            ),
        },
        vec![],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("If the Docker service file is not owned by root, a non-privileged user could modify it to escalate privileges or alter daemon startup behavior.")
    .with_fix("chown root:root the docker service file (`systemctl show -p FragmentPath docker`).")
    .register(r);

    check::Check::new(
        "DCK_017",
        "Docker service file has permissions 644",
        Severity::High,
        vec![
            "container",
            "docker",
            "systemd",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 3.2
        |ctx| match systemd::get_service_file(ctx, "docker") {
            Some(path) => base::check_file_permission(ctx, &path, 0o644),
            None => (
                check::CheckState::Warning,
                Some("systemd docker service file not found".to_string()),
            ),
        },
        vec![],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Overly permissive service file permissions allow unprivileged users to modify Docker daemon startup parameters, potentially disabling security features or mounting host filesystems.")
    .with_fix("chmod 644 the docker service file (`systemctl show -p FragmentPath docker`).")
    .register(r);

    check::Check::new(
        "DCK_018",
        "systemd docker socket file is owned by root",
        Severity::Critical,
        vec![
            "container",
            "docker",
            "systemd",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 3.3
        |ctx| match systemd::get_socket_file(ctx, "docker") {
            Some(path) => base::check_file_owner_id(ctx, &path, 0, 0),
            None => (
                check::CheckState::Warning,
                Some("systemd docker socket file not found".to_string()),
            ),
        },
        vec![],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("The Docker socket grants full control over the Docker daemon. If not owned by root, an attacker could modify it to intercept or redirect Docker API requests.")
    .with_fix("chown root:root the docker socket file (`systemctl show -p FragmentPath docker.socket`).")
    .register(r);

    check::Check::new(
        "DCK_019",
        "systemd docker socket file has permissions 644",
        Severity::Critical,
        vec![
            "container",
            "docker",
            "systemd",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 3.4
        |ctx| match systemd::get_socket_file(ctx, "docker") {
            Some(path) => base::check_file_permission(ctx, &path, 0o644),
            None => (
                check::CheckState::Warning,
                Some("systemd docker socket file not found".to_string()),
            ),
        },
        vec![],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Overly permissive socket file permissions could allow unauthorized users to communicate with the Docker daemon, which is equivalent to root access on the host.")
    .with_fix("chmod 644 the docker socket file (`systemctl show -p FragmentPath docker.socket`).")
    .register(r);

    check::Check::new(
        "DCK_020",
        "Docker etc directory is owned by root",
        Severity::High,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 3.5
        |ctx| base::check_dir_owner_id_ignore_missing(ctx, "/etc/docker", 0, 0),
        vec![],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("The `/etc/docker` directory contains sensitive configuration including TLS certificates. Non-root ownership could allow an attacker to tamper with daemon configuration or steal credentials.")
    .with_fix("`chown root:root /etc/docker`")
    .register(r);

    check::Check::new(
        "DCK_021",
        "Docker etc directory has permissions 755",
        Severity::High,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 3.6
        |ctx| base::check_dir_permission_or_stricter_ignore_missing(ctx, "/etc/docker", 0o755),
        vec![],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Restrictive directory permissions prevent unauthorized users from reading or modifying Docker configuration files, TLS keys, and other sensitive data stored in `/etc/docker`.")
    .with_fix("`chmod 755 /etc/docker`")
    .register(r);

    check::Check::new(
        "DCK_022",
        "Docker daemon.json config file is owned by root",
        Severity::High,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 3.17
        |ctx| base::check_file_owner_id_ignore_missing(ctx, "/etc/docker/daemon.json", 0, 0),
        vec![],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("The `daemon.json` file controls Docker daemon behavior including security settings. Non-root ownership allows unauthorized modification of daemon configuration to weaken security controls.")
    .with_fix("`chown root:root /etc/docker/daemon.json`")
    .register(r);

    check::Check::new(
        "DCK_023",
        "Docker daemon.json config file has permissions 644",
        Severity::High,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 3.18
        |ctx| base::check_file_permission_ignore_missing(ctx, "/etc/docker/daemon.json", 0o644),
        vec![],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Overly permissive `daemon.json` permissions allow unprivileged users to alter Docker daemon configuration, potentially enabling insecure registries or disabling security features.")
    .with_fix("`chmod 644 /etc/docker/daemon.json`")
    .register(r);

    check::Check::new(
        "DCK_024",
        "Docker default config file is owned by root",
        Severity::High,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 3.19
        |ctx| base::check_file_owner_id_ignore_missing(ctx, "/etc/default/docker", 0, 0),
        vec![],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("The `/etc/default/docker` file sets environment variables and options for the Docker daemon. Non-root ownership allows unprivileged users to inject malicious daemon startup options.")
    .with_fix("`chown root:root /etc/default/docker`")
    .register(r);

    check::Check::new(
        "DCK_025",
        "Docker default config file has permissions 644",
        Severity::High,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 3.20
        |ctx| base::check_file_permission_ignore_missing(ctx, "/etc/default/docker", 0o644),
        vec![],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Overly permissive file permissions on the default Docker config allow local users to modify daemon startup parameters, potentially disabling security protections.")
    .with_fix("`chmod 644 /etc/default/docker`")
    .register(r);

    check::Check::new(
        "DCK_026",
        "Docker sysconfig file is owned by root",
        Severity::High,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 3.21
        |ctx| base::check_file_owner_id_ignore_missing(ctx, "/etc/sysconfig/docker", 0, 0),
        vec![],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("The sysconfig docker file configures daemon options on RHEL/CentOS systems. Non-root ownership could allow an attacker to alter daemon behavior at next restart.")
    .with_fix("`chown root:root /etc/sysconfig/docker`")
    .register(r);

    check::Check::new(
        "DCK_027",
        "Docker sysconfig file has permissions 644",
        Severity::High,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 3.22
        |ctx| base::check_file_permission_ignore_missing(ctx, "/etc/sysconfig/docker", 0o644),
        vec![],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Overly permissive sysconfig file permissions allow local users to modify Docker daemon options on RHEL/CentOS, potentially introducing insecure configurations.")
    .with_fix("`chmod 644 /etc/sysconfig/docker`")
    .register(r);

    check::Check::new(
        "DCK_028",
        "Docker containerd socket file is owned by root",
        Severity::Critical,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 3.23
        |ctx| base::check_socket_owner_id(ctx, "/run/containerd/containerd.sock", 0, 0),
        vec![],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("The containerd socket provides direct access to the container runtime. Non-root ownership could allow unauthorized users to manipulate containers or escape to the host.")
    .with_fix("`chown root:root /run/containerd/containerd.sock`")
    .register(r);

    check::Check::new(
        "DCK_029",
        "Docker containerd socket file has permissions 660",
        Severity::Critical,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 3.24
        |ctx| base::check_socket_permission(ctx, "/run/containerd/containerd.sock", 0o660),
        vec![],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Overly permissive containerd socket permissions grant unauthorized users access to the container runtime, which can be leveraged for privilege escalation to root.")
    .with_fix("`chmod 660 /run/containerd/containerd.sock`")
    .register(r);

    check::Check::new(
        "DCK_030",
        "Docker swarm mode is disabled",
        Severity::Medium,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 5.1
        |ctx| docker::check_docker_info(ctx, "/Swarm/ControlAvailable", Value::Bool(false)),
        vec![docker::init_docker_info],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Docker Swarm mode exposes additional attack surface including a distributed key-value store and overlay networking. Disabling it when not needed reduces the risk of cluster-level compromise.")
    .with_fix("Leave swarm mode with `docker swarm leave` if the node is not meant to be part of a swarm.")
    .register(r);

    check::Check::new(
        "DCK_031",
        "Docker group is empty",
        Severity::Critical,
        vec![
            "container",
            "docker",
            "group",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 1.1.2
        |ctx| group::no_members(ctx, "docker"),
        vec![group::init_group],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Membership in the docker group grants the ability to interact with the Docker socket, which effectively provides root-equivalent access to the host system.")
    .with_fix("Remove users from the docker group with `gpasswd -d <user> docker`, use rootless docker or `sudo` instead.")
    .register(r);

    check::Check::new(
        "DCK_032",
        "Docker containers mount their root filesystem read-only",
        Severity::High,
        vec!["container", "docker", "server", "workstation"],
        docker::docker_readonly_rootfs,
        vec![docker::init_containers_inspect],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Read-only root filesystems prevent attackers from writing malicious binaries, modifying system files, or tampering with container contents after compromise. Forces explicit volume mounts for writable data, improving security posture and making containers more immutable.")
    .with_fix("Start containers with `--read-only` flag, or set `\"ReadonlyRootfs\": true` in container config. Use `--tmpfs` or named volumes for directories that need write access.")
    .register(r);

    check::Check::new(
        "DCK_033",
        "Docker daemon TCP socket requires TLS authentication",
        Severity::Critical,
        vec!["container", "docker", "ps", "CIS", "server", "workstation"], // CIS Docker 2.7
        docker::check_daemon_tcp_tls,
        vec![ps::init_proc, docker::init_daemon_config],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("A Docker daemon listening on TCP without TLS client verification gives anyone who can reach the port full root-equivalent control of the host.")
    .with_fix("Prefer the local unix socket or SSH (`DOCKER_HOST=ssh://...`). If TCP is required, set `\"tlsverify\": true` with `tlscacert`, `tlscert` and `tlskey` in `/etc/docker/daemon.json`.")
    .with_link("https://docs.docker.com/engine/security/protect-access/")
    .register(r);

    // TODO: add rule to ensure Docker is up to date (CIS 1.2.2)

    check::Check::new(
        "DCK_034",
        "Docker socket is not mounted inside containers",
        Severity::Critical,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 5.32
        docker::docker_socket_not_mounted,
        vec![docker::init_containers_inspect],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("A container with the Docker (or containerd) socket mounted can start a privileged container and take full control of the host.")
    .with_fix("Remove the `-v /var/run/docker.sock:/var/run/docker.sock` mount. If API access is required, use a filtering proxy that only exposes the needed endpoints.")
    .register(r);

    check::Check::new(
        "DCK_035",
        "Docker containers are not running with an unconfined AppArmor profile",
        Severity::High,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 5.1
        docker::docker_apparmor_confined,
        vec![docker::init_containers_inspect],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("AppArmor restricts which files, capabilities and mounts a container can use. Running with `apparmor=unconfined` removes that layer of protection.")
    .with_fix("Remove `--security-opt apparmor=unconfined`, the default `docker-default` profile is applied otherwise.")
    .with_link("https://docs.docker.com/engine/security/apparmor/")
    .register(r);

    check::Check::new(
        "DCK_036",
        "Docker containers are not running with an unconfined seccomp profile",
        Severity::High,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 5.22
        docker::docker_seccomp_confined,
        vec![docker::init_containers_inspect],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("The default seccomp profile blocks dangerous system calls (e.g. `keyctl`, `mount`, `unshare`) often used in container escapes. Running with `seccomp=unconfined` disables it.")
    .with_fix("Remove `--security-opt seccomp=unconfined`, or use a custom restrictive profile.")
    .with_link("https://docs.docker.com/engine/security/seccomp/")
    .register(r);

    check::Check::new(
        "DCK_037",
        "Docker containers only publish ports on a specific host address",
        Severity::Medium,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 5.14
        docker::docker_ports_bound_to_host_ip,
        vec![docker::init_containers_inspect],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Ports published without a host address are bound to all interfaces and Docker inserts its own iptables rules, bypassing host firewalls such as ufw. Ports other than 80 and 443 should usually only be reachable locally or behind a reverse proxy.")
    .with_fix("Publish ports on a specific address, e.g. `-p 127.0.0.1:8080:8080`, or set `\"ip\": \"127.0.0.1\"` in `/etc/docker/daemon.json` to change the default.")
    .register(r);

    check::Check::new(
        "DCK_038",
        "Docker containers have a memory limit",
        Severity::Medium,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 5.11
        docker::docker_memory_limit,
        vec![docker::init_containers_inspect],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Without a memory limit a single container can exhaust host memory and trigger the OOM killer on host services (denial of service).")
    .with_fix("Start containers with `--memory <limit>` (or `mem_limit` / `deploy.resources.limits.memory` in compose).")
    .register(r);

    check::Check::new(
        "DCK_039",
        "Docker containers have a CPU limit",
        Severity::Low,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 5.12
        docker::docker_cpu_limit,
        vec![docker::init_containers_inspect],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Without a CPU limit or relative weight a single container can starve the host and other containers of CPU time.")
    .with_fix("Start containers with `--cpus <n>` or `--cpu-shares <weight>` (or `cpus` / `deploy.resources.limits.cpus` in compose).")
    .register(r);

    check::Check::new(
        "DCK_040",
        "Docker containers have a PIDs limit",
        Severity::Medium,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 5.29
        docker::docker_pids_limit,
        vec![docker::init_containers_inspect],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Without a PIDs limit a compromised or buggy container can fork-bomb the host and exhaust the process table.")
    .with_fix("Start containers with `--pids-limit <n>` (or `pids_limit` in compose).")
    .register(r);

    check::Check::new(
        "DCK_041",
        "Docker containers do not share the host cgroup namespace",
        Severity::Medium,
        vec!["container", "docker", "server", "workstation"],
        docker::docker_cgroupns_private,
        vec![docker::init_containers_inspect],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Sharing the host cgroup namespace exposes the host cgroup hierarchy to the container, leaking information and widening the attack surface for cgroup based escapes.")
    .with_fix("Remove `--cgroupns=host`, or set `\"default-cgroupns-mode\": \"private\"` in `/etc/docker/daemon.json`.")
    .register(r);

    check::Check::new(
        "DCK_042",
        "Docker uses user namespace remapping",
        Severity::Medium,
        vec!["container", "docker", "CIS", "server", "workstation"], // CIS Docker 2.9
        |ctx| docker::check_docker_security_option(ctx, "name=userns"),
        vec![docker::init_docker_info],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("With user namespace remapping, root inside a container is mapped to an unprivileged user on the host, so a container escape does not directly grant host root. Rootless Docker also provides this isolation. May break containers that need host UIDs on bind mounts, `--privileged`, or host network/PID namespaces.")
    .with_fix("In `/etc/docker/daemon.json` set `{\"userns-remap\": \"default\"}` then restart docker, or run Docker in rootless mode.")
    .with_link("https://docs.docker.com/engine/security/userns-remap/")
    .register(r);

    check::Check::new(
        "DCK_043",
        "Docker daemon runs rootless",
        Severity::Low,
        vec!["container", "docker", "server", "workstation"],
        |ctx| docker::check_docker_security_option(ctx, "name=rootless"),
        vec![docker::init_docker_info],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Rootless mode runs the Docker daemon and containers as an unprivileged user, so a compromise of the daemon or a container escape does not grant root on the host. Some features are unavailable (e.g. AppArmor, overlay networking, binding ports below 1024 without extra configuration).")
    .with_fix("Install and run Docker in rootless mode with `dockerd-rootless-setuptool.sh install`.")
    .with_link("https://docs.docker.com/engine/security/rootless/")
    .register(r);

    check::Check::new(
        "DCK_044",
        "Docker daemon TLS socket offers post-quantum key exchange",
        Severity::Medium,
        vec!["container", "docker", "ps", "server", "tls", "pqc"],
        docker::check_daemon_tls_pqc,
        vec![ps::init_proc, docker::init_daemon_config],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Post-quantum key exchange protects the Docker API traffic recorded today against decryption by a future quantum computer (harvest now, decrypt later). The daemon uses the Go TLS stack, which offers the ML-KEM hybrid group `X25519MLKEM768` by default since Go 1.24, unless `GODEBUG=tlsmlkem=0` is set. The Go release is read from the build info of the `dockerd` binary, only daemons listening on TCP are checked.")
    .with_fix("Upgrade Docker to a release built with Go 1.24 or later, and do not set `GODEBUG=tlsmlkem=0` in the daemon environment.")
    .with_link("https://go.dev/doc/go1.24#cryptotlspkgcryptotls")
    .register(r);

    check::Check::new(
        "DCK_100",
        "Audit rule for docker daemon is present",
        Severity::Medium,
        vec![
            "container",
            "docker",
            "audit",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 1.1.3
        |ctx| audit::check_audit_rule(ctx, "-w /usr/bin/dockerd -k docker"),
        vec![audit::init_audit_rules],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Auditing the Docker daemon binary ensures all invocations are logged, enabling detection of unauthorized Docker usage or tampering with the daemon executable.")
    .with_fix("In `/etc/audit/rules.d/docker.rules` add `-w /usr/bin/dockerd -k docker`, then `augenrules --load`.")
    .register(r);

    check::Check::new(
        "DCK_101",
        "Audit rule for docker run files and directories is present",
        Severity::Medium,
        vec![
            "container",
            "docker",
            "audit",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 1.1.4
        |ctx| audit::check_audit_rule(ctx, "-a exit,always -F path=/run/containerd -F perm=war -k docker"),
        vec![audit::init_audit_rules],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Auditing the containerd runtime directory detects unauthorized modifications to runtime state, which could indicate container escape attempts or runtime tampering.")
    .with_fix("In `/etc/audit/rules.d/docker.rules` add `-a exit,always -F path=/run/containerd -F perm=war -k docker`, then `augenrules --load`.")
    .register(r);

    check::Check::new(
        "DCK_102",
        "Audit rule for docker var lib files and directories is present",
        Severity::Medium,
        vec![
            "container",
            "docker",
            "audit",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 1.1.5
        |ctx| audit::check_audit_rule(ctx, "-w /var/lib/docker -k docker"),
        vec![audit::init_audit_rules],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("The `/var/lib/docker` directory contains container images, volumes, and layer data. Auditing it detects unauthorized access or modification of container storage.")
    .with_fix("In `/etc/audit/rules.d/docker.rules` add `-w /var/lib/docker -k docker`, then `augenrules --load`.")
    .register(r);

    check::Check::new(
        "DCK_103",
        "Audit rule for docker etc files and directories is present",
        Severity::Medium,
        vec![
            "container",
            "docker",
            "audit",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 1.1.6
        |ctx| audit::check_audit_rule(ctx, "-w /etc/docker -k docker"),
        vec![audit::init_audit_rules],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Auditing the `/etc/docker` directory detects unauthorized changes to Docker configuration files and TLS certificates, which could be used to weaken daemon security.")
    .with_fix("In `/etc/audit/rules.d/docker.rules` add `-w /etc/docker -k docker`, then `augenrules --load`.")
    .register(r);

    check::Check::new(
        "DCK_104",
        "Audit rule for docker service file is present",
        Severity::Medium,
        vec![
            "container",
            "docker",
            "audit",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 1.1.7
        |ctx| match systemd::get_service_file(ctx, "docker") {
            Some(path) => audit::check_audit_rule(ctx, &format!("-w {} -k docker", path)),
            None => (
                check::CheckState::Warning,
                Some("systemd docker unit file not found".to_string()),
            ),
        },
        vec![audit::init_audit_rules],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Auditing the `docker.service` unit file detects unauthorized changes to the Docker daemon startup parameters.")
    .with_fix("In `/etc/audit/rules.d/docker.rules` add `-w <path> -k docker` with the path from `systemctl show -p FragmentPath docker`, then `augenrules --load`.")
    .register(r);

    check::Check::new(
        "DCK_105",
        "Audit rule for containerd socket is present",
        Severity::Medium,
        vec![
            "container",
            "docker",
            "audit",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 1.1.8
        |ctx| audit::check_audit_rule(ctx, "-w /run/containerd/containerd.sock -k docker"),
        vec![audit::init_audit_rules],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Auditing the containerd socket detects unauthorized access to, or replacement of, the container runtime API.")
    .with_fix("In `/etc/audit/rules.d/docker.rules` add `-w /run/containerd/containerd.sock -k docker`, then `augenrules --load`.")
    .register(r);

    check::Check::new(
        "DCK_106",
        "Audit rule for docker socket file is present",
        Severity::Medium,
        vec![
            "container",
            "docker",
            "audit",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 1.1.9
        |ctx| match systemd::get_socket_file(ctx, "docker") {
            Some(path) => audit::check_audit_rule(ctx, &format!("-w {} -k docker", path)),
            None => (
                check::CheckState::Warning,
                Some("systemd docker unit file not found".to_string()),
            ),
        },
        vec![audit::init_audit_rules],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Auditing the `docker.socket` unit file detects unauthorized changes to how the Docker API socket is exposed.")
    .with_fix("In `/etc/audit/rules.d/docker.rules` add `-w <path> -k docker` with the path from `systemctl show -p FragmentPath docker.socket`, then `augenrules --load`.")
    .register(r);

    check::Check::new(
        "DCK_107",
        "Audit rule for docker etc default file is present",
        Severity::Medium,
        vec![
            "container",
            "docker",
            "audit",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 1.1.10
        |ctx| audit::check_audit_rule(ctx, "-w /etc/default/docker -k docker"),
        vec![audit::init_audit_rules],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Auditing the `/etc/default/docker` file detects unauthorized changes to Docker daemon environment variables and startup options that could weaken security.")
    .with_fix("In `/etc/audit/rules.d/docker.rules` add `-w /etc/default/docker -k docker`, then `augenrules --load`.")
    .register(r);

    check::Check::new(
        "DCK_108",
        "Audit rule for docker etc daemon file is present",
        Severity::Medium,
        vec![
            "container",
            "docker",
            "audit",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 1.1.11
        |ctx| audit::check_audit_rule(ctx, "-w /etc/docker/daemon.json -k docker"),
        vec![audit::init_audit_rules],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Auditing the `daemon.json` configuration file provides a trail of any changes to Docker daemon settings, enabling detection of unauthorized security configuration modifications.")
    .with_fix("In `/etc/audit/rules.d/docker.rules` add `-w /etc/docker/daemon.json -k docker`, then `augenrules --load`.")
    .register(r);

    check::Check::new(
        "DCK_109",
        "Audit rule for docker etc containerd config file is present",
        Severity::Medium,
        vec![
            "container",
            "docker",
            "audit",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 1.1.12
        |ctx| audit::check_audit_rule(ctx, "-w /etc/containerd/config.toml -k docker"),
        vec![audit::init_audit_rules],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Auditing the containerd configuration file detects unauthorized changes to the container runtime, which could disable security features like seccomp or AppArmor profiles.")
    .with_fix("In `/etc/audit/rules.d/docker.rules` add `-w /etc/containerd/config.toml -k docker`, then `augenrules --load`.")
    .register(r);

    check::Check::new(
        "DCK_110",
        "Audit rule for docker sysconfig file is present",
        Severity::Medium,
        vec![
            "container",
            "docker",
            "audit",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 1.1.13
        |ctx| audit::check_audit_rule(ctx, "-w /etc/sysconfig/docker -k docker"),
        vec![audit::init_audit_rules],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Auditing the sysconfig docker file detects unauthorized changes to Docker daemon options on RHEL/CentOS systems, which could introduce insecure configurations.")
    .with_fix("In `/etc/audit/rules.d/docker.rules` add `-w /etc/sysconfig/docker -k docker`, then `augenrules --load`.")
    .register(r);

    check::Check::new(
        "DCK_111",
        "Audit rule for docker containerd bin is present",
        Severity::Medium,
        vec![
            "container",
            "docker",
            "audit",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 1.1.14
        |ctx| audit::check_audit_rule(ctx, "-w /usr/bin/containerd -k docker"),
        vec![audit::init_audit_rules],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Auditing the containerd binary detects unauthorized replacement or modification of the container runtime, which could be used to bypass container isolation.")
    .with_fix("In `/etc/audit/rules.d/docker.rules` add `-w /usr/bin/containerd -k docker`, then `augenrules --load`.")
    .register(r);

    check::Check::new(
        "DCK_112",
        "Audit rule for docker runc bin is present",
        Severity::Medium,
        vec![
            "container",
            "docker",
            "audit",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 1.1.18
        |ctx| audit::check_audit_rule(ctx, "-w /usr/bin/runc -k docker"),
        vec![audit::init_audit_rules],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Auditing the runc binary detects unauthorized replacement or modification of the low-level container runtime.")
    .with_fix("In `/etc/audit/rules.d/docker.rules` add `-w /usr/bin/runc -k docker`, then `augenrules --load`.")
    .register(r);

    check::Check::new(
        "DCK_113",
        "Docker builtin seccomp profile is used",
        Severity::High,
        vec!["container", "docker", "seccomp", "server", "workstation"],
        |ctx| docker::check_docker_info_contains(ctx, "/SecurityOptions", Value::String("name=seccomp,profile=builtin".to_string())),
        vec![docker::init_docker_info],
    )
    .skip_when(docker::skip_no_docker)
    .with_description("Use the builtin seccomp Docker profile to ensure some system calls are restricted within containers.")
    .with_fix("In `/etc/docker/daemon.json` remove `{\"seccomp-profile\": \"unconfined\"}`, or start the daemon without `--seccomp-profile unconfined` flag.")
    .with_link("https://docs.docker.com/reference/cli/dockerd/")
    .register(r);

    check::Check::new(
        "DCK_114",
        "Audit rule for docker containerd shim bin is present",
        Severity::Medium,
        vec![
            "container",
            "docker",
            "audit",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 1.1.15
        |ctx| audit::check_audit_rule(ctx, "-w /usr/bin/containerd-shim -k docker"),
        vec![audit::init_audit_rules],
    )
    .skip_when(docker::skip_no_docker)
    .skip_when(|ctx| !ctx.resolve("/usr/bin/containerd-shim").exists())
    .with_description("Auditing the `containerd-shim` binary, which sits between containerd and each container process, detects its unauthorized replacement or modification.")
    .with_fix("In `/etc/audit/rules.d/docker.rules` add `-w /usr/bin/containerd-shim -k docker`, then `augenrules --load`.")
    .register(r);

    check::Check::new(
        "DCK_115",
        "Audit rule for docker containerd shim runc v1 bin is present",
        Severity::Medium,
        vec![
            "container",
            "docker",
            "audit",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 1.1.16
        |ctx| audit::check_audit_rule(ctx, "-w /usr/bin/containerd-shim-runc-v1 -k docker"),
        vec![audit::init_audit_rules],
    )
    .skip_when(docker::skip_no_docker)
    .skip_when(|ctx| !ctx.resolve("/usr/bin/containerd-shim-runc-v1").exists())
    .with_description("Auditing the `containerd-shim-runc-v1` binary, which sits between containerd and each container process, detects its unauthorized replacement or modification.")
    .with_fix("In `/etc/audit/rules.d/docker.rules` add `-w /usr/bin/containerd-shim-runc-v1 -k docker`, then `augenrules --load`.")
    .register(r);

    check::Check::new(
        "DCK_116",
        "Audit rule for docker containerd shim runc v2 bin is present",
        Severity::Medium,
        vec![
            "container",
            "docker",
            "audit",
            "CIS",
            "server",
            "workstation",
        ], // CIS Docker 1.1.17
        |ctx| audit::check_audit_rule(ctx, "-w /usr/bin/containerd-shim-runc-v2 -k docker"),
        vec![audit::init_audit_rules],
    )
    .skip_when(docker::skip_no_docker)
    .skip_when(|ctx| !ctx.resolve("/usr/bin/containerd-shim-runc-v2").exists())
    .with_description("Auditing the `containerd-shim-runc-v2` binary, which sits between containerd and each container process, detects its unauthorized replacement or modification.")
    .with_fix("In `/etc/audit/rules.d/docker.rules` add `-w /usr/bin/containerd-shim-runc-v2 -k docker`, then `augenrules --load`.")
    .register(r);
}
