use raudit_core::Ctx;
use serde_json::Value;

use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::Path;

use raudit_core::check::{self, State};
use raudit_core::log_debug;

use crate::{mount, ps, utils};

static DOCKER_INFO: State<DockerInfo> = State::new("docker info");
static CONTAINERS: State<Containers> = State::new("docker containers");
static DAEMON_CONFIG: State<DaemonConfig> = State::new("docker daemon config");

const DAEMON_CONFIG_PATH: &str = "/etc/docker/daemon.json";

/// The `docker info` fields the checks use, see [get_docker_info].
type DockerInfo = Value;

/// Running containers, in the shape of `docker container inspect`, key is ID.
type Containers = HashMap<String, Value>;

/// Docker daemon config from `/etc/docker/daemon.json`, empty object if missing.
type DaemonConfig = Value;

/// Skip when the docker is not installed.
pub fn skip_no_docker(ctx: &Ctx) -> bool {
    utils::which(ctx, "docker").is_none()
}

/// A daemon option lookup error, as a message.
fn option_error((_, message): check::CheckReturn) -> String {
    message.unwrap_or_else(|| "failed to read the dockerd options".to_string())
}

/// Last value of a daemon option, from its command line or `daemon.json`.
fn daemon_option(
    ctx: &Ctx,
    flags: &[&str],
    bool_flag: bool,
    key: &str,
) -> Result<Option<String>, String> {
    Ok(daemon_option_values(ctx, flags, bool_flag, key)
        .map_err(option_error)?
        .pop())
}

/// Whether a boolean daemon option is enabled.
fn daemon_flag(ctx: &Ctx, flags: &[&str], key: &str) -> Result<bool, String> {
    Ok(daemon_option(ctx, flags, true, key)?.as_deref() == Some("true"))
}

/// The running `dockerd`, from `/proc`.
struct Dockerd {
    pid: String,
    uid: u32,
    /// `/proc/<pid>/status`
    status: String,
}

/// Find the running `dockerd` in `/proc`.
fn dockerd_process(ctx: &Ctx) -> Option<Dockerd> {
    ctx.read_dir("/proc").ok()?.flatten().find_map(|entry| {
        let status = ctx.read_to_string(entry.path().join("status")).ok()?;
        let field = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
                .map(str::trim)
        };
        if field("Name") != Some("dockerd") {
            return None;
        }
        // real UID, the first field
        let uid = field("Uid")
            .and_then(|uid| uid.split_whitespace().next()?.parse().ok())
            .unwrap_or(0);
        Some(Dockerd {
            pid: entry.file_name().to_string_lossy().into_owned(),
            uid,
            status: status.clone(),
        })
    })
}

/// Variable of the environment of process `pid`.
fn process_env(ctx: &Ctx, pid: &str, name: &str) -> Option<String> {
    let environ = ctx.read(format!("/proc/{}/environ", pid)).ok()?;
    environ.split(|b| *b == 0).find_map(|var| {
        let var = std::str::from_utf8(var).ok()?;
        var.strip_prefix(name)?
            .strip_prefix('=')
            .map(str::to_string)
    })
}

/// Docker root directory, `--data-root` or its default: `/var/lib/docker`, or
/// `$XDG_DATA_HOME/docker` for a rootless daemon.
fn docker_root_dir(ctx: &Ctx, dockerd: Option<&Dockerd>) -> Result<String, String> {
    if let Some(root) = daemon_option(ctx, &["--data-root", "-g", "--graph"], false, "data-root")? {
        return Ok(root);
    }
    if let Some(dockerd) = dockerd
        && dockerd.uid != 0
    {
        let data_home = process_env(ctx, &dockerd.pid, "XDG_DATA_HOME").or_else(|| {
            process_env(ctx, &dockerd.pid, "HOME").map(|home| format!("{}/.local/share", home))
        });
        if let Some(data_home) = data_home {
            return Ok(format!("{}/docker", data_home));
        }
    }
    Ok("/var/lib/docker".to_string())
}

/// Get the parts of `docker info` the checks use, derived like dockerd does
/// from its options (command line and `daemon.json`) and the host, without
/// running `docker info`, a ~40 MB process.
fn get_docker_info(ctx: &Ctx) -> Result<DockerInfo, String> {
    ps::init_proc(ctx);
    init_daemon_config(ctx);

    let dockerd = dockerd_process(ctx).ok_or("no dockerd process found")?;
    let root_dir = docker_root_dir(ctx, Some(&dockerd))?;

    let driver = daemon_option(ctx, &["-s", "--storage-driver"], false, "storage-driver")?
        .unwrap_or_else(|| "overlay2".to_string());

    let authorization = daemon_option_values(
        ctx,
        &["--authorization-plugin"],
        false,
        "authorization-plugins",
    )
    .map_err(option_error)?;

    let mut security_options = Vec::new();
    if ctx
        .read_to_string("/sys/module/apparmor/parameters/enabled")
        .is_ok_and(|v| v.starts_with('Y'))
    {
        security_options.push("name=apparmor".to_string());
    }
    // seccomp is supported when the kernel reports it for processes
    if dockerd.status.contains("\nSeccomp:") {
        let profile = match daemon_option(ctx, &["--seccomp-profile"], false, "seccomp-profile")?
            .as_deref()
        {
            None | Some("") | Some("builtin") => "builtin",
            Some("unconfined") => "unconfined",
            Some(_) => "custom",
        };
        security_options.push(format!("name=seccomp,profile={}", profile));
    }
    if daemon_flag(ctx, &["--selinux-enabled"], "selinux-enabled")? {
        security_options.push("name=selinux".to_string());
    }
    if daemon_option(ctx, &["--userns-remap"], false, "userns-remap")?
        .is_some_and(|v| !v.is_empty())
    {
        security_options.push("name=userns".to_string());
    }
    if dockerd.uid != 0 {
        security_options.push("name=rootless".to_string());
    }
    if ctx.metadata("/sys/fs/cgroup/cgroup.controllers").is_ok()
        && daemon_option(
            ctx,
            &["--default-cgroupns-mode"],
            false,
            "default-cgroupns-mode",
        )?
        .as_deref()
            != Some("host")
    {
        security_options.push("name=cgroupns".to_string());
    }
    if daemon_flag(ctx, &["--no-new-privileges"], "no-new-privileges")? {
        security_options.push("name=no-new-privileges".to_string());
    }

    // only managers hold the raft store of the swarm
    let swarm_manager = ctx
        .metadata(Path::new(&root_dir).join("swarm/raft"))
        .is_ok_and(|m| m.is_dir());

    Ok(serde_json::json!({
        "Driver": driver,
        "DockerRootDir": root_dir,
        "Plugins": {
            "Authorization": if authorization.is_empty() { Value::Null } else { authorization.into() },
        },
        "SecurityOptions": security_options,
        "LiveRestoreEnabled": daemon_flag(ctx, &["--live-restore"], "live-restore")?,
        "ExperimentalBuild": daemon_flag(ctx, &["--experimental"], "experimental")?,
        "Swarm": { "ControlAvailable": swarm_manager },
    }))
}

/// Init docker info from the daemon options and the host.
pub fn init_docker_info(ctx: &Ctx) {
    DOCKER_INFO.init(ctx, || get_docker_info(ctx));
}

/// Read `/etc/docker/daemon.json`, a missing file is an empty config.
fn get_daemon_config(ctx: &Ctx) -> Result<DaemonConfig, String> {
    match ctx.read_to_string(DAEMON_CONFIG_PATH) {
        Ok(content) => parse_daemon_config(&content),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Value::Object(Default::default())),
        Err(e) => Err(format!("failed to read `{}`: {}", DAEMON_CONFIG_PATH, e)),
    }
}

fn parse_daemon_config(content: &str) -> Result<DaemonConfig, String> {
    if content.trim().is_empty() {
        return Ok(Value::Object(Default::default()));
    }
    serde_json::from_str(content)
        .map_err(|e| format!("failed to parse `{}`: {}", DAEMON_CONFIG_PATH, e))
}

/// Init docker daemon config by reading `/etc/docker/daemon.json`.
pub fn init_daemon_config(ctx: &Ctx) {
    DAEMON_CONFIG.init(ctx, || get_daemon_config(ctx));
}

/// The `docker inspect` fields of a container, from the files dockerd keeps
/// it in: `config.v2.json` and `hostconfig.json`. `None` when not running.
fn read_container(ctx: &Ctx, dir: &Path) -> Result<Option<Value>, String> {
    let read = |name: &str| -> Result<Value, String> {
        let path = dir.join(name);
        let content = ctx
            .read_to_string(&path)
            .map_err(|e| format!("failed to read `{}`: {}", path.display(), e))?;
        serde_json::from_str(&content)
            .map_err(|e| format!("failed to parse `{}`: {}", path.display(), e))
    };

    let mut config = read("config.v2.json")?;
    if config["State"]["Running"] != Value::Bool(true) {
        return Ok(None);
    }

    let mounts: Vec<Value> = config["MountPoints"]
        .as_object()
        .map(|mounts| mounts.values().cloned().collect())
        .unwrap_or_default();

    let id = config["ID"].take();
    Ok(Some(serde_json::json!({
        "Id": id,
        "Config": config["Config"].take(),
        "AppArmorProfile": config["AppArmorProfile"].take(),
        "Mounts": mounts,
        "HostConfig": read("hostconfig.json")?,
    })))
}

/// Get the running containers from the files of the docker root directory,
/// what `docker ps` then `docker inspect` would return, without running the
/// docker client, a ~40 MB process.
fn get_containers_inspect(ctx: &Ctx) -> Result<Containers, String> {
    ps::init_proc(ctx);
    init_daemon_config(ctx);

    let dockerd = dockerd_process(ctx).ok_or("no dockerd process found")?;
    let dir = Path::new(&docker_root_dir(ctx, Some(&dockerd))?).join("containers");
    let entries = ctx
        .read_dir(&dir)
        .map_err(|e| format!("failed to read `{}`: {}", dir.display(), e))?;

    let mut containers = Containers::new();
    for entry in entries.flatten() {
        if let Some(container) = read_container(ctx, &entry.path())? {
            let id = container["Id"].as_str().unwrap_or_default().to_string();
            containers.insert(id, container);
        }
    }

    Ok(containers)
}

/// Init the running containers from the files of the docker root directory.
pub fn init_containers_inspect(ctx: &Ctx) {
    CONTAINERS.init(ctx, || get_containers_inspect(ctx));
}

/// Check a configuration from Docker, the pointer are defined by RFC6901.
pub fn check_docker_info(ctx: &Ctx, pointer: &str, expected: Value) -> check::CheckReturn {
    DOCKER_INFO.with(ctx, |docker_info| match docker_info.pointer(pointer) {
        Some(val) => {
            if *val != expected {
                (
                    check::CheckState::Fail,
                    Some(format!("{:?} != {:?}", val, expected)),
                )
            } else {
                (check::CheckState::Pass, None)
            }
        }
        None => (
            check::CheckState::Warning,
            Some(format!("pointer `{}` not found", pointer)),
        ),
    })
}

/// Check a configuration from Docker is not equal (_ne), the pointer are
/// defined by RFC6901.
pub fn check_docker_info_ne(ctx: &Ctx, pointer: &str, expected: Value) -> check::CheckReturn {
    DOCKER_INFO.with(ctx, |docker_info| match docker_info.pointer(pointer) {
        Some(val) => {
            if *val == expected {
                (check::CheckState::Fail, None)
            } else {
                (
                    check::CheckState::Pass,
                    Some(format!("{:?} != {:?}", val, expected)),
                )
            }
        }
        None => (
            check::CheckState::Warning,
            Some(format!("pointer `{}` not found", pointer)),
        ),
    })
}

/// Check a configuration from Docker to contain a value, the pointer are
/// defined by RFC6901.
pub fn check_docker_info_contains(ctx: &Ctx, pointer: &str, expected: Value) -> check::CheckReturn {
    DOCKER_INFO.with(ctx, |docker_info| {
        if let Some(Value::Array(arr)) = docker_info.pointer(pointer) {
            if arr.contains(&expected) {
                (check::CheckState::Pass, None)
            } else {
                (
                    check::CheckState::Fail,
                    Some(format!("does not contain {:?}", expected)),
                )
            }
        } else {
            (
                check::CheckState::Warning,
                Some(format!("pointer `{}` not found", pointer)),
            )
        }
    })
}

/// Check that Docker security options contain one starting with `prefix`
/// (e.g. `name=userns`), options can carry extra fields after the name.
pub fn check_docker_security_option(ctx: &Ctx, prefix: &str) -> check::CheckReturn {
    DOCKER_INFO.with(ctx, |docker_info| {
        match docker_info["SecurityOptions"].as_array() {
            Some(opts) => {
                let found = opts
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|o| o == prefix || o.starts_with(&format!("{},", prefix)));
                if found {
                    (check::CheckState::Pass, None)
                } else {
                    (
                        check::CheckState::Fail,
                        Some(format!("missing security option {}", prefix)),
                    )
                }
            }
            None => (
                check::CheckState::Warning,
                Some("pointer `/SecurityOptions` not found".to_string()),
            ),
        }
    })
}

/// Check that the Docker root directory (`DockerRootDir`, usually
/// `/var/lib/docker`) is a separate mount point.
///
/// Requires `init_docker_info` and `mount::init_mounts`.
pub fn check_root_dir_mount(ctx: &Ctx) -> check::CheckReturn {
    let root_dir = match DOCKER_INFO.get(ctx) {
        Ok(info) => info["DockerRootDir"]
            .as_str()
            .unwrap_or("/var/lib/docker")
            .to_string(),
        Err(err) => return err,
    };
    mount::check_mount_present(ctx, &root_dir)
}

/// Option values from a daemon command line: every value of `flags`
/// (`--flag value`, `--flag=value`, or `--flag` alone for boolean flags).
fn cmdline_option_values(cmd: &[String], flags: &[&str], bool_flag: bool) -> Vec<String> {
    let mut values = Vec::new();
    let mut iter = cmd.iter().peekable();
    while let Some(arg) = iter.next() {
        for flag in flags {
            if let Some(v) = arg.strip_prefix(&format!("{}=", flag)) {
                values.push(v.to_string());
            } else if arg == flag {
                if bool_flag {
                    values.push("true".to_string());
                } else if let Some(v) = iter.next() {
                    values.push(v.clone());
                }
            }
        }
    }
    values
}

/// Option values from a daemon config key, arrays are flattened.
fn config_option_values(config: &Value, key: &str) -> Vec<String> {
    fn to_string(v: &Value) -> String {
        match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        }
    }
    match config.get(key) {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(arr)) => arr.iter().map(to_string).collect(),
        Some(v) => vec![to_string(v)],
    }
}

/// Get a daemon option values, from the `dockerd` command line flags and
/// from `/etc/docker/daemon.json` (dockerd refuses to start when both set
/// the same option, so they are simply merged).
///
/// Requires `ps::init_proc` and `init_daemon_config`.
fn daemon_option_values(
    ctx: &Ctx,
    flags: &[&str],
    bool_flag: bool,
    key: &str,
) -> Result<Vec<String>, check::CheckReturn> {
    let cmd = ps::get_proc_flags(ctx, "dockerd")?;
    let config = DAEMON_CONFIG.get(ctx)?;
    let mut values = cmdline_option_values(&cmd, flags, bool_flag);
    values.extend(config_option_values(config, key));
    Ok(values)
}

/// Check that a daemon option is set to `expected`, `default` is used when
/// the option is set neither on the command line nor in `daemon.json`.
pub fn check_daemon_option(
    ctx: &Ctx,
    flags: &[&str],
    bool_flag: bool,
    key: &str,
    default: &str,
    expected: &str,
) -> check::CheckReturn {
    let values = match daemon_option_values(ctx, flags, bool_flag, key) {
        Ok(v) => v,
        Err(err) => return err,
    };
    let value = values.last().map(String::as_str).unwrap_or(default);
    if value == expected {
        (check::CheckState::Pass, None)
    } else {
        (
            check::CheckState::Fail,
            Some(format!("{} = {} != {}", key, value, expected)),
        )
    }
}

/// Check that no value of a daemon option matches `forbidden`.
pub fn check_daemon_option_not(
    ctx: &Ctx,
    flags: &[&str],
    bool_flag: bool,
    key: &str,
    forbidden: fn(&str) -> bool,
) -> check::CheckReturn {
    let values = match daemon_option_values(ctx, flags, bool_flag, key) {
        Ok(v) => v,
        Err(err) => return err,
    };
    let bad: Vec<String> = values.into_iter().filter(|v| forbidden(v)).collect();
    if bad.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        (
            check::CheckState::Fail,
            Some(format!("{} = {}", key, bad.join(", "))),
        )
    }
}

/// TCP addresses the daemon listens on.
fn daemon_tcp_hosts(ctx: &Ctx) -> Result<Vec<String>, check::CheckReturn> {
    Ok(
        daemon_option_values(ctx, &["-H", "--host"], false, "hosts")?
            .into_iter()
            .filter(|h| h.starts_with("tcp://"))
            .collect(),
    )
}

/// Ensure TLS client verification is enabled when the daemon listens on TCP.
///
/// Requires `ps::init_proc` and `init_daemon_config`.
pub fn check_daemon_tcp_tls(ctx: &Ctx) -> check::CheckReturn {
    let tcp = match daemon_tcp_hosts(ctx) {
        Ok(v) => v,
        Err(err) => return err,
    };
    if tcp.is_empty() {
        return (
            check::CheckState::Pass,
            Some("not listening on TCP".to_string()),
        );
    }
    match daemon_option_values(ctx, &["--tlsverify"], true, "tlsverify") {
        Ok(v) if v.last().map(String::as_str) == Some("true") => (check::CheckState::Pass, None),
        Ok(_) => (
            check::CheckState::Fail,
            Some(format!("listening on {} without tlsverify", tcp.join(", "))),
        ),
        Err(err) => err,
    }
}

/// Go `major.minor` release a binary was built with, from its build info:
/// the `\xff Go buildinf:` header followed, since Go 1.18, by the inline
/// version string such as `go1.24.3`.
pub fn go_build_version(content: &[u8]) -> Option<(u32, u32)> {
    const MAGIC: &[u8] = b"\xff Go buildinf:";
    let start = content.windows(MAGIC.len()).position(|w| w == MAGIC)?;
    let header = &content[start..content.len().min(start + 96)];
    (0..header.len()).find_map(|i| {
        let rest = header[i..].strip_prefix(b"go")?;
        let (major, rest) = leading_number(rest)?;
        let (minor, _) = leading_number(rest.strip_prefix(b".")?)?;
        Some((major, minor))
    })
}

/// The decimal number `bytes` starts with, and the bytes after it.
fn leading_number(bytes: &[u8]) -> Option<(u32, &[u8])> {
    let len = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    let number = std::str::from_utf8(&bytes[..len]).ok()?.parse().ok()?;
    Some((number, &bytes[len..]))
}

/// Ensure the daemon TLS socket offers the post-quantum `X25519MLKEM768`
/// key exchange: Go enables it by default since 1.24.
///
/// Requires `ps::init_proc` and `init_daemon_config`.
pub fn check_daemon_tls_pqc(ctx: &Ctx) -> check::CheckReturn {
    let tcp = match daemon_tcp_hosts(ctx) {
        Ok(v) => v,
        Err(err) => return err,
    };
    if tcp.is_empty() {
        return (
            check::CheckState::Pass,
            Some("not listening on TCP".to_string()),
        );
    }
    let Some(dockerd) = utils::which(ctx, "dockerd") else {
        return (
            check::CheckState::Warning,
            Some("dockerd not found".to_string()),
        );
    };
    let content = match ctx.read(&dockerd) {
        Ok(c) => c,
        Err(e) => {
            return (
                check::CheckState::Warning,
                Some(format!("failed to read `{}`: {}", dockerd.display(), e)),
            );
        }
    };
    match go_build_version(&content) {
        Some(version) if version >= (1, 24) => (
            check::CheckState::Pass,
            Some(format!("built with go{}.{}", version.0, version.1)),
        ),
        Some(version) => (
            check::CheckState::Fail,
            Some(format!(
                "built with go{}.{}, no ML-KEM key exchange before Go 1.24",
                version.0, version.1
            )),
        ),
        None => (
            check::CheckState::Warning,
            Some("Go version of dockerd not found".to_string()),
        ),
    }
}

/// Run `is_bad` on every running container, fail with the list of IDs (and
/// reason) of the containers that match.
fn failing_containers(
    ctx: &Ctx,
    name: &str,
    is_bad: impl Fn(&Value) -> Option<String>,
) -> check::CheckReturn {
    CONTAINERS.with(ctx, |containers| {
        if containers.is_empty() {
            return (check::CheckState::Pass, Some("no containers".to_string()));
        }

        let mut bad: Vec<String> = containers
            .iter()
            .filter_map(|(id, container)| {
                let short = id.get(..12).unwrap_or(id);
                is_bad(container).map(|reason| {
                    if reason.is_empty() {
                        short.to_string()
                    } else {
                        format!("{} ({})", short, reason)
                    }
                })
            })
            .collect();
        bad.sort();

        if bad.is_empty() {
            (check::CheckState::Pass, None)
        } else {
            log_debug!("containers {}: {:?}", name, bad);
            (check::CheckState::Fail, Some(bad.join(", ")))
        }
    })
}

/// Ensure containers are not started with `--privileged` flag.
///
/// Check manually with:
/// docker container inspect --format '{{.Id}}={{.HostConfig.Privileged}}' <id>
pub fn docker_not_privileged(ctx: &Ctx) -> check::CheckReturn {
    failing_containers(ctx, "privileged", |c| {
        (c["HostConfig"]["Privileged"] == Value::Bool(true)).then(String::new)
    })
}

/// Ensure containers capabilities are dropped.
///
/// Start containers with `--cap-drop=all` to remove all capabilities.
/// check manually with:
/// docker container inspect --format '{{.Id}}={{.HostConfig.CapDrop}}' <id>
pub fn docker_cap_drop(ctx: &Ctx) -> check::CheckReturn {
    failing_containers(ctx, "without cap drop all", |c| {
        let all = c["HostConfig"]["CapDrop"].as_array().is_some_and(|caps| {
            caps.iter()
                .any(|cap| cap.as_str().is_some_and(|s| s.eq_ignore_ascii_case("ALL")))
        });
        (!all).then(String::new)
    })
}

/// Return true if a container `User` value is root (empty means the image
/// default, which is root unless the image sets `USER`).
fn is_root_user(user: &str) -> bool {
    let name = user.split(':').next().unwrap_or_default();
    matches!(name, "" | "0" | "root")
}

/// Ensure all containers are running with non-root user.
///
/// check manually with:
/// docker container inspect --format '{{.Id}}={{.Config.User}}' <id>
pub fn docker_container_user(ctx: &Ctx) -> check::CheckReturn {
    failing_containers(ctx, "running as root", |c| {
        let user = c["Config"]["User"].as_str().unwrap_or_default();
        is_root_user(user).then(String::new)
    })
}

/// Ensure containers root filesystem is mounted as read-only.
///
/// Start containers with `--read-only` flag.
/// Check manually with:
/// docker container inspect --format '{{.Id}}={{.HostConfig.ReadonlyRootfs}}' <id>
pub fn docker_readonly_rootfs(ctx: &Ctx) -> check::CheckReturn {
    failing_containers(ctx, "without read-only rootfs", |c| {
        (c["HostConfig"]["ReadonlyRootfs"] != Value::Bool(true)).then(String::new)
    })
}

/// Ensure the Docker socket is not mounted inside containers.
pub fn docker_socket_not_mounted(ctx: &Ctx) -> check::CheckReturn {
    failing_containers(ctx, "with docker socket mounted", |c| {
        c["Mounts"].as_array().and_then(|mounts| {
            mounts
                .iter()
                .filter_map(|m| m["Source"].as_str())
                .find(|s| s.ends_with("/docker.sock") || s.ends_with("/containerd.sock"))
                .map(String::from)
        })
    })
}

/// Return the container security options (`--security-opt`).
fn security_opts(c: &Value) -> Vec<&str> {
    c["HostConfig"]["SecurityOpt"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// Ensure containers are not running with an unconfined AppArmor profile.
pub fn docker_apparmor_confined(ctx: &Ctx) -> check::CheckReturn {
    failing_containers(ctx, "without apparmor", |c| {
        let unconfined = c["AppArmorProfile"].as_str() == Some("unconfined")
            || security_opts(c)
                .iter()
                .any(|o| matches!(*o, "apparmor=unconfined" | "apparmor:unconfined"));
        unconfined.then(String::new)
    })
}

/// Ensure containers are not running with an unconfined seccomp profile.
pub fn docker_seccomp_confined(ctx: &Ctx) -> check::CheckReturn {
    failing_containers(ctx, "without seccomp", |c| {
        security_opts(c)
            .iter()
            .any(|o| matches!(*o, "seccomp=unconfined" | "seccomp:unconfined"))
            .then(String::new)
    })
}

/// Return true if a published port is bound to all interfaces.
fn is_wildcard_ip(ip: &str) -> bool {
    matches!(ip, "" | "0.0.0.0" | "::" | "[::]")
}

/// Ensure published ports, other than 80 and 443, are only bound to a
/// specific address (e.g. `127.0.0.1`), not to all interfaces.
pub fn docker_ports_bound_to_host_ip(ctx: &Ctx) -> check::CheckReturn {
    failing_containers(ctx, "with ports on all interfaces", |c| {
        let bindings = c["HostConfig"]["PortBindings"].as_object()?;
        let mut ports: Vec<String> = bindings
            .values()
            .filter_map(Value::as_array)
            .flatten()
            .filter(|b| is_wildcard_ip(b["HostIp"].as_str().unwrap_or_default()))
            .filter_map(|b| b["HostPort"].as_str())
            .filter(|p| !matches!(*p, "80" | "443"))
            .map(String::from)
            .collect();
        ports.sort();
        ports.dedup();
        (!ports.is_empty()).then(|| ports.join(" "))
    })
}

/// Ensure a memory limit is set on containers (`--memory`).
pub fn docker_memory_limit(ctx: &Ctx) -> check::CheckReturn {
    failing_containers(ctx, "without memory limit", |c| {
        (c["HostConfig"]["Memory"].as_i64().unwrap_or(0) <= 0).then(String::new)
    })
}

/// Ensure a CPU limit is set on containers (`--cpus`, `--cpu-quota` or
/// `--cpu-shares`).
pub fn docker_cpu_limit(ctx: &Ctx) -> check::CheckReturn {
    failing_containers(ctx, "without cpu limit", |c| {
        let hc = &c["HostConfig"];
        let set = |k: &str| hc[k].as_i64().unwrap_or(0) > 0;
        (!(set("NanoCpus") || set("CpuQuota") || set("CpuShares"))).then(String::new)
    })
}

/// Ensure a PIDs limit is set on containers (`--pids-limit`).
pub fn docker_pids_limit(ctx: &Ctx) -> check::CheckReturn {
    failing_containers(ctx, "without pids limit", |c| {
        (c["HostConfig"]["PidsLimit"].as_i64().unwrap_or(0) <= 0).then(String::new)
    })
}

/// Ensure containers do not share the host cgroup namespace.
pub fn docker_cgroupns_private(ctx: &Ctx) -> check::CheckReturn {
    failing_containers(ctx, "with host cgroup namespace", |c| {
        (c["HostConfig"]["CgroupnsMode"].as_str() == Some("host")).then(String::new)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_go_build_version() {
        let mut binary = b"\x7fELF....".to_vec();
        binary.extend_from_slice(b"\xff Go buildinf:\x08\x02");
        binary.extend_from_slice(&[0u8; 16]);
        binary.extend_from_slice(b"\x09go1.24.3\x00");
        assert_eq!(go_build_version(&binary), Some((1, 24)));
        assert_eq!(go_build_version(b"no build info go1.24"), None);
        // `go` not followed by a version is skipped
        let mut binary = b"\xff Go buildinf:\x08\x02gopher\x09go1.22.1".to_vec();
        binary.push(0);
        assert_eq!(go_build_version(&binary), Some((1, 22)));
    }

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn test_cmdline_option_values() {
        let cmd = args(
            "/usr/bin/dockerd -H fd:// --host=tcp://0.0.0.0:2376 --icc=false --live-restore -l debug",
        );
        assert_eq!(
            cmdline_option_values(&cmd, &["-H", "--host"], false),
            vec!["fd://", "tcp://0.0.0.0:2376"]
        );
        assert_eq!(cmdline_option_values(&cmd, &["--icc"], true), vec!["false"]);
        assert_eq!(
            cmdline_option_values(&cmd, &["--live-restore"], true),
            vec!["true"]
        );
        assert_eq!(
            cmdline_option_values(&cmd, &["--log-level", "-l"], false),
            vec!["debug"]
        );
        assert!(cmdline_option_values(&cmd, &["--experimental"], true).is_empty());
    }

    #[test]
    fn test_config_option_values() {
        let config = parse_daemon_config(
            r#"{"icc": false, "log-level": "info", "insecure-registries": ["a:5000", "b"]}"#,
        )
        .unwrap();
        assert_eq!(config_option_values(&config, "icc"), vec!["false"]);
        assert_eq!(config_option_values(&config, "log-level"), vec!["info"]);
        assert_eq!(
            config_option_values(&config, "insecure-registries"),
            vec!["a:5000", "b"]
        );
        assert!(config_option_values(&config, "hosts").is_empty());
        assert!(
            parse_daemon_config("  \n")
                .unwrap()
                .as_object()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn test_is_root_user() {
        assert!(is_root_user(""));
        assert!(is_root_user("0"));
        assert!(is_root_user("root"));
        assert!(is_root_user("0:0"));
        assert!(!is_root_user("1000"));
        assert!(!is_root_user("app:app"));
    }

    #[test]
    fn test_read_container() {
        let ctx = &raudit_core::Ctx::new();
        let dir = std::env::temp_dir().join(format!("raudit-docker-test-{}", std::process::id()));
        let running = dir.join("running");
        let stopped = dir.join("stopped");
        std::fs::create_dir_all(&running).unwrap();
        std::fs::create_dir_all(&stopped).unwrap();
        std::fs::write(
            running.join("config.v2.json"),
            r#"{"ID": "abc", "State": {"Running": true}, "Config": {"User": "1000"},
                "AppArmorProfile": "docker-default",
                "MountPoints": {"/var/run/docker.sock": {"Source": "/run/docker.sock"}}}"#,
        )
        .unwrap();
        std::fs::write(
            running.join("hostconfig.json"),
            r#"{"Privileged": false, "ReadonlyRootfs": true}"#,
        )
        .unwrap();
        std::fs::write(
            stopped.join("config.v2.json"),
            r#"{"ID": "def", "State": {"Running": false}}"#,
        )
        .unwrap();

        let c = read_container(ctx, &running).unwrap().unwrap();
        assert_eq!(c["Id"], "abc");
        assert_eq!(c["Config"]["User"], "1000");
        assert_eq!(c["AppArmorProfile"], "docker-default");
        assert_eq!(c["Mounts"][0]["Source"], "/run/docker.sock");
        assert_eq!(c["HostConfig"]["ReadonlyRootfs"], Value::Bool(true));
        assert!(read_container(ctx, &stopped).unwrap().is_none());

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
