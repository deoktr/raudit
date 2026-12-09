/*
 * rAudit, a Linux security auditing toolkit
 * Copyright (C) 2024 - 2025  deoktr
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

use raudit_core::rootfs;
use serde_json::Value;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::process;
use std::process::Stdio;

use crate::{mount, ps, utils};
use raudit_core::check::{self, State};
use raudit_core::log_debug;

static DOCKER_INFO: State<DockerInfo> = State::new("docker info");
static CONTAINERS: State<Containers> = State::new("docker containers");
static DAEMON_CONFIG: State<DaemonConfig> = State::new("docker daemon config");

const DAEMON_CONFIG_PATH: &str = "/etc/docker/daemon.json";

/// Docker info from `docker info -f json`.
type DockerInfo = Value;

/// Docker containers config from `docker container inspect <ids>`, key is ID.
type Containers = HashMap<String, Value>;

/// Docker daemon config from `/etc/docker/daemon.json`, empty object if missing.
type DaemonConfig = Value;

/// Skip when the docker is not installed.
pub fn skip_no_docker() -> bool {
    utils::which("docker").is_none()
}

/// Get docker info by running `docker info -f json`.
fn get_docker_info() -> Result<DockerInfo, String> {
    rootfs::live()?;
    let mut cmd = process::Command::new("docker");
    cmd.stdin(Stdio::null());
    cmd.args(vec!["info", "-f", "json"]);

    let output = cmd
        .output()
        .map_err(|e| format!("failed to run `docker info -f json`: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();

        return Err(if stderr.is_empty() {
            format!("`docker info -f json` {}", output.status)
        } else {
            format!("`docker info -f json` {}: {}", output.status, stderr)
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout)
        .map_err(|e| format!("failed to parse `docker info -f json` stdout: {}", e))
}

/// Init docker info by running `docker info -f json`.
pub fn init_docker_info() {
    DOCKER_INFO.init(get_docker_info);
}

/// Read `/etc/docker/daemon.json`, a missing file is an empty config.
fn get_daemon_config() -> Result<DaemonConfig, String> {
    match rootfs::read_to_string(DAEMON_CONFIG_PATH) {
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
pub fn init_daemon_config() {
    DAEMON_CONFIG.init(get_daemon_config);
}

/// Get container inspect by running `docker ps --format '{{.ID}}'` and
/// then `docker container inspect <ids>`.
fn get_containers_inspect() -> Result<Containers, String> {
    rootfs::live()?;
    let mut docker_ps = process::Command::new("docker");
    docker_ps.stdin(Stdio::null());
    docker_ps.args(vec!["ps", "--format", "{{.ID}}"]);

    let output = docker_ps
        .output()
        .map_err(|e| format!("failed to run `docker ps --format \"{{.ID}}\"`: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();

        return Err(if stderr.is_empty() {
            format!("`docker ps --format \"{{.ID}}\"` {}", output.status)
        } else {
            format!(
                "`docker ps --format \"{{.ID}}\"` {}: {}",
                output.status, stderr
            )
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let ids: Vec<&str> = stdout.lines().collect();

    if ids.is_empty() {
        return Ok(Containers::new());
    }

    let mut docker_inspect = process::Command::new("docker");
    docker_inspect.stdin(Stdio::null());

    let mut args: Vec<&str> = vec!["inspect"];
    args.extend(ids);
    docker_inspect.args(args.clone());

    let output = docker_inspect
        .output()
        .map_err(|e| format!("failed to run `docker {}`: {}", args.join(" "), e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();

        return Err(if stderr.is_empty() {
            format!("`docker {}` {}", args.join(" "), output.status)
        } else {
            format!("`docker {}` {}: {}", args.join(" "), output.status, stderr)
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let inspect: Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("failed to parse `docker {}`: {}", args.join(" "), e))?;

    let inspects = match inspect.as_array() {
        Some(i) => i,
        None => {
            return Err(format!(
                "failed to parse `docker {}`: not a json array",
                args.join(" ")
            ));
        }
    };

    let mut containers: Containers = Containers::new();
    for container in inspects {
        let id = container["Id"].as_str().unwrap_or_default().to_string();
        containers.insert(id, container.clone());
    }

    Ok(containers)
}

/// Init container inspect by running `docker ps --format '{{.ID}}'` and
/// then `docker container inspect <ids>`.
pub fn init_containers_inspect() {
    CONTAINERS.init(get_containers_inspect);
}

/// Check a configuration from Docker, the pointer are defined by RFC6901.
pub fn check_docker_info(pointer: &str, expected: Value) -> check::CheckReturn {
    DOCKER_INFO.with(|docker_info| match docker_info.pointer(pointer) {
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
pub fn check_docker_info_ne(pointer: &str, expected: Value) -> check::CheckReturn {
    DOCKER_INFO.with(|docker_info| match docker_info.pointer(pointer) {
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
pub fn check_docker_info_contains(pointer: &str, expected: Value) -> check::CheckReturn {
    DOCKER_INFO.with(|docker_info| {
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
pub fn check_docker_security_option(prefix: &str) -> check::CheckReturn {
    DOCKER_INFO.with(
        |docker_info| match docker_info["SecurityOptions"].as_array() {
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
        },
    )
}

/// Check that the Docker root directory (`DockerRootDir`, usually
/// `/var/lib/docker`) is a separate mount point.
///
/// Requires `init_docker_info` and `mount::init_mounts`.
pub fn check_root_dir_mount() -> check::CheckReturn {
    let root_dir = match DOCKER_INFO.get() {
        Ok(info) => info["DockerRootDir"]
            .as_str()
            .unwrap_or("/var/lib/docker")
            .to_string(),
        Err(err) => return err,
    };
    mount::check_mount_present(&root_dir)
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
    flags: &[&str],
    bool_flag: bool,
    key: &str,
) -> Result<Vec<String>, check::CheckReturn> {
    let cmd = ps::get_proc_flags("dockerd")?;
    let config = DAEMON_CONFIG.get()?;
    let mut values = cmdline_option_values(&cmd, flags, bool_flag);
    values.extend(config_option_values(config, key));
    Ok(values)
}

/// Check that a daemon option is set to `expected`, `default` is used when
/// the option is set neither on the command line nor in `daemon.json`.
pub fn check_daemon_option(
    flags: &[&str],
    bool_flag: bool,
    key: &str,
    default: &str,
    expected: &str,
) -> check::CheckReturn {
    let values = match daemon_option_values(flags, bool_flag, key) {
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
    flags: &[&str],
    bool_flag: bool,
    key: &str,
    forbidden: fn(&str) -> bool,
) -> check::CheckReturn {
    let values = match daemon_option_values(flags, bool_flag, key) {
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
fn daemon_tcp_hosts() -> Result<Vec<String>, check::CheckReturn> {
    Ok(daemon_option_values(&["-H", "--host"], false, "hosts")?
        .into_iter()
        .filter(|h| h.starts_with("tcp://"))
        .collect())
}

/// Ensure TLS client verification is enabled when the daemon listens on TCP.
///
/// Requires `ps::init_proc` and `init_daemon_config`.
pub fn check_daemon_tcp_tls() -> check::CheckReturn {
    let tcp = match daemon_tcp_hosts() {
        Ok(v) => v,
        Err(err) => return err,
    };
    if tcp.is_empty() {
        return (
            check::CheckState::Pass,
            Some("not listening on TCP".to_string()),
        );
    }
    match daemon_option_values(&["--tlsverify"], true, "tlsverify") {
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
    let pattern = regex::bytes::Regex::new(r"go(\d+)\.(\d+)").ok()?;
    let found = pattern.captures(header)?;
    let number = |i: usize| std::str::from_utf8(&found[i]).ok()?.parse().ok();
    Some((number(1)?, number(2)?))
}

/// Ensure the daemon TLS socket offers the post-quantum `X25519MLKEM768`
/// key exchange: Go enables it by default since 1.24.
///
/// Requires `ps::init_proc` and `init_daemon_config`.
pub fn check_daemon_tls_pqc() -> check::CheckReturn {
    let tcp = match daemon_tcp_hosts() {
        Ok(v) => v,
        Err(err) => return err,
    };
    if tcp.is_empty() {
        return (
            check::CheckState::Pass,
            Some("not listening on TCP".to_string()),
        );
    }
    let Some(dockerd) = utils::which("dockerd") else {
        return (
            check::CheckState::Warning,
            Some("dockerd not found".to_string()),
        );
    };
    let content = match rootfs::read(&dockerd) {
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
fn failing_containers(name: &str, is_bad: impl Fn(&Value) -> Option<String>) -> check::CheckReturn {
    CONTAINERS.with(|containers| {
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
pub fn docker_not_privileged() -> check::CheckReturn {
    failing_containers("privileged", |c| {
        (c["HostConfig"]["Privileged"] == Value::Bool(true)).then(String::new)
    })
}

/// Ensure containers capabilities are dropped.
///
/// Start containers with `--cap-drop=all` to remove all capabilities.
/// check manually with:
/// docker container inspect --format '{{.Id}}={{.HostConfig.CapDrop}}' <id>
pub fn docker_cap_drop() -> check::CheckReturn {
    failing_containers("without cap drop all", |c| {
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
pub fn docker_container_user() -> check::CheckReturn {
    failing_containers("running as root", |c| {
        let user = c["Config"]["User"].as_str().unwrap_or_default();
        is_root_user(user).then(String::new)
    })
}

/// Ensure containers root filesystem is mounted as read-only.
///
/// Start containers with `--read-only` flag.
/// Check manually with:
/// docker container inspect --format '{{.Id}}={{.HostConfig.ReadonlyRootfs}}' <id>
pub fn docker_readonly_rootfs() -> check::CheckReturn {
    failing_containers("without read-only rootfs", |c| {
        (c["HostConfig"]["ReadonlyRootfs"] != Value::Bool(true)).then(String::new)
    })
}

/// Ensure the Docker socket is not mounted inside containers.
pub fn docker_socket_not_mounted() -> check::CheckReturn {
    failing_containers("with docker socket mounted", |c| {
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
pub fn docker_apparmor_confined() -> check::CheckReturn {
    failing_containers("without apparmor", |c| {
        let unconfined = c["AppArmorProfile"].as_str() == Some("unconfined")
            || security_opts(c)
                .iter()
                .any(|o| matches!(*o, "apparmor=unconfined" | "apparmor:unconfined"));
        unconfined.then(String::new)
    })
}

/// Ensure containers are not running with an unconfined seccomp profile.
pub fn docker_seccomp_confined() -> check::CheckReturn {
    failing_containers("without seccomp", |c| {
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
pub fn docker_ports_bound_to_host_ip() -> check::CheckReturn {
    failing_containers("with ports on all interfaces", |c| {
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
pub fn docker_memory_limit() -> check::CheckReturn {
    failing_containers("without memory limit", |c| {
        (c["HostConfig"]["Memory"].as_i64().unwrap_or(0) <= 0).then(String::new)
    })
}

/// Ensure a CPU limit is set on containers (`--cpus`, `--cpu-quota` or
/// `--cpu-shares`).
pub fn docker_cpu_limit() -> check::CheckReturn {
    failing_containers("without cpu limit", |c| {
        let hc = &c["HostConfig"];
        let set = |k: &str| hc[k].as_i64().unwrap_or(0) > 0;
        (!(set("NanoCpus") || set("CpuQuota") || set("CpuShares"))).then(String::new)
    })
}

/// Ensure a PIDs limit is set on containers (`--pids-limit`).
pub fn docker_pids_limit() -> check::CheckReturn {
    failing_containers("without pids limit", |c| {
        (c["HostConfig"]["PidsLimit"].as_i64().unwrap_or(0) <= 0).then(String::new)
    })
}

/// Ensure containers do not share the host cgroup namespace.
pub fn docker_cgroupns_private() -> check::CheckReturn {
    failing_containers("with host cgroup namespace", |c| {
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
}
