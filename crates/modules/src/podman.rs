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

// TODO: check: <https://github.com/docker/docker-bench-security>
// TODO: ensure that ports are only exposed on loopback/localhost (if they are
// not 80/443)
// TODO: ensure docker is running rootless
// https://docs.docker.com/engine/security/rootless/
// TODO: ensure no containers has the docker socket mounted to it (`/var/run/docker.sock`), capabilities or is unconfined
// TODO: ensure containers are isolated with user namespaces <https://docs.docker.com/engine/security/userns-remap/>
// TODO: ensure resources are limited to avoid container DOS the host
// TODO: if no containers to check because no running, mark as skipped

use raudit_core::rootfs;
use serde_json::Value;
use std::collections::HashMap;
use std::process;
use std::process::Stdio;

use crate::{mount, utils};
use raudit_core::check::{self, State};
use raudit_core::log_debug;

static PODMAN_INFO: State<PodmanInfo> = State::new("podman info");
static CONTAINERS: State<Containers> = State::new("podman containers");

/// Podman info from `podman info -f json`.
type PodmanInfo = Value;

/// Podman containers config from `podman container inspect <ids>`, key is ID.
type Containers = HashMap<String, Value>;

/// Skip if Podman is not installed.
pub fn skip_no_podman() -> bool {
    utils::which("podman").is_none()
}

/// Get podman info by running `podman info -f json`.
fn get_podman_info() -> Result<PodmanInfo, String> {
    rootfs::live()?;
    let mut cmd = process::Command::new("podman");
    cmd.stdin(Stdio::null());
    cmd.args(vec!["info", "-f", "json"]);

    let output = cmd
        .output()
        .map_err(|e| format!("failed to run `podman info -f json`: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();

        return Err(if stderr.is_empty() {
            format!("`podman info -f json` {}", output.status)
        } else {
            format!("`podman info -f json` {}: {}", output.status, stderr)
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout)
        .map_err(|e| format!("failed to parse `podman info -f json`: {}", e))
}

/// Init podman info by running `podman info -f json`.
pub fn init_podman_info() {
    PODMAN_INFO.init(get_podman_info);
}

/// Get container inspect by running `podman ps --format '{{.ID}}'` and
/// then `podman container inspect <ids>`.
fn get_containers_inspect() -> Result<Containers, String> {
    rootfs::live()?;
    let mut podman_ps = process::Command::new("podman");
    podman_ps.stdin(Stdio::null());
    podman_ps.args(vec!["ps", "--format", "{{.ID}}"]);

    let output = podman_ps
        .output()
        .map_err(|e| format!("failed to run `podman ps --format \"{{.ID}}\"`: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();

        return Err(if stderr.is_empty() {
            format!("`podman ps --format \"{{.ID}}\"` {}", output.status)
        } else {
            format!(
                "`podman ps --format \"{{.ID}}\"` {}: {}",
                output.status, stderr
            )
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let ids: Vec<&str> = stdout.lines().collect();

    if ids.is_empty() {
        return Ok(Containers::new());
    }

    let mut podman_inspect = process::Command::new("podman");
    podman_inspect.stdin(Stdio::null());

    let mut args: Vec<&str> = vec!["inspect"];
    args.extend(ids);
    podman_inspect.args(args.clone());

    let output = podman_inspect
        .output()
        .map_err(|e| format!("failed to run `podman {}`: {}", args.join(" "), e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();

        return Err(if stderr.is_empty() {
            format!("`podman {}` {}", args.join(" "), output.status)
        } else {
            format!("`podman {}` {}: {}", args.join(" "), output.status, stderr)
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let inspect: Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("failed to parse `podman {}`: {}", args.join(" "), e))?;

    let inspects = match inspect.as_array() {
        Some(i) => i,
        None => {
            return Err(format!(
                "failed to parse `podman {}`: not a json array",
                args.join(" ")
            ));
        }
    };

    let mut containers: Containers = Containers::new();
    for container in inspects {
        let id: String = container["Id"].to_string();
        containers.insert(id, container.clone());
    }

    Ok(containers)
}

/// Initialize container inspect by running `podman ps --format '{{.ID}}'` and
/// then `podman container inspect <ids>`.
pub fn init_containers_inspect() {
    CONTAINERS.init(get_containers_inspect);
}

pub fn check_podman_info(pointer: &str, expected: Value) -> check::CheckReturn {
    let info = match PODMAN_INFO.get() {
        Ok(c) => c,
        Err(err) => return err,
    };

    match &info.pointer(pointer) {
        Some(val) => {
            if **val != expected {
                (
                    check::CheckState::Fail,
                    Some(format!("{} != {}", val, expected)),
                )
            } else {
                (check::CheckState::Pass, None)
            }
        }
        None => (
            check::CheckState::Warning,
            Some(format!("pointer `{}` not found", pointer)),
        ),
    }
}

/// Check that the Podman storage is a separate mount point: either the
/// storage root (`podman info -f '{{ .Store.GraphRoot }}'`, usually
/// `/var/lib/containers/storage`) or its parent directory.
///
/// Requires `init_podman_info` and `mount::init_mounts`.
pub fn check_storage_mount() -> check::CheckReturn {
    let graph_root = match PODMAN_INFO.get() {
        Ok(info) => info
            .pointer("/store/graphRoot")
            .and_then(Value::as_str)
            .unwrap_or("/var/lib/containers/storage")
            .to_string(),
        Err(err) => return err,
    };

    let parent = std::path::Path::new(&graph_root)
        .parent()
        .map(|p| p.to_string_lossy().to_string());

    let res = mount::check_mount_present(&graph_root);
    match (&res.0, parent) {
        (check::CheckState::Fail, Some(parent)) if parent != "/" => {
            let res = mount::check_mount_present(&parent);
            if res.0 == check::CheckState::Fail {
                (
                    check::CheckState::Fail,
                    Some(format!(
                        "neither {} nor {} is a mount point",
                        graph_root, parent
                    )),
                )
            } else {
                res
            }
        }
        _ => res,
    }
}

/// Ensure containers are not started with `--privileged` flag.
///
/// Don't start containers with `--privileged`.
/// Check manually with:
/// podman container inspect --format '{{.Id}}\t{{.HostConfig.Privileged}}' <id>
pub fn podman_not_privileged() -> check::CheckReturn {
    let containers = match CONTAINERS.get() {
        Ok(c) => c,
        Err(err) => return err,
    };

    if containers.is_empty() {
        return (check::CheckState::Pass, Some("no containers".to_string()));
    }

    let ids: Vec<String> = containers
        .iter()
        .filter_map(|(id, container)| {
            let privileged = &container["HostConfig"]["Privileged"];
            log_debug!("podman container {} privileged: {:?}", id, privileged);

            if privileged == &Value::Bool(true) {
                Some(id.clone())
            } else {
                None
            }
        })
        .collect();

    if ids.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        log_debug!("containers running with `--privileged`: {:?}", ids);
        (check::CheckState::Fail, Some(ids.join(", ")))
    }
}

/// Ensure containers capabilities are dropped.
///
/// Start containers with `--cap-drop=all` to remove all capabilities.
/// check manually with:
/// podman container inspect --format '{{.Id}}={{.HostConfig.CapDrop}}' <id>
pub fn podman_cap_drop() -> check::CheckReturn {
    let containers = match CONTAINERS.get() {
        Ok(c) => c,
        Err(err) => return err,
    };

    if containers.is_empty() {
        return (check::CheckState::Pass, Some("no containers".to_string()));
    }

    let ids: Vec<String> = containers
        .iter()
        .filter_map(|(id, container)| {
            let capdrop = container["HostConfig"]["CapDrop"].as_array()?;
            log_debug!("podman container {} cap drop: {:?}", id, capdrop);

            if capdrop.len() < 11 {
                Some(id.clone())
            } else {
                None
            }
        })
        .collect();

    if ids.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        log_debug!("Missing cap drop on containers: {:?}", ids);
        (check::CheckState::Fail, Some(ids.join(", ")))
    }
}

/// Return true if a container `User` value is root (empty means the image
/// default, which is root unless the image sets `USER`).
fn is_root_user(user: &str) -> bool {
    let name = user.split(':').next().unwrap_or_default();
    matches!(name, "" | "0" | "root")
}

/// Ensure containers services are running as user.
///
/// Start containers and run process as a user inside it.
/// check manually with:
/// podman container inspect --format '{{.Id}}\t{{.Config.User}}' <id>
pub fn podman_user() -> check::CheckReturn {
    let containers = match CONTAINERS.get() {
        Ok(c) => c,
        Err(err) => return err,
    };

    if containers.is_empty() {
        return (check::CheckState::Pass, Some("no containers".to_string()));
    }

    let ids: Vec<String> = containers
        .iter()
        .filter_map(|(id, container)| {
            let user = container["Config"]["User"].as_str().unwrap_or_default();
            log_debug!("podman container {} user: {:?}", id, user);
            if is_root_user(user) {
                Some(id.clone())
            } else {
                None
            }
        })
        .collect();

    if ids.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        log_debug!("Running as root on containers: {:?}", ids);
        (check::CheckState::Fail, Some(ids.join(", ")))
    }
}

/// Ensure containers are running with an apparmor profile.
///
/// check manually with:
/// podman container inspect -l --format '{{.Id}}\t{{.AppArmorProfile}}'
pub fn podman_apparmor() -> check::CheckReturn {
    let containers = match CONTAINERS.get() {
        Ok(c) => c,
        Err(err) => return err,
    };

    if containers.is_empty() {
        return (check::CheckState::Pass, Some("no containers".to_string()));
    }

    let ids: Vec<String> = containers
        .iter()
        .filter_map(|(id, container)| {
            let aap = &container["AppArmorProfile"];
            log_debug!("podman container {} apparmor profile: {}", id, aap);
            if *aap == Value::String("".to_string()) {
                Some(id.clone())
            } else {
                None
            }
        })
        .collect();

    if ids.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        log_debug!("Running without apparmor profile on containers: {:?}", ids);
        (check::CheckState::Fail, Some(ids.join(", ")))
    }
}

/// Ensure containers root filesystem is mounted as read-only.
///
/// Start containers with `--read-only` flag.
/// Check manually with:
/// podman container inspect --format '{{.Id}}={{.HostConfig.ReadonlyRootfs}}' <id>
pub fn podman_readonly_rootfs() -> check::CheckReturn {
    let containers = match CONTAINERS.get() {
        Ok(c) => c,
        Err(err) => return err,
    };

    if containers.is_empty() {
        return (check::CheckState::Pass, Some("no containers".to_string()));
    }

    let ids: Vec<String> = containers
        .iter()
        .filter_map(|(id, container)| {
            let readonly = &container["HostConfig"]["ReadonlyRootfs"];
            log_debug!("podman container {} readonly rootfs: {:?}", id, readonly);

            if readonly == &Value::Bool(false) {
                Some(id.clone())
            } else {
                None
            }
        })
        .collect();

    if ids.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        log_debug!("containers running without read-only rootfs: {:?}", ids);
        (check::CheckState::Fail, Some(ids.join(", ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
