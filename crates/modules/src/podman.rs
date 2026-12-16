// TODO: check: <https://github.com/docker/docker-bench-security>
// TODO: ensure that ports are only exposed on loopback/localhost (if they are
// not 80/443)
// TODO: ensure docker is running rootless
// https://docs.docker.com/engine/security/rootless/
// TODO: ensure no containers has the docker socket mounted to it (`/var/run/docker.sock`), capabilities or is unconfined
// TODO: ensure containers are isolated with user namespaces <https://docs.docker.com/engine/security/userns-remap/>
// TODO: ensure resources are limited to avoid container DOS the host
// TODO: if no containers to check because no running, mark as skipped

use raudit_core::Ctx;
use serde_json::Value;

use std::collections::HashMap;

use raudit_core::check::{self, State};
use raudit_core::log_debug;

use crate::{mount, utils};

static PODMAN_INFO: State<PodmanInfo> = State::new("podman info");
static CONTAINERS: State<Containers> = State::new("podman containers");

/// The parts of `podman info` the checks use, read from the files podman
/// reads them from, `podman info` itself takes up to a second.
pub struct PodmanInfo {
    /// Storage root, `podman info -f '{{ .Store.GraphRoot }}'`.
    graph_root: String,
    /// `podman info -f '{{ .Host.Security.AppArmorEnabled }}'`.
    apparmor_enabled: bool,
}

/// Running containers, in the shape of `podman container inspect`, key is ID.
type Containers = HashMap<String, Value>;

/// Skip if Podman is not installed.
pub fn skip_no_podman(ctx: &Ctx) -> bool {
    utils::which(ctx, "podman").is_none()
}

const STORAGE_CONF_PATHS: &[&str] = &[
    "/etc/containers/storage.conf",
    "/usr/share/containers/storage.conf",
];
const DEFAULT_GRAPH_ROOT: &str = "/var/lib/containers/storage";

/// Value of the quoted string `key` of the `[storage]` table of a
/// `storage.conf` TOML file.
fn storage_conf_value(content: &str, key: &str) -> Option<String> {
    let mut in_storage = false;
    for line in content.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_storage = line == "[storage]";
            continue;
        }
        if !in_storage {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() != key {
            continue;
        }
        let v = v.trim();
        let quote = v.chars().next().filter(|c| *c == '"' || *c == '\'')?;
        let v = &v[1..];
        return v.find(quote).map(|end| v[..end].to_string());
    }
    None
}

/// The system `storage.conf`, the first existing of [`STORAGE_CONF_PATHS`].
fn system_storage_conf(ctx: &Ctx) -> Option<String> {
    STORAGE_CONF_PATHS
        .iter()
        .find_map(|path| ctx.read_to_string(path).ok())
}

/// Storage root of the rootless podman of the current user, like
/// `containers/storage` resolves it.
fn rootless_graph_root(ctx: &Ctx) -> Option<String> {
    let home = std::env::var("HOME").ok()?;
    let config_home =
        std::env::var("XDG_CONFIG_HOME").unwrap_or_else(|_| format!("{}/.config", home));
    let user_conf = std::env::var("CONTAINERS_STORAGE_CONF")
        .unwrap_or_else(|_| format!("{}/containers/storage.conf", config_home));
    if let Some(root) = std::fs::read_to_string(user_conf)
        .ok()
        .and_then(|c| storage_conf_value(&c, "graphroot"))
    {
        return Some(root);
    }
    if let Some(path) =
        system_storage_conf(ctx).and_then(|c| storage_conf_value(&c, "rootless_storage_path"))
    {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let uid = unsafe { libc::geteuid() }.to_string();
        let user = std::env::var("USER").unwrap_or_default();
        return Some(
            path.replace("$HOME", &home)
                .replace("$UID", &uid)
                .replace("$USER", &user),
        );
    }
    let data_home =
        std::env::var("XDG_DATA_HOME").unwrap_or_else(|_| format!("{}/.local/share", home));
    Some(format!("{}/containers/storage", data_home))
}

/// Get podman info from the storage configuration and the AppArmor module.
fn get_podman_info(ctx: &Ctx) -> Result<PodmanInfo, String> {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let rootless = ctx.is_live() && unsafe { libc::geteuid() } != 0;
    let graph_root = if rootless {
        rootless_graph_root(ctx)
    } else {
        system_storage_conf(ctx).and_then(|c| storage_conf_value(&c, "graphroot"))
    }
    .unwrap_or_else(|| DEFAULT_GRAPH_ROOT.to_string());

    // like podman: never for rootless, else when the kernel parameter is Y
    let apparmor_enabled = !rootless
        && ctx
            .read_to_string("/sys/module/apparmor/parameters/enabled")
            .is_ok_and(|v| v.starts_with('Y'));

    Ok(PodmanInfo {
        graph_root,
        apparmor_enabled,
    })
}

/// Init podman info from the storage configuration and the AppArmor module.
pub fn init_podman_info(ctx: &Ctx) {
    PODMAN_INFO.init(ctx, || get_podman_info(ctx));
}

/// Capabilities podman grants by default (`default_capabilities` of
/// `containers.conf`), `podman inspect` reports as `HostConfig.CapDrop` those
/// missing from the bounding set.
const DEFAULT_CAPABILITIES: &[&str] = &[
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_NET_BIND_SERVICE",
    "CAP_SETFCAP",
    "CAP_SETGID",
    "CAP_SETPCAP",
    "CAP_SETUID",
    "CAP_SYS_CHROOT",
];

/// ID and OCI bundle directory of a running container, from the command line
/// of its `conmon` monitor: `conmon ... -c <id> ... -b <bundle> ...`.
fn conmon_container(cmdline: &[u8]) -> Option<(String, String)> {
    let mut args = cmdline
        .split(|b| *b == 0)
        .map(|arg| String::from_utf8_lossy(arg).into_owned());
    let argv0 = args.next()?;
    if argv0.rsplit('/').next() != Some("conmon") {
        return None;
    }

    let (mut id, mut bundle) = (None, None);
    while let Some(arg) = args.next() {
        let (flag, value) = match arg.split_once('=') {
            Some((flag, value)) => (flag.to_string(), Some(value.to_string())),
            None => (arg, None),
        };
        let target = match flag.as_str() {
            "-c" | "--cid" => &mut id,
            "-b" | "--bundle" => &mut bundle,
            _ => continue,
        };
        *target = value.or_else(|| args.next());
    }
    Some((id?, bundle?))
}

/// The `podman inspect` fields the checks use, from the OCI runtime spec
/// podman wrote for the container.
fn inspect_from_spec(id: &str, spec: &Value) -> Value {
    let process = &spec["process"];
    let annotation = |key: &str| spec["annotations"][key].as_str().unwrap_or_default();

    let bounding: Vec<&str> = process["capabilities"]["bounding"]
        .as_array()
        .map(|caps| caps.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let cap_drop: Vec<&str> = DEFAULT_CAPABILITIES
        .iter()
        .filter(|cap| !bounding.contains(cap))
        .map(|cap| cap.trim_start_matches("CAP_"))
        .collect();

    // the effective user, the `--user` value or the image `USER`
    let user = process["user"]["uid"]
        .as_u64()
        .map(|uid| uid.to_string())
        .unwrap_or_default();

    serde_json::json!({
        "Id": id,
        "AppArmorProfile": process["apparmorProfile"].as_str().unwrap_or_default(),
        "Config": { "User": user },
        "HostConfig": {
            "Privileged": annotation("io.podman.annotations.privileged") == "TRUE",
            "CapDrop": cap_drop,
            "ReadonlyRootfs": spec["root"]["readonly"].as_bool().unwrap_or(false),
        },
    })
}

/// Get the running containers from the `conmon` processes monitoring them, and
/// the OCI runtime spec (`<bundle>/config.json`) podman generated for each.
/// Reading them is what `podman ps` then `podman inspect` would do, without
/// running podman, a ~50 MB process. As root the containers of every user are
/// audited, not only root's.
fn get_containers_inspect(ctx: &Ctx) -> Result<Containers, String> {
    let proc = ctx
        .read_dir("/proc")
        .map_err(|e| format!("failed to read `/proc`: {}", e))?;

    let mut containers = Containers::new();
    for entry in proc.flatten() {
        let Ok(cmdline) = ctx.read(entry.path().join("cmdline")) else {
            continue;
        };
        let Some((id, bundle)) = conmon_container(&cmdline) else {
            continue;
        };

        let path = format!("{}/config.json", bundle);
        let spec: Value = match ctx
            .read_to_string(&path)
            .map_err(|e| e.to_string())
            .and_then(|c| serde_json::from_str(&c).map_err(|e| e.to_string()))
        {
            Ok(spec) => spec,
            Err(err) => {
                log_debug!(
                    "podman container {}: failed to read `{}`: {}",
                    id,
                    path,
                    err
                );
                continue;
            }
        };

        // keyed like the `Id` JSON value, quoted, as the messages show it
        containers.insert(format!("{:?}", id), inspect_from_spec(&id, &spec));
    }

    Ok(containers)
}

/// Initialize the running containers config from their OCI runtime spec.
pub fn init_containers_inspect(ctx: &Ctx) {
    CONTAINERS.init(ctx, || get_containers_inspect(ctx));
}

/// Ensure podman confines containers with AppArmor.
///
/// Requires `init_podman_info`.
pub fn check_apparmor_enabled(ctx: &Ctx) -> check::CheckReturn {
    PODMAN_INFO.with(ctx, |info| {
        if info.apparmor_enabled {
            (check::CheckState::Pass, None)
        } else {
            (
                check::CheckState::Fail,
                Some("AppArmor is not enabled".to_string()),
            )
        }
    })
}

/// Check that the Podman storage is a separate mount point: either the
/// storage root (`podman info -f '{{ .Store.GraphRoot }}'`, usually
/// `/var/lib/containers/storage`) or its parent directory.
///
/// Requires `init_podman_info` and `mount::init_mounts`.
pub fn check_storage_mount(ctx: &Ctx) -> check::CheckReturn {
    let graph_root = match PODMAN_INFO.get(ctx) {
        Ok(info) => info.graph_root.clone(),
        Err(err) => return err,
    };

    let parent = std::path::Path::new(&graph_root)
        .parent()
        .map(|p| p.to_string_lossy().to_string());

    let res = mount::check_mount_present(ctx, &graph_root);
    match (&res.0, parent) {
        (check::CheckState::Fail, Some(parent)) if parent != "/" => {
            let res = mount::check_mount_present(ctx, &parent);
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
pub fn podman_not_privileged(ctx: &Ctx) -> check::CheckReturn {
    let containers = match CONTAINERS.get(ctx) {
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
pub fn podman_cap_drop(ctx: &Ctx) -> check::CheckReturn {
    let containers = match CONTAINERS.get(ctx) {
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
pub fn podman_user(ctx: &Ctx) -> check::CheckReturn {
    let containers = match CONTAINERS.get(ctx) {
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
pub fn podman_apparmor(ctx: &Ctx) -> check::CheckReturn {
    let containers = match CONTAINERS.get(ctx) {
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
pub fn podman_readonly_rootfs(ctx: &Ctx) -> check::CheckReturn {
    let containers = match CONTAINERS.get(ctx) {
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
    fn test_storage_conf_value() {
        let conf = "[storage]\ndriver = \"overlay\"\n# graphroot = \"/nope\"\n  graphroot = \"/srv/containers\" # comment\n\n[storage.options]\ngraphroot = \"/other\"\n";
        assert_eq!(
            storage_conf_value(conf, "graphroot"),
            Some("/srv/containers".to_string())
        );
        assert_eq!(
            storage_conf_value(
                "[storage]\nrootless_storage_path = '$HOME/c'\n",
                "rootless_storage_path"
            ),
            Some("$HOME/c".to_string())
        );
        assert_eq!(
            storage_conf_value("[storage.options]\ngraphroot = \"/x\"\n", "graphroot"),
            None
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
    fn test_conmon_container() {
        let cmd = b"/usr/bin/conmon\0--api-version\x001\0-c\0abc\0-u\0abc\0-r\0/usr/bin/crun\0-b\0/s/abc/userdata\0-p\0/r/pidfile\0";
        assert_eq!(
            conmon_container(cmd),
            Some(("abc".to_string(), "/s/abc/userdata".to_string()))
        );
        assert_eq!(
            conmon_container(b"conmon\0--cid=abc\0--bundle=/b\0"),
            Some(("abc".to_string(), "/b".to_string()))
        );
        assert_eq!(conmon_container(b"/usr/bin/sleep\0-c\0abc\0-b\0/b\0"), None);
        assert_eq!(conmon_container(b"conmon\0-c\0abc\0"), None);
    }

    #[test]
    fn test_inspect_from_spec() {
        let privileged: Value = serde_json::from_str(
            r#"{"annotations": {"io.podman.annotations.privileged": "TRUE"},
                "process": {"user": {"uid": 0}, "capabilities": {"bounding": ["CAP_CHOWN", "CAP_KILL"]}},
                "root": {"path": "rootfs"}}"#,
        )
        .unwrap();
        let c = inspect_from_spec("a", &privileged);
        assert_eq!(c["HostConfig"]["Privileged"], Value::Bool(true));
        assert_eq!(c["HostConfig"]["CapDrop"].as_array().unwrap().len(), 9);
        assert_eq!(c["HostConfig"]["ReadonlyRootfs"], Value::Bool(false));
        assert_eq!(c["Config"]["User"], "0");
        assert_eq!(c["AppArmorProfile"], "");

        let hardened: Value = serde_json::from_str(
            r#"{"process": {"user": {"uid": 1000}, "apparmorProfile": "containers-default-0.50.0",
                "capabilities": {"bounding": []}}, "root": {"readonly": true}}"#,
        )
        .unwrap();
        let c = inspect_from_spec("b", &hardened);
        assert_eq!(c["HostConfig"]["Privileged"], Value::Bool(false));
        assert_eq!(c["HostConfig"]["CapDrop"].as_array().unwrap().len(), 11);
        assert_eq!(c["HostConfig"]["ReadonlyRootfs"], Value::Bool(true));
        assert_eq!(c["Config"]["User"], "1000");
        assert_eq!(c["AppArmorProfile"], "containers-default-0.50.0");
    }
}
