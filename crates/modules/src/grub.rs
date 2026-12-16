use raudit_core::Ctx;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use raudit_core::Rooted;
use raudit_core::check::{self, State};

use crate::base;

/// GRUB directories, `/boot/grub` (Debian, ...) then `/boot/grub2` (RHEL,
/// SUSE, ...).
const GRUB_DIRS: [&str; 2] = ["/boot/grub", "/boot/grub2"];

static GRUB_CFG: State<GrubCfg> = State::new("grub config");

/// Raw grub config.
struct GrubCfg {
    /// Content of `grub.cfg`.
    cfg: String,
    /// Content of `user.cfg` next to `grub.cfg`, where `grub2-setpassword`
    /// writes the password hash on RHEL, if any.
    user_cfg: Option<String>,
}

/// Skip if grub is not the bootloader.
pub fn skip_no_grub(ctx: &Ctx) -> bool {
    !GRUB_DIRS
        .iter()
        .any(|dir| Path::new(dir).rooted(ctx).is_dir())
}

/// Get the system's grub config from the first `grub.cfg` found in
/// `GRUB_DIRS`, with its `user.cfg`.
fn get_grub_cfg(ctx: &Ctx) -> Result<GrubCfg, String> {
    for dir in GRUB_DIRS {
        let path = Path::new(dir).join("grub.cfg");
        match ctx.read_to_string(&path) {
            Ok(cfg) => {
                let user_cfg = ctx.read_to_string(Path::new(dir).join("user.cfg")).ok();
                return Ok(GrubCfg { cfg, user_cfg });
            }
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(format!("failed to read `{}`: {}", path.display(), err)),
        }
    }

    Err(format!(
        "no grub config found in {}",
        GRUB_DIRS
            .iter()
            .map(|dir| format!("`{}/grub.cfg`", dir))
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

/// GRUB files holding the boot configuration or the password hash, of the
/// first `GRUB_DIRS` directory with a `grub.cfg`: `grub.cfg` and `user.cfg`,
/// and `grubenv` on RHEL (`/boot/grub2`), where it holds the kernel command
/// line (`kernelopts` on RHEL 8) and the boot entry. Only the files present
/// are returned.
fn grub_files(ctx: &Ctx) -> Vec<PathBuf> {
    let Some(dir) = GRUB_DIRS
        .iter()
        .find(|dir| ctx.metadata(Path::new(dir).join("grub.cfg")).is_ok())
    else {
        return Vec::new();
    };
    let mut names = vec!["grub.cfg", "user.cfg"];
    if *dir == "/boot/grub2" {
        names.push("grubenv");
    }
    names
        .into_iter()
        .map(|name| Path::new(dir).join(name))
        .filter(|path| ctx.metadata(path).is_ok())
        .collect()
}

/// Run `check` on every GRUB file of [`grub_files`], the first one that does
/// not pass is returned.
fn check_grub_files<F>(ctx: &Ctx, check: F) -> check::CheckReturn
where
    F: Fn(&str) -> check::CheckReturn,
{
    let files = grub_files(ctx);
    if files.is_empty() {
        return (
            check::CheckState::Warning,
            Some(format!(
                "no grub config found in {}",
                GRUB_DIRS
                    .iter()
                    .map(|dir| format!("`{}/grub.cfg`", dir))
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        );
    }
    for file in files {
        let file = file.display().to_string();
        let (state, message) = check(&file);
        if state != check::CheckState::Pass {
            let message = match message {
                Some(message) => format!("`{}`: {}", file, message),
                None => format!("`{}`", file),
            };
            return (state, Some(message));
        }
    }
    (check::CheckState::Pass, None)
}

/// Verify that the GRUB configuration files have permissions 600 or stricter.
pub fn check_files_permission(ctx: &Ctx) -> check::CheckReturn {
    check_grub_files(ctx, |file| {
        base::check_file_permission_or_stricter(ctx, file, 0o600)
    })
}

/// Verify that the GRUB configuration files are owned by root.
pub fn check_files_owner(ctx: &Ctx) -> check::CheckReturn {
    check_grub_files(ctx, |file| base::check_file_owner_id(ctx, file, 0, 0))
}

/// Init the system's grub config.
pub fn init_grub_cfg(ctx: &Ctx) {
    GRUB_CFG.init(ctx, || get_grub_cfg(ctx));
}

/// Whether the grub config sets a password.
///
/// Either `grub.cfg` sets `superusers` and a password itself (ex: from
/// `/etc/grub.d/40_custom`), or it sources `user.cfg` and `user.cfg` has a
/// `GRUB2_PASSWORD` (RHEL `grub2-setpassword` and `/etc/grub.d/01_users`).
fn has_password(grub_cfg: &GrubCfg) -> bool {
    // NOTE: "\n" is to ensure they are not commented out, nor inside the
    // conditional block of 01_users (indented)
    let in_grub_cfg =
        grub_cfg.cfg.contains("\nset superusers") && grub_cfg.cfg.contains("\npassword");

    let in_user_cfg = grub_cfg.cfg.contains("user.cfg")
        && grub_cfg.user_cfg.as_ref().is_some_and(|user_cfg| {
            user_cfg.lines().any(|line| {
                line.trim()
                    .strip_prefix("GRUB2_PASSWORD=")
                    .is_some_and(|value| !value.trim().is_empty())
            })
        });

    in_grub_cfg || in_user_cfg
}

/// Verify that grub is configured with a password.
pub fn password_is_set(ctx: &Ctx) -> check::CheckReturn {
    GRUB_CFG.with(ctx, |grub_cfg| {
        if has_password(grub_cfg) {
            (check::CheckState::Pass, None)
        } else {
            (check::CheckState::Fail, None)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const USERS_BLOCK: &str = "### BEGIN /etc/grub.d/01_users ###
if [ -f ${prefix}/user.cfg ]; then
  source ${prefix}/user.cfg
  if [ -n \"${GRUB2_PASSWORD}\" ]; then
    set superusers=\"root\"
    export superusers
    password_pbkdf2 root ${GRUB2_PASSWORD}
  fi
fi
### END /etc/grub.d/01_users ###
";

    fn cfg(cfg: &str, user_cfg: Option<&str>) -> GrubCfg {
        GrubCfg {
            cfg: cfg.to_string(),
            user_cfg: user_cfg.map(str::to_string),
        }
    }

    #[test]
    fn test_has_password_grub_cfg() {
        let custom = "set default=0\nset superusers=\"root\"\npassword_pbkdf2 root grub.pbkdf2.sha512.10000.AB\n";
        assert!(has_password(&cfg(custom, None)));
        assert!(!has_password(&cfg(
            "set default=0\n#set superusers=\"root\"\n",
            None
        )));
    }

    #[test]
    fn test_has_password_user_cfg() {
        let hash = Some("GRUB2_PASSWORD=grub.pbkdf2.sha512.10000.AB\n");
        assert!(has_password(&cfg(USERS_BLOCK, hash)));
        // the 01_users block alone, without user.cfg or with an empty password
        assert!(!has_password(&cfg(USERS_BLOCK, None)));
        assert!(!has_password(&cfg(USERS_BLOCK, Some("GRUB2_PASSWORD=\n"))));
        // user.cfg not sourced by grub.cfg
        assert!(!has_password(&cfg("set default=0\n", hash)));
    }
}
