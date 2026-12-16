// TODO: fix rules collection
// TODO: parse individual audit rules into struct

use core::str;
use raudit_core::Ctx;
use std::collections::HashMap;
use std::process;
use std::process::Stdio;

use raudit_core::check;
use raudit_core::check::State;

const AUDIT_CFG_PATH: &str = "/etc/audit/auditd.conf";

static AUDIT_CONFIG: State<AuditConfig> = State::new("audit config");
static AUDIT_RULES: State<AuditRules> = State::new("audit rules");

/// Audit configuration from `/etc/audit/auditd.conf`.
type AuditConfig = HashMap<String, String>;

/// List of audit rules.
///
/// Rules are collected by running `auditctl -l`, the format may change from
/// the configuration file, for example the `-k` argument can change to
/// `-F key=`, and list of arguments of `-S` can change order.
/// To set the checks correctly run `auditctl -l` and get the rules from the
/// output.
type AuditRules = Vec<String>;

/// Get audit rules by running `auditctl -l`.
fn get_audit_rules(ctx: &Ctx) -> Result<AuditRules, String> {
    ctx.live()?;
    // FIXME: running `auditctl -l` is not enought to gather all audit rules!
    // for example `-e 2` is missing from the output
    // also note that some command are defined differently from the rule file
    // for example rule `-k foo` converts to `-F key=foo`
    let mut cmd = process::Command::new("auditctl");
    cmd.stdin(Stdio::null());
    cmd.args(vec!["-l"]);

    let output = cmd
        .output()
        .map_err(|err| format!("failed to run `auditctl -l`: {}", err))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();

        return Err(if stderr.is_empty() {
            format!("`auditctl -l` {}", output.status)
        } else {
            format!("`auditctl -l` {}: {}", output.status, stderr)
        });
    }

    // one line is one rule, no need for parsing
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|x| x.to_string())
        .collect())
}

/// Skip when auditd is not installed: no `auditd` binary and no
/// `auditd.conf`.
pub fn skip_no_auditd(ctx: &Ctx) -> bool {
    crate::utils::which(ctx, "auditd").is_none() && ctx.metadata(AUDIT_CFG_PATH).is_err()
}

/// Init audit rules by running `auditctl -l`.
pub fn init_audit_rules(ctx: &Ctx) {
    AUDIT_RULES.init(ctx, || get_audit_rules(ctx));
}

/// Parse content of `/etc/audit/auditd.conf`.
///
/// Lines are `key = value`, spaces around `=` are optional. auditd matches the
/// keys case-insensitively, they are stored lowercase.
fn parse_audit_config(content: String) -> AuditConfig {
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            line.split_once('=')
                .map(|(key, value)| (key.trim().to_ascii_lowercase(), value.trim().to_string()))
        })
        .collect()
}

/// Get audit configuration by reading `/etc/audit/auditd.conf`.
fn get_audit_config(ctx: &Ctx) -> Result<AuditConfig, String> {
    let content = ctx
        .read_to_string(AUDIT_CFG_PATH)
        .map_err(|err| format!("failed to read `{}`: {}", AUDIT_CFG_PATH, err))?;
    Ok(parse_audit_config(content))
}

/// Init audit configuration by reading `/etc/audit/auditd.conf`.
pub fn init_audit_config(ctx: &Ctx) {
    AUDIT_CONFIG.init(ctx, || get_audit_config(ctx));
}

/// Check audit rule.
pub fn check_audit_rule(ctx: &Ctx, rule: &str) -> check::CheckReturn {
    AUDIT_RULES.with(ctx, |audit_rules| {
        if audit_rules.contains(&rule.to_string()) {
            (check::CheckState::Pass, None)
        } else {
            (check::CheckState::Fail, Some("not present".to_string()))
        }
    })
}

/// Check audit configuration value.
pub fn check_audit_config(ctx: &Ctx, key: &str, value: &str) -> check::CheckReturn {
    AUDIT_CONFIG.with(ctx, |audit_config| {
        audit_config_value(audit_config, key, value)
    })
}

/// Compare an auditd.conf value, case-insensitively like auditd does for the
/// action keywords.
fn audit_config_value(audit_config: &AuditConfig, key: &str, value: &str) -> check::CheckReturn {
    match audit_config.get(&key.to_ascii_lowercase()) {
        Some(conf_value) if conf_value.eq_ignore_ascii_case(value) => {
            (check::CheckState::Pass, None)
        }
        Some(conf_value) => (
            check::CheckState::Fail,
            Some(format!("`{} != {}`", conf_value, value)),
        ),
        None => (
            check::CheckState::Fail,
            Some(format!("key `{}` not present", key)),
        ),
    }
}

/// Check that an auditd.conf value is one of `allowed`, compared
/// case-insensitively, the key falling back to the auditd `default` when it is
/// not set.
pub fn check_audit_config_in(
    ctx: &Ctx,
    key: &str,
    allowed: &[&str],
    default: &str,
) -> check::CheckReturn {
    AUDIT_CONFIG.with(ctx, |audit_config| {
        audit_config_value_in(audit_config, key, allowed, default)
    })
}

fn audit_config_value_in(
    audit_config: &AuditConfig,
    key: &str,
    allowed: &[&str],
    default: &str,
) -> check::CheckReturn {
    let (value, origin) = match audit_config.get(&key.to_ascii_lowercase()) {
        Some(value) => (value.as_str(), ""),
        None => (default, " (default)"),
    };
    if allowed.iter().any(|a| a.eq_ignore_ascii_case(value)) {
        (
            check::CheckState::Pass,
            Some(format!("`{key} = {value}`{origin}")),
        )
    } else {
        (
            check::CheckState::Fail,
            Some(format!(
                "`{key} = {value}`{origin} is not one of {}",
                allowed.join(", ")
            )),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_audit_config() {
        let config = parse_audit_config(
            "# comment
log_file = /var/log/audit/audit.log
  disk_full_action = HALT
disk_error_action=SUSPEND
Space_Left_Action =  email  \n"
                .to_string(),
        );
        assert_eq!(config.len(), 4);
        assert_eq!(config["log_file"], "/var/log/audit/audit.log");
        assert_eq!(config["disk_full_action"], "HALT");
        assert_eq!(config["disk_error_action"], "SUSPEND");
        assert_eq!(config["space_left_action"], "email");
    }

    #[test]
    fn test_audit_config_value() {
        let config = parse_audit_config(
            "disk_full_action = halt\ndisk_error_action = SUSPEND\n".to_string(),
        );
        assert_eq!(
            audit_config_value(&config, "disk_full_action", "HALT"),
            (check::CheckState::Pass, None)
        );
        assert_eq!(
            audit_config_value(&config, "disk_error_action", "HALT"),
            (
                check::CheckState::Fail,
                Some("`SUSPEND != HALT`".to_string())
            )
        );
        assert_eq!(
            audit_config_value(&config, "admin_space_left_action", "HALT").0,
            check::CheckState::Fail
        );
    }

    #[test]
    fn test_audit_config_value_in() {
        let config = parse_audit_config(
            "space_left_action = Email
"
            .to_string(),
        );
        assert_eq!(
            audit_config_value_in(&config, "space_left_action", &["email", "halt"], "SYSLOG").0,
            check::CheckState::Pass
        );
        assert_eq!(
            audit_config_value_in(
                &config,
                "admin_space_left_action",
                &["single", "halt"],
                "SUSPEND"
            ),
            (
                check::CheckState::Fail,
                Some(
                    "`admin_space_left_action = SUSPEND` (default) is not one of single, halt"
                        .to_string()
                )
            )
        );
        assert_eq!(
            audit_config_value_in(&config, "action_mail_acct", &["root"], "root").0,
            check::CheckState::Pass
        );
    }
}
