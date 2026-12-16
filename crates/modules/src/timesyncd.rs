//! systemd-timesyncd configuration.
//!
//! Reads `timesyncd.conf` and its `timesyncd.conf.d` drop-ins in the order
//! systemd applies them, keeping the `[Time]` section.

use raudit_core::Ctx;
use raudit_core::check;
use raudit_core::check::State;

use crate::utils;
use crate::utils::SystemdConf;
use crate::utils::pass_or_fail as result;

static TIMESYNCD_CONFIG: State<SystemdConf> = State::new("systemd-timesyncd configuration");

/// Skip if the systemd-timesyncd service is not enabled.
pub fn skip_no_timesyncd(ctx: &Ctx) -> bool {
    !utils::service_enabled(ctx, "systemd-timesyncd")
}

fn read_config(ctx: &Ctx) -> Result<SystemdConf, String> {
    utils::read_systemd_conf(ctx, "timesyncd.conf", "Time")
}

/// Init the systemd-timesyncd configuration.
pub fn init_timesyncd_config(ctx: &Ctx) {
    TIMESYNCD_CONFIG.init(ctx, || read_config(ctx));
}

/// Check that the NTP servers are set: without `NTP=`, timesyncd uses the
/// servers of the network configuration, then `FallbackNTP=` or the
/// compiled-in public servers.
pub fn check_ntp_servers(ctx: &Ctx) -> check::CheckReturn {
    TIMESYNCD_CONFIG.with(ctx, |config| {
        result(!config.list("NTP").is_empty(), || {
            match config.get("FallbackNTP") {
                Some(v) if !v.is_empty() => format!(
                    "`NTP` is not set, only the fallback servers `{}` are used",
                    config.list("FallbackNTP").join(" ")
                ),
                _ => "`NTP` is not set, the compiled-in fallback servers are used".to_string(),
            }
        })
    })
}

/// Other time synchronization services, by service name.
const OTHER_DAEMONS: [&str; 6] = ["chronyd", "chrony", "ntpd", "ntp", "ntpsec", "openntpd"];

/// Check that no other time synchronization service is enabled alongside
/// timesyncd.
pub fn check_single_daemon(ctx: &Ctx) -> check::CheckReturn {
    let others: Vec<String> = OTHER_DAEMONS
        .iter()
        .filter(|name| utils::service_enabled(ctx, name))
        .map(|name| format!("`{}`", name))
        .collect();
    result(others.is_empty(), || {
        format!("enabled alongside systemd-timesyncd: {}", others.join(", "))
    })
}

/// Seconds of a systemd time span (`5`, `5s`, `2min`, `1h 30min`), `None`
/// when it does not parse.
pub fn parse_timespan(value: &str) -> Option<f64> {
    let mut total = 0.0;
    let mut rest = value.trim();
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let num_len = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        let number: f64 = rest[..num_len].parse().ok()?;
        rest = rest[num_len..].trim_start();
        let unit_len = rest
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(rest.len());
        let factor = match &rest[..unit_len] {
            "" | "s" | "sec" | "second" | "seconds" => 1.0,
            "ms" | "msec" => 0.001,
            "us" | "usec" | "µs" => 0.000_001,
            "m" | "min" | "minute" | "minutes" => 60.0,
            "h" | "hr" | "hour" | "hours" => 3600.0,
            "d" | "day" | "days" => 86400.0,
            "w" | "week" | "weeks" => 604_800.0,
            _ => return None,
        };
        total += number * factor;
        rest = rest[unit_len..].trim_start();
    }
    Some(total)
}

/// Default `RootDistanceMaxSec`.
const ROOT_DISTANCE_MAX: f64 = 5.0;

/// Check that `RootDistanceMaxSec` is not raised above its default, which
/// makes timesyncd accept inaccurate or far away servers.
pub fn check_root_distance(ctx: &Ctx) -> check::CheckReturn {
    TIMESYNCD_CONFIG.with(ctx, |config| match config.get("RootDistanceMaxSec") {
        Some(value) if !value.is_empty() => result(
            parse_timespan(value).is_some_and(|s| s <= ROOT_DISTANCE_MAX),
            || format!("`RootDistanceMaxSec={}`", value),
        ),
        _ => (check::CheckState::Pass, None),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_timespan() {
        assert_eq!(parse_timespan("5"), Some(5.0));
        assert_eq!(parse_timespan("5s"), Some(5.0));
        assert_eq!(parse_timespan("2min"), Some(120.0));
        assert_eq!(parse_timespan("1h 30min"), Some(5400.0));
        assert_eq!(parse_timespan("500ms"), Some(0.5));
        assert_eq!(parse_timespan("bogus"), None);
        assert_eq!(parse_timespan(""), None);
    }
}
