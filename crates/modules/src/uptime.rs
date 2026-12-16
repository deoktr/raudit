use raudit_core::Ctx;
use raudit_core::check::{self, State};

const UPTIME_PATH: &str = "/proc/uptime";

static UPTIME: State<u64> = State::new("uptime");

/// Get system uptime by reading `/proc/uptime`.
fn get_uptime(ctx: &Ctx) -> Result<u64, String> {
    let content = ctx
        .read_to_string(UPTIME_PATH)
        .map_err(|err| format!("failed to read `{}`: {}", UPTIME_PATH, err))?;

    let Some((uptime, _idle)) = content.split_once(" ") else {
        return Err(format!(
            "invalid {} file format: `{}`",
            UPTIME_PATH,
            content.trim()
        ));
    };

    // remove the decimals before parsing to u64
    let seconds = uptime
        .split_once(".")
        .map(|(seconds, _decimals)| seconds)
        .unwrap_or(uptime);

    seconds.parse::<u64>().map_err(|err| {
        format!(
            "failed to parse {} value `{}`: {}",
            UPTIME_PATH, uptime, err
        )
    })
}

/// Init system uptime by reading `/proc/uptime`.
pub fn init_uptime(ctx: &Ctx) {
    UPTIME.init(ctx, || get_uptime(ctx));
}

/// Ensure uptime is bellow the maximum allowed.
pub fn uptime_bellow(ctx: &Ctx, max_uptime: u64) -> check::CheckReturn {
    UPTIME.with(ctx, |uptime| {
        if uptime < &max_uptime {
            (
                check::CheckState::Pass,
                Some(format!("{} h", uptime / 3600)),
            )
        } else {
            (
                check::CheckState::Fail,
                Some(format!("{} h", uptime / 3600)),
            )
        }
    })
}
