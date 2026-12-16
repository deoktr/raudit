//! Services that should not run on a hardened host.

use raudit_core::Ctx;
use raudit_core::check;

use crate::utils;

/// Check that none of the units of a service is enabled at boot. Each name
/// is checked as a `.service`, a `.socket` (socket activation) and an
/// OpenRC service.
pub fn check_disabled(ctx: &Ctx, names: &[&str]) -> check::CheckReturn {
    let enabled: Vec<String> = names
        .iter()
        .flat_map(|name| {
            let service = utils::service_enabled(ctx, name).then(|| format!("`{}`", name));
            let socket = utils::unit_enabled(ctx, &format!("{}.socket", name))
                .then(|| format!("`{}.socket`", name));
            service.into_iter().chain(socket)
        })
        .collect();
    utils::pass_or_fail(enabled.is_empty(), || {
        format!("enabled: {}", enabled.join(", "))
    })
}
