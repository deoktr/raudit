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

//! Services that should not run on a hardened host.

use raudit_core::check;

use crate::utils;

/// Check that none of the units of a service is enabled at boot. Each name
/// is checked as a `.service`, a `.socket` (socket activation) and an
/// OpenRC service.
pub fn check_disabled(names: &[&str]) -> check::CheckReturn {
    let enabled: Vec<String> = names
        .iter()
        .flat_map(|name| {
            let service = utils::service_enabled(name).then(|| format!("`{}`", name));
            let socket = utils::unit_enabled(&format!("{}.socket", name))
                .then(|| format!("`{}.socket`", name));
            service.into_iter().chain(socket)
        })
        .collect();
    utils::pass_or_fail(enabled.is_empty(), || {
        format!("enabled: {}", enabled.join(", "))
    })
}
