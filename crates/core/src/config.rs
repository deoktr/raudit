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

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

static COLORED_OUTPUT: AtomicBool = AtomicBool::new(true);

pub fn set_colored_output(val: bool) {
    COLORED_OUTPUT.store(val, Ordering::Relaxed);
}

pub fn is_colored_output_enabled() -> bool {
    COLORED_OUTPUT.load(Ordering::Relaxed)
}

static AUDIT_USERS: OnceLock<Vec<String>> = OnceLock::new();

/// Set the users whose own configuration is audited (`--user`).
///
/// Only the first call is kept.
pub fn set_audit_users(users: Vec<String>) {
    let _ = AUDIT_USERS.set(users);
}

/// Users explicitly selected with `--user`, `None` when not given.
pub fn audit_users() -> Option<&'static [String]> {
    AUDIT_USERS.get().map(Vec::as_slice)
}
