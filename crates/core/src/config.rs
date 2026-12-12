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
