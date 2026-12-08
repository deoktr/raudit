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

use std::io;

use raudit_core::check::{self, State};

/// Kernel clock synchronization state, as reported by `adjtimex(2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockSync {
    /// Return value of `adjtimex(2)`, the clock state (`TIME_OK`, `TIME_ERROR`...).
    pub clock_state: i32,
    /// Clock status bits (`STA_*`).
    pub status: i32,
    /// Estimated error in microseconds.
    pub esterror: i64,
}

impl ClockSync {
    /// Whether the kernel considers the clock synchronized.
    ///
    /// The kernel sets `STA_UNSYNC` (and returns `TIME_ERROR`) when no client
    /// disciplines the clock, or when the maximum error grows over 16 seconds
    /// because the client stopped updating it.
    pub fn is_synchronized(&self) -> bool {
        self.clock_state != libc::TIME_ERROR && self.status & libc::STA_UNSYNC == 0
    }
}

static CLOCK_SYNC: State<ClockSync> = State::new("clock synchronization state");

/// Read the kernel clock synchronization state with `adjtimex(2)`.
fn get_clock_sync() -> Result<ClockSync, String> {
    raudit_core::rootfs::live()?;
    // `modes = 0` only reads the state, it does not modify the clock and does
    // not require any privilege.
    let mut tx: libc::timex = unsafe { std::mem::zeroed() };
    // SAFETY: `tx` is a valid, exclusively borrowed `timex` for the duration
    // of the call, and with `modes = 0` the kernel only writes to it.
    let ret = unsafe { libc::adjtimex(&mut tx) };
    if ret == -1 {
        return Err(format!("adjtimex failed: {}", io::Error::last_os_error()));
    }

    Ok(ClockSync {
        clock_state: ret,
        status: tx.status,
        esterror: tx.esterror as i64,
    })
}

/// Init the kernel clock synchronization state.
pub fn init_clock_sync() {
    CLOCK_SYNC.init(get_clock_sync);
}

/// Ensure the system clock is synchronized by an NTP client.
pub fn check_clock_synchronized() -> check::CheckReturn {
    CLOCK_SYNC.with(|sync| {
        if sync.is_synchronized() {
            (
                check::CheckState::Pass,
                Some(format!("estimated error {} us", sync.esterror)),
            )
        } else {
            (
                check::CheckState::Fail,
                Some("clock is not synchronized".to_string()),
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sync(clock_state: i32, status: i32) -> ClockSync {
        ClockSync {
            clock_state,
            status,
            esterror: 0,
        }
    }

    #[test]
    fn synchronized() {
        assert!(sync(libc::TIME_OK, libc::STA_PLL).is_synchronized());
        // leap second announced, still synchronized
        assert!(sync(libc::TIME_INS, libc::STA_PLL | libc::STA_INS).is_synchronized());
    }

    #[test]
    fn not_synchronized() {
        assert!(!sync(libc::TIME_ERROR, libc::STA_UNSYNC).is_synchronized());
        assert!(!sync(libc::TIME_OK, libc::STA_UNSYNC).is_synchronized());
        assert!(!sync(libc::TIME_ERROR, 0).is_synchronized());
    }

    #[test]
    fn read_kernel_state() {
        // reading the state is unprivileged, it must succeed on any Linux host
        assert!(get_clock_sync().is_ok());
    }
}
