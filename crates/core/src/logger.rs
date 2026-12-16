//! Logging macros of the workspace, forwarding to the [`log`] facade.
//!
//! The library never writes to stderr itself: the embedding program installs
//! the `log` backend of its choice (the CLI installs a colored stderr one).

#[doc(hidden)]
pub use log as __log;

#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => { $crate::logger::__log::error!($($arg)*) };
}

#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => { $crate::logger::__log::warn!($($arg)*) };
}

#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => { $crate::logger::__log::info!($($arg)*) };
}

#[macro_export]
macro_rules! log_debug {
    ($($arg:tt)*) => { $crate::logger::__log::debug!($($arg)*) };
}

#[macro_export]
macro_rules! log_trace {
    ($($arg:tt)*) => { $crate::logger::__log::trace!($($arg)*) };
}
