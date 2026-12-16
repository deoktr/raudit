//! Core of rAudit: check registration, execution, filtering and reporting,
//! along with the audit context, logging and utilities.
//!
//! Internal crate of the rAudit workspace, without a stability promise: use
//! the `raudit` crate.

pub mod check;
pub mod context;
pub mod html;
pub mod logger;
pub(crate) mod ocsf;
pub mod rootfs;
pub mod utils;

pub use context::{Ctx, Rooted};
