#![deny(unsafe_code)]
#![warn(missing_docs)]
//! Scrydon's isolated, opt-in Dapr adapter for Buzz provider contracts.
//!
//! Stock Buzz does not construct this adapter. Selecting the `scrydon` profile
//! at relay startup routes identity, authorization, content admission,
//! revocation checks, and outcome evidence through the local Dapr sidecar.

mod client;
mod config;
mod context;
mod mapping;
mod outbox;
mod providers;
mod revocation;
mod wire;

#[cfg(test)]
mod tests;

pub use config::{ScrydonConfigError, ScrydonProviderConfig, ScrydonTenantMapping};
pub use outbox::{ScrydonEvidenceOutbox, EVIDENCE_OUTBOX_MIGRATION_SQL};
pub use providers::provider_set;
