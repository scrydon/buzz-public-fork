#![deny(unsafe_code)]
#![warn(missing_docs)]
//! Default-compatible extension contracts for the Buzz relay.
//!
//! The crate deliberately contains no Scrydon-specific transport or policy code.
//! Relay orchestration depends on these object-safe interfaces, while stock
//! providers preserve upstream behavior when no external implementation is selected.
//! All caller-controlled strings and collections crossing the seam are bounded.
//! Exact signed events are shared immutably and are never rewritten by a provider.

mod bounded;
mod contracts;
mod defaults;
mod error;
mod traits;

pub use bounded::{
    BoundedString, BoundedValueError, BoundedVec, OpaqueAssertion, MAX_ASSERTION_BYTES,
};
pub use contracts::*;
pub use defaults::{
    DefaultAgentDispatchProvider, DefaultAuthorizationProvider, DefaultComplianceRecorder,
    DefaultContentAdmissionProvider, DefaultPrincipalResolver, DefaultRevocationProvider,
    ProviderSet,
};
pub use error::{ProviderError, ProviderResult};
pub use traits::{
    AgentDispatchProvider, AuthorizationProvider, ComplianceRecorder, ContentAdmissionProvider,
    InternalEventPublicationProvider, MediaLifecycleProvider, PrincipalResolver,
    RevocationProvider,
};
