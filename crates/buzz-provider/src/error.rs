//! Sanitized provider failures.

/// Result returned by an extension provider.
pub type ProviderResult<T> = Result<T, ProviderError>;

/// A bounded, non-sensitive failure returned across the relay/provider seam.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProviderError {
    /// The provider cannot currently serve the request.
    #[error("provider unavailable")]
    Unavailable,
    /// The provider exceeded its caller-owned deadline.
    #[error("provider timed out")]
    Timeout,
    /// The provider returned a response that violates the contract.
    #[error("provider returned an invalid response")]
    InvalidResponse,
    /// The caller and provider do not support the same contract version.
    #[error("unsupported provider contract version {actual}; expected {expected}")]
    UnsupportedVersion {
        /// Version understood by this implementation.
        expected: u16,
        /// Version supplied by the caller.
        actual: u16,
    },
    /// A non-sensitive internal provider failure occurred.
    #[error("provider internal error")]
    Internal,
}
