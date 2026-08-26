//! Object-safe asynchronous provider interfaces.

use async_trait::async_trait;

use crate::contracts::{
    AgentDispatchRequest, AgentDispatchResult, AuthorizationDecision, AuthorizationRequest,
    ComplianceRecord, ContentAdmissionDecision, ContentAdmissionRequest,
    InternalEventPublicationRequest, PrincipalResolutionRequest, ResolvedPrincipal,
    RevocationCheckRequest, RevocationCommand, RevocationDecision,
};
use crate::ProviderResult;

/// Resolves a cryptographically verified Nostr key and optional opaque assertion.
#[async_trait]
pub trait PrincipalResolver: Send + Sync {
    /// Returns a tenant-bound principal or a sanitized provider failure.
    async fn resolve(
        &self,
        request: &PrincipalResolutionRequest,
    ) -> ProviderResult<ResolvedPrincipal>;
}

/// Authorizes protected relay operations against server-derived resources.
#[async_trait]
pub trait AuthorizationProvider: Send + Sync {
    /// Returns an allow or deny decision for one exact operation and resource.
    async fn authorize(
        &self,
        request: &AuthorizationRequest,
    ) -> ProviderResult<AuthorizationDecision>;
}

/// Evaluates exact signed content before persistence, indexing, or side effects.
#[async_trait]
pub trait ContentAdmissionProvider: Send + Sync {
    /// Returns an admission decision without mutating the signed event.
    async fn admit(
        &self,
        request: &ContentAdmissionRequest,
    ) -> ProviderResult<ContentAdmissionDecision>;
}

/// Validates bound generations and supplies cluster-wide disconnect commands.
#[async_trait]
pub trait RevocationProvider: Send + Sync {
    /// Checks whether a bound principal remains current for immediate use.
    async fn check(&self, request: &RevocationCheckRequest) -> ProviderResult<RevocationDecision>;

    /// Waits for the next revocation command.
    ///
    /// Implementations may remain pending until shutdown when they have no command
    /// source. Callers own cancellation and retry policy.
    async fn wait_for_command(&self) -> ProviderResult<RevocationCommand>;
}

/// Records bounded decision linkage and local operation outcomes.
#[async_trait]
pub trait ComplianceRecorder: Send + Sync {
    /// Records one accepted, rejected, or failed local outcome.
    async fn record(&self, record: &ComplianceRecord) -> ProviderResult<()>;
}

/// Dispatches explicit accepted mentions to a governed agent runtime.
#[async_trait]
pub trait AgentDispatchProvider: Send + Sync {
    /// Offers one accepted event and its resolved managed-agent targets.
    async fn dispatch(&self, request: &AgentDispatchRequest)
        -> ProviderResult<AgentDispatchResult>;
}

/// Validates a trusted workload publication and resolves its live agent principal.
#[async_trait]
pub trait InternalEventPublicationProvider: Send + Sync {
    /// Returns the current agent principal authorized to enter normal ingest.
    async fn authorize(
        &self,
        request: &InternalEventPublicationRequest,
    ) -> ProviderResult<ResolvedPrincipal>;
}
