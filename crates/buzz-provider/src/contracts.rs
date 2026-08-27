//! Versioned request, decision, and revocation contracts.

use std::sync::Arc;

use nostr::Event;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::bounded::{BoundedString, BoundedVec, OpaqueAssertion};
use crate::{ProviderError, ProviderResult};

/// Current provider wire and in-process contract version.
pub const CONTRACT_VERSION: u16 = 1;
/// Maximum number of scopes attached to one principal.
pub const MAX_SCOPES: usize = 64;
/// Maximum number of classification labels attached to one decision.
pub const MAX_CLASSIFICATIONS: usize = 32;
/// Maximum number of classification compartments carried by one resource projection.
pub const MAX_COMPARTMENTS: usize = 64;
/// Maximum number of managed agents dispatched from one accepted event.
pub const MAX_DISPATCH_AGENTS: usize = 32;

/// A tenant host resolved by the relay rather than supplied by an event.
pub type TenantHost = BoundedString<255>;
/// An opaque provider-owned principal identifier.
pub type PrincipalId = BoundedString<256>;
/// An opaque provider-owned subject identifier.
pub type SubjectId = BoundedString<256>;
/// An opaque upstream session identifier.
pub type SessionId = BoundedString<256>;
/// A permission scope with bounded cardinality and size.
pub type ScopeName = BoundedString<128>;
/// A provider decision or policy-evidence identifier.
pub type DecisionId = BoundedString<256>;
/// A compliance evidence identifier.
pub type EvidenceId = BoundedString<256>;
/// A stable server-derived resource identifier.
pub type ResourceId = BoundedString<512>;
/// A bounded classification label.
pub type Classification = BoundedString<128>;
/// A bounded machine-readable denial or outcome code.
pub type OutcomeCode = BoundedString<64>;
/// A bounded client-safe explanation that must contain no secret details.
pub type PublicMessage = BoundedString<512>;
/// An opaque dispatch identifier returned by an agent provider.
pub type DispatchId = BoundedString<256>;
/// Opaque provider-owned principal record identifier used for live re-resolution.
pub type PrincipalRecordId = BoundedString<256>;
/// Stable identifier for a provider-owned classification scheme.
pub type ClassificationSchemeId = BoundedString<256>;
/// Bounded Dapr or other workload application identifier.
pub type WorkloadId = BoundedString<63>;
/// Bounded SPIFFE workload identifier.
pub type WorkloadSpiffeId = BoundedString<512>;
/// Opaque provider-owned identifier carried in a governed media URL.
pub type MediaObjectId = BoundedString<256>;
/// Canonical media type selected from validated bytes.
pub type MediaType = BoundedString<255>;
/// Bounded display-only filename supplied to the governance boundary.
pub type MediaFilename = BoundedString<512>;

/// Credential-free reference to an authority-owned principal/key binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrincipalBindingReference {
    /// Provider-owned principal record identifier.
    pub principal_record_id: PrincipalRecordId,
    /// Digest binding the record, tenant, subject, key, and live generations.
    pub binding_digest: [u8; 32],
}

/// Fixed audience category attached to an authoritative resource projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassificationAudience {
    /// Content is suitable for public disclosure.
    Public,
    /// Content is visible to the complete tenant community.
    Community,
    /// Content is visible to one channel audience.
    Channel,
    /// Content is visible to the exact direct-message participants.
    Direct,
    /// Content is visible to a fixed private group.
    Group,
    /// Content has an explicitly restricted audience.
    Restricted,
}

/// Trusted classification and audience context for a protected resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassificationContext {
    /// Classification scheme identifier.
    pub scheme_id: ClassificationSchemeId,
    /// Monotonic rank within the classification scheme.
    pub rank: u16,
    /// Sorted unique classification compartments.
    pub compartments: BoundedVec<Classification, MAX_COMPARTMENTS>,
    /// Fixed audience category.
    pub audience: ClassificationAudience,
}

/// Authoritative resource facts returned with a successful policy decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizedResourceProjection {
    /// Digest of the complete provider-owned projection.
    pub projection_digest: [u8; 32],
    /// Trusted classification context used for content admission.
    pub classification: ClassificationContext,
}

/// Rejects a value using a provider contract version this crate does not understand.
pub fn validate_contract_version(version: u16) -> ProviderResult<()> {
    if version == CONTRACT_VERSION {
        Ok(())
    } else {
        Err(ProviderError::UnsupportedVersion {
            expected: CONTRACT_VERSION,
            actual: version,
        })
    }
}

/// Common server-derived request context for every provider invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestContext {
    /// Provider contract version.
    pub version: u16,
    /// Community resolved from the connection host.
    pub community_id: Uuid,
    /// Canonical host resolved by the relay.
    pub tenant_host: TenantHost,
    /// Correlation identifier generated or propagated by the relay.
    pub correlation_id: Uuid,
    /// WebSocket connection identifier, when the operation is connection-bound.
    pub connection_id: Option<Uuid>,
    /// Relay-observed wall-clock time in Unix milliseconds.
    pub observed_at_unix_ms: i64,
}

impl RequestContext {
    /// Rejects a request using a contract version this crate does not understand.
    pub fn validate_version(&self) -> ProviderResult<()> {
        validate_contract_version(self.version)
    }
}

/// Cryptographic mechanism verified before principal resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMechanism {
    /// NIP-42 WebSocket challenge authentication.
    Nip42,
    /// NIP-98 HTTP request authentication.
    Nip98,
    /// Blossom kind-24242 media authorization event.
    Blossom,
    /// Server-verified workflow webhook secret.
    WebhookSecret,
    /// Explicit development-only X-Pubkey compatibility authentication.
    Development,
}

/// Principal category asserted by the configured identity authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    /// A human workforce or customer identity.
    Human,
    /// A managed agent identity.
    Agent,
    /// A relay or other trusted system identity.
    System,
    /// A stock Nostr key with no external identity classification.
    Unclassified,
}

/// Input to principal resolution after Nostr signature verification succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalResolutionRequest {
    /// Server-derived request context.
    pub context: RequestContext,
    /// Public key proven by the verified NIP-42 or NIP-98 event.
    pub verified_pubkey: [u8; 32],
    /// Authentication mechanism already verified by Buzz.
    pub mechanism: AuthMechanism,
    /// Verified authentication event identifier, when the mechanism uses one.
    pub authentication_event_id: Option<[u8; 32]>,
    /// Scopes the stock Buzz authentication path would grant.
    pub upstream_scopes: BoundedVec<ScopeName, MAX_SCOPES>,
    /// Optional single-use or otherwise opaque enterprise assertion.
    pub assertion: Option<OpaqueAssertion>,
}

/// Tenant-bound principal returned by [`crate::PrincipalResolver`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedPrincipal {
    /// Contract version used to produce this principal.
    pub version: u16,
    /// Community to which this principal is bound.
    pub community_id: Uuid,
    /// Canonical tenant host to which this principal is bound.
    pub tenant_host: TenantHost,
    /// Provider-owned stable principal identifier.
    pub principal_id: PrincipalId,
    /// Provider-owned human or workload subject identifier.
    pub subject_id: SubjectId,
    /// Identity category used for downstream policy and audit.
    pub actor_kind: ActorKind,
    /// Verified Nostr public key bound to the principal.
    pub verified_pubkey: [u8; 32],
    /// Credential-free authority binding retained for fresh protected-operation checks.
    pub authority_binding: Option<PrincipalBindingReference>,
    /// Effective scopes returned by the identity authority.
    pub scopes: BoundedVec<ScopeName, MAX_SCOPES>,
    /// Source session identifier, when one exists.
    pub session_id: Option<SessionId>,
    /// Current source-session generation.
    pub session_generation: u64,
    /// Current device/key generation.
    pub device_generation: u64,
    /// Current community-membership generation.
    pub member_generation: u64,
    /// Expiry in Unix milliseconds; `None` means the stock connection lifetime.
    pub valid_until_unix_ms: Option<i64>,
}

/// Protected operation evaluated by an authorization provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// Establish an authenticated connection or request context.
    Authenticate,
    /// Accept a signed event for ingest.
    EventWrite,
    /// Open or replace a live subscription.
    SubscriptionOpen,
    /// Read stored event history.
    HistoryRead,
    /// Count stored event history.
    HistoryCount,
    /// Execute full-text search.
    Search,
    /// Read media content or metadata.
    MediaRead,
    /// Upload or mutate media.
    MediaWrite,
    /// Change channel or relay membership.
    MembershipChange,
    /// Execute an administrative operation.
    Administration,
    /// Deliver a live or replayed event to a connection.
    Delivery,
    /// Dispatch an accepted mention to a managed agent.
    AgentDispatch,
    /// Read or advertise a Git repository.
    GitRead,
    /// Push or otherwise mutate a Git repository.
    GitWrite,
    /// Join and participate in a live audio room.
    AudioJoin,
}

/// Server-derived resource category evaluated by policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    /// The tenant/community itself.
    Community,
    /// A channel, including a direct-message channel.
    Channel,
    /// A signed Nostr event.
    Event,
    /// A subscription and its effective server-owned scope.
    Subscription,
    /// A search request.
    Search,
    /// A media object or upload.
    Media,
    /// A membership record.
    Membership,
    /// An administrative target.
    Administration,
    /// A managed agent target.
    Agent,
    /// A workflow definition, run, or approval read model.
    Workflow,
    /// A Git repository or transport operation.
    GitRepository,
    /// A live audio room bound to a channel.
    AudioRoom,
}

/// Structured resource facts derived by the relay, database, and validated event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceDescriptor {
    /// Resource category.
    pub kind: ResourceKind,
    /// Tenant boundary owning the resource.
    pub community_id: Uuid,
    /// Channel or direct-message identifier, when applicable.
    pub channel_id: Option<Uuid>,
    /// Stable opaque identifier for non-channel resources.
    pub resource_id: Option<ResourceId>,
    /// Validated event kind, when an event is involved.
    pub event_kind: Option<u32>,
}

/// Authorization request evaluated before a protected operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizationRequest {
    /// Server-derived request context.
    pub context: RequestContext,
    /// Principal bound to the connection or HTTP request.
    pub principal: ResolvedPrincipal,
    /// Operation being attempted.
    pub operation: Operation,
    /// Server-derived target resource.
    pub resource: ResourceDescriptor,
    /// Optional digest of bounded request/event metadata, never raw secret content.
    pub metadata_digest: Option<[u8; 32]>,
}

/// Exact canonical bytes and governed context supplied to an opt-in media provider.
///
/// The relay verifies the Blossom authorization, body digest, media structure,
/// principal, channel, and preceding authorization decision before constructing
/// this request. Implementations must not reinterpret client tags as authority.
#[derive(Debug, Clone)]
pub struct MediaUploadRequest {
    /// Server-derived request context.
    pub context: RequestContext,
    /// Live principal that authorized the upload.
    pub principal: ResolvedPrincipal,
    /// Server-validated media resource, including its channel.
    pub resource: ResourceDescriptor,
    /// Relay authorization decision preceding the lifecycle call.
    pub authorization_decision_id: DecisionId,
    /// Authoritative classification and audience projection.
    pub resource_projection: AuthorizedResourceProjection,
    /// SHA-256 digest of the exact canonical bytes.
    pub content_sha256: [u8; 32],
    /// Exact bytes to store, scan, and later serve.
    pub bytes: Arc<[u8]>,
    /// Canonical media type selected from the validated bytes.
    pub media_type: MediaType,
    /// Bounded display-only filename.
    pub display_filename: MediaFilename,
}

/// Stable metadata for one provider-owned governed media object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernedMediaObject {
    /// Provider contract version.
    pub version: u16,
    /// Opaque locator safe to carry in a same-origin Buzz media URL.
    pub object_id: MediaObjectId,
    /// Authoritative channel to which the object is bound.
    pub channel_id: Uuid,
    /// SHA-256 digest of the stored exact bytes.
    pub content_sha256: [u8; 32],
    /// Exact stored byte length.
    pub content_length: u64,
    /// Canonical stored media type.
    pub media_type: MediaType,
    /// Bounded display-only filename.
    pub display_filename: MediaFilename,
    /// Original successful upload time in Unix milliseconds.
    pub uploaded_at_unix_ms: i64,
}

impl GovernedMediaObject {
    /// Rejects an object using an unsupported provider contract version.
    pub fn validate_version(&self) -> ProviderResult<()> {
        validate_contract_version(self.version)
    }
}

/// Result of an opt-in governed media upload lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaUploadDecision {
    /// Exact bytes were allocated, stored, scanned clean, and released.
    Released(GovernedMediaObject),
    /// Policy or content validation rejected the object.
    Rejected {
        /// Stable bounded rejection code.
        code: OutcomeCode,
        /// Client-safe bounded explanation.
        public_message: PublicMessage,
    },
}

/// Provider-owned locator resolution performed after transport authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaResolveRequest {
    /// Server-derived tenant/request context.
    pub context: RequestContext,
    /// Hash encoded in the requested media path.
    pub content_sha256: [u8; 32],
    /// Opaque provider locator encoded in the same-origin URL.
    pub object_id: MediaObjectId,
}

/// Current viewer and authorization context for a governed media read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaReadRequest {
    /// Server-derived request context.
    pub context: RequestContext,
    /// Live viewer principal.
    pub principal: ResolvedPrincipal,
    /// Server-derived media resource, including the resolved channel.
    pub resource: ResourceDescriptor,
    /// Relay authorization decision preceding the lifecycle call.
    pub authorization_decision_id: DecisionId,
    /// Authoritative classification and audience projection.
    pub resource_projection: AuthorizedResourceProjection,
    /// Provider-owned object metadata resolved before authorization.
    pub object: GovernedMediaObject,
}

/// Result of a viewer-bound governed media access check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaAccessDecision {
    /// The live viewer may access the clean object.
    Allowed,
    /// The object or its current governed projection is no longer available.
    NotFound,
    /// Current policy rejected access without revealing protected metadata.
    Rejected,
}

/// Result of a viewer-bound governed media byte read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaReadDecision {
    /// Exact integrity-checked bytes are ready to serve.
    Ready(Arc<[u8]>),
    /// The object or its current governed projection is no longer available.
    NotFound,
    /// Current policy rejected access without revealing protected metadata.
    Rejected,
}

/// Authorization provider decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "effect", rename_all = "snake_case")]
pub enum AuthorizationDecision {
    /// Permit the operation for the returned bounded-live interval.
    Allow {
        /// Provider contract version.
        version: u16,
        /// Policy decision identifier.
        decision_id: DecisionId,
        /// Decision expiry in Unix milliseconds; `None` is stock behavior.
        valid_until_unix_ms: Option<i64>,
        /// Authoritative resource projection, when the operation resolved one.
        resource_projection: Option<AuthorizedResourceProjection>,
    },
    /// Reject the operation with a safe protocol-facing reason.
    Deny {
        /// Provider contract version.
        version: u16,
        /// Policy decision identifier.
        decision_id: DecisionId,
        /// Stable machine-readable denial code.
        code: OutcomeCode,
        /// Bounded client-safe message.
        public_message: PublicMessage,
    },
}

impl AuthorizationDecision {
    /// Returns the provider contract version carried by the decision.
    pub fn version(&self) -> u16 {
        match self {
            Self::Allow { version, .. } | Self::Deny { version, .. } => *version,
        }
    }

    /// Rejects a response using an unsupported contract version.
    pub fn validate_version(&self) -> ProviderResult<()> {
        validate_contract_version(self.version())
    }
}

/// Content-admission input containing the exact immutable signed event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentAdmissionRequest {
    /// Server-derived request context.
    pub context: RequestContext,
    /// Principal submitting the event.
    pub principal: ResolvedPrincipal,
    /// Server-derived event resource.
    pub resource: ResourceDescriptor,
    /// Exact signed event after cryptographic and structural validation.
    pub event: Arc<Event>,
    /// Digest used to correlate DLP and compliance evidence.
    pub event_digest: [u8; 32],
    /// Preceding relay authorization decision, when the caller retains it.
    pub authorization_decision_id: Option<DecisionId>,
    /// Upstream agent output decision, for governed managed-agent events.
    pub source_agent_decision_id: Option<DecisionId>,
    /// Authoritative classification returned by the preceding authorization decision.
    pub classification: Option<ClassificationContext>,
    /// Digest of the authoritative resource projection.
    pub projection_digest: Option<[u8; 32]>,
    /// Server-owned classification context available before the decision.
    pub classifications: BoundedVec<Classification, MAX_CLASSIFICATIONS>,
}

/// Content-admission decision that never rewrites the signed event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "effect", rename_all = "snake_case")]
pub enum ContentAdmissionDecision {
    /// Admit the event unchanged and attach bounded classification labels.
    Admit {
        /// Provider contract version.
        version: u16,
        /// Content-policy decision identifier.
        decision_id: DecisionId,
        /// Effective classification labels for later delivery and audit gates.
        classifications: BoundedVec<Classification, MAX_CLASSIFICATIONS>,
    },
    /// Reject the event before any persistence or side effect.
    Reject {
        /// Provider contract version.
        version: u16,
        /// Content-policy decision identifier.
        decision_id: DecisionId,
        /// Stable machine-readable denial code.
        code: OutcomeCode,
        /// Bounded client-safe message or remediation guidance.
        public_message: PublicMessage,
    },
    /// Require the caller to remediate the content before resubmitting it.
    ///
    /// The relay never rewrites signed content: the original event is rejected
    /// before persistence and the caller receives bounded, client-safe guidance.
    Remediate {
        /// Provider contract version.
        version: u16,
        /// Content-policy decision identifier.
        decision_id: DecisionId,
        /// Stable machine-readable remediation code.
        code: OutcomeCode,
        /// Bounded client-safe remediation guidance.
        public_message: PublicMessage,
    },
}

impl ContentAdmissionDecision {
    /// Returns the provider contract version carried by the decision.
    pub fn version(&self) -> u16 {
        match self {
            Self::Admit { version, .. }
            | Self::Reject { version, .. }
            | Self::Remediate { version, .. } => *version,
        }
    }

    /// Rejects a response using an unsupported contract version.
    pub fn validate_version(&self) -> ProviderResult<()> {
        validate_contract_version(self.version())
    }
}

/// Request to validate that a bound principal is still current.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevocationCheckRequest {
    /// Server-derived request context.
    pub context: RequestContext,
    /// Principal and generations currently bound to the operation.
    pub principal: ResolvedPrincipal,
}

/// Result of a bounded-live revocation/generation check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RevocationDecision {
    /// The principal and its generations remain current.
    Current {
        /// Provider contract version.
        version: u16,
        /// Latest time at which this result may be reused.
        valid_until_unix_ms: Option<i64>,
    },
    /// The principal is revoked and must no longer receive or perform work.
    Revoked {
        /// Provider contract version.
        version: u16,
        /// Decision or revocation evidence identifier.
        decision_id: DecisionId,
        /// Stable machine-readable reason.
        code: OutcomeCode,
    },
}

impl RevocationDecision {
    /// Returns the provider contract version carried by the decision.
    pub fn version(&self) -> u16 {
        match self {
            Self::Current { version, .. } | Self::Revoked { version, .. } => *version,
        }
    }

    /// Rejects a response using an unsupported contract version.
    pub fn validate_version(&self) -> ProviderResult<()> {
        validate_contract_version(self.version())
    }
}

/// Cluster-wide selector identifying connections affected by a revocation.
/// Every populated field is conjunctive; providers leave unrelated dimensions
/// unset instead of using one command as an implicit union of selectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevocationSelector {
    /// Community containing all affected connections.
    pub community_id: Uuid,
    /// Exact relay connection, when revoking one socket.
    pub connection_id: Option<Uuid>,
    /// Provider subject identifier, when revoking every principal for one subject.
    pub subject_id: Option<SubjectId>,
    /// Provider principal identifier, when revoking all of its sockets.
    pub principal_id: Option<PrincipalId>,
    /// Source session identifier, when revoking one login session.
    pub session_id: Option<SessionId>,
    /// Verified key, when revoking one device or agent key.
    pub verified_pubkey: Option<[u8; 32]>,
}

impl RevocationSelector {
    /// Ensures the selector cannot accidentally target an entire community.
    pub fn validate(&self) -> ProviderResult<()> {
        if self.connection_id.is_some()
            || self.subject_id.is_some()
            || self.principal_id.is_some()
            || self.session_id.is_some()
            || self.verified_pubkey.is_some()
        {
            Ok(())
        } else {
            Err(ProviderError::InvalidResponse)
        }
    }
}

/// Revocation command consumed by every relay node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevocationCommand {
    /// Provider contract version.
    pub version: u16,
    /// Target selector; at least one non-community field must be present.
    pub selector: RevocationSelector,
    /// New minimum valid source-session generation, when changed.
    pub minimum_session_generation: Option<u64>,
    /// New minimum valid device generation, when changed.
    pub minimum_device_generation: Option<u64>,
    /// New minimum valid membership generation, when changed.
    pub minimum_member_generation: Option<u64>,
    /// Revocation evidence identifier.
    pub decision_id: DecisionId,
    /// Stable machine-readable reason.
    pub code: OutcomeCode,
}

impl RevocationCommand {
    /// Validates the version and non-global selector.
    pub fn validate(&self) -> ProviderResult<()> {
        validate_contract_version(self.version)?;
        self.selector.validate()
    }
}

/// Outcome recorded for compliance linkage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionEffect {
    /// The operation was accepted.
    Accepted,
    /// The operation was rejected.
    Rejected,
    /// The operation failed after an allow decision.
    Failed,
}

/// Bounded local outcome record submitted to the compliance provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComplianceRecord {
    /// Stable idempotency key retained across retries of the same local outcome.
    pub outcome_id: Uuid,
    /// Server-derived request context.
    pub context: RequestContext,
    /// Bound principal and authority reference used for fresh evidence validation.
    pub principal: ResolvedPrincipal,
    /// Protected operation.
    pub operation: Operation,
    /// Server-derived target resource.
    pub resource: ResourceDescriptor,
    /// Final local effect.
    pub effect: DecisionEffect,
    /// Authorization decision identifier, when authorization was reached.
    pub authorization_decision_id: Option<DecisionId>,
    /// Content-admission decision identifier, when content policy was reached.
    pub content_decision_id: Option<DecisionId>,
    /// Revocation decision identifier, when a generation check rejected first.
    pub revocation_decision_id: Option<DecisionId>,
    /// Agent-dispatch decision identifier, when governed dispatch was reached.
    pub agent_decision_id: Option<DecisionId>,
    /// Optional persisted or rejected event identifier.
    pub event_id: Option<[u8; 32]>,
    /// Stable bounded local outcome code.
    pub outcome_code: OutcomeCode,
    /// Authoritative classification snapshot retained for accepted-event evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<ClassificationContext>,
    /// Digest of the authorized resource projection retained at admission time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_projection_digest: Option<[u8; 32]>,
    /// Bounded classification labels returned by exact-content admission.
    #[serde(default)]
    pub classifications: BoundedVec<Classification, MAX_CLASSIFICATIONS>,
    /// Digest of the upstream Agentic projection for managed-agent output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_agent_projection_digest: Option<[u8; 32]>,
}

/// Accepted event and managed-agent targets offered to the dispatch provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentDispatchRequest {
    /// Server-derived request context.
    pub context: RequestContext,
    /// Principal that authored the accepted event.
    pub principal: ResolvedPrincipal,
    /// Server-derived event resource.
    pub resource: ResourceDescriptor,
    /// Exact accepted signed event.
    pub event: Arc<Event>,
    /// Authorization decision that admitted the managed-agent dispatch.
    pub authorization_decision_id: DecisionId,
    /// Authoritative resource projection returned by the dispatch authorization.
    ///
    /// Agent bridges must derive delegated classification ceilings from this
    /// server-owned projection, never from event content or tags.
    pub resource_projection: AuthorizedResourceProjection,
    /// Explicit managed-agent principals resolved from validated mentions.
    pub managed_agents: BoundedVec<PrincipalId, MAX_DISPATCH_AGENTS>,
}

/// Trusted service caller metadata for an internal signed-event publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternalEventCaller {
    /// Authenticated caller application identifier.
    pub app_id: WorkloadId,
    /// Authenticated caller namespace.
    pub namespace: WorkloadId,
    /// Application-channel token presented by the service mesh.
    pub app_token: OpaqueAssertion,
}

/// Workload projection carried in an internal publication envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkloadIdentity {
    /// Calling application identifier.
    pub app_id: WorkloadId,
    /// Calling workload namespace.
    pub namespace: WorkloadId,
    /// Exact SPIFFE identifier for the workload.
    pub spiffe_id: WorkloadSpiffeId,
}

/// A signed event proposed by a trusted internal publisher for normal ingest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternalEventPublicationRequest {
    /// Server-derived tenant and correlation context.
    pub context: RequestContext,
    /// Authoritative organization identifier carried by the bounded envelope.
    pub organization_id: Uuid,
    /// Optional authoritative workspace boundary.
    pub workspace_id: Option<Uuid>,
    /// Optional authoritative workspace-environment boundary.
    pub workspace_environment_id: Option<Uuid>,
    /// Service-mesh caller proof extracted from transport headers.
    pub caller: InternalEventCaller,
    /// Workload identity projected in the request body.
    pub workload: WorkloadIdentity,
    /// Proposed agent principal; providers must validate it before returning it.
    pub principal: ResolvedPrincipal,
    /// Exact signed event that will enter the normal ingest path.
    pub event: Arc<Event>,
    /// Server-validated channel target.
    pub channel_id: Uuid,
    /// Provider-owned dispatch identifier to which the projection belongs.
    pub dispatch_id: Uuid,
    /// Monotonic projection sequence within the dispatch.
    pub sequence: u64,
    /// Digest of the admitted agent projection.
    pub projection_digest: [u8; 32],
    /// Output-policy decision that admitted the projection.
    pub output_decision_id: DecisionId,
}

/// Result returned after offering an accepted event for managed-agent dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum AgentDispatchResult {
    /// No managed-agent work was created.
    Ignored {
        /// Provider contract version.
        version: u16,
    },
    /// The provider durably accepted the dispatch request.
    Accepted {
        /// Provider contract version.
        version: u16,
        /// Provider-owned dispatch identifier.
        dispatch_id: DispatchId,
    },
    /// Dispatch was rejected after the event itself had already been accepted.
    Rejected {
        /// Provider contract version.
        version: u16,
        /// Decision or evidence identifier.
        decision_id: DecisionId,
        /// Stable machine-readable rejection code.
        code: OutcomeCode,
        /// Bounded client-safe explanation.
        public_message: PublicMessage,
    },
}

impl AgentDispatchResult {
    /// Returns the provider contract version carried by the result.
    pub fn version(&self) -> u16 {
        match self {
            Self::Ignored { version }
            | Self::Accepted { version, .. }
            | Self::Rejected { version, .. } => *version,
        }
    }

    /// Rejects a response using an unsupported contract version.
    pub fn validate_version(&self) -> ProviderResult<()> {
        validate_contract_version(self.version())
    }
}

/// Validates that request, principal, and resource share one tenant boundary.
pub fn validate_tenant_binding(
    context: &RequestContext,
    principal: &ResolvedPrincipal,
    resource: &ResourceDescriptor,
) -> ProviderResult<()> {
    context.validate_version()?;
    if principal.version != CONTRACT_VERSION
        || principal.community_id != context.community_id
        || principal.tenant_host != context.tenant_host
        || resource.community_id != context.community_id
    {
        return Err(ProviderError::InvalidResponse);
    }
    Ok(())
}
