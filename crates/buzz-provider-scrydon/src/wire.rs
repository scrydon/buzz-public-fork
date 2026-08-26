//! Exact Scrydon collaboration-v1 wire representations.

use serde::{Deserialize, Serialize};

pub(crate) const PROTOCOL: &str = "scrydon-collaboration/v1";
pub(crate) const VERSION: u16 = 1;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RequestEnvelope<T> {
    pub context: RequestContext,
    pub input: T,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ResponseEnvelope<T> {
    pub context: ResponseContext,
    pub result: T,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RequestContext {
    pub version: u16,
    pub protocol: &'static str,
    pub operation: &'static str,
    pub request_id: String,
    pub correlation_id: String,
    pub trace_id: String,
    pub span_id: String,
    pub idempotency_key: String,
    pub issued_at_unix_ms: i64,
    pub expires_at_unix_ms: i64,
    pub tenant: TenantScope,
    pub resource: ResourceDescriptor,
    pub workload: WorkloadIdentity,
    pub principal_ref: PrincipalRef,
    pub generations: Generations,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ResponseContext {
    pub version: u16,
    pub protocol: String,
    pub operation: String,
    pub request_id: String,
    pub correlation_id: String,
    pub trace_id: String,
    pub completed_at_unix_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TenantScope {
    pub organization_id: String,
    pub community_id: String,
    pub tenant_host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_environment_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ResourceDescriptor {
    pub kind: &'static str,
    pub community_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_kind: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WorkloadIdentity {
    pub app_id: &'static str,
    pub namespace: String,
    pub spiffe_id: String,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(crate) enum PrincipalRef {
    Workload(WorkloadPrincipalRef),
    Collaboration(CollaborationPrincipalRef),
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WorkloadPrincipalRef {
    pub kind: &'static str,
    pub app_id: &'static str,
    pub namespace: String,
    pub spiffe_id: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CollaborationPrincipalRef {
    pub kind: &'static str,
    pub principal_record_id: String,
    pub verified_pubkey: String,
    pub binding_sha256: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Generations {
    pub session: u64,
    pub device: u64,
    pub membership: u64,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct GenerationFloors {
    pub session: Option<u64>,
    pub device: Option<u64>,
    pub membership: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Failure {
    pub code: String,
    pub public_message: String,
    pub retryable: bool,
    pub remediation: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RelayAssertionInput {
    pub mechanism: &'static str,
    pub verified_pubkey: String,
    pub upstream_scopes: Vec<String>,
    pub assertion_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication_event_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(crate) enum RelayAssertionResult {
    Bound { principal: Box<RelayPrincipal> },
    Refused { failure: Failure },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RelayPrincipal {
    pub version: u16,
    pub organization_id: String,
    pub community_id: String,
    pub tenant_host: String,
    pub principal_id: String,
    pub subject_id: String,
    pub actor_kind: String,
    pub verified_pubkey: String,
    pub scopes: Vec<String>,
    pub session_ref: Option<String>,
    pub generations: Generations,
    pub valid_until_unix_ms: i64,
    pub authorization_subject_ref: AuthorizationSubjectRef,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum AuthorizationSubjectRef {
    Collaboration(ResolvedCollaborationPrincipalRef),
    Unsupported(serde_json::Value),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ResolvedCollaborationPrincipalRef {
    pub kind: String,
    pub principal_record_id: String,
    pub verified_pubkey: String,
    pub binding_sha256: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuthorizationInput {
    pub protected_operation: &'static str,
    pub action: &'static str,
    pub metadata: AuthorizationMetadata,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuthorizationMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_kind: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub projection_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classification: Option<ClassificationContext>,
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(crate) enum AuthorizationResult {
    Decided {
        decision: AuthorizationDecision,
        valid_until_unix_ms: i64,
        resource_projection: Option<AuthorizedResourceProjection>,
    },
    Unavailable {
        failure: Failure,
    },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AuthorizationDecision {
    pub decision_id: String,
    pub outcome: String,
    pub reason_code: String,
    pub public_message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AuthorizedResourceProjection {
    pub projection_sha256: String,
    pub classification: ClassificationContext,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ClassificationContext {
    pub classification: ClassificationRef,
    pub compartments: Vec<String>,
    pub audience: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ClassificationRef {
    pub scheme_id: String,
    pub rank: u16,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ContentAdmissionInput {
    pub author_principal_id: String,
    pub authorization_decision_id: String,
    pub authorization_projection_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_decision_id: Option<String>,
    pub observed_at_unix_ms: i64,
    pub event: serde_json::Value,
    pub event_sha256: String,
    pub surface: &'static str,
    pub classification: ClassificationContext,
    pub classification_labels: Vec<String>,
    pub resource_references: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ResourceReference {
    pub kind: String,
    pub href: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ManagedAgentTarget {
    pub agent_id: String,
    pub principal_id: String,
    pub verified_pubkey: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AgentDispatchInput {
    pub author_principal_id: String,
    pub trigger_event: serde_json::Value,
    pub trigger_event_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_root_event_id: Option<String>,
    pub targets: Vec<ManagedAgentTarget>,
    pub classification_ceiling: ClassificationContext,
    pub authorized_references: Vec<ResourceReference>,
    pub delegation_context_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(crate) enum AgentDispatchResult {
    Accepted {
        dispatches: Vec<AcceptedAgentDispatch>,
    },
    Ignored {
        reason: String,
    },
    Rejected {
        failure: Failure,
    },
    Unavailable {
        failure: Failure,
    },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AcceptedAgentDispatch {
    pub dispatch_id: String,
    pub agent_id: String,
    pub agent_run_ref: String,
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "effect",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(crate) enum ContentAdmissionResult {
    Allow {
        decision_id: String,
        policy_bundle_sha256: String,
    },
    Deny {
        decision_id: String,
        policy_bundle_sha256: String,
        reason_code: String,
        public_message: String,
    },
    Remediate {
        decision_id: String,
        policy_bundle_sha256: String,
        reason_code: String,
        public_message: String,
        remediation_token: String,
    },
    Unavailable {
        failure: Failure,
    },
}

#[derive(Debug, Serialize)]
pub(crate) struct RevocationCheckInput {
    pub selector: RevocationSelector,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RevocationSelector {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_pubkey: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(crate) enum RevocationCheckResult {
    Current {
        generations: Generations,
        valid_until_unix_ms: i64,
    },
    Revoked {
        decision_id: String,
        generations: Generations,
        reason_code: String,
        revoked_at_unix_ms: i64,
    },
    Unavailable {
        failure: Failure,
    },
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RevocationStreamInput {
    pub after_sequence: u64,
    pub limit: u16,
    pub wait_milliseconds: u32,
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(crate) enum RevocationStreamResult {
    Available {
        next_sequence: u64,
        commands: Vec<RevocationCommand>,
    },
    Unavailable {
        failure: Failure,
    },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RevocationCommand {
    pub sequence: u64,
    pub command_id: String,
    pub decision_id: String,
    pub organization_id: String,
    pub community_id: String,
    pub selector: RevocationSelector,
    pub generations: GenerationFloors,
    pub reason_code: String,
    pub issued_at_unix_ms: i64,
    pub disconnect: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OutcomeAppendInput {
    pub outcome_id: String,
    pub protected_operation: &'static str,
    pub disposition: &'static str,
    pub principal_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_decision_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_decision_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_decision_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_decision_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_sha256: Option<String>,
    pub outcome_code: String,
    pub metadata_projection_sha256: String,
    pub occurred_at_unix_ms: i64,
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(crate) enum OutcomeAppendResult {
    Recorded { evidence_id: String },
    Duplicate { evidence_id: String },
    Unavailable { failure: Failure },
}
