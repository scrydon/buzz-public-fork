//! Relay orchestration helpers for the generic provider contracts.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use buzz_auth::{AuthContext, AuthMethod, Scope};
use buzz_core::tenant::TenantContext;
use buzz_db::event_commit::{EventCommitFuture, EventCommitHook};
use buzz_provider::{
    validate_tenant_binding, AuthMechanism, AuthorizationDecision, AuthorizationRequest,
    AuthorizedResourceProjection, BoundedVec, Classification, ComplianceRecord,
    ContentAdmissionDecision, ContentAdmissionRequest, DecisionEffect, DecisionId, OpaqueAssertion,
    Operation, OutcomeCode, PrincipalResolutionRequest, ProviderError, PublicMessage,
    RequestContext, ResolvedPrincipal, ResourceDescriptor, ResourceId, ResourceKind,
    RevocationCheckRequest, RevocationDecision, ScopeName, TenantHost, CONTRACT_VERSION,
    MAX_CLASSIFICATIONS, MAX_SCOPES,
};
use nostr::Event;
use uuid::Uuid;

use crate::provider_runtime::{AcceptedEventCommitter, AcceptedEventEvidence};
use crate::state::AppState;

/// Dedicated signed AUTH-event tag carrying an opaque provider assertion.
pub(crate) const ASSERTION_TAG: &str = "assertion";

/// Upstream Agentic admission evidence carried by an internal publication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentSourceEvidence {
    pub(crate) decision_id: DecisionId,
    pub(crate) projection_digest: [u8; 32],
}

/// Provider decisions committed atomically with an accepted relay event.
pub(crate) struct ProviderEventDecisionEvidence<'a> {
    pub(crate) allowed: &'a AllowedDecision,
    pub(crate) admitted: &'a AdmittedContent,
    pub(crate) source_agent: Option<AgentSourceEvidence>,
}

/// Preceding governed decisions bound into one content-admission request.
pub(crate) struct ContentAdmissionLineage<'a> {
    authorization: &'a DecisionId,
    source_agent: Option<&'a DecisionId>,
}

/// Sanitized failure at a relay/provider enforcement point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GateError {
    /// The signed assertion tag was malformed or exceeded its budget.
    InvalidAssertion,
    /// A request could not be represented by the bounded contract.
    InvalidContext,
    /// A provider was unavailable or returned an invalid response.
    Provider(ProviderError),
    /// Authorization or content policy rejected the operation.
    Denied {
        /// Evidence identifier returned by the provider.
        decision_id: DecisionId,
        /// Stable bounded denial code.
        code: OutcomeCode,
        /// Client-safe bounded message.
        public_message: PublicMessage,
    },
    /// Content policy requires a caller-visible correction before resubmission.
    RemediationRequired {
        /// Evidence identifier returned by the provider.
        decision_id: DecisionId,
        /// Stable bounded remediation code.
        code: OutcomeCode,
        /// Client-safe bounded remediation guidance.
        public_message: PublicMessage,
    },
    /// The principal or one of its generations is no longer current.
    Revoked {
        /// Evidence identifier returned by the provider.
        decision_id: DecisionId,
        /// Stable bounded revocation code.
        code: OutcomeCode,
    },
}

impl GateError {
    /// Returns protocol-safe text without exposing assertion or provider details.
    pub(crate) fn client_message(&self) -> String {
        match self {
            Self::InvalidAssertion => "auth-required: invalid identity assertion".to_string(),
            Self::InvalidContext => "error: invalid provider context".to_string(),
            Self::Provider(_) => "error: policy provider unavailable".to_string(),
            Self::Denied { public_message, .. } => public_message.as_str().to_owned(),
            Self::RemediationRequired {
                decision_id,
                code,
                public_message,
            } => remediation_client_message(decision_id, code, public_message),
            Self::Revoked { .. } => "restricted: session revoked".to_string(),
        }
    }
}

/// Encodes structured remediation into Nostr's string-valued failure field.
pub(crate) fn remediation_client_message(
    decision_id: &DecisionId,
    code: &OutcomeCode,
    public_message: &PublicMessage,
) -> String {
    format!(
        "blocked: {}",
        serde_json::json!({
            "type": "remediation_required",
            "code": code.as_str(),
            "decisionId": decision_id.as_str(),
            "message": public_message.as_str(),
        })
    )
}

impl From<ProviderError> for GateError {
    fn from(error: ProviderError) -> Self {
        Self::Provider(error)
    }
}

/// Successful authorization evidence retained for outcome recording.
pub(crate) struct AllowedDecision {
    /// Provider decision identifier.
    pub(crate) decision_id: DecisionId,
    /// Latest reusable decision time, when bounded-live caching is allowed.
    pub(crate) valid_until_unix_ms: Option<i64>,
    /// Authoritative provider-owned resource context for downstream admission.
    pub(crate) resource_projection: Option<AuthorizedResourceProjection>,
}

/// Successful content-admission evidence retained through persistence.
pub(crate) struct AdmittedContent {
    /// Provider decision identifier.
    pub(crate) decision_id: DecisionId,
    /// Classifications attached without changing the signed event.
    pub(crate) classifications: BoundedVec<Classification, MAX_CLASSIFICATIONS>,
}

/// Typed decision linkage for one local provider outcome.
#[derive(Default)]
pub(crate) struct OutcomeDecisionRefs {
    authorization: Option<DecisionId>,
    content: Option<DecisionId>,
    revocation: Option<DecisionId>,
    agent: Option<DecisionId>,
}

impl OutcomeDecisionRefs {
    pub(crate) fn authorization(decision_id: DecisionId) -> Self {
        Self {
            authorization: Some(decision_id),
            ..Self::default()
        }
    }

    pub(crate) fn revocation(decision_id: DecisionId) -> Self {
        Self {
            revocation: Some(decision_id),
            ..Self::default()
        }
    }

    pub(crate) fn with_content(mut self, decision_id: DecisionId) -> Self {
        self.content = Some(decision_id);
        self
    }

    pub(crate) fn with_agent(mut self, decision_id: DecisionId) -> Self {
        self.agent = Some(decision_id);
        self
    }

    fn with_optional_agent(mut self, decision_id: Option<&DecisionId>) -> Self {
        self.agent = decision_id.cloned();
        self
    }
}

/// Transaction-bound evidence for a provider-admitted event.
pub(crate) struct ProviderEventCommitHook {
    committer: Arc<dyn AcceptedEventCommitter>,
    evidence: AcceptedEventEvidence,
    correlation_id: Uuid,
}

impl EventCommitHook for ProviderEventCommitHook {
    fn before_commit<'a>(
        &'a self,
        tx: &'a mut sqlx::Transaction<'_, sqlx::Postgres>,
        stored_event: &'a buzz_core::StoredEvent,
    ) -> EventCommitFuture<'a> {
        Box::pin(async move {
            if stored_event.event.id.to_bytes() != self.evidence.event_id {
                return Err(buzz_db::DbError::InvalidData(
                    "event commit hook received a different event".to_string(),
                ));
            }
            if let Err(error) = self.committer.before_event_commit(tx, &self.evidence).await {
                tracing::error!(
                    correlation_id = %self.correlation_id,
                    event_id = %stored_event.event.id,
                    "provider event evidence append failed: {error}"
                );
                return Err(error);
            }
            Ok(())
        })
    }
}

/// Builds the optional local evidence hook for a newly admitted event.
///
/// Stock Buzz remains compatible when no committer is selected. The Scrydon
/// deployment profile requires one at startup, without hard-coding Scrydon or
/// its additive outbox schema into the generic relay seam.
pub(crate) fn provider_event_commit_hook(
    state: &AppState,
    context: &RequestContext,
    principal: &ResolvedPrincipal,
    resource: &ResourceDescriptor,
    event: &Event,
    decisions: ProviderEventDecisionEvidence<'_>,
) -> Option<ProviderEventCommitHook> {
    let committer = Arc::clone(state.accepted_event_committer.as_ref()?);
    let event_id = event.id.to_bytes();
    let source_agent_decision_id = decisions
        .source_agent
        .as_ref()
        .map(|source| source.decision_id.clone());
    let source_agent_projection_digest = decisions
        .source_agent
        .as_ref()
        .map(|source| source.projection_digest);
    Some(ProviderEventCommitHook {
        committer,
        evidence: AcceptedEventEvidence {
            outcome_id: Uuid::new_v4(),
            context: context.clone(),
            principal: principal.clone(),
            resource: resource.clone(),
            event_id,
            authorization_decision_id: decisions.allowed.decision_id.clone(),
            content_admission_decision_id: decisions.admitted.decision_id.clone(),
            classification: decisions
                .allowed
                .resource_projection
                .as_ref()
                .map(|projection| projection.classification.clone()),
            projection_digest: decisions
                .allowed
                .resource_projection
                .as_ref()
                .map(|projection| projection.projection_digest),
            classifications: decisions.admitted.classifications.clone(),
            source_agent_decision_id,
            source_agent_projection_digest,
        },
        correlation_id: context.correlation_id,
    })
}

/// Extracts at most one exact two-field assertion tag from a signed event.
pub(crate) fn extract_assertion(event: &Event) -> Result<Option<OpaqueAssertion>, GateError> {
    let mut assertions = event
        .tags
        .iter()
        .filter(|tag| tag.as_slice().first().map(String::as_str) == Some(ASSERTION_TAG));
    let Some(assertion) = assertions.next() else {
        return Ok(None);
    };
    if assertions.next().is_some() {
        return Err(GateError::InvalidAssertion);
    }
    let fields = assertion.as_slice();
    if fields.len() != 2 {
        return Err(GateError::InvalidAssertion);
    }
    OpaqueAssertion::new(fields[1].clone())
        .map(Some)
        .map_err(|_| GateError::InvalidAssertion)
}

/// Builds a versioned context from the row-zero tenant binding.
pub(crate) fn request_context(
    tenant: &TenantContext,
    correlation_id: Uuid,
    connection_id: Option<Uuid>,
) -> Result<RequestContext, GateError> {
    Ok(RequestContext {
        version: CONTRACT_VERSION,
        community_id: *tenant.community().as_uuid(),
        tenant_host: TenantHost::new(tenant.host().to_owned())
            .map_err(|_| GateError::InvalidContext)?,
        correlation_id,
        connection_id,
        observed_at_unix_ms: now_unix_ms(),
    })
}

/// Builds a request context for deployment-global control surfaces whose
/// authority and synthetic community are both supplied by trusted server
/// configuration rather than an inbound tenant host.
pub(crate) fn authority_request_context(
    community_id: Uuid,
    authority_host: &str,
    correlation_id: Uuid,
) -> Result<RequestContext, GateError> {
    Ok(RequestContext {
        version: CONTRACT_VERSION,
        community_id,
        tenant_host: TenantHost::new(authority_host.to_owned())
            .map_err(|_| GateError::InvalidContext)?,
        correlation_id,
        connection_id: None,
        observed_at_unix_ms: now_unix_ms(),
    })
}

/// Builds a fresh operation context from an already tenant-bound principal.
pub(crate) fn principal_context(
    principal: &ResolvedPrincipal,
    correlation_id: Uuid,
    connection_id: Option<Uuid>,
) -> RequestContext {
    RequestContext {
        version: CONTRACT_VERSION,
        community_id: principal.community_id,
        tenant_host: principal.tenant_host.clone(),
        correlation_id,
        connection_id,
        observed_at_unix_ms: now_unix_ms(),
    }
}

/// Derives a stable correlation UUID from a 32-byte event identifier.
pub(crate) fn correlation_from_event(event: &Event) -> Uuid {
    let digest = event.id.to_bytes();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Uuid::from_bytes(bytes)
}

/// Resolves a WebSocket principal after NIP-42 verification and validates its binding.
pub(crate) async fn resolve_ws_principal(
    state: &AppState,
    tenant: &TenantContext,
    connection_id: Uuid,
    auth_event: &Event,
    auth: &AuthContext,
) -> Result<ResolvedPrincipal, GateError> {
    let context = request_context(
        tenant,
        correlation_from_event(auth_event),
        Some(connection_id),
    )?;
    let scopes = scope_names(&auth.scopes)?;
    let request = PrincipalResolutionRequest {
        context: context.clone(),
        verified_pubkey: auth.pubkey.to_bytes(),
        mechanism: match auth.auth_method {
            AuthMethod::Nip42 => AuthMechanism::Nip42,
            AuthMethod::Nip98 => AuthMechanism::Nip98,
        },
        authentication_event_id: Some(auth_event.id.to_bytes()),
        upstream_scopes: scopes,
        assertion: extract_assertion(auth_event)?,
    };
    let principal = state.providers.principal_resolver.resolve(&request).await?;
    validate_resolved_principal(&context, auth.pubkey.to_bytes(), &principal)?;
    Ok(principal)
}

/// Resolves an HTTP principal after NIP-98 verification or an explicit dev-mode fallback.
pub(crate) async fn resolve_http_principal(
    state: &AppState,
    tenant: &TenantContext,
    correlation_id: Uuid,
    auth_event: Option<&Event>,
    verified_pubkey: nostr::PublicKey,
    scopes: &[Scope],
    mechanism: AuthMechanism,
) -> Result<ResolvedPrincipal, GateError> {
    let context = request_context(tenant, correlation_id, None)?;
    resolve_principal_for_context(
        state,
        context,
        auth_event,
        verified_pubkey,
        scopes,
        mechanism,
    )
    .await
}

/// Resolves a principal for a server-built context after its transport proof
/// has already been verified.
pub(crate) async fn resolve_principal_for_context(
    state: &AppState,
    context: RequestContext,
    auth_event: Option<&Event>,
    verified_pubkey: nostr::PublicKey,
    scopes: &[Scope],
    mechanism: AuthMechanism,
) -> Result<ResolvedPrincipal, GateError> {
    let assertion = match auth_event {
        Some(event) => extract_assertion(event)?,
        None => None,
    };
    let request = PrincipalResolutionRequest {
        context: context.clone(),
        verified_pubkey: verified_pubkey.to_bytes(),
        mechanism,
        authentication_event_id: auth_event.map(|event| event.id.to_bytes()),
        upstream_scopes: scope_names(scopes)?,
        assertion,
    };
    let principal = state.providers.principal_resolver.resolve(&request).await?;
    validate_resolved_principal(&context, verified_pubkey.to_bytes(), &principal)?;
    Ok(principal)
}

/// Authorizes one operation and normalizes provider failures into a relay gate error.
pub(crate) async fn authorize(
    state: &AppState,
    context: RequestContext,
    principal: ResolvedPrincipal,
    operation: Operation,
    resource: ResourceDescriptor,
    metadata_digest: Option<[u8; 32]>,
) -> Result<AllowedDecision, GateError> {
    validate_tenant_binding(&context, &principal, &resource)?;
    let decision = state
        .providers
        .authorization
        .authorize(&AuthorizationRequest {
            context,
            principal,
            operation,
            resource,
            metadata_digest,
        })
        .await?;
    decision.validate_version()?;
    match decision {
        AuthorizationDecision::Allow {
            decision_id,
            valid_until_unix_ms,
            resource_projection,
            ..
        } => Ok(AllowedDecision {
            decision_id,
            valid_until_unix_ms,
            resource_projection,
        }),
        AuthorizationDecision::Deny {
            decision_id,
            code,
            public_message,
            ..
        } => Err(GateError::Denied {
            decision_id,
            code,
            public_message,
        }),
    }
}

/// Applies pre-persistence content admission to the exact signed event.
pub(crate) async fn admit_content(
    state: &AppState,
    context: RequestContext,
    principal: ResolvedPrincipal,
    resource: ResourceDescriptor,
    lineage: ContentAdmissionLineage<'_>,
    resource_projection: Option<AuthorizedResourceProjection>,
    event: Arc<Event>,
) -> Result<AdmittedContent, GateError> {
    validate_tenant_binding(&context, &principal, &resource)?;
    let event_digest = event.id.to_bytes();
    let (classification, projection_digest) = resource_projection
        .map(|projection| {
            (
                Some(projection.classification),
                Some(projection.projection_digest),
            )
        })
        .unwrap_or((None, None));
    let decision = state
        .providers
        .content_admission
        .admit(&ContentAdmissionRequest {
            context,
            principal,
            resource,
            event,
            event_digest,
            authorization_decision_id: Some(lineage.authorization.clone()),
            source_agent_decision_id: lineage.source_agent.cloned(),
            classification,
            projection_digest,
            classifications: BoundedVec::default(),
        })
        .await?;
    decision.validate_version()?;
    match decision {
        ContentAdmissionDecision::Admit {
            decision_id,
            classifications,
            ..
        } => Ok(AdmittedContent {
            decision_id,
            classifications,
        }),
        ContentAdmissionDecision::Reject {
            decision_id,
            code,
            public_message,
            ..
        } => Err(GateError::Denied {
            decision_id,
            code,
            public_message,
        }),
        ContentAdmissionDecision::Remediate {
            decision_id,
            code,
            public_message,
            ..
        } => Err(GateError::RemediationRequired {
            decision_id,
            code,
            public_message,
        }),
    }
}

/// Revalidates a principal before a bounded-live operation or delivery.
pub(crate) async fn check_revocation(
    state: &AppState,
    context: RequestContext,
    principal: ResolvedPrincipal,
) -> Result<Option<i64>, GateError> {
    context.validate_version()?;
    if principal.version != CONTRACT_VERSION
        || principal.community_id != context.community_id
        || principal.tenant_host != context.tenant_host
    {
        return Err(GateError::InvalidContext);
    }
    if principal
        .valid_until_unix_ms
        .is_some_and(|valid_until| now_unix_ms() >= valid_until)
    {
        return Err(GateError::Revoked {
            decision_id: DecisionId::new("relay:principal-expired")
                .map_err(|_| GateError::InvalidContext)?,
            code: OutcomeCode::new("principal_expired").map_err(|_| GateError::InvalidContext)?,
        });
    }
    let decision = state
        .providers
        .revocation
        .check(&RevocationCheckRequest { context, principal })
        .await?;
    decision.validate_version()?;
    match decision {
        RevocationDecision::Current {
            valid_until_unix_ms,
            ..
        } => Ok(valid_until_unix_ms),
        RevocationDecision::Revoked {
            decision_id, code, ..
        } => Err(GateError::Revoked { decision_id, code }),
    }
}

/// Applies revocation, authorization, and compliance recording for one operation.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn gate_operation(
    state: &AppState,
    context: RequestContext,
    principal: ResolvedPrincipal,
    operation: Operation,
    resource: ResourceDescriptor,
    metadata_digest: Option<[u8; 32]>,
    accepted_outcome: &str,
) -> Result<AllowedDecision, GateError> {
    if let Err(error) = check_revocation(state, context.clone(), principal.clone()).await {
        if let GateError::Revoked {
            decision_id, code, ..
        } = &error
        {
            let _ = record_outcome(
                state,
                context,
                principal.clone(),
                operation,
                resource,
                DecisionEffect::Rejected,
                OutcomeDecisionRefs::revocation(decision_id.clone()),
                metadata_digest,
                code.as_str(),
            )
            .await;
        }
        return Err(error);
    }

    let allowed = match authorize(
        state,
        context.clone(),
        principal.clone(),
        operation,
        resource.clone(),
        metadata_digest,
    )
    .await
    {
        Ok(allowed) => allowed,
        Err(error) => {
            if let GateError::Denied {
                decision_id, code, ..
            }
            | GateError::RemediationRequired {
                decision_id, code, ..
            } = &error
            {
                let _ = record_outcome(
                    state,
                    context,
                    principal.clone(),
                    operation,
                    resource,
                    DecisionEffect::Rejected,
                    OutcomeDecisionRefs::authorization(decision_id.clone()),
                    metadata_digest,
                    code.as_str(),
                )
                .await;
            }
            return Err(error);
        }
    };

    record_outcome(
        state,
        context,
        principal.clone(),
        operation,
        resource,
        DecisionEffect::Accepted,
        OutcomeDecisionRefs::authorization(allowed.decision_id.clone()),
        metadata_digest,
        accepted_outcome,
    )
    .await?;
    Ok(allowed)
}

/// Completes the common principal-establishment gate and records its outcome.
pub(crate) async fn authenticate_principal(
    state: &AppState,
    context: RequestContext,
    principal: ResolvedPrincipal,
    event_id: Option<[u8; 32]>,
) -> Result<AllowedDecision, GateError> {
    let resource = community_resource(&context)?;
    gate_operation(
        state,
        context,
        principal,
        Operation::Authenticate,
        resource,
        event_id,
        "authenticated",
    )
    .await
}

/// Gates a subscription, history, count, or search operation over its complete
/// explicit channel scope. A community-global request is evaluated once with
/// no channel; an explicitly scoped request is evaluated once per distinct
/// validated channel so no multi-channel filter can collapse into a broader,
/// under-specified policy check.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn gate_subscription_scope(
    state: &AppState,
    context: RequestContext,
    principal: ResolvedPrincipal,
    operation: Operation,
    subscription_id: &str,
    explicit_channel_ids: Option<&[Uuid]>,
    metadata_digest: Option<[u8; 32]>,
    accepted_outcome: &str,
) -> Result<(), GateError> {
    let channel_ids = explicit_channel_ids.filter(|channel_ids| !channel_ids.is_empty());
    match channel_ids {
        Some(channel_ids) => {
            for channel_id in channel_ids {
                let resource = if operation == Operation::Search {
                    search_resource(&context, subscription_id, Some(*channel_id))?
                } else {
                    subscription_resource(&context, subscription_id, Some(*channel_id))?
                };
                gate_operation(
                    state,
                    context.clone(),
                    principal.clone(),
                    operation,
                    resource,
                    metadata_digest,
                    accepted_outcome,
                )
                .await?;
            }
        }
        None => {
            let resource = if operation == Operation::Search {
                search_resource(&context, subscription_id, None)?
            } else {
                subscription_resource(&context, subscription_id, None)?
            };
            gate_operation(
                state,
                context,
                principal,
                operation,
                resource,
                metadata_digest,
                accepted_outcome,
            )
            .await?;
        }
    }
    Ok(())
}

/// Applies revocation, authorization, content admission, and compliance gates
/// before an event can reach any mutation, index, side effect, or fan-out path.
pub(crate) async fn gate_event_write(
    state: &AppState,
    context: RequestContext,
    principal: ResolvedPrincipal,
    resource: ResourceDescriptor,
    event: Arc<Event>,
    source_agent_decision_id: Option<&DecisionId>,
) -> Result<(AllowedDecision, AdmittedContent), GateError> {
    let event_id = event.id.to_bytes();
    if let Err(error) = check_revocation(state, context.clone(), principal.clone()).await {
        if let GateError::Revoked {
            decision_id, code, ..
        } = &error
        {
            let _ = record_outcome(
                state,
                context,
                principal.clone(),
                Operation::EventWrite,
                resource,
                DecisionEffect::Rejected,
                OutcomeDecisionRefs::revocation(decision_id.clone())
                    .with_optional_agent(source_agent_decision_id),
                Some(event_id),
                code.as_str(),
            )
            .await;
        }
        return Err(error);
    }

    let allowed = match authorize(
        state,
        context.clone(),
        principal.clone(),
        Operation::EventWrite,
        resource.clone(),
        Some(event_id),
    )
    .await
    {
        Ok(allowed) => allowed,
        Err(error) => {
            if let GateError::Denied {
                decision_id, code, ..
            } = &error
            {
                let _ = record_outcome(
                    state,
                    context,
                    principal.clone(),
                    Operation::EventWrite,
                    resource,
                    DecisionEffect::Rejected,
                    OutcomeDecisionRefs::authorization(decision_id.clone())
                        .with_optional_agent(source_agent_decision_id),
                    Some(event_id),
                    code.as_str(),
                )
                .await;
            }
            return Err(error);
        }
    };
    record_outcome(
        state,
        context.clone(),
        principal.clone(),
        Operation::EventWrite,
        resource.clone(),
        DecisionEffect::Accepted,
        OutcomeDecisionRefs::authorization(allowed.decision_id.clone())
            .with_optional_agent(source_agent_decision_id),
        Some(event_id),
        "policy_allowed",
    )
    .await?;

    let admitted = match admit_content(
        state,
        context.clone(),
        principal.clone(),
        resource.clone(),
        ContentAdmissionLineage {
            authorization: &allowed.decision_id,
            source_agent: source_agent_decision_id,
        },
        allowed.resource_projection.clone(),
        event,
    )
    .await
    {
        Ok(admitted) => admitted,
        Err(error) => {
            if let GateError::Denied {
                decision_id, code, ..
            }
            | GateError::RemediationRequired {
                decision_id, code, ..
            } = &error
            {
                let _ = record_outcome(
                    state,
                    context,
                    principal.clone(),
                    Operation::EventWrite,
                    resource,
                    DecisionEffect::Rejected,
                    OutcomeDecisionRefs::authorization(allowed.decision_id.clone())
                        .with_content(decision_id.clone())
                        .with_optional_agent(source_agent_decision_id),
                    Some(event_id),
                    code.as_str(),
                )
                .await;
            }
            return Err(error);
        }
    };
    record_outcome(
        state,
        context,
        principal.clone(),
        Operation::EventWrite,
        resource,
        DecisionEffect::Accepted,
        OutcomeDecisionRefs::authorization(allowed.decision_id.clone())
            .with_content(admitted.decision_id.clone())
            .with_optional_agent(source_agent_decision_id),
        Some(event_id),
        "content_admitted",
    )
    .await?;
    Ok((allowed, admitted))
}

/// Records one bounded provider outcome and fails closed on recorder outage.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_outcome(
    state: &AppState,
    context: RequestContext,
    principal: ResolvedPrincipal,
    operation: Operation,
    resource: ResourceDescriptor,
    effect: DecisionEffect,
    decisions: OutcomeDecisionRefs,
    event_id: Option<[u8; 32]>,
    outcome_code: &str,
) -> Result<(), GateError> {
    let outcome_code = OutcomeCode::new(outcome_code).map_err(|_| GateError::InvalidContext)?;
    state
        .providers
        .compliance
        .record(&ComplianceRecord {
            outcome_id: Uuid::new_v4(),
            context,
            principal,
            operation,
            resource,
            effect,
            authorization_decision_id: decisions.authorization,
            content_decision_id: decisions.content,
            revocation_decision_id: decisions.revocation,
            agent_decision_id: decisions.agent,
            event_id,
            outcome_code,
            classification: None,
            resource_projection_digest: None,
            classifications: BoundedVec::default(),
            source_agent_projection_digest: None,
        })
        .await?;
    Ok(())
}

/// Builds a community authorization resource.
pub(crate) fn community_resource(
    context: &RequestContext,
) -> Result<ResourceDescriptor, GateError> {
    Ok(ResourceDescriptor {
        kind: ResourceKind::Community,
        community_id: context.community_id,
        channel_id: None,
        resource_id: Some(
            ResourceId::new(format!("community:{}", context.community_id))
                .map_err(|_| GateError::InvalidContext)?,
        ),
        event_kind: None,
    })
}

/// Builds an event authorization resource from validated server context.
pub(crate) fn event_resource(
    context: &RequestContext,
    event: &Event,
    channel_id: Option<Uuid>,
) -> Result<ResourceDescriptor, GateError> {
    Ok(ResourceDescriptor {
        kind: ResourceKind::Event,
        community_id: context.community_id,
        channel_id,
        resource_id: Some(
            ResourceId::new(format!("event:{}", event.id.to_hex()))
                .map_err(|_| GateError::InvalidContext)?,
        ),
        event_kind: Some(u32::from(event.kind.as_u16())),
    })
}

/// Builds a subscription resource without trusting event-carried tenant claims.
pub(crate) fn subscription_resource(
    context: &RequestContext,
    subscription_id: &str,
    channel_id: Option<Uuid>,
) -> Result<ResourceDescriptor, GateError> {
    Ok(ResourceDescriptor {
        kind: ResourceKind::Subscription,
        community_id: context.community_id,
        channel_id,
        resource_id: Some(
            ResourceId::new(format!("subscription:{subscription_id}"))
                .map_err(|_| GateError::InvalidContext)?,
        ),
        event_kind: None,
    })
}

/// Builds a search resource bound to the server-owned subscription scope.
pub(crate) fn search_resource(
    context: &RequestContext,
    subscription_id: &str,
    channel_id: Option<Uuid>,
) -> Result<ResourceDescriptor, GateError> {
    Ok(ResourceDescriptor {
        kind: ResourceKind::Search,
        community_id: context.community_id,
        channel_id,
        resource_id: Some(
            ResourceId::new(format!("search:{subscription_id}"))
                .map_err(|_| GateError::InvalidContext)?,
        ),
        event_kind: None,
    })
}

/// Builds a bounded resource descriptor for non-event HTTP operations.
pub(crate) fn named_resource(
    context: &RequestContext,
    kind: ResourceKind,
    resource_id: impl Into<String>,
    channel_id: Option<Uuid>,
) -> Result<ResourceDescriptor, GateError> {
    Ok(ResourceDescriptor {
        kind,
        community_id: context.community_id,
        channel_id,
        resource_id: Some(
            ResourceId::new(resource_id.into()).map_err(|_| GateError::InvalidContext)?,
        ),
        event_kind: None,
    })
}

fn scope_names(scopes: &[Scope]) -> Result<BoundedVec<ScopeName, MAX_SCOPES>, GateError> {
    let values = scopes
        .iter()
        .map(|scope| ScopeName::new(scope.as_str().to_owned()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| GateError::InvalidContext)?;
    BoundedVec::new(values).map_err(|_| GateError::InvalidContext)
}

fn validate_resolved_principal(
    context: &RequestContext,
    verified_pubkey: [u8; 32],
    principal: &ResolvedPrincipal,
) -> Result<(), GateError> {
    if principal.version != CONTRACT_VERSION
        || principal.community_id != context.community_id
        || principal.tenant_host != context.tenant_host
        || principal.verified_pubkey != verified_pubkey
    {
        return Err(GateError::InvalidContext);
    }
    Ok(())
}

fn now_unix_ms() -> i64 {
    let Ok(duration) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return 0;
    };
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use buzz_provider::{
        AgentDispatchProvider, AuthorizationProvider, ContentAdmissionProvider,
        DefaultAgentDispatchProvider, DefaultComplianceRecorder, DefaultPrincipalResolver,
        DefaultRevocationProvider, ProviderResult, ProviderSet,
    };
    use nostr::{EventBuilder, Keys, Kind, Tag};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    fn signed_event(tags: Vec<Tag>) -> Event {
        EventBuilder::new(Kind::Authentication, "")
            .tags(tags)
            .sign_with_keys(&Keys::generate())
            .expect("sign fixture")
    }

    #[test]
    fn assertion_tag_is_exact_single_and_bounded() {
        let event = signed_event(vec![Tag::parse([ASSERTION_TAG, "opaque"]).unwrap()]);
        assert_eq!(
            extract_assertion(&event).unwrap().unwrap().expose(),
            "opaque"
        );

        let duplicate = signed_event(vec![
            Tag::parse([ASSERTION_TAG, "one"]).unwrap(),
            Tag::parse([ASSERTION_TAG, "two"]).unwrap(),
        ]);
        assert_eq!(
            extract_assertion(&duplicate),
            Err(GateError::InvalidAssertion)
        );

        let malformed = signed_event(vec![Tag::parse([ASSERTION_TAG, "one", "extra"]).unwrap()]);
        assert_eq!(
            extract_assertion(&malformed),
            Err(GateError::InvalidAssertion)
        );
    }

    #[test]
    fn event_correlation_is_stable() {
        let event = signed_event(Vec::new());
        assert_eq!(
            correlation_from_event(&event),
            correlation_from_event(&event)
        );
    }

    type AuthorizationCalls = Arc<Mutex<Vec<(Operation, Option<Uuid>)>>>;

    #[derive(Clone)]
    struct TrackingAuthorization {
        deny: bool,
        calls: AuthorizationCalls,
    }

    #[async_trait]
    impl AuthorizationProvider for TrackingAuthorization {
        async fn authorize(
            &self,
            request: &AuthorizationRequest,
        ) -> ProviderResult<AuthorizationDecision> {
            self.calls
                .lock()
                .expect("authorization calls lock")
                .push((request.operation, request.resource.channel_id));
            if self.deny {
                Ok(AuthorizationDecision::Deny {
                    version: CONTRACT_VERSION,
                    decision_id: DecisionId::new("test-deny").expect("decision id"),
                    code: OutcomeCode::new("policy_denied").expect("outcome code"),
                    public_message: PublicMessage::new("restricted: policy denied")
                        .expect("public message"),
                })
            } else {
                Ok(AuthorizationDecision::Allow {
                    version: CONTRACT_VERSION,
                    decision_id: DecisionId::new("test-allow").expect("decision id"),
                    valid_until_unix_ms: None,
                    resource_projection: None,
                })
            }
        }
    }

    type AdmissionLineageCapture = Arc<Mutex<Vec<(Option<String>, Option<String>)>>>;

    struct TrackingAdmission {
        calls: Arc<AtomicUsize>,
        lineage: Option<AdmissionLineageCapture>,
    }

    #[async_trait]
    impl ContentAdmissionProvider for TrackingAdmission {
        async fn admit(
            &self,
            request: &ContentAdmissionRequest,
        ) -> ProviderResult<ContentAdmissionDecision> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(lineage) = &self.lineage {
                lineage.lock().expect("admission lineage lock").push((
                    request
                        .authorization_decision_id
                        .as_ref()
                        .map(|decision| decision.as_str().to_owned()),
                    request
                        .source_agent_decision_id
                        .as_ref()
                        .map(|decision| decision.as_str().to_owned()),
                ));
            }
            Ok(ContentAdmissionDecision::Admit {
                version: CONTRACT_VERSION,
                decision_id: DecisionId::new("test-admit").expect("decision id"),
                classifications: request.classifications.clone(),
            })
        }
    }

    struct RemediationAdmission;

    #[async_trait]
    impl ContentAdmissionProvider for RemediationAdmission {
        async fn admit(
            &self,
            _request: &ContentAdmissionRequest,
        ) -> ProviderResult<ContentAdmissionDecision> {
            Ok(ContentAdmissionDecision::Remediate {
                version: CONTRACT_VERSION,
                decision_id: DecisionId::new("test-remediation").expect("decision id"),
                code: OutcomeCode::new("remove_secret").expect("outcome code"),
                public_message: PublicMessage::new("Remove the secret and sign a new event")
                    .expect("public message"),
            })
        }
    }

    async fn test_state(providers: ProviderSet) -> AppState {
        let mut config = crate::config::Config::from_env().expect("default config loads");
        config.require_relay_membership = false;
        config.redis_url = "redis://127.0.0.1:1".to_string();
        let pool = sqlx::PgPool::connect_lazy(&config.database_url).expect("lazy pg pool");
        let db = buzz_db::Db::from_pool(pool.clone());
        let redis_pool = deadpool_redis::Config::from_url(&config.redis_url)
            .create_pool(Some(deadpool_redis::Runtime::Tokio1))
            .expect("redis pool");
        let pubsub = Arc::new(
            buzz_pubsub::PubSubManager::new(&config.redis_url, redis_pool.clone())
                .await
                .expect("pubsub manager"),
        );
        let auth = buzz_auth::AuthService::new(config.auth.clone());
        let search = buzz_search::SearchService::new(pool.clone());
        let workflow_engine = Arc::new(buzz_workflow::WorkflowEngine::new(
            db.clone(),
            buzz_workflow::WorkflowConfig::default(),
        ));
        let media_storage = buzz_media::MediaStorage::new(&config.media).expect("media storage");
        let (state, _audit_shutdown) = AppState::new(
            config,
            db,
            redis_pool,
            None::<buzz_audit::AuditService>,
            pubsub,
            auth,
            search,
            workflow_engine,
            Keys::generate(),
            media_storage,
        );
        state.with_providers(providers)
    }

    fn test_principal() -> ResolvedPrincipal {
        ResolvedPrincipal {
            version: CONTRACT_VERSION,
            community_id: Uuid::nil(),
            tenant_host: TenantHost::new("test.invalid").expect("tenant host"),
            principal_id: buzz_provider::PrincipalId::new("principal:test").expect("principal id"),
            subject_id: buzz_provider::SubjectId::new("subject:test").expect("subject id"),
            actor_kind: buzz_provider::ActorKind::Human,
            verified_pubkey: [7u8; 32],
            authority_binding: None,
            scopes: BoundedVec::default(),
            session_id: None,
            session_generation: 1,
            device_generation: 1,
            member_generation: 1,
            valid_until_unix_ms: None,
        }
    }

    fn providers_with(
        authorization: Arc<dyn AuthorizationProvider>,
        admission: Arc<dyn ContentAdmissionProvider>,
    ) -> ProviderSet {
        ProviderSet::new(
            Arc::new(DefaultPrincipalResolver),
            authorization,
            admission,
            Arc::new(DefaultRevocationProvider),
            Arc::new(DefaultComplianceRecorder),
            Arc::new(DefaultAgentDispatchProvider) as Arc<dyn AgentDispatchProvider>,
        )
    }

    struct NoopAcceptedEventCommitter;

    impl AcceptedEventCommitter for NoopAcceptedEventCommitter {
        fn before_event_commit<'a>(
            &'a self,
            _tx: &'a mut sqlx::Transaction<'_, sqlx::Postgres>,
            _evidence: &'a AcceptedEventEvidence,
        ) -> EventCommitFuture<'a> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn accepted_event_hook_is_opt_in_and_retains_bounded_evidence() {
        let providers = providers_with(
            Arc::new(TrackingAuthorization {
                deny: false,
                calls: Arc::new(Mutex::new(Vec::new())),
            }),
            Arc::new(TrackingAdmission {
                calls: Arc::new(AtomicUsize::new(0)),
                lineage: None,
            }),
        );
        let stock_state = test_state(providers).await;
        let principal = test_principal();
        let event = EventBuilder::new(Kind::TextNote, "accepted")
            .sign_with_keys(&Keys::generate())
            .expect("sign event");
        let context = principal_context(&principal, correlation_from_event(&event), None);
        let resource = event_resource(&context, &event, None).expect("event resource");
        let allowed = AllowedDecision {
            decision_id: DecisionId::new("authorization:test").expect("decision id"),
            valid_until_unix_ms: None,
            resource_projection: None,
        };
        let admitted = AdmittedContent {
            decision_id: DecisionId::new("admission:test").expect("decision id"),
            classifications: BoundedVec::new(vec![
                Classification::new("restricted").expect("classification")
            ])
            .expect("bounded classifications"),
        };

        assert!(provider_event_commit_hook(
            &stock_state,
            &context,
            &principal,
            &resource,
            &event,
            ProviderEventDecisionEvidence {
                allowed: &allowed,
                admitted: &admitted,
                source_agent: None,
            },
        )
        .is_none());

        let configured =
            stock_state.with_accepted_event_committer(Arc::new(NoopAcceptedEventCommitter));
        let source_agent_decision =
            DecisionId::new("agent-output:test").expect("source agent decision");
        let hook = provider_event_commit_hook(
            &configured,
            &context,
            &principal,
            &resource,
            &event,
            ProviderEventDecisionEvidence {
                allowed: &allowed,
                admitted: &admitted,
                source_agent: Some(AgentSourceEvidence {
                    decision_id: source_agent_decision.clone(),
                    projection_digest: [9; 32],
                }),
            },
        )
        .expect("configured committer creates a hook");

        assert_eq!(hook.evidence.event_id, event.id.to_bytes());
        assert_eq!(
            hook.evidence.authorization_decision_id.as_str(),
            "authorization:test"
        );
        assert_eq!(
            hook.evidence.source_agent_decision_id,
            Some(source_agent_decision)
        );
        assert_eq!(hook.evidence.source_agent_projection_digest, Some([9; 32]));
        assert_eq!(
            hook.evidence.content_admission_decision_id.as_str(),
            "admission:test"
        );
        assert_eq!(hook.evidence.classifications[0].as_str(), "restricted");
        assert_eq!(hook.evidence.principal, principal);
        assert_eq!(hook.evidence.resource, resource);
    }

    #[tokio::test]
    async fn denied_event_never_reaches_content_admission() {
        let authorization_calls = Arc::new(Mutex::new(Vec::new()));
        let admission_calls = Arc::new(AtomicUsize::new(0));
        let state = test_state(providers_with(
            Arc::new(TrackingAuthorization {
                deny: true,
                calls: Arc::clone(&authorization_calls),
            }),
            Arc::new(TrackingAdmission {
                calls: Arc::clone(&admission_calls),
                lineage: None,
            }),
        ))
        .await;
        let principal = test_principal();
        let event = Arc::new(
            EventBuilder::new(Kind::TextNote, "blocked")
                .sign_with_keys(&Keys::generate())
                .expect("sign event"),
        );
        let context = principal_context(&principal, correlation_from_event(&event), None);
        let resource = event_resource(&context, &event, None).expect("event resource");

        let result = gate_event_write(&state, context, principal, resource, event, None).await;

        assert!(matches!(result, Err(GateError::Denied { .. })));
        assert_eq!(admission_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            authorization_calls
                .lock()
                .expect("authorization calls lock")
                .as_slice(),
            &[(Operation::EventWrite, None)]
        );
    }

    #[tokio::test]
    async fn content_admission_retains_authorization_and_agent_lineage() {
        let lineage = Arc::new(Mutex::new(Vec::new()));
        let state = test_state(providers_with(
            Arc::new(TrackingAuthorization {
                deny: false,
                calls: Arc::new(Mutex::new(Vec::new())),
            }),
            Arc::new(TrackingAdmission {
                calls: Arc::new(AtomicUsize::new(0)),
                lineage: Some(Arc::clone(&lineage)),
            }),
        ))
        .await;
        let principal = test_principal();
        let event = Arc::new(
            EventBuilder::new(Kind::TextNote, "agent output")
                .sign_with_keys(&Keys::generate())
                .expect("sign event"),
        );
        let context = principal_context(&principal, correlation_from_event(&event), None);
        let resource = event_resource(&context, &event, None).expect("event resource");
        let agent_decision = DecisionId::new("agent-output:test").expect("agent decision");

        gate_event_write(
            &state,
            context,
            principal,
            resource,
            event,
            Some(&agent_decision),
        )
        .await
        .expect("event admitted");

        assert_eq!(
            lineage.lock().expect("admission lineage lock").as_slice(),
            &[(
                Some("test-allow".to_owned()),
                Some("agent-output:test".to_owned())
            )]
        );
    }

    #[tokio::test]
    async fn expired_principal_is_rejected_before_policy_or_content_admission() {
        let authorization_calls = Arc::new(Mutex::new(Vec::new()));
        let admission_calls = Arc::new(AtomicUsize::new(0));
        let state = test_state(providers_with(
            Arc::new(TrackingAuthorization {
                deny: false,
                calls: Arc::clone(&authorization_calls),
            }),
            Arc::new(TrackingAdmission {
                calls: Arc::clone(&admission_calls),
                lineage: None,
            }),
        ))
        .await;
        let mut principal = test_principal();
        principal.valid_until_unix_ms = Some(0);
        let event = Arc::new(
            EventBuilder::new(Kind::TextNote, "expired")
                .sign_with_keys(&Keys::generate())
                .expect("sign event"),
        );
        let context = principal_context(&principal, correlation_from_event(&event), None);
        let resource = event_resource(&context, &event, None).expect("event resource");

        let result = gate_event_write(&state, context, principal, resource, event, None).await;

        assert!(matches!(
            result,
            Err(GateError::Revoked {
                ref decision_id,
                ref code,
            }) if decision_id.as_str() == "relay:principal-expired"
                && code.as_str() == "principal_expired"
        ));
        assert!(authorization_calls
            .lock()
            .expect("authorization calls lock")
            .is_empty());
        assert_eq!(admission_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn remediation_is_distinct_and_rejects_the_unchanged_event() {
        let state = test_state(providers_with(
            Arc::new(TrackingAuthorization {
                deny: false,
                calls: Arc::new(Mutex::new(Vec::new())),
            }),
            Arc::new(RemediationAdmission),
        ))
        .await;
        let principal = test_principal();
        let event = Arc::new(
            EventBuilder::new(Kind::TextNote, "secret")
                .sign_with_keys(&Keys::generate())
                .expect("sign event"),
        );
        let context = principal_context(&principal, correlation_from_event(&event), None);
        let resource = event_resource(&context, &event, None).expect("event resource");

        let error = match gate_event_write(&state, context, principal, resource, event, None).await
        {
            Err(error) => error,
            Ok(_) => panic!("remediation must reject the original signed event"),
        };
        let wire_message = error.client_message();

        assert!(matches!(
            error,
            GateError::RemediationRequired {
                ref decision_id,
                ref code,
                ref public_message,
            } if decision_id.as_str() == "test-remediation"
                && code.as_str() == "remove_secret"
                && public_message.as_str() == "Remove the secret and sign a new event"
        ));
        let payload: serde_json::Value = serde_json::from_str(
            wire_message
                .strip_prefix("blocked: ")
                .expect("remediation uses the Nostr blocked prefix"),
        )
        .expect("remediation payload is structured JSON");
        assert_eq!(payload["type"], "remediation_required");
        assert_eq!(payload["code"], "remove_secret");
        assert_eq!(payload["decisionId"], "test-remediation");
    }

    #[tokio::test]
    async fn multi_channel_scope_is_authorized_once_per_channel() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let state = test_state(providers_with(
            Arc::new(TrackingAuthorization {
                deny: false,
                calls: Arc::clone(&calls),
            }),
            Arc::new(TrackingAdmission {
                calls: Arc::new(AtomicUsize::new(0)),
                lineage: None,
            }),
        ))
        .await;
        let principal = test_principal();
        let context = principal_context(&principal, Uuid::new_v4(), None);
        let channels = [Uuid::new_v4(), Uuid::new_v4()];

        gate_subscription_scope(
            &state,
            context,
            principal,
            Operation::HistoryRead,
            "multi",
            Some(&channels),
            None,
            "history_read_allowed",
        )
        .await
        .expect("scope allowed");

        assert_eq!(
            calls.lock().expect("authorization calls lock").as_slice(),
            &[
                (Operation::HistoryRead, Some(channels[0])),
                (Operation::HistoryRead, Some(channels[1])),
            ]
        );
    }
}
