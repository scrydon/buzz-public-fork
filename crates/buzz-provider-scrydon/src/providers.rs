//! Scrydon implementations of the generic Buzz provider contracts.

use std::sync::Arc;

use async_trait::async_trait;
use buzz_provider::{
    validate_tenant_binding, AgentDispatchProvider, AgentDispatchRequest, AgentDispatchResult,
    AuthorizationDecision, AuthorizationProvider, AuthorizationRequest, BoundedString,
    ComplianceRecord, ComplianceRecorder, ContentAdmissionDecision, ContentAdmissionProvider,
    ContentAdmissionRequest, PrincipalResolutionRequest, PrincipalResolver, ProviderError,
    ProviderResult, ProviderSet, ResolvedPrincipal, RevocationProvider, CONTRACT_VERSION,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::client::{OperationDescriptor, ScrydonClient};
use crate::config::ScrydonProviderConfig;
use crate::context::ContextFactory;
use crate::mapping::{
    action, authentication_mechanism, bounded, classification_to_wire, content_surface, decision,
    digest_idempotency, disposition, lower_hex_32, protected_operation, resolved_principal,
    resource_projection_from_wire, safe_code, sha256, stable_code, stable_token, validate_failure,
};
use crate::wire::{
    self, AuthorizationInput, AuthorizationMetadata, AuthorizationResult, ContentAdmissionInput,
    ContentAdmissionResult, OutcomeAppendInput, OutcomeAppendResult, RelayAssertionInput,
    RelayAssertionResult, RequestEnvelope,
};

const DEFAULT_DENIAL: &str = "restricted: operation denied";

#[derive(Clone)]
pub(crate) struct ScrydonProvider {
    pub(crate) client: ScrydonClient,
    pub(crate) config: Arc<ScrydonProviderConfig>,
    pub(crate) contexts: Arc<ContextFactory>,
    pub(crate) revocation_state: Arc<crate::revocation::RevocationState>,
}

impl ScrydonProvider {
    fn new(config: ScrydonProviderConfig) -> ProviderResult<Self> {
        let config = Arc::new(config);
        Ok(Self {
            client: ScrydonClient::new(Arc::clone(&config))?,
            config: Arc::clone(&config),
            contexts: Arc::new(ContextFactory::new(config)),
            revocation_state: Arc::new(crate::revocation::RevocationState::default()),
        })
    }
}

/// Constructs the complete fail-closed provider set for the Scrydon profile.
pub fn provider_set(config: ScrydonProviderConfig) -> ProviderResult<ProviderSet> {
    let provider = Arc::new(ScrydonProvider::new(config)?);
    let principal_resolver: Arc<dyn PrincipalResolver> = provider.clone();
    let authorization: Arc<dyn AuthorizationProvider> = provider.clone();
    let content_admission: Arc<dyn ContentAdmissionProvider> = provider.clone();
    let revocation: Arc<dyn RevocationProvider> = provider.clone();
    let compliance: Arc<dyn ComplianceRecorder> = provider.clone();
    let agent_dispatch: Arc<dyn AgentDispatchProvider> = provider;
    Ok(ProviderSet::new(
        principal_resolver,
        authorization,
        content_admission,
        revocation,
        compliance,
        agent_dispatch,
    ))
}

#[async_trait]
impl PrincipalResolver for ScrydonProvider {
    async fn resolve(
        &self,
        request: &PrincipalResolutionRequest,
    ) -> ProviderResult<ResolvedPrincipal> {
        request.context.validate_version()?;
        let expected_organization_id = self
            .contexts
            .tenant_mapping(&request.context)?
            .organization_id;
        let assertion = request
            .assertion
            .as_ref()
            .ok_or(ProviderError::InvalidResponse)?;
        let assertion_sha256 = hex::encode(Sha256::digest(assertion.expose().as_bytes()));
        let context = self.contexts.bootstrap(
            &request.context,
            OperationDescriptor::RELAY_ASSERTION.operation,
            format!("relay-assertion:{assertion_sha256}"),
            request.authentication_event_id,
        )?;
        let input = RelayAssertionInput {
            mechanism: authentication_mechanism(request.mechanism),
            verified_pubkey: hex::encode(request.verified_pubkey),
            upstream_scopes: request
                .upstream_scopes
                .iter()
                .map(|scope| scope.as_str().to_owned())
                .collect(),
            assertion_sha256,
            authentication_event_id: request.authentication_event_id.map(hex::encode),
        };
        let result: RelayAssertionResult = self
            .client
            .invoke(
                OperationDescriptor::RELAY_ASSERTION,
                RequestEnvelope { context, input },
                Some(assertion.expose()),
            )
            .await?;
        let principal = match result {
            RelayAssertionResult::Bound { principal } => *principal,
            RelayAssertionResult::Refused { failure } => {
                validate_failure(&failure)?;
                tracing::warn!(
                    retryable = failure.retryable,
                    "Scrydon refused relay assertion"
                );
                return Err(ProviderError::InvalidResponse);
            }
        };
        resolved_principal(request, principal, expected_organization_id)
    }
}

#[async_trait]
impl AuthorizationProvider for ScrydonProvider {
    async fn authorize(
        &self,
        request: &AuthorizationRequest,
    ) -> ProviderResult<AuthorizationDecision> {
        validate_tenant_binding(&request.context, &request.principal, &request.resource)?;
        let event_digest = request
            .resource
            .event_kind
            .and(request.metadata_digest)
            .map(hex::encode);
        let context = self.contexts.protected(
            &request.context,
            &request.principal,
            &request.resource,
            OperationDescriptor::AUTHORIZATION.operation,
            digest_idempotency("authorization", request)?,
            request.resource.event_kind.and(request.metadata_digest),
        )?;
        let input = AuthorizationInput {
            protected_operation: protected_operation(request.operation),
            action: action(request.operation),
            metadata: AuthorizationMetadata {
                event_kind: request.resource.event_kind,
                event_digest,
                projection_digest: None,
                classification: None,
            },
        };
        let result: AuthorizationResult = self
            .client
            .invoke(
                OperationDescriptor::AUTHORIZATION,
                RequestEnvelope { context, input },
                None,
            )
            .await?;
        match result {
            AuthorizationResult::Decided {
                decision,
                valid_until_unix_ms,
                resource_projection,
            } => {
                if valid_until_unix_ms <= request.context.observed_at_unix_ms {
                    return Err(ProviderError::InvalidResponse);
                }
                let decision_id = bounded(decision.decision_id)?;
                let reason_code = safe_code(decision.reason_code)?;
                let public_message = decision.public_message.map(bounded).transpose()?;
                match decision.outcome.as_str() {
                    "permit" => Ok(AuthorizationDecision::Allow {
                        version: CONTRACT_VERSION,
                        decision_id,
                        valid_until_unix_ms: Some(valid_until_unix_ms),
                        resource_projection: resource_projection
                            .map(resource_projection_from_wire)
                            .transpose()?,
                    }),
                    "deny" => Ok(AuthorizationDecision::Deny {
                        version: CONTRACT_VERSION,
                        decision_id,
                        code: reason_code,
                        public_message: public_message
                            .unwrap_or(bounded(DEFAULT_DENIAL.to_owned())?),
                    }),
                    _ => Err(ProviderError::InvalidResponse),
                }
            }
            AuthorizationResult::Unavailable { failure } => unavailable(failure),
        }
    }
}

#[async_trait]
impl ContentAdmissionProvider for ScrydonProvider {
    async fn admit(
        &self,
        request: &ContentAdmissionRequest,
    ) -> ProviderResult<ContentAdmissionDecision> {
        validate_tenant_binding(&request.context, &request.principal, &request.resource)?;
        if request.event.id.to_bytes() != request.event_digest {
            return Err(ProviderError::InvalidResponse);
        }
        let classification = request
            .classification
            .as_ref()
            .ok_or(ProviderError::InvalidResponse)?;
        request
            .projection_digest
            .ok_or(ProviderError::InvalidResponse)?;
        let context = self.contexts.protected(
            &request.context,
            &request.principal,
            &request.resource,
            OperationDescriptor::CONTENT_ADMISSION.operation,
            format!("content-admit:{}", hex::encode(request.event_digest)),
            Some(request.event_digest),
        )?;
        let mut classification_labels = request
            .classifications
            .iter()
            .map(|label| label.as_str().to_owned())
            .collect::<Vec<_>>();
        classification_labels.sort();
        classification_labels.dedup();
        if !classification_labels
            .iter()
            .all(|label| stable_token(label))
        {
            return Err(ProviderError::InvalidResponse);
        }
        let input = ContentAdmissionInput {
            author_principal_id: request.principal.principal_id.as_str().to_owned(),
            event: serde_json::to_value(request.event.as_ref())
                .map_err(|_| ProviderError::Internal)?,
            event_sha256: hex::encode(request.event_digest),
            surface: content_surface(request.principal.actor_kind, request.resource.event_kind),
            classification: classification_to_wire(classification),
            classification_labels,
            resource_references: Vec::new(),
        };
        let result: ContentAdmissionResult = self
            .client
            .invoke(
                OperationDescriptor::CONTENT_ADMISSION,
                RequestEnvelope { context, input },
                None,
            )
            .await?;
        let classifications = request.classifications.clone();
        match result {
            ContentAdmissionResult::Allow {
                decision_id,
                policy_bundle_sha256,
            } => {
                lower_hex_32(&policy_bundle_sha256)?;
                Ok(ContentAdmissionDecision::Admit {
                    version: CONTRACT_VERSION,
                    decision_id: bounded(decision_id)?,
                    classifications,
                })
            }
            ContentAdmissionResult::Deny {
                decision_id,
                policy_bundle_sha256,
                reason_code,
                public_message,
            } => {
                lower_hex_32(&policy_bundle_sha256)?;
                Ok(ContentAdmissionDecision::Reject {
                    version: CONTRACT_VERSION,
                    decision_id: bounded(decision_id)?,
                    code: safe_code(reason_code)?,
                    public_message: bounded(public_message)?,
                })
            }
            ContentAdmissionResult::Remediate {
                decision_id,
                policy_bundle_sha256,
                reason_code,
                public_message,
                remediation_token,
            } => {
                lower_hex_32(&policy_bundle_sha256)?;
                let _: BoundedString<256> = bounded(remediation_token)?;
                Ok(ContentAdmissionDecision::Remediate {
                    version: CONTRACT_VERSION,
                    decision_id: bounded(decision_id)?,
                    code: safe_code(reason_code)?,
                    public_message: bounded(public_message)?,
                })
            }
            ContentAdmissionResult::Unavailable { failure } => unavailable(failure),
        }
    }
}

#[async_trait]
impl ComplianceRecorder for ScrydonProvider {
    async fn record(&self, record: &ComplianceRecord) -> ProviderResult<()> {
        validate_tenant_binding(&record.context, &record.principal, &record.resource)?;
        if record.authorization_decision_id.is_none()
            && record.content_decision_id.is_none()
            && record.revocation_decision_id.is_none()
            && record.agent_decision_id.is_none()
        {
            return Err(ProviderError::InvalidResponse);
        }
        if record.context.observed_at_unix_ms < 0 || !stable_code(record.outcome_code.as_str()) {
            return Err(ProviderError::InvalidResponse);
        }
        let outcome_id = Uuid::new_v4();
        let context = self.contexts.protected(
            &record.context,
            &record.principal,
            &record.resource,
            OperationDescriptor::OUTCOME_APPEND.operation,
            format!("outcome:{outcome_id}"),
            record.event_id,
        )?;
        let event_id = record.event_id.map(hex::encode);
        let input = OutcomeAppendInput {
            outcome_id: outcome_id.to_string(),
            protected_operation: protected_operation(record.operation),
            disposition: disposition(record.effect),
            principal_id: record.principal.principal_id.as_str().to_owned(),
            authorization_decision_id: decision(record.authorization_decision_id.as_ref()),
            content_decision_id: decision(record.content_decision_id.as_ref()),
            revocation_decision_id: decision(record.revocation_decision_id.as_ref()),
            agent_decision_id: decision(record.agent_decision_id.as_ref()),
            event_id: event_id.clone(),
            event_sha256: event_id,
            outcome_code: record.outcome_code.as_str().to_owned(),
            metadata_projection_sha256: hex::encode(sha256(record)?),
            occurred_at_unix_ms: record.context.observed_at_unix_ms,
        };
        let result: OutcomeAppendResult = self
            .client
            .invoke(
                OperationDescriptor::OUTCOME_APPEND,
                RequestEnvelope { context, input },
                None,
            )
            .await?;
        match result {
            OutcomeAppendResult::Recorded { evidence_id }
            | OutcomeAppendResult::Duplicate { evidence_id } => {
                let _: BoundedString<256> = bounded(evidence_id)?;
                Ok(())
            }
            OutcomeAppendResult::Unavailable { failure } => unavailable(failure),
        }
    }
}

#[async_trait]
impl AgentDispatchProvider for ScrydonProvider {
    async fn dispatch(
        &self,
        _request: &AgentDispatchRequest,
    ) -> ProviderResult<AgentDispatchResult> {
        // Agentic is the only execution authority. Until its facade is composed,
        // an explicit managed-agent mention must not fall back to Buzz-local work.
        Err(ProviderError::Unavailable)
    }
}

pub(crate) fn unavailable<T>(failure: wire::Failure) -> ProviderResult<T> {
    validate_failure(&failure)?;
    tracing::warn!(
        retryable = failure.retryable,
        "Scrydon collaboration operation unavailable"
    );
    Err(ProviderError::Unavailable)
}
