//! Scrydon implementations of the generic Buzz provider contracts.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use buzz_provider::{
    validate_tenant_binding, AgentDispatchProvider, AgentDispatchRequest, AgentDispatchResult,
    AuthorizationDecision, AuthorizationProvider, AuthorizationRequest, BoundedString,
    ComplianceRecord, ComplianceRecorder, ContentAdmissionDecision, ContentAdmissionProvider,
    ContentAdmissionRequest, DispatchId, InternalEventPublicationProvider,
    InternalEventPublicationRequest, PrincipalResolutionRequest, PrincipalResolver, ProviderError,
    ProviderResult, ProviderSet, ResolvedPrincipal, RevocationProvider, CONTRACT_VERSION,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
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
    self, AgentDispatchInput, AuthorizationInput, AuthorizationMetadata, AuthorizationResult,
    ContentAdmissionInput, ContentAdmissionResult, ManagedAgentTarget, OutcomeAppendInput,
    OutcomeAppendResult, RelayAssertionInput, RelayAssertionResult, RequestEnvelope,
    ResourceReference,
};

const DEFAULT_DENIAL: &str = "restricted: operation denied";
const DELEGATION_DIGEST_DOMAIN: &[u8] = b"scrydon.collaboration-agent-delegation.v1\0";
const RESOURCE_REFERENCE_PREFIX: &str = "/api/collaboration/resources/v1/";
const MAX_RESOURCE_REFERENCES: usize = 50;

fn managed_agent_pubkey(value: &str) -> ProviderResult<String> {
    let Some(pubkey) = value.strip_prefix("nostr:") else {
        return Err(ProviderError::InvalidResponse);
    };
    lower_hex_32(pubkey)?;
    Ok(pubkey.to_owned())
}

fn thread_root_event_id(event: &nostr::Event) -> ProviderResult<Option<String>> {
    let roots = event
        .tags
        .iter()
        .filter_map(|tag| {
            let parts = tag.as_slice();
            (parts.first().map(String::as_str) == Some("e")
                && parts.get(3).map(String::as_str) == Some("root"))
            .then(|| parts.get(1).cloned())
            .flatten()
        })
        .collect::<Vec<_>>();
    if roots.len() > 1 {
        return Err(ProviderError::InvalidResponse);
    }
    roots
        .into_iter()
        .next()
        .map(|root| lower_hex_32(&root).map(|_| root))
        .transpose()
}

fn parse_resource_reference(kind: &str, href: &str) -> Option<ResourceReference> {
    if href.len() > 2_048
        || !matches!(
            kind,
            "data_source" | "file" | "knowledge_base" | "table" | "workflow"
        )
    {
        return None;
    }
    let parsed = url::Url::parse(href).ok()?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let suffix = parsed.path().strip_prefix(RESOURCE_REFERENCE_PREFIX)?;
    let (path_kind, opaque_id) = suffix.split_once('/')?;
    if path_kind != kind || opaque_id.contains('/') || Uuid::parse_str(opaque_id).is_err() {
        return None;
    }
    Some(ResourceReference {
        kind: kind.to_owned(),
        href: parsed.to_string(),
    })
}

fn event_resource_references(event: &nostr::Event) -> ProviderResult<Vec<ResourceReference>> {
    let mut references = BTreeMap::<String, ResourceReference>::new();
    for tag in event.tags.iter() {
        let parts = tag.as_slice();
        if parts.first().map(String::as_str) != Some("scrydon-ref") {
            continue;
        }
        if parts.len() != 3 {
            return Err(ProviderError::InvalidResponse);
        }
        let (Some(kind), Some(href)) = (parts.get(1), parts.get(2)) else {
            return Err(ProviderError::InvalidResponse);
        };
        let reference =
            parse_resource_reference(kind, href).ok_or(ProviderError::InvalidResponse)?;
        references.insert(reference.href.clone(), reference);
    }
    for token in event.content.split_whitespace() {
        let candidate = token.trim_matches(|character: char| {
            matches!(
                character,
                '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'' | ',' | ';'
            )
        });
        let Ok(parsed) = url::Url::parse(candidate) else {
            continue;
        };
        let Some(suffix) = parsed.path().strip_prefix(RESOURCE_REFERENCE_PREFIX) else {
            continue;
        };
        let Some((kind, _)) = suffix.split_once('/') else {
            continue;
        };
        if let Some(reference) = parse_resource_reference(kind, candidate) {
            references.insert(reference.href.clone(), reference);
        }
    }
    if references.len() > MAX_RESOURCE_REFERENCES {
        return Err(ProviderError::InvalidResponse);
    }
    Ok(references.into_values().collect())
}

fn delegation_context_sha256(
    context: &wire::RequestContext,
    author_principal_id: &str,
    trigger_event_id: &str,
    thread_root_event_id: Option<&str>,
    target_pubkeys: &[String],
    classification: &wire::ClassificationContext,
    references: &[ResourceReference],
) -> ProviderResult<String> {
    let mut target_pubkeys = target_pubkeys.to_vec();
    target_pubkeys.sort();
    let mut reference_tokens = references
        .iter()
        .map(|reference| format!("{}:{}", reference.kind, reference.href))
        .collect::<Vec<_>>();
    reference_tokens.sort();
    let canonical = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "tenant": &context.tenant,
        "principalRef": &context.principal_ref,
        "generations": context.generations,
        "sessionRef": &context.session_ref,
        "channelId": &context.resource.channel_id,
        "triggerEventId": trigger_event_id,
        "threadRootEventId": thread_root_event_id,
        "authorPrincipalId": author_principal_id,
        "targetPubkeys": target_pubkeys,
        "classificationCeiling": classification,
        "references": reference_tokens,
    }))
    .map_err(|_| ProviderError::Internal)?;
    let mut digest = Sha256::new();
    digest.update(DELEGATION_DIGEST_DOMAIN);
    digest.update(canonical);
    Ok(hex::encode(digest.finalize()))
}

fn constant_time_secret_eq(left: &str, right: &str) -> bool {
    let left = Sha256::digest(left.as_bytes());
    let right = Sha256::digest(right.as_bytes());
    bool::from(left.ct_eq(&right))
}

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
    let agent_dispatch: Arc<dyn AgentDispatchProvider> = provider.clone();
    let internal_event_publication: Arc<dyn InternalEventPublicationProvider> = provider;
    Ok(ProviderSet::new(
        principal_resolver,
        authorization,
        content_admission,
        revocation,
        compliance,
        agent_dispatch,
    )
    .with_internal_event_publication(internal_event_publication))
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
        let authorization_decision_id = request
            .authorization_decision_id
            .as_ref()
            .ok_or(ProviderError::InvalidResponse)?
            .as_str()
            .to_owned();
        if request.context.observed_at_unix_ms < 0 {
            return Err(ProviderError::InvalidResponse);
        }
        let classification = request
            .classification
            .as_ref()
            .ok_or(ProviderError::InvalidResponse)?;
        let authorization_projection_sha256 = request
            .projection_digest
            .map(hex::encode)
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
            authorization_decision_id,
            authorization_projection_sha256,
            agent_decision_id: request
                .source_agent_decision_id
                .as_ref()
                .map(|decision_id| decision_id.as_str().to_owned()),
            observed_at_unix_ms: request.context.observed_at_unix_ms,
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
impl InternalEventPublicationProvider for ScrydonProvider {
    async fn authorize(
        &self,
        request: &InternalEventPublicationRequest,
    ) -> ProviderResult<ResolvedPrincipal> {
        request.context.validate_version()?;
        let mapping = self.contexts.tenant_mapping(&request.context)?;
        let principal = &request.principal;
        let channel_id = request.channel_id.to_string();
        let has_exact_channel = request.event.tags.iter().any(|tag| {
            let parts = tag.as_slice();
            parts.first().map(String::as_str) == Some("h")
                && parts.get(1).map(String::as_str) == Some(channel_id.as_str())
        });
        let event_kind = u32::from(request.event.kind.as_u16());
        if request.organization_id != mapping.organization_id
            || request.workspace_id != mapping.workspace_id
            || request.workspace_environment_id != mapping.workspace_environment_id
            || request.caller.app_id.as_str() != self.config.target_app_id
            || request.caller.namespace.as_str() != self.config.target_namespace
            || !constant_time_secret_eq(
                request.caller.app_token.expose(),
                self.config.app_api_token.expose(),
            )
            || request.workload.app_id != request.caller.app_id
            || request.workload.namespace != request.caller.namespace
            || request.workload.spiffe_id.as_str() != self.config.target_spiffe_id
            || principal.version != CONTRACT_VERSION
            || principal.community_id != request.context.community_id
            || principal.tenant_host != request.context.tenant_host
            || principal.actor_kind != buzz_provider::ActorKind::Agent
            || principal.session_id.is_some()
            || principal.authority_binding.is_none()
            || principal.verified_pubkey != request.event.pubkey.to_bytes()
            || principal
                .valid_until_unix_ms
                .is_none_or(|valid_until| valid_until <= request.context.observed_at_unix_ms)
            || principal.scopes.len() != 1
            || principal.scopes[0].as_str() != "messages:write"
            || !matches!(event_kind, 9 | 44_210)
            || !has_exact_channel
            || request.projection_digest == [0; 32]
        {
            return Err(ProviderError::InvalidResponse);
        }
        Ok(principal.clone())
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
        let outcome_id = record.outcome_id;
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
        request: &AgentDispatchRequest,
    ) -> ProviderResult<AgentDispatchResult> {
        validate_tenant_binding(&request.context, &request.principal, &request.resource)?;
        let channel_id = request
            .resource
            .channel_id
            .ok_or(ProviderError::InvalidResponse)?;
        let channel_id = channel_id.to_string();
        let has_channel_tag = request.event.tags.iter().any(|tag| {
            let parts = tag.as_slice();
            parts.first().map(String::as_str) == Some("h")
                && parts.get(1).map(String::as_str) == Some(channel_id.as_str())
        });
        if request.managed_agents.is_empty()
            || request.principal.actor_kind != buzz_provider::ActorKind::Human
            || request.principal.session_id.is_none()
            || request.event.pubkey.to_bytes() != request.principal.verified_pubkey
            || !has_channel_tag
            || request.resource_projection.projection_digest == [0; 32]
        {
            return Err(ProviderError::InvalidResponse);
        }
        let thread_root_event_id = thread_root_event_id(&request.event)?;
        let references = event_resource_references(&request.event)?;
        let classification = classification_to_wire(&request.resource_projection.classification);
        let mut targets = Vec::with_capacity(request.managed_agents.len());
        let mut target_pubkeys = Vec::with_capacity(request.managed_agents.len());
        let mut seen_pubkeys = BTreeSet::new();
        for managed_agent in request.managed_agents.iter() {
            let alias = managed_agent.as_str().to_owned();
            let pubkey = managed_agent_pubkey(&alias)?;
            if !seen_pubkeys.insert(pubkey.clone()) {
                return Err(ProviderError::InvalidResponse);
            }
            target_pubkeys.push(pubkey.clone());
            targets.push(ManagedAgentTarget {
                agent_id: alias.clone(),
                principal_id: alias,
                verified_pubkey: pubkey,
            });
        }
        targets.sort_by(|left, right| left.verified_pubkey.cmp(&right.verified_pubkey));
        let context = self.contexts.protected(
            &request.context,
            &request.principal,
            &request.resource,
            OperationDescriptor::AGENT_DISPATCH.operation,
            format!("agent-dispatch:{}", request.event.id.to_hex()),
            Some(request.event.id.to_bytes()),
        )?;
        let response_request_id = context.request_id.clone();
        let delegation_context_sha256 = delegation_context_sha256(
            &context,
            request.principal.principal_id.as_str(),
            &request.event.id.to_hex(),
            thread_root_event_id.as_deref(),
            &target_pubkeys,
            &classification,
            &references,
        )?;
        let input = AgentDispatchInput {
            author_principal_id: request.principal.principal_id.as_str().to_owned(),
            trigger_event: serde_json::to_value(request.event.as_ref())
                .map_err(|_| ProviderError::Internal)?,
            trigger_event_sha256: request.event.id.to_hex(),
            thread_root_event_id,
            targets,
            classification_ceiling: classification,
            authorized_references: references,
            delegation_context_sha256,
        };
        let result: wire::AgentDispatchResult = self
            .client
            .invoke(
                OperationDescriptor::AGENT_DISPATCH,
                RequestEnvelope { context, input },
                None,
            )
            .await?;
        match result {
            wire::AgentDispatchResult::Accepted { dispatches } => {
                if dispatches.len() != request.managed_agents.len() {
                    return Err(ProviderError::InvalidResponse);
                }
                let mut seen_dispatches = BTreeSet::new();
                for dispatch in &dispatches {
                    Uuid::parse_str(&dispatch.dispatch_id)
                        .map_err(|_| ProviderError::InvalidResponse)?;
                    let _: BoundedString<256> = bounded(dispatch.agent_id.clone())?;
                    let _: BoundedString<256> = bounded(dispatch.agent_run_ref.clone())?;
                    if !seen_dispatches.insert(dispatch.dispatch_id.as_str()) {
                        return Err(ProviderError::InvalidResponse);
                    }
                }
                let first = dispatches.first().ok_or(ProviderError::InvalidResponse)?;
                Ok(AgentDispatchResult::Accepted {
                    version: CONTRACT_VERSION,
                    dispatch_id: DispatchId::new(first.dispatch_id.clone())
                        .map_err(|_| ProviderError::InvalidResponse)?,
                })
            }
            wire::AgentDispatchResult::Rejected { failure } => {
                validate_failure(&failure)?;
                Ok(AgentDispatchResult::Rejected {
                    version: CONTRACT_VERSION,
                    decision_id: bounded(format!("agent-dispatch:{response_request_id}"))?,
                    code: safe_code(failure.code)?,
                    public_message: bounded(failure.public_message)?,
                })
            }
            wire::AgentDispatchResult::Unavailable { failure } => unavailable(failure),
            wire::AgentDispatchResult::Ignored { reason } => {
                drop(reason);
                Err(ProviderError::InvalidResponse)
            }
        }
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

#[cfg(test)]
mod delegation_digest_tests {
    use super::*;
    use nostr::{EventBuilder, Keys, Kind, Tag};

    #[test]
    fn resource_reference_tags_require_the_exact_canonical_shape() {
        let reference_id = Uuid::new_v4();
        let href = format!(
            "https://platform.example.test/api/collaboration/resources/v1/table/{reference_id}"
        );
        let event = EventBuilder::new(Kind::Custom(9), "Review the linked table.")
            .tags([Tag::parse(["scrydon-ref", "table", href.as_str()]).expect("reference tag")])
            .sign_with_keys(&Keys::generate())
            .expect("signed event");
        assert_eq!(
            event_resource_references(&event)
                .expect("canonical reference")
                .len(),
            1
        );

        let malformed = EventBuilder::new(Kind::Custom(9), "Review the linked table.")
            .tags(
                [Tag::parse(["scrydon-ref", "table", href.as_str(), "extra"])
                    .expect("malformed reference fixture")],
            )
            .sign_with_keys(&Keys::generate())
            .expect("signed event");
        assert!(event_resource_references(&malformed).is_err());
    }

    #[test]
    fn delegation_digest_matches_the_typescript_control_plane_vector() {
        let repeat = |character: char, length: usize| character.to_string().repeat(length);
        let context = wire::RequestContext {
            version: wire::VERSION,
            protocol: wire::PROTOCOL,
            operation: "agent.dispatch",
            request_id: "00000000-0000-4000-8000-000000000010".to_owned(),
            correlation_id: "00000000-0000-4000-8000-000000000011".to_owned(),
            trace_id: repeat('3', 64),
            span_id: repeat('4', 16),
            idempotency_key: "fixed".to_owned(),
            issued_at_unix_ms: 1,
            expires_at_unix_ms: 2,
            tenant: wire::TenantScope {
                organization_id: "00000000-0000-4000-8000-000000000001".to_owned(),
                community_id: "00000000-0000-4000-8000-000000000002".to_owned(),
                tenant_host: "tenant.example".to_owned(),
                workspace_id: None,
                workspace_environment_id: None,
            },
            resource: wire::ResourceDescriptor {
                kind: "event",
                community_id: "00000000-0000-4000-8000-000000000002".to_owned(),
                channel_id: Some("00000000-0000-4000-8000-000000000003".to_owned()),
                resource_id: None,
                event_kind: Some(9),
            },
            workload: wire::WorkloadIdentity {
                app_id: "buzz-relay",
                namespace: "scrydon-collaboration".to_owned(),
                spiffe_id: "spiffe://scrydon.test/ns/scrydon-collaboration/buzz-relay".to_owned(),
            },
            principal_ref: wire::PrincipalRef::Collaboration(wire::CollaborationPrincipalRef {
                kind: "collaborationPrincipal",
                principal_record_id: "00000000-0000-4000-8000-000000000004".to_owned(),
                verified_pubkey: repeat('1', 64),
                binding_sha256: repeat('2', 64),
            }),
            generations: wire::Generations {
                session: 1,
                device: 2,
                membership: 3,
            },
            connection_id: None,
            session_ref: Some("session:fixed".to_owned()),
            event_id: Some(repeat('3', 64)),
        };
        let classification = wire::ClassificationContext {
            classification: wire::ClassificationRef {
                scheme_id: "scrydon".to_owned(),
                rank: 2,
            },
            compartments: vec!["finance".to_owned()],
            audience: "channel".to_owned(),
        };
        let references = vec![
            ResourceReference {
                kind: "workflow".to_owned(),
                href: "https://platform.example/api/collaboration/resources/v1/workflow/00000000-0000-4000-8000-000000000006".to_owned(),
            },
            ResourceReference {
                kind: "table".to_owned(),
                href: "https://platform.example/api/collaboration/resources/v1/table/00000000-0000-4000-8000-000000000005".to_owned(),
            },
        ];
        let actual = delegation_context_sha256(
            &context,
            "human:user",
            &repeat('3', 64),
            None,
            &[repeat('b', 64), repeat('a', 64)],
            &classification,
            &references,
        )
        .expect("digest");
        assert_eq!(
            actual,
            "62de1baae7ce089f8f11d76fb4ec6e82fbc6fc1c2e939a646329634a2c3521f8"
        );
    }
}
