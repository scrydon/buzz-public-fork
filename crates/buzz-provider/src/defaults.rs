//! Stock providers that preserve Buzz behavior when no extension is configured.

use std::future::pending;
use std::sync::Arc;

use async_trait::async_trait;

use crate::bounded::BoundedString;
use crate::contracts::{
    validate_tenant_binding, ActorKind, AgentDispatchRequest, AgentDispatchResult,
    AuthorizationDecision, AuthorizationRequest, ComplianceRecord, ContentAdmissionDecision,
    ContentAdmissionRequest, PrincipalId, PrincipalResolutionRequest, ResolvedPrincipal,
    RevocationCheckRequest, RevocationCommand, RevocationDecision, SubjectId, CONTRACT_VERSION,
};
use crate::traits::{
    AgentDispatchProvider, AuthorizationProvider, ComplianceRecorder, ContentAdmissionProvider,
    InternalEventPublicationProvider, MediaLifecycleProvider, PrincipalResolver,
    RevocationProvider,
};
use crate::{ProviderError, ProviderResult};

const DEFAULT_ALLOW_DECISION: &str = "buzz-default-allow";
const DEFAULT_ADMISSION_DECISION: &str = "buzz-default-admit";

fn bounded_static<const MAX: usize>(value: &'static str) -> ProviderResult<BoundedString<MAX>> {
    BoundedString::new(value).map_err(|_| ProviderError::Internal)
}

fn validate_principal_context(request: &RevocationCheckRequest) -> ProviderResult<()> {
    request.context.validate_version()?;
    if request.principal.version != CONTRACT_VERSION
        || request.principal.community_id != request.context.community_id
        || request.principal.tenant_host != request.context.tenant_host
    {
        return Err(ProviderError::InvalidResponse);
    }
    Ok(())
}

/// Stock principal resolver that binds the verified Nostr key to its community.
#[derive(Debug, Default)]
pub struct DefaultPrincipalResolver;

#[async_trait]
impl PrincipalResolver for DefaultPrincipalResolver {
    async fn resolve(
        &self,
        request: &PrincipalResolutionRequest,
    ) -> ProviderResult<ResolvedPrincipal> {
        request.context.validate_version()?;
        let identifier = format!("nostr:{}", hex::encode(request.verified_pubkey));
        let principal_id =
            PrincipalId::new(identifier.clone()).map_err(|_| ProviderError::InvalidResponse)?;
        let subject_id = SubjectId::new(identifier).map_err(|_| ProviderError::InvalidResponse)?;

        Ok(ResolvedPrincipal {
            version: CONTRACT_VERSION,
            community_id: request.context.community_id,
            tenant_host: request.context.tenant_host.clone(),
            principal_id,
            subject_id,
            actor_kind: ActorKind::Unclassified,
            verified_pubkey: request.verified_pubkey,
            authority_binding: None,
            scopes: request.upstream_scopes.clone(),
            session_id: None,
            session_generation: 0,
            device_generation: 0,
            member_generation: 0,
            valid_until_unix_ms: None,
        })
    }
}

/// Stock authorization provider that allows structurally valid Buzz operations.
#[derive(Debug, Default)]
pub struct DefaultAuthorizationProvider;

#[async_trait]
impl AuthorizationProvider for DefaultAuthorizationProvider {
    async fn authorize(
        &self,
        request: &AuthorizationRequest,
    ) -> ProviderResult<AuthorizationDecision> {
        validate_tenant_binding(&request.context, &request.principal, &request.resource)?;
        Ok(AuthorizationDecision::Allow {
            version: CONTRACT_VERSION,
            decision_id: bounded_static::<256>(DEFAULT_ALLOW_DECISION)?,
            valid_until_unix_ms: None,
            resource_projection: None,
        })
    }
}

/// Stock content provider that admits the exact validated event unchanged.
#[derive(Debug, Default)]
pub struct DefaultContentAdmissionProvider;

#[async_trait]
impl ContentAdmissionProvider for DefaultContentAdmissionProvider {
    async fn admit(
        &self,
        request: &ContentAdmissionRequest,
    ) -> ProviderResult<ContentAdmissionDecision> {
        validate_tenant_binding(&request.context, &request.principal, &request.resource)?;
        if request.event.id.to_bytes() != request.event_digest {
            return Err(ProviderError::InvalidResponse);
        }
        Ok(ContentAdmissionDecision::Admit {
            version: CONTRACT_VERSION,
            decision_id: bounded_static::<256>(DEFAULT_ADMISSION_DECISION)?,
            classifications: request.classifications.clone(),
        })
    }
}

/// Stock revocation provider with connection-lifetime validity and no command source.
#[derive(Debug, Default)]
pub struct DefaultRevocationProvider;

#[async_trait]
impl RevocationProvider for DefaultRevocationProvider {
    async fn check(&self, request: &RevocationCheckRequest) -> ProviderResult<RevocationDecision> {
        validate_principal_context(request)?;
        Ok(RevocationDecision::Current {
            version: CONTRACT_VERSION,
            valid_until_unix_ms: None,
        })
    }

    async fn wait_for_command(&self) -> ProviderResult<RevocationCommand> {
        pending::<ProviderResult<RevocationCommand>>().await
    }
}

/// Stock compliance recorder that performs no external write.
#[derive(Debug, Default)]
pub struct DefaultComplianceRecorder;

#[async_trait]
impl ComplianceRecorder for DefaultComplianceRecorder {
    async fn record(&self, record: &ComplianceRecord) -> ProviderResult<()> {
        record.context.validate_version()?;
        if validate_tenant_binding(&record.context, &record.principal, &record.resource).is_err() {
            return Err(ProviderError::InvalidResponse);
        }
        if record.authorization_decision_id.is_none()
            && record.content_decision_id.is_none()
            && record.revocation_decision_id.is_none()
            && record.agent_decision_id.is_none()
        {
            return Err(ProviderError::InvalidResponse);
        }
        Ok(())
    }
}

/// Stock agent dispatcher that creates no managed-agent work.
#[derive(Debug, Default)]
pub struct DefaultAgentDispatchProvider;

#[async_trait]
impl AgentDispatchProvider for DefaultAgentDispatchProvider {
    async fn dispatch(
        &self,
        request: &AgentDispatchRequest,
    ) -> ProviderResult<AgentDispatchResult> {
        validate_tenant_binding(&request.context, &request.principal, &request.resource)?;
        Ok(AgentDispatchResult::Ignored {
            version: CONTRACT_VERSION,
        })
    }
}

/// Immutable provider composition selected once during relay startup.
#[derive(Clone)]
pub struct ProviderSet {
    /// Principal resolution provider.
    pub principal_resolver: Arc<dyn PrincipalResolver>,
    /// Operation authorization provider.
    pub authorization: Arc<dyn AuthorizationProvider>,
    /// Pre-persistence content-admission provider.
    pub content_admission: Arc<dyn ContentAdmissionProvider>,
    /// Generation validation and command provider.
    pub revocation: Arc<dyn RevocationProvider>,
    /// Compliance outcome recorder.
    pub compliance: Arc<dyn ComplianceRecorder>,
    /// Governed managed-agent dispatcher.
    pub agent_dispatch: Arc<dyn AgentDispatchProvider>,
    /// Optional trusted-workload adapter for signed internal event publication.
    ///
    /// `None` preserves stock Buzz behavior and keeps the internal route absent.
    pub internal_event_publication: Option<Arc<dyn InternalEventPublicationProvider>>,
    /// Optional external governed-media lifecycle.
    ///
    /// `None` preserves the stock Blossom validation and S3 storage pipeline.
    pub media_lifecycle: Option<Arc<dyn MediaLifecycleProvider>>,
}

impl ProviderSet {
    /// Constructs a provider set from independently replaceable implementations.
    pub fn new(
        principal_resolver: Arc<dyn PrincipalResolver>,
        authorization: Arc<dyn AuthorizationProvider>,
        content_admission: Arc<dyn ContentAdmissionProvider>,
        revocation: Arc<dyn RevocationProvider>,
        compliance: Arc<dyn ComplianceRecorder>,
        agent_dispatch: Arc<dyn AgentDispatchProvider>,
    ) -> Self {
        Self {
            principal_resolver,
            authorization,
            content_admission,
            revocation,
            compliance,
            agent_dispatch,
            internal_event_publication: None,
            media_lifecycle: None,
        }
    }

    /// Adds the opt-in trusted-workload signed-event publication seam.
    pub fn with_internal_event_publication(
        mut self,
        provider: Arc<dyn InternalEventPublicationProvider>,
    ) -> Self {
        self.internal_event_publication = Some(provider);
        self
    }

    /// Adds the opt-in externally governed media lifecycle seam.
    pub fn with_media_lifecycle(mut self, provider: Arc<dyn MediaLifecycleProvider>) -> Self {
        self.media_lifecycle = Some(provider);
        self
    }
}

impl Default for ProviderSet {
    fn default() -> Self {
        Self::new(
            Arc::new(DefaultPrincipalResolver),
            Arc::new(DefaultAuthorizationProvider),
            Arc::new(DefaultContentAdmissionProvider),
            Arc::new(DefaultRevocationProvider),
            Arc::new(DefaultComplianceRecorder),
            Arc::new(DefaultAgentDispatchProvider),
        )
    }
}
