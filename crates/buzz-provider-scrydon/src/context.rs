//! Construction of server-owned Scrydon request envelopes.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use buzz_provider::{
    ProviderError, ProviderResult, RequestContext, ResolvedPrincipal, ResourceDescriptor,
    ResourceKind,
};
use uuid::Uuid;

use crate::config::{ScrydonProviderConfig, ScrydonTenantMapping};
use crate::wire;

const REQUEST_TTL_MS: i64 = 60_000;

pub(crate) struct ContextFactory {
    config: Arc<ScrydonProviderConfig>,
}

impl ContextFactory {
    pub fn new(config: Arc<ScrydonProviderConfig>) -> Self {
        Self { config }
    }

    pub fn bootstrap(
        &self,
        source: &RequestContext,
        operation: &'static str,
        idempotency_key: String,
        event_id: Option<[u8; 32]>,
    ) -> ProviderResult<wire::RequestContext> {
        let mapping = self.mapping(source)?;
        self.build(
            source,
            operation,
            idempotency_key,
            event_id,
            wire::ResourceDescriptor {
                kind: "community",
                community_id: source.community_id.to_string(),
                channel_id: None,
                resource_id: Some(format!("community:{}", source.community_id)),
                event_kind: None,
            },
            wire::PrincipalRef::Workload(wire::WorkloadPrincipalRef {
                kind: "workload",
                app_id: "buzz-relay",
                namespace: self.config.workload_namespace.clone(),
                spiffe_id: self.config.workload_spiffe_id.clone(),
            }),
            wire::Generations {
                session: 0,
                device: 0,
                membership: 0,
            },
            None,
            mapping,
        )
    }

    pub fn tenant_mapping(&self, source: &RequestContext) -> ProviderResult<&ScrydonTenantMapping> {
        self.mapping(source)
    }

    pub fn protected(
        &self,
        source: &RequestContext,
        principal: &ResolvedPrincipal,
        resource: &ResourceDescriptor,
        operation: &'static str,
        idempotency_key: String,
        event_id: Option<[u8; 32]>,
    ) -> ProviderResult<wire::RequestContext> {
        let mapping = self.mapping(source)?;
        let binding = principal
            .authority_binding
            .as_ref()
            .ok_or(ProviderError::InvalidResponse)?;
        self.build(
            source,
            operation,
            idempotency_key,
            event_id,
            resource_descriptor(resource),
            wire::PrincipalRef::Collaboration(wire::CollaborationPrincipalRef {
                kind: "collaborationPrincipal",
                principal_record_id: binding.principal_record_id.as_str().to_owned(),
                verified_pubkey: hex::encode(principal.verified_pubkey),
                binding_sha256: hex::encode(binding.binding_digest),
            }),
            wire::Generations {
                session: principal.session_generation,
                device: principal.device_generation,
                membership: principal.member_generation,
            },
            principal
                .session_id
                .as_ref()
                .map(|session| session.as_str().to_owned()),
            mapping,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        &self,
        source: &RequestContext,
        operation: &'static str,
        idempotency_key: String,
        event_id: Option<[u8; 32]>,
        resource: wire::ResourceDescriptor,
        principal_ref: wire::PrincipalRef,
        generations: wire::Generations,
        session_ref: Option<String>,
        mapping: &ScrydonTenantMapping,
    ) -> ProviderResult<wire::RequestContext> {
        if idempotency_key.is_empty() || idempotency_key.len() > 256 {
            return Err(ProviderError::Internal);
        }
        let issued_at_unix_ms = now_unix_ms()?;
        let trace_id = Uuid::new_v4().simple().to_string();
        Ok(wire::RequestContext {
            version: wire::VERSION,
            protocol: wire::PROTOCOL,
            operation,
            request_id: Uuid::new_v4().to_string(),
            correlation_id: source.correlation_id.to_string(),
            span_id: trace_id[..16].to_owned(),
            trace_id,
            idempotency_key,
            issued_at_unix_ms,
            expires_at_unix_ms: issued_at_unix_ms + REQUEST_TTL_MS,
            tenant: wire::TenantScope {
                organization_id: mapping.organization_id.to_string(),
                community_id: mapping.community_id.to_string(),
                tenant_host: mapping.tenant_host.clone(),
                workspace_id: mapping.workspace_id.map(|id| id.to_string()),
                workspace_environment_id: mapping.workspace_environment_id.map(|id| id.to_string()),
            },
            resource,
            workload: wire::WorkloadIdentity {
                app_id: "buzz-relay",
                namespace: self.config.workload_namespace.clone(),
                spiffe_id: self.config.workload_spiffe_id.clone(),
            },
            principal_ref,
            generations,
            connection_id: source.connection_id.map(|id| id.to_string()),
            session_ref,
            event_id: event_id.map(hex::encode),
        })
    }

    fn mapping(&self, source: &RequestContext) -> ProviderResult<&ScrydonTenantMapping> {
        self.config
            .tenant(source.community_id, source.tenant_host.as_str())
            .ok_or(ProviderError::InvalidResponse)
    }
}

fn resource_descriptor(resource: &ResourceDescriptor) -> wire::ResourceDescriptor {
    wire::ResourceDescriptor {
        kind: resource_kind(resource.kind),
        community_id: resource.community_id.to_string(),
        channel_id: resource.channel_id.map(|id| id.to_string()),
        resource_id: resource
            .resource_id
            .as_ref()
            .map(|id| id.as_str().to_owned()),
        event_kind: resource.event_kind,
    }
}

fn resource_kind(kind: ResourceKind) -> &'static str {
    match kind {
        ResourceKind::Community => "community",
        ResourceKind::Channel => "channel",
        ResourceKind::Event => "event",
        ResourceKind::Subscription => "subscription",
        ResourceKind::Search => "search",
        ResourceKind::Media => "media",
        ResourceKind::Membership => "membership",
        ResourceKind::Administration => "administration",
        ResourceKind::Agent => "agent",
        ResourceKind::Workflow => "workflow",
        ResourceKind::GitRepository => "git_repository",
        ResourceKind::AudioRoom => "audio_room",
    }
}

pub(crate) fn now_unix_ms() -> ProviderResult<i64> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ProviderError::Internal)?;
    i64::try_from(duration.as_millis()).map_err(|_| ProviderError::Internal)
}
