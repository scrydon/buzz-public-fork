use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use buzz_provider::{
    ActorKind, AgentDispatchProvider, AgentDispatchRequest, AgentDispatchResult, AuthMechanism,
    AuthorizationDecision, AuthorizationProvider, AuthorizationRequest,
    AuthorizedResourceProjection, BoundedString, BoundedVec, ClassificationAudience,
    ClassificationContext, ClassificationSchemeId, ComplianceRecord, ComplianceRecorder,
    ContentAdmissionDecision, ContentAdmissionProvider, ContentAdmissionRequest, DecisionEffect,
    DefaultPrincipalResolver, OpaqueAssertion, Operation, PrincipalId, PrincipalResolutionRequest,
    PrincipalResolver, ProviderResult, ProviderSet, RequestContext, ResolvedPrincipal,
    ResourceDescriptor, ResourceKind, RevocationCheckRequest, RevocationCommand,
    RevocationDecision, RevocationProvider, RevocationSelector, ScopeName, CONTRACT_VERSION,
};
use nostr::{Event, EventBuilder, Keys, Kind};
use uuid::Uuid;

fn value<const MAX: usize>(input: &str) -> BoundedString<MAX> {
    BoundedString::new(input).expect("fixture value is bounded")
}

fn context() -> RequestContext {
    RequestContext {
        version: CONTRACT_VERSION,
        community_id: Uuid::new_v4(),
        tenant_host: value("community.example.test"),
        correlation_id: Uuid::new_v4(),
        connection_id: Some(Uuid::new_v4()),
        observed_at_unix_ms: 1_700_000_000_000,
    }
}

fn event() -> Arc<Event> {
    Arc::new(
        EventBuilder::new(Kind::TextNote, "provider contract fixture")
            .sign_with_keys(&Keys::generate())
            .expect("sign fixture event"),
    )
}

fn resolution_request(context: RequestContext) -> PrincipalResolutionRequest {
    PrincipalResolutionRequest {
        context,
        verified_pubkey: [7; 32],
        mechanism: AuthMechanism::Nip42,
        authentication_event_id: Some([8; 32]),
        upstream_scopes: BoundedVec::new(vec![ScopeName::new("messages:read").unwrap()]).unwrap(),
        assertion: Some(OpaqueAssertion::new("single-use-assertion").unwrap()),
    }
}

fn resource(context: &RequestContext) -> ResourceDescriptor {
    ResourceDescriptor {
        kind: ResourceKind::Event,
        community_id: context.community_id,
        channel_id: Some(Uuid::new_v4()),
        resource_id: None,
        event_kind: Some(1),
    }
}

fn projection() -> AuthorizedResourceProjection {
    AuthorizedResourceProjection {
        projection_digest: [4; 32],
        classification: ClassificationContext {
            scheme_id: ClassificationSchemeId::new("fixture").expect("scheme"),
            rank: 1,
            compartments: BoundedVec::default(),
            audience: ClassificationAudience::Channel,
        },
    }
}

#[tokio::test]
async fn stock_provider_set_preserves_default_behavior() {
    let providers = ProviderSet::default();
    assert!(providers.media_lifecycle.is_none());
    let context = context();
    let principal = providers
        .principal_resolver
        .resolve(&resolution_request(context.clone()))
        .await
        .unwrap();
    let resource = resource(&context);

    assert_eq!(principal.community_id, context.community_id);
    assert_eq!(principal.tenant_host, context.tenant_host);
    assert_eq!(principal.verified_pubkey, [7; 32]);
    assert_eq!(principal.actor_kind, ActorKind::Unclassified);
    assert_eq!(principal.scopes[0].as_str(), "messages:read");

    let authorization = providers
        .authorization
        .authorize(&AuthorizationRequest {
            context: context.clone(),
            principal: principal.clone(),
            operation: Operation::EventWrite,
            resource: resource.clone(),
            metadata_digest: Some([3; 32]),
        })
        .await
        .unwrap();
    assert!(matches!(authorization, AuthorizationDecision::Allow { .. }));

    let signed_event = event();
    let admission = providers
        .content_admission
        .admit(&ContentAdmissionRequest {
            context: context.clone(),
            principal: principal.clone(),
            resource: resource.clone(),
            event: Arc::clone(&signed_event),
            event_digest: signed_event.id.to_bytes(),
            authorization_decision_id: None,
            source_agent_decision_id: None,
            classification: None,
            projection_digest: None,
            classifications: BoundedVec::default(),
        })
        .await
        .unwrap();
    assert!(matches!(admission, ContentAdmissionDecision::Admit { .. }));
    assert!(providers
        .content_admission
        .admit(&ContentAdmissionRequest {
            context: context.clone(),
            principal: principal.clone(),
            resource: resource.clone(),
            event: Arc::clone(&signed_event),
            event_digest: [9; 32],
            authorization_decision_id: None,
            source_agent_decision_id: None,
            classification: None,
            projection_digest: None,
            classifications: BoundedVec::default(),
        })
        .await
        .is_err());

    let revocation = providers
        .revocation
        .check(&RevocationCheckRequest {
            context: context.clone(),
            principal: principal.clone(),
        })
        .await
        .unwrap();
    assert_eq!(
        revocation,
        RevocationDecision::Current {
            version: CONTRACT_VERSION,
            valid_until_unix_ms: None
        }
    );
    assert!(tokio::time::timeout(
        Duration::from_millis(10),
        providers.revocation.wait_for_command()
    )
    .await
    .is_err());

    providers
        .compliance
        .record(&ComplianceRecord {
            outcome_id: Uuid::new_v4(),
            context: context.clone(),
            principal: principal.clone(),
            operation: Operation::EventWrite,
            resource: resource.clone(),
            effect: DecisionEffect::Accepted,
            authorization_decision_id: Some(value("buzz-default-allow")),
            content_decision_id: None,
            revocation_decision_id: None,
            agent_decision_id: None,
            event_id: Some(signed_event.id.to_bytes()),
            outcome_code: value("stored"),
            classification: None,
            resource_projection_digest: None,
            classifications: BoundedVec::default(),
            source_agent_projection_digest: None,
        })
        .await
        .unwrap();

    let dispatch = providers
        .agent_dispatch
        .dispatch(&AgentDispatchRequest {
            context,
            principal,
            resource,
            event: signed_event,
            authorization_decision_id: value("dispatch-allow"),
            resource_projection: projection(),
            managed_agents: BoundedVec::new(vec![PrincipalId::new("agent:fixture").unwrap()])
                .unwrap(),
        })
        .await
        .unwrap();
    assert_eq!(
        dispatch,
        AgentDispatchResult::Ignored {
            version: CONTRACT_VERSION
        }
    );
}

struct FakePrincipalResolver(Arc<AtomicUsize>);

#[async_trait]
impl PrincipalResolver for FakePrincipalResolver {
    async fn resolve(
        &self,
        request: &PrincipalResolutionRequest,
    ) -> ProviderResult<ResolvedPrincipal> {
        self.0.fetch_add(1, Ordering::Relaxed);
        let mut principal = DefaultPrincipalResolver.resolve(request).await?;
        principal.actor_kind = ActorKind::Human;
        Ok(principal)
    }
}

struct FakeAuthorizationProvider(Arc<AtomicUsize>);

#[async_trait]
impl AuthorizationProvider for FakeAuthorizationProvider {
    async fn authorize(
        &self,
        _request: &AuthorizationRequest,
    ) -> ProviderResult<AuthorizationDecision> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(AuthorizationDecision::Deny {
            version: CONTRACT_VERSION,
            decision_id: value("authz-deny-1"),
            code: value("policy_denied"),
            public_message: value("restricted: policy denied"),
        })
    }
}

struct FakeContentAdmissionProvider(Arc<AtomicUsize>);

#[async_trait]
impl ContentAdmissionProvider for FakeContentAdmissionProvider {
    async fn admit(
        &self,
        _request: &ContentAdmissionRequest,
    ) -> ProviderResult<ContentAdmissionDecision> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(ContentAdmissionDecision::Reject {
            version: CONTRACT_VERSION,
            decision_id: value("dlp-deny-1"),
            code: value("dlp_denied"),
            public_message: value("blocked: content policy"),
        })
    }
}

struct FakeRevocationProvider(Arc<AtomicUsize>, Uuid);

#[async_trait]
impl RevocationProvider for FakeRevocationProvider {
    async fn check(&self, _request: &RevocationCheckRequest) -> ProviderResult<RevocationDecision> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(RevocationDecision::Revoked {
            version: CONTRACT_VERSION,
            decision_id: value("revoked-1"),
            code: value("session_revoked"),
        })
    }

    async fn wait_for_command(&self) -> ProviderResult<RevocationCommand> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(RevocationCommand {
            version: CONTRACT_VERSION,
            selector: RevocationSelector {
                community_id: self.1,
                connection_id: Some(Uuid::new_v4()),
                subject_id: None,
                principal_id: None,
                session_id: None,
                verified_pubkey: None,
            },
            minimum_session_generation: Some(2),
            minimum_device_generation: None,
            minimum_member_generation: None,
            decision_id: value("revoke-command-1"),
            code: value("session_revoked"),
        })
    }
}

struct FakeComplianceRecorder(Arc<AtomicUsize>);

#[async_trait]
impl ComplianceRecorder for FakeComplianceRecorder {
    async fn record(&self, _record: &ComplianceRecord) -> ProviderResult<()> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

struct FakeAgentDispatchProvider(Arc<AtomicUsize>);

#[async_trait]
impl AgentDispatchProvider for FakeAgentDispatchProvider {
    async fn dispatch(
        &self,
        _request: &AgentDispatchRequest,
    ) -> ProviderResult<AgentDispatchResult> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(AgentDispatchResult::Accepted {
            version: CONTRACT_VERSION,
            dispatch_id: value("dispatch-1"),
        })
    }
}

#[tokio::test]
async fn provider_set_dispatches_every_seam_to_replacements() {
    let calls = Arc::new(AtomicUsize::new(0));
    let context = context();
    let providers = ProviderSet::new(
        Arc::new(FakePrincipalResolver(Arc::clone(&calls))),
        Arc::new(FakeAuthorizationProvider(Arc::clone(&calls))),
        Arc::new(FakeContentAdmissionProvider(Arc::clone(&calls))),
        Arc::new(FakeRevocationProvider(
            Arc::clone(&calls),
            context.community_id,
        )),
        Arc::new(FakeComplianceRecorder(Arc::clone(&calls))),
        Arc::new(FakeAgentDispatchProvider(Arc::clone(&calls))),
    );
    let principal = providers
        .principal_resolver
        .resolve(&resolution_request(context.clone()))
        .await
        .unwrap();
    let resource = resource(&context);
    let signed_event = event();

    assert!(matches!(
        providers
            .authorization
            .authorize(&AuthorizationRequest {
                context: context.clone(),
                principal: principal.clone(),
                operation: Operation::EventWrite,
                resource: resource.clone(),
                metadata_digest: None,
            })
            .await
            .unwrap(),
        AuthorizationDecision::Deny { .. }
    ));
    assert!(matches!(
        providers
            .content_admission
            .admit(&ContentAdmissionRequest {
                context: context.clone(),
                principal: principal.clone(),
                resource: resource.clone(),
                event: Arc::clone(&signed_event),
                event_digest: signed_event.id.to_bytes(),
                authorization_decision_id: None,
                source_agent_decision_id: None,
                classification: None,
                projection_digest: None,
                classifications: BoundedVec::default(),
            })
            .await
            .unwrap(),
        ContentAdmissionDecision::Reject { .. }
    ));
    assert!(matches!(
        providers
            .revocation
            .check(&RevocationCheckRequest {
                context: context.clone(),
                principal: principal.clone(),
            })
            .await
            .unwrap(),
        RevocationDecision::Revoked { .. }
    ));
    assert!(providers
        .revocation
        .wait_for_command()
        .await
        .unwrap()
        .validate()
        .is_ok());
    providers
        .compliance
        .record(&ComplianceRecord {
            outcome_id: Uuid::new_v4(),
            context: context.clone(),
            principal: principal.clone(),
            operation: Operation::EventWrite,
            resource: resource.clone(),
            effect: DecisionEffect::Rejected,
            authorization_decision_id: None,
            content_decision_id: Some(value("dlp-deny-1")),
            revocation_decision_id: None,
            agent_decision_id: None,
            event_id: Some(signed_event.id.to_bytes()),
            outcome_code: value("dlp_denied"),
            classification: None,
            resource_projection_digest: None,
            classifications: BoundedVec::default(),
            source_agent_projection_digest: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        providers
            .agent_dispatch
            .dispatch(&AgentDispatchRequest {
                context,
                principal,
                resource,
                event: signed_event,
                authorization_decision_id: value("dispatch-allow"),
                resource_projection: projection(),
                managed_agents: BoundedVec::default(),
            })
            .await
            .unwrap(),
        AgentDispatchResult::Accepted { .. }
    ));

    assert_eq!(calls.load(Ordering::Relaxed), 7);
}

#[test]
fn malformed_version_and_tenant_bindings_fail_closed() {
    let mut context = context();
    context.version = CONTRACT_VERSION + 1;
    assert!(matches!(
        context.validate_version(),
        Err(buzz_provider::ProviderError::UnsupportedVersion { .. })
    ));

    let selector = RevocationSelector {
        community_id: Uuid::new_v4(),
        connection_id: None,
        subject_id: None,
        principal_id: None,
        session_id: None,
        verified_pubkey: None,
    };
    assert!(selector.validate().is_err());
}

#[test]
fn remediation_decision_is_versioned_and_structured() {
    let decision = ContentAdmissionDecision::Remediate {
        version: CONTRACT_VERSION,
        decision_id: value("dlp-remediation-1"),
        code: value("remove_secret"),
        public_message: value("Remove the secret and sign a new event"),
    };

    decision.validate_version().unwrap();
    let encoded = serde_json::to_value(&decision).unwrap();
    assert_eq!(encoded["effect"], "remediate");
    assert_eq!(encoded["code"], "remove_secret");
    assert_eq!(encoded["decision_id"], "dlp-remediation-1");
    assert_eq!(
        serde_json::from_value::<ContentAdmissionDecision>(encoded).unwrap(),
        decision
    );
}
