use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::routing::post;
use axum::{Json, Router};
use buzz_provider::{
    AuthMechanism, AuthorizationDecision, AuthorizationRequest, BoundedVec, ComplianceRecord,
    ContentAdmissionRequest, DecisionEffect, OpaqueAssertion, Operation,
    PrincipalResolutionRequest, ProviderError, RequestContext, ResourceDescriptor, ResourceKind,
    RevocationCheckRequest, ScopeName, TenantHost, CONTRACT_VERSION,
};
use nostr::{EventBuilder, Keys, Kind};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use uuid::Uuid;

use crate::config::{ScrydonProviderConfig, ScrydonTenantMapping};
use crate::provider_set;

#[derive(Clone)]
struct CapturedRequest {
    operation: String,
    headers: HashMap<String, String>,
    body: Value,
}

#[derive(Clone)]
struct MockState {
    organization_id: Uuid,
    community_id: Uuid,
    host: String,
    captures: Arc<Mutex<Vec<CapturedRequest>>>,
    malformed_operation: Arc<Mutex<Option<String>>>,
}

async fn mock_operation(
    State(state): State<MockState>,
    Path((_target, operation)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    let header_values = headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_owned(), value.to_owned()))
        })
        .collect();
    state
        .captures
        .lock()
        .expect("capture mutex")
        .push(CapturedRequest {
            operation: operation.clone(),
            headers: header_values,
            body: body.clone(),
        });
    let context = &body["context"];
    let response_context = json!({
        "version": 1,
        "protocol": "scrydon-collaboration/v1",
        "operation": operation,
        "requestId": context["requestId"],
        "correlationId": context["correlationId"],
        "traceId": context["traceId"],
        "completedAtUnixMs": now_unix_ms(),
    });
    let mut result = match operation.as_str() {
        "relay_assertion.consume" => json!({
            "status": "bound",
            "principal": {
                "version": 1,
                "organizationId": state.organization_id,
                "communityId": state.community_id,
                "tenantHost": state.host,
                "principalId": "human:user-1",
                "subjectId": "user-1",
                "actorKind": "human",
                "verifiedPubkey": body["input"]["verifiedPubkey"],
                "scopes": ["channels:read", "messages:write"],
                "sessionRef": "session:1",
                "generations": { "session": 1, "device": 2, "membership": 3 },
                "validUntilUnixMs": now_unix_ms() + 60_000,
                "authorizationSubjectRef": {
                    "kind": "collaborationPrincipal",
                    "principalRecordId": "01981274-2f80-7c9e-889d-e78bb10c8fb6",
                    "verifiedPubkey": body["input"]["verifiedPubkey"],
                    "bindingSha256": "c".repeat(64),
                }
            }
        }),
        "authorization.decide" => json!({
            "status": "decided",
            "decision": {
                "decisionId": "01981274-2f80-7c9e-889d-e78bb10c8fbc",
                "outcome": "permit",
                "reasonCode": "policy.permit"
            },
            "validUntilUnixMs": now_unix_ms() + 5_000,
            "resourceProjection": {
                "projectionSha256": "d".repeat(64),
                "classification": {
                    "classification": { "schemeId": "scrydon", "rank": 2 },
                    "compartments": ["finance"],
                    "audience": "channel"
                }
            }
        }),
        "content.admit" => json!({
            "effect": "allow",
            "decisionId": "01981274-2f80-7c9e-889d-e78bb10c8fbd",
            "policyBundleSha256": "e".repeat(64)
        }),
        "revocation.check" => json!({
            "status": "current",
            "generations": { "session": 1, "device": 2, "membership": 3 },
            "validUntilUnixMs": now_unix_ms() + 2_000
        }),
        "revocation.stream" => json!({
            "status": "available",
            "nextSequence": 7,
            "commands": [{
                "sequence": 7,
                "commandId": "01981274-2f80-7c9e-889d-e78bb10c8fbe",
                "decisionId": "01981274-2f80-7c9e-889d-e78bb10c8fbf",
                "organizationId": state.organization_id,
                "communityId": state.community_id,
                "selector": { "principalId": "human:user-1" },
                "generations": { "session": 2 },
                "reasonCode": "identity.revoked",
                "issuedAtUnixMs": now_unix_ms(),
                "disconnect": true
            }]
        }),
        "outcome.append" => json!({
            "status": "recorded",
            "evidenceId": "event-log:outcome:1"
        }),
        _ => json!({
            "status": "unavailable",
            "failure": {
                "code": "operation.unavailable",
                "publicMessage": "Operation unavailable.",
                "retryable": true
            }
        }),
    };
    if state
        .malformed_operation
        .lock()
        .expect("malformed mutex")
        .as_deref()
        == Some(operation.as_str())
    {
        result["unexpected"] = json!(true);
    }
    Json(json!({ "context": response_context, "result": result }))
}

async fn fixture() -> (buzz_provider::ProviderSet, MockState, RequestContext) {
    let organization_id = Uuid::new_v4();
    let community_id = Uuid::new_v4();
    let host = "tenant.example.test".to_string();
    let state = MockState {
        organization_id,
        community_id,
        host: host.clone(),
        captures: Arc::new(Mutex::new(Vec::new())),
        malformed_operation: Arc::new(Mutex::new(None)),
    };
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock server");
    let address = listener.local_addr().expect("mock server address");
    let router = Router::new()
        .route(
            "/v1.0/invoke/{target}/method/api/collaboration/v1/operations/{operation}",
            post(mock_operation),
        )
        .with_state(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("serve mock Scrydon facade");
    });
    let config = ScrydonProviderConfig::for_test(
        format!("http://{address}"),
        ScrydonTenantMapping {
            organization_id,
            community_id,
            tenant_host: host.clone(),
            workspace_id: None,
            workspace_environment_id: None,
        },
    );
    let providers = provider_set(config).expect("construct provider set");
    let context = RequestContext {
        version: CONTRACT_VERSION,
        community_id,
        tenant_host: TenantHost::new(host).expect("bounded host"),
        correlation_id: Uuid::new_v4(),
        connection_id: Some(Uuid::new_v4()),
        observed_at_unix_ms: now_unix_ms(),
    };
    (providers, state, context)
}

#[tokio::test]
async fn invokes_the_exact_scrydon_contract_without_leaking_the_assertion() {
    let (providers, state, context) = fixture().await;
    let verified_pubkey = [7; 32];
    let principal = providers
        .principal_resolver
        .resolve(&PrincipalResolutionRequest {
            context: context.clone(),
            verified_pubkey,
            mechanism: AuthMechanism::Nip42,
            authentication_event_id: Some([8; 32]),
            upstream_scopes: BoundedVec::new(vec![ScopeName::new("channels:read").expect("scope")])
                .expect("scopes"),
            assertion: Some(OpaqueAssertion::new("one-time-secret").expect("assertion")),
        })
        .await
        .expect("principal");
    let event = Arc::new(
        EventBuilder::new(Kind::TextNote, "governed content")
            .sign_with_keys(&Keys::generate())
            .expect("sign event"),
    );
    let resource = ResourceDescriptor {
        kind: ResourceKind::Event,
        community_id: context.community_id,
        channel_id: Some(Uuid::new_v4()),
        resource_id: None,
        event_kind: Some(u32::from(event.kind.as_u16())),
    };
    let authorization = providers
        .authorization
        .authorize(&AuthorizationRequest {
            context: context.clone(),
            principal: principal.clone(),
            operation: Operation::EventWrite,
            resource: resource.clone(),
            metadata_digest: Some(event.id.to_bytes()),
        })
        .await
        .expect("authorization");
    let (authorization_decision_id, projection) = match authorization {
        AuthorizationDecision::Allow {
            decision_id,
            resource_projection: Some(projection),
            ..
        } => (decision_id, projection),
        _ => panic!("expected permit with projection"),
    };
    let admission = providers
        .content_admission
        .admit(&ContentAdmissionRequest {
            context: context.clone(),
            principal: principal.clone(),
            resource: resource.clone(),
            event: Arc::clone(&event),
            event_digest: event.id.to_bytes(),
            classification: Some(projection.classification.clone()),
            projection_digest: Some(projection.projection_digest),
            classifications: BoundedVec::default(),
        })
        .await
        .expect("content admission");
    let content_decision_id = match admission {
        buzz_provider::ContentAdmissionDecision::Admit { decision_id, .. } => decision_id,
        _ => panic!("expected admission"),
    };
    providers
        .revocation
        .check(&RevocationCheckRequest {
            context: context.clone(),
            principal: principal.clone(),
        })
        .await
        .expect("revocation check");
    providers
        .compliance
        .record(&ComplianceRecord {
            context,
            principal,
            operation: Operation::EventWrite,
            resource,
            effect: DecisionEffect::Accepted,
            authorization_decision_id: Some(authorization_decision_id),
            content_decision_id: Some(content_decision_id),
            revocation_decision_id: None,
            agent_decision_id: None,
            event_id: Some(event.id.to_bytes()),
            outcome_code: buzz_provider::OutcomeCode::new("content_admitted")
                .expect("outcome code"),
        })
        .await
        .expect("outcome append");

    let captures = state.captures.lock().expect("captures");
    assert_eq!(
        captures
            .iter()
            .map(|capture| capture.operation.as_str())
            .collect::<Vec<_>>(),
        [
            "relay_assertion.consume",
            "authorization.decide",
            "content.admit",
            "revocation.check",
            "outcome.append"
        ]
    );
    let assertion = &captures[0];
    assert_eq!(
        assertion.headers.get("dapr-api-token").map(String::as_str),
        Some("test-dapr-token")
    );
    assert_eq!(
        assertion
            .headers
            .get("x-scrydon-relay-token")
            .map(String::as_str),
        Some("one-time-secret")
    );
    assert!(!assertion.body.to_string().contains("one-time-secret"));
    assert_eq!(
        captures[1].body["context"]["workload"]["spiffeId"],
        "spiffe://scrydon.test/ns/scrydon-collaboration/buzz-relay"
    );
    assert_eq!(
        captures[2].body["input"]["classification"]["audience"],
        "channel"
    );
}

#[tokio::test]
async fn rejects_cross_tenant_and_non_strict_facade_responses() {
    let (providers, state, context) = fixture().await;
    let mut cross_tenant_context = context.clone();
    cross_tenant_context.tenant_host = TenantHost::new("other.example.test").expect("host");
    let result = providers
        .principal_resolver
        .resolve(&PrincipalResolutionRequest {
            context: cross_tenant_context,
            verified_pubkey: [7; 32],
            mechanism: AuthMechanism::Nip42,
            authentication_event_id: Some([8; 32]),
            upstream_scopes: BoundedVec::default(),
            assertion: Some(OpaqueAssertion::new("one-time-secret").expect("assertion")),
        })
        .await;
    assert_eq!(result, Err(ProviderError::InvalidResponse));
    assert!(state.captures.lock().expect("captures").is_empty());

    *state
        .malformed_operation
        .lock()
        .expect("malformed operation") = Some("relay_assertion.consume".to_string());
    let result = providers
        .principal_resolver
        .resolve(&PrincipalResolutionRequest {
            context,
            verified_pubkey: [7; 32],
            mechanism: AuthMechanism::Nip42,
            authentication_event_id: Some([8; 32]),
            upstream_scopes: BoundedVec::default(),
            assertion: Some(OpaqueAssertion::new("one-time-secret").expect("assertion")),
        })
        .await;
    assert_eq!(result, Err(ProviderError::InvalidResponse));
}

#[tokio::test]
async fn consumes_and_validates_cluster_wide_revocation_commands() {
    let (providers, state, _) = fixture().await;
    let command = tokio::time::timeout(
        Duration::from_secs(2),
        providers.revocation.wait_for_command(),
    )
    .await
    .expect("revocation stream returned")
    .expect("valid revocation command");

    assert_eq!(command.selector.community_id, state.community_id);
    assert_eq!(
        command.selector.principal_id.as_ref().map(|id| id.as_str()),
        Some("human:user-1")
    );
    assert_eq!(command.minimum_session_generation, Some(2));
    assert_eq!(command.minimum_device_generation, None);
    assert_eq!(command.minimum_member_generation, None);
    command.validate().expect("command contract");

    let captures = state.captures.lock().expect("captures");
    let stream = captures
        .iter()
        .find(|capture| capture.operation == "revocation.stream")
        .expect("stream request captured");
    assert_eq!(stream.body["input"]["afterSequence"], 0);
    assert_eq!(stream.body["input"]["waitMilliseconds"], 30_000);
    assert_eq!(stream.body["context"]["principalRef"]["kind"], "workload");
    assert_eq!(
        stream.body["context"]["tenant"]["communityId"],
        state.community_id.to_string()
    );
}

fn now_unix_ms() -> i64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_millis();
    i64::try_from(millis).expect("timestamp fits i64")
}
