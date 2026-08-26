//! Trusted Dapr ingress for centrally signed managed-agent events.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Json;
use buzz_auth::Scope;
use buzz_core::TenantContext;
use buzz_provider::{
    ActorKind, BoundedVec, DecisionId, InternalEventCaller, InternalEventPublicationRequest,
    OpaqueAssertion, PrincipalBindingReference, PrincipalId, PrincipalRecordId, RequestContext,
    ResolvedPrincipal, ScopeName, SubjectId, TenantHost, WorkloadId, WorkloadIdentity,
    WorkloadSpiffeId, CONTRACT_VERSION,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::ingest::{IngestAuth, IngestError};
use crate::state::AppState;

use super::api_error;

/// Dapr service-invocation path used by API Platform's governed publisher.
pub const PATH: &str = "/api/collaboration/v1/operations/agent.publish";
const PROTOCOL: &str = "scrydon-collaboration/v1";
const OPERATION: &str = "agent.publish";
const MAX_REQUEST_TTL_MS: i64 = 60_000;
const MAX_ISSUANCE_SKEW_MS: i64 = 30_000;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const AGENT_PROJECTION_KIND: u32 = 44_210;
const TENANT_HOST_HEADER: &str = "x-scrydon-tenant-host";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PublishEnvelope {
    context: PublishContext,
    input: PublishInput,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PublishContext {
    version: u16,
    protocol: String,
    operation: String,
    request_id: Uuid,
    correlation_id: Uuid,
    trace_id: String,
    span_id: String,
    idempotency_key: String,
    issued_at_unix_ms: i64,
    expires_at_unix_ms: i64,
    tenant: PublishTenant,
    resource: PublishResource,
    workload: PublishWorkload,
    principal_ref: PublishPrincipalRef,
    generations: PublishGenerations,
    connection_id: Option<Uuid>,
    session_ref: Option<String>,
    event_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PublishTenant {
    organization_id: Uuid,
    community_id: Uuid,
    tenant_host: String,
    workspace_id: Option<Uuid>,
    workspace_environment_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PublishResource {
    kind: String,
    community_id: Uuid,
    channel_id: Option<Uuid>,
    resource_id: Option<String>,
    event_kind: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PublishWorkload {
    app_id: String,
    namespace: String,
    spiffe_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PublishPrincipalRef {
    kind: String,
    principal_record_id: Uuid,
    verified_pubkey: String,
    binding_sha256: String,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PublishGenerations {
    session: u64,
    device: u64,
    membership: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PublishInput {
    dispatch_id: Uuid,
    agent_id: String,
    agent_principal_id: String,
    sequence: u64,
    projection_sha256: String,
    output_decision_id: String,
    event: nostr::Event,
    event_sha256: String,
}

#[derive(Clone)]
struct ResponseBinding {
    request_id: Uuid,
    correlation_id: Uuid,
    trace_id: String,
}

struct ValidatedPublication {
    binding: ResponseBinding,
    request: InternalEventPublicationRequest,
    pubkey: nostr::PublicKey,
}

fn lower_hex_32(value: &str) -> Result<[u8; 32], ()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(());
    }
    let decoded = hex::decode(value).map_err(|_| ())?;
    <[u8; 32]>::try_from(decoded.as_slice()).map_err(|_| ())
}

fn valid_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn single_header(headers: &HeaderMap, name: &'static str) -> Result<String, ()> {
    let mut values = headers.get_all(name).iter();
    let value = values.next().ok_or(())?;
    if values.next().is_some() {
        return Err(());
    }
    value.to_str().map(str::to_owned).map_err(|_| ())
}

fn single_tag<'a>(event: &'a nostr::Event, name: &str) -> Option<&'a [String]> {
    let mut tags = event
        .tags
        .iter()
        .filter(|tag| tag.as_slice().first().map(String::as_str) == Some(name));
    let tag = tags.next()?.as_slice();
    tags.next().is_none().then_some(tag)
}

fn valid_projection_binding(
    event: &nostr::Event,
    event_kind: u32,
    dispatch_id: &str,
    agent_id: &str,
    sequence: u64,
    projection_sha256: &str,
) -> bool {
    let Some(agent_tag) = single_tag(event, "scrydon-agent") else {
        return false;
    };
    if agent_tag.len() != 4 || agent_tag[1] != "1" || agent_tag[2] != dispatch_id {
        return false;
    }
    if event_kind == 9 {
        return agent_tag[3] == "completed";
    }
    if event_kind != AGENT_PROJECTION_KIND {
        return false;
    }

    let Ok(content) = serde_json::from_str::<Value>(&event.content) else {
        return false;
    };
    let Some(content) = content.as_object() else {
        return false;
    };
    let Some(state) = content.get("state").and_then(Value::as_str) else {
        return false;
    };
    let expected_outcome = match state {
        "running" => "progress",
        "waiting_for_human" => "waiting_for_human",
        "failed" => "failed",
        "cancelled" => "cancelled",
        _ => return false,
    };
    agent_tag[3] == expected_outcome
        && content.get("version").and_then(Value::as_u64) == Some(1)
        && content.get("dispatchId").and_then(Value::as_str) == Some(dispatch_id)
        && content.get("agentId").and_then(Value::as_str) == Some(agent_id)
        && content.get("sequence").and_then(Value::as_u64) == Some(sequence)
        && content.get("projectionSha256").and_then(Value::as_str) == Some(projection_sha256)
}

fn validate_envelope(
    envelope: PublishEnvelope,
    tenant: &TenantContext,
    headers: &HeaderMap,
    observed_at_unix_ms: i64,
) -> Result<ValidatedPublication, ()> {
    let PublishEnvelope { context, input } = envelope;
    let channel_id = context.resource.channel_id.ok_or(())?;
    let event_id = input.event.id.to_hex();
    let event_kind = u32::from(input.event.kind.as_u16());
    let dispatch_id = input.dispatch_id.to_string();
    let has_exact_channel = single_tag(&input.event, "h")
        .is_some_and(|tag| tag.len() == 2 && tag[1] == channel_id.to_string());
    if context.version != CONTRACT_VERSION
        || context.protocol != PROTOCOL
        || context.operation != OPERATION
        || !valid_lower_hex(&context.trace_id, 32)
        || !valid_lower_hex(&context.span_id, 16)
        || context.idempotency_key.is_empty()
        || context.idempotency_key.len() > 256
        || context.issued_at_unix_ms < 0
        || context.expires_at_unix_ms <= context.issued_at_unix_ms
        || context.expires_at_unix_ms - context.issued_at_unix_ms > MAX_REQUEST_TTL_MS
        || context.issued_at_unix_ms > observed_at_unix_ms + MAX_ISSUANCE_SKEW_MS
        || context.expires_at_unix_ms <= observed_at_unix_ms
        || context.tenant.community_id != *tenant.community().as_uuid()
        || context.tenant.tenant_host != tenant.host()
        || (context.tenant.workspace_environment_id.is_some()
            && context.tenant.workspace_id.is_none())
        || context.resource.kind != "event"
        || context.resource.community_id != context.tenant.community_id
        || context.resource.resource_id.as_deref() != Some(dispatch_id.as_str())
        || context.resource.event_kind != Some(event_kind)
        || context.principal_ref.kind != "collaborationPrincipal"
        || context.principal_ref.verified_pubkey != input.event.pubkey.to_hex()
        || context.connection_id.is_some()
        || context.session_ref.is_some()
        || context.event_id.as_deref() != Some(event_id.as_str())
        || input.event_sha256 != event_id
        || input.agent_id.is_empty()
        || input.agent_id.len() > 256
        || input.agent_principal_id.is_empty()
        || input.agent_principal_id.len() > 256
        || input.output_decision_id.is_empty()
        || input.output_decision_id.len() > 256
        || input.sequence > MAX_SAFE_INTEGER
        || context.generations.session > MAX_SAFE_INTEGER
        || context.generations.device > MAX_SAFE_INTEGER
        || context.generations.membership > MAX_SAFE_INTEGER
        || !matches!(event_kind, 9 | AGENT_PROJECTION_KIND)
        || !has_exact_channel
        || !valid_projection_binding(
            &input.event,
            event_kind,
            &dispatch_id,
            &input.agent_id,
            input.sequence,
            &input.projection_sha256,
        )
    {
        return Err(());
    }

    let caller_app_id = single_header(headers, "dapr-caller-app-id")?;
    let caller_namespace = single_header(headers, "dapr-caller-namespace")?;
    if single_header(headers, "dapr-callee-app-id")? != "buzz-relay" {
        return Err(());
    }
    let caller_token = single_header(headers, "dapr-api-token")?;
    let pubkey_bytes = lower_hex_32(&context.principal_ref.verified_pubkey)?;
    let binding_digest = lower_hex_32(&context.principal_ref.binding_sha256)?;
    let projection_digest = lower_hex_32(&input.projection_sha256)?;
    let pubkey = nostr::PublicKey::from_slice(&pubkey_bytes).map_err(|_| ())?;
    let tenant_host = TenantHost::new(context.tenant.tenant_host.clone()).map_err(|_| ())?;
    let principal = ResolvedPrincipal {
        version: CONTRACT_VERSION,
        community_id: context.tenant.community_id,
        tenant_host: tenant_host.clone(),
        principal_id: PrincipalId::new(input.agent_principal_id).map_err(|_| ())?,
        subject_id: SubjectId::new(input.agent_id).map_err(|_| ())?,
        actor_kind: ActorKind::Agent,
        verified_pubkey: pubkey_bytes,
        authority_binding: Some(PrincipalBindingReference {
            principal_record_id: PrincipalRecordId::new(
                context.principal_ref.principal_record_id.to_string(),
            )
            .map_err(|_| ())?,
            binding_digest,
        }),
        scopes: BoundedVec::new(vec![ScopeName::new("messages:write").map_err(|_| ())?])
            .map_err(|_| ())?,
        session_id: None,
        session_generation: context.generations.session,
        device_generation: context.generations.device,
        member_generation: context.generations.membership,
        valid_until_unix_ms: Some(context.expires_at_unix_ms),
    };
    let binding = ResponseBinding {
        request_id: context.request_id,
        correlation_id: context.correlation_id,
        trace_id: context.trace_id,
    };
    let request = InternalEventPublicationRequest {
        context: RequestContext {
            version: CONTRACT_VERSION,
            community_id: context.tenant.community_id,
            tenant_host,
            correlation_id: binding.correlation_id,
            connection_id: None,
            observed_at_unix_ms,
        },
        organization_id: context.tenant.organization_id,
        workspace_id: context.tenant.workspace_id,
        workspace_environment_id: context.tenant.workspace_environment_id,
        caller: InternalEventCaller {
            app_id: WorkloadId::new(caller_app_id).map_err(|_| ())?,
            namespace: WorkloadId::new(caller_namespace).map_err(|_| ())?,
            app_token: OpaqueAssertion::new(caller_token).map_err(|_| ())?,
        },
        workload: WorkloadIdentity {
            app_id: WorkloadId::new(context.workload.app_id).map_err(|_| ())?,
            namespace: WorkloadId::new(context.workload.namespace).map_err(|_| ())?,
            spiffe_id: WorkloadSpiffeId::new(context.workload.spiffe_id).map_err(|_| ())?,
        },
        principal,
        event: Arc::new(input.event),
        channel_id,
        dispatch_id: input.dispatch_id,
        sequence: input.sequence,
        projection_digest,
        output_decision_id: DecisionId::new(input.output_decision_id).map_err(|_| ())?,
    };
    Ok(ValidatedPublication {
        binding,
        request,
        pubkey,
    })
}

fn response(binding: &ResponseBinding, result: Value) -> Json<Value> {
    Json(json!({
        "context": {
            "version": CONTRACT_VERSION,
            "protocol": PROTOCOL,
            "operation": OPERATION,
            "requestId": binding.request_id,
            "correlationId": binding.correlation_id,
            "traceId": binding.trace_id,
            "completedAtUnixMs": chrono::Utc::now().timestamp_millis(),
        },
        "result": result,
    }))
}

fn failure(status: &str, code: &str, public_message: &str, retryable: bool) -> Value {
    json!({
        "status": status,
        "failure": {
            "code": code,
            "publicMessage": public_message,
            "retryable": retryable,
        }
    })
}

/// Accepts a centrally signed agent projection and enters normal relay ingest.
pub(crate) async fn publish(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(envelope): Json<PublishEnvelope>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let tenant_host = single_header(&headers, TENANT_HOST_HEADER)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid managed-agent publication"))?;
    let tenant = crate::tenant::bind_community(&state.db, &tenant_host)
        .await
        .map_err(|_| api_error(StatusCode::NOT_FOUND, "relay: community unavailable"))?;
    let observed_at_unix_ms = chrono::Utc::now().timestamp_millis();
    let validated = validate_envelope(envelope, &tenant, &headers, observed_at_unix_ms)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid managed-agent publication"))?;
    let Some(provider) = state.providers.internal_event_publication.as_ref() else {
        return Err(api_error(StatusCode::NOT_FOUND, "route unavailable"));
    };
    let proposed_principal = validated.request.principal.clone();
    let principal = match provider.authorize(&validated.request).await {
        Ok(principal) if principal == proposed_principal => principal,
        Ok(_) => {
            return Ok(response(
                &validated.binding,
                failure(
                    "unavailable",
                    "agent.publish_provider_invalid",
                    "Managed-agent publication is temporarily unavailable.",
                    true,
                ),
            ));
        }
        Err(buzz_provider::ProviderError::InvalidResponse) => {
            return Ok(response(
                &validated.binding,
                failure(
                    "rejected",
                    "agent.publish_denied",
                    "The managed-agent publication was not authorized.",
                    false,
                ),
            ));
        }
        Err(_) => {
            return Ok(response(
                &validated.binding,
                failure(
                    "unavailable",
                    "agent.publish_provider_unavailable",
                    "Managed-agent publication is temporarily unavailable.",
                    true,
                ),
            ));
        }
    };

    if super::bridge::enforce_http_admission(&state, &tenant, &validated.pubkey)
        .await
        .is_err()
    {
        return Ok(response(
            &validated.binding,
            failure(
                "unavailable",
                "agent.publish_rate_limited",
                "Managed-agent publication is temporarily rate limited.",
                true,
            ),
        ));
    }
    if super::relay_members::enforce_relay_membership(
        &state,
        tenant.community(),
        validated.pubkey.as_bytes(),
        None,
    )
    .await
    .is_err()
    {
        return Ok(response(
            &validated.binding,
            failure(
                "rejected",
                "agent.publish_membership_denied",
                "The managed agent is not an active relay member.",
                false,
            ),
        ));
    }

    let event = match Arc::try_unwrap(validated.request.event) {
        Ok(event) => event,
        Err(shared) => shared.as_ref().clone(),
    };
    let auth = IngestAuth::InternalPublication {
        pubkey: validated.pubkey,
        scopes: vec![Scope::MessagesWrite],
        extension_kinds: vec![AGENT_PROJECTION_KIND],
        principal,
        source_agent_decision_id: validated.request.output_decision_id.clone(),
        source_agent_projection_digest: validated.request.projection_digest,
    };
    match crate::handlers::ingest::ingest_event(&state, &tenant, event, auth).await {
        Ok(result) => Ok(response(
            &validated.binding,
            json!({
                "status": if result.accepted { "accepted" } else { "duplicate" },
                "eventId": result.event_id,
            }),
        )),
        Err(IngestError::RemediationRequired {
            code,
            public_message,
            ..
        }) => Ok(response(
            &validated.binding,
            failure("rejected", code.as_str(), public_message.as_str(), false),
        )),
        Err(IngestError::Rejected(_)) => Ok(response(
            &validated.binding,
            failure(
                "rejected",
                "agent.publish_invalid",
                "The managed-agent event was rejected.",
                false,
            ),
        )),
        Err(IngestError::AuthFailed(_)) => Ok(response(
            &validated.binding,
            failure(
                "rejected",
                "agent.publish_denied",
                "The managed-agent event is not permitted.",
                false,
            ),
        )),
        Err(IngestError::Internal(_)) => Ok(response(
            &validated.binding,
            failure(
                "unavailable",
                "agent.publish_ingest_unavailable",
                "Managed-agent publication is temporarily unavailable.",
                true,
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use buzz_core::CommunityId;
    use nostr::{EventBuilder, Keys, Kind, Tag};

    const OBSERVED_AT_UNIX_MS: i64 = 1_800_000_000_000;

    fn headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("dapr-caller-app-id", "api-platform"),
            ("dapr-caller-namespace", "scrydon-platform"),
            ("dapr-callee-app-id", "buzz-relay"),
            ("dapr-api-token", "test-app-token"),
            (TENANT_HOST_HEADER, "tenant.example.test"),
        ] {
            headers.insert(name, HeaderValue::from_static(value));
        }
        headers
    }

    fn publication_envelope(kind: u32) -> (PublishEnvelope, TenantContext) {
        let organization_id = Uuid::new_v4();
        let community_id = Uuid::new_v4();
        let channel_id = Uuid::new_v4();
        let principal_record_id = Uuid::new_v4();
        let dispatch_id = Uuid::new_v4();
        let sequence = 4;
        let projection_sha256 = "d".repeat(64);
        let agent_id = "agent-analyst";
        let outcome = if kind == 9 { "completed" } else { "progress" };
        let content = if kind == 9 {
            "Governed agent result.".to_owned()
        } else {
            json!({
                "version": 1,
                "dispatchId": dispatch_id,
                "agentId": agent_id,
                "agentRunRef": "run-1",
                "sequence": sequence,
                "projectionSha256": projection_sha256,
                "references": [],
                "state": "running",
                "progressPercent": 40,
            })
            .to_string()
        };
        let channel = channel_id.to_string();
        let dispatch = dispatch_id.to_string();
        let event = EventBuilder::new(Kind::Custom(kind as u16), content)
            .tags([
                Tag::parse(["h", channel.as_str()]).expect("channel tag"),
                Tag::parse(["scrydon-agent", "1", dispatch.as_str(), outcome]).expect("agent tag"),
            ])
            .sign_with_keys(&Keys::generate())
            .expect("signed event");
        let event_id = event.id.to_hex();
        let pubkey = event.pubkey.to_hex();
        let tenant =
            TenantContext::resolved(CommunityId::from_uuid(community_id), "tenant.example.test");
        (
            PublishEnvelope {
                context: PublishContext {
                    version: CONTRACT_VERSION,
                    protocol: PROTOCOL.to_owned(),
                    operation: OPERATION.to_owned(),
                    request_id: Uuid::new_v4(),
                    correlation_id: Uuid::new_v4(),
                    trace_id: "1".repeat(32),
                    span_id: "2".repeat(16),
                    idempotency_key: format!("agent-publish:{event_id}"),
                    issued_at_unix_ms: OBSERVED_AT_UNIX_MS - 1_000,
                    expires_at_unix_ms: OBSERVED_AT_UNIX_MS + 59_000,
                    tenant: PublishTenant {
                        organization_id,
                        community_id,
                        tenant_host: "tenant.example.test".to_owned(),
                        workspace_id: None,
                        workspace_environment_id: None,
                    },
                    resource: PublishResource {
                        kind: "event".to_owned(),
                        community_id,
                        channel_id: Some(channel_id),
                        resource_id: Some(dispatch.clone()),
                        event_kind: Some(kind),
                    },
                    workload: PublishWorkload {
                        app_id: "api-platform".to_owned(),
                        namespace: "scrydon-platform".to_owned(),
                        spiffe_id: "spiffe://public/ns/scrydon-platform/api-platform".to_owned(),
                    },
                    principal_ref: PublishPrincipalRef {
                        kind: "collaborationPrincipal".to_owned(),
                        principal_record_id,
                        verified_pubkey: pubkey,
                        binding_sha256: "b".repeat(64),
                    },
                    generations: PublishGenerations {
                        session: 1,
                        device: 2,
                        membership: 3,
                    },
                    connection_id: None,
                    session_ref: None,
                    event_id: Some(event_id.clone()),
                },
                input: PublishInput {
                    dispatch_id,
                    agent_id: agent_id.to_owned(),
                    agent_principal_id: "principal:agent-analyst".to_owned(),
                    sequence,
                    projection_sha256,
                    output_decision_id: "agent-output-decision-1".to_owned(),
                    event,
                    event_sha256: event_id,
                },
            },
            tenant,
        )
    }

    #[test]
    fn accepts_exact_completed_and_projection_envelopes() {
        for kind in [9, AGENT_PROJECTION_KIND] {
            let (envelope, tenant) = publication_envelope(kind);
            let validated = validate_envelope(envelope, &tenant, &headers(), OBSERVED_AT_UNIX_MS)
                .expect("valid publication");
            assert_eq!(u32::from(validated.request.event.kind.as_u16()), kind);
            assert_eq!(
                validated.request.output_decision_id.as_str(),
                "agent-output-decision-1"
            );
        }
    }

    #[test]
    fn rejects_transport_confusion_and_projection_mismatches() {
        let (envelope, tenant) = publication_envelope(AGENT_PROJECTION_KIND);
        let mut wrong_callee = headers();
        wrong_callee.insert("dapr-callee-app-id", HeaderValue::from_static("other-app"));
        assert!(validate_envelope(envelope, &tenant, &wrong_callee, OBSERVED_AT_UNIX_MS,).is_err());

        let (mut envelope, tenant) = publication_envelope(AGENT_PROJECTION_KIND);
        envelope.input.projection_sha256 = "e".repeat(64);
        assert!(validate_envelope(envelope, &tenant, &headers(), OBSERVED_AT_UNIX_MS).is_err());

        let (mut envelope, tenant) = publication_envelope(AGENT_PROJECTION_KIND);
        envelope.context.resource.event_kind = None;
        assert!(validate_envelope(envelope, &tenant, &headers(), OBSERVED_AT_UNIX_MS).is_err());

        let (envelope, tenant) = publication_envelope(AGENT_PROJECTION_KIND);
        let mut duplicate_caller = headers();
        duplicate_caller.append(
            "dapr-caller-app-id",
            HeaderValue::from_static("api-platform"),
        );
        assert!(
            validate_envelope(envelope, &tenant, &duplicate_caller, OBSERVED_AT_UNIX_MS,).is_err()
        );
    }
}
