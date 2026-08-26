//! Validated conversions between Scrydon wire values and Buzz contracts.

use buzz_provider::{
    ActorKind, AuthMechanism, BoundedString, BoundedVec, ClassificationAudience,
    ClassificationContext, ClassificationSchemeId, DecisionEffect, DecisionId, Operation,
    OutcomeCode, PrincipalBindingReference, PrincipalRecordId, PrincipalResolutionRequest,
    ProviderError, ProviderResult, ResolvedPrincipal, ResourceDescriptor, ResourceKind, SessionId,
    CONTRACT_VERSION,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::wire;

const KIND_REACTION: u32 = 7;
const KIND_FILE_METADATA: u32 = 1_063;
const KIND_NIP29_EDIT_METADATA: u32 = 9_002;
const KIND_STREAM_MESSAGE_EDIT: u32 = 40_003;
const KIND_STREAM_MESSAGE_DIFF: u32 = 40_008;
const KIND_MEDIA_UPLOAD: u32 = 49_001;

pub(crate) fn authentication_mechanism(mechanism: AuthMechanism) -> &'static str {
    match mechanism {
        AuthMechanism::Nip42 => "nip42",
        AuthMechanism::Nip98 => "nip98",
        AuthMechanism::Blossom => "blossom",
        AuthMechanism::WebhookSecret => "webhook_secret",
        AuthMechanism::Development => "development",
    }
}

pub(crate) fn protected_operation(operation: Operation) -> &'static str {
    match operation {
        Operation::Authenticate => "authenticate",
        Operation::EventWrite => "event_write",
        Operation::SubscriptionOpen => "subscription_open",
        Operation::HistoryRead => "history_read",
        Operation::HistoryCount => "history_count",
        Operation::Search => "search",
        Operation::MediaRead => "media_read",
        Operation::MediaWrite => "media_write",
        Operation::MembershipChange => "membership_change",
        Operation::Administration => "administration",
        Operation::Delivery => "delivery",
        Operation::AgentDispatch => "agent_dispatch",
        Operation::GitRead => "git_read",
        Operation::GitWrite => "git_write",
        Operation::AudioJoin => "audio_join",
    }
}

pub(crate) fn action(operation: Operation) -> &'static str {
    match operation {
        Operation::EventWrite | Operation::MediaWrite | Operation::GitWrite => "write",
        Operation::MembershipChange | Operation::Administration => "admin",
        Operation::AgentDispatch | Operation::AudioJoin => "execute",
        _ => "read",
    }
}

pub(crate) fn content_surface(actor_kind: ActorKind, event_kind: Option<u32>) -> &'static str {
    if actor_kind == ActorKind::Agent {
        return "agent_output";
    }
    match event_kind {
        Some(KIND_REACTION) => "reaction_text",
        Some(KIND_STREAM_MESSAGE_EDIT | KIND_STREAM_MESSAGE_DIFF | KIND_NIP29_EDIT_METADATA) => {
            "edit_body"
        }
        Some(KIND_FILE_METADATA) => "attachment_metadata",
        Some(KIND_MEDIA_UPLOAD) => "media_content",
        _ => "message_body",
    }
}

pub(crate) fn disposition(effect: DecisionEffect) -> &'static str {
    match effect {
        DecisionEffect::Accepted => "accepted",
        DecisionEffect::Rejected => "rejected",
        DecisionEffect::Failed => "failed",
    }
}

pub(crate) fn actor_kind(value: &str) -> ProviderResult<ActorKind> {
    match value {
        "human" => Ok(ActorKind::Human),
        "agent" => Ok(ActorKind::Agent),
        "system" => Ok(ActorKind::System),
        _ => Err(ProviderError::InvalidResponse),
    }
}

pub(crate) fn resolved_principal(
    request: &PrincipalResolutionRequest,
    principal: wire::RelayPrincipal,
    expected_organization_id: Uuid,
) -> ProviderResult<ResolvedPrincipal> {
    if principal.version != CONTRACT_VERSION
        || principal.organization_id != expected_organization_id.to_string()
        || principal.community_id != request.context.community_id.to_string()
        || principal.tenant_host != request.context.tenant_host.as_str()
        || principal.verified_pubkey != hex::encode(request.verified_pubkey)
        || principal.valid_until_unix_ms <= request.context.observed_at_unix_ms
    {
        return Err(ProviderError::InvalidResponse);
    }
    let reference = match principal.authorization_subject_ref {
        wire::AuthorizationSubjectRef::Collaboration(reference)
            if reference.kind == "collaborationPrincipal"
                && reference.verified_pubkey == principal.verified_pubkey =>
        {
            reference
        }
        wire::AuthorizationSubjectRef::Collaboration(_) => {
            return Err(ProviderError::InvalidResponse);
        }
        wire::AuthorizationSubjectRef::Unsupported(value) => {
            drop(value);
            return Err(ProviderError::InvalidResponse);
        }
    };
    Uuid::parse_str(&reference.principal_record_id).map_err(|_| ProviderError::InvalidResponse)?;
    let scopes = sorted_bounded(principal.scopes, stable_token)?;
    Ok(ResolvedPrincipal {
        version: CONTRACT_VERSION,
        community_id: request.context.community_id,
        tenant_host: request.context.tenant_host.clone(),
        principal_id: bounded(principal.principal_id)?,
        subject_id: bounded(principal.subject_id)?,
        actor_kind: actor_kind(&principal.actor_kind)?,
        verified_pubkey: request.verified_pubkey,
        authority_binding: Some(PrincipalBindingReference {
            principal_record_id: PrincipalRecordId::new(reference.principal_record_id)
                .map_err(|_| ProviderError::InvalidResponse)?,
            binding_digest: lower_hex_32(&reference.binding_sha256)?,
        }),
        scopes,
        session_id: principal
            .session_ref
            .map(SessionId::new)
            .transpose()
            .map_err(|_| ProviderError::InvalidResponse)?,
        session_generation: principal.generations.session,
        device_generation: principal.generations.device,
        member_generation: principal.generations.membership,
        valid_until_unix_ms: Some(principal.valid_until_unix_ms),
    })
}

pub(crate) fn resource_projection_from_wire(
    projection: wire::AuthorizedResourceProjection,
) -> ProviderResult<buzz_provider::AuthorizedResourceProjection> {
    Ok(buzz_provider::AuthorizedResourceProjection {
        projection_digest: lower_hex_32(&projection.projection_sha256)?,
        classification: classification_from_wire(projection.classification)?,
    })
}

pub(crate) fn classification_from_wire(
    value: wire::ClassificationContext,
) -> ProviderResult<ClassificationContext> {
    let compartments = sorted_bounded(value.compartments, stable_token)?;
    Ok(ClassificationContext {
        scheme_id: ClassificationSchemeId::new(value.classification.scheme_id)
            .map_err(|_| ProviderError::InvalidResponse)?,
        rank: value.classification.rank,
        compartments,
        audience: match value.audience.as_str() {
            "public" => ClassificationAudience::Public,
            "community" => ClassificationAudience::Community,
            "channel" => ClassificationAudience::Channel,
            "direct" => ClassificationAudience::Direct,
            "group" => ClassificationAudience::Group,
            "restricted" => ClassificationAudience::Restricted,
            _ => return Err(ProviderError::InvalidResponse),
        },
    })
}

pub(crate) fn classification_to_wire(value: &ClassificationContext) -> wire::ClassificationContext {
    wire::ClassificationContext {
        classification: wire::ClassificationRef {
            scheme_id: value.scheme_id.as_str().to_owned(),
            rank: value.rank,
        },
        compartments: value
            .compartments
            .iter()
            .map(|item| item.as_str().to_owned())
            .collect(),
        audience: match value.audience {
            ClassificationAudience::Public => "public",
            ClassificationAudience::Community => "community",
            ClassificationAudience::Channel => "channel",
            ClassificationAudience::Direct => "direct",
            ClassificationAudience::Group => "group",
            ClassificationAudience::Restricted => "restricted",
        }
        .to_owned(),
    }
}

pub(crate) fn validate_generations(
    generations: wire::Generations,
    principal: &ResolvedPrincipal,
) -> ProviderResult<()> {
    if generations.session == principal.session_generation
        && generations.device == principal.device_generation
        && generations.membership == principal.member_generation
    {
        Ok(())
    } else {
        Err(ProviderError::InvalidResponse)
    }
}

pub(crate) fn community_resource(context: &buzz_provider::RequestContext) -> ResourceDescriptor {
    ResourceDescriptor {
        kind: ResourceKind::Community,
        community_id: context.community_id,
        channel_id: None,
        resource_id: None,
        event_kind: None,
    }
}

pub(crate) fn decision(value: Option<&DecisionId>) -> Option<String> {
    value.map(|value| value.as_str().to_owned())
}

pub(crate) fn bounded<const MAX: usize>(value: String) -> ProviderResult<BoundedString<MAX>> {
    BoundedString::new(value).map_err(|_| ProviderError::InvalidResponse)
}

pub(crate) fn safe_code(value: String) -> ProviderResult<OutcomeCode> {
    if !stable_code(&value) {
        return Err(ProviderError::InvalidResponse);
    }
    bounded(value)
}

pub(crate) fn stable_code(value: &str) -> bool {
    (2..=64).contains(&value.len())
        && value.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_.-".contains(&byte)
        })
}

pub(crate) fn stable_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b":._/-".contains(&byte)
        })
}

pub(crate) fn sorted_bounded<const MAX: usize>(
    values: Vec<String>,
    validate: fn(&str) -> bool,
) -> ProviderResult<BoundedVec<BoundedString<128>, MAX>> {
    if !values.iter().all(|value| validate(value))
        || !values.windows(2).all(|pair| pair[0] < pair[1])
    {
        return Err(ProviderError::InvalidResponse);
    }
    let values = values
        .into_iter()
        .map(|value| BoundedString::new(value).map_err(|_| ProviderError::InvalidResponse))
        .collect::<ProviderResult<Vec<_>>>()?;
    BoundedVec::new(values).map_err(|_| ProviderError::InvalidResponse)
}

pub(crate) fn lower_hex_32(value: &str) -> ProviderResult<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ProviderError::InvalidResponse);
    }
    let bytes = hex::decode(value).map_err(|_| ProviderError::InvalidResponse)?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| ProviderError::InvalidResponse)
}

pub(crate) fn sha256(value: &impl serde::Serialize) -> ProviderResult<[u8; 32]> {
    let bytes = serde_json::to_vec(value).map_err(|_| ProviderError::Internal)?;
    Ok(Sha256::digest(bytes).into())
}

pub(crate) fn digest_idempotency(
    prefix: &str,
    value: &impl serde::Serialize,
) -> ProviderResult<String> {
    Ok(format!("{prefix}:{}", hex::encode(sha256(value)?)))
}

pub(crate) fn validate_failure(failure: &wire::Failure) -> ProviderResult<()> {
    if !stable_code(&failure.code) {
        return Err(ProviderError::InvalidResponse);
    }
    let _: BoundedString<512> = bounded(failure.public_message.clone())?;
    if let Some(remediation) = &failure.remediation {
        let _: BoundedString<512> = bounded(remediation.clone())?;
    }
    Ok(())
}
