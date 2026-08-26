//! Scrydon-backed point checks and cluster-wide revocation command delivery.

use std::collections::{HashMap, VecDeque};

use async_trait::async_trait;
use buzz_provider::{
    validate_tenant_binding, PrincipalId, ProviderError, ProviderResult, RequestContext,
    RevocationCheckRequest, RevocationCommand, RevocationDecision, RevocationProvider,
    RevocationSelector, SessionId, SubjectId, TenantHost, CONTRACT_VERSION,
};
use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::client::OperationDescriptor;
use crate::config::ScrydonTenantMapping;
use crate::context::now_unix_ms;
use crate::mapping::{
    bounded, community_resource, digest_idempotency, lower_hex_32, safe_code, validate_generations,
};
use crate::providers::{unavailable, ScrydonProvider};
use crate::wire::{
    RequestEnvelope, RevocationCheckInput, RevocationCheckResult,
    RevocationCommand as WireRevocationCommand, RevocationSelector as WireRevocationSelector,
    RevocationStreamInput, RevocationStreamResult,
};

const STREAM_LIMIT: u16 = 1_000;
const STREAM_WAIT_MILLISECONDS: u32 = 30_000;

#[derive(Default)]
pub(crate) struct RevocationState {
    cursors: Mutex<HashMap<Uuid, u64>>,
    pending: Mutex<VecDeque<RevocationCommand>>,
    poll: Mutex<()>,
}

impl ScrydonProvider {
    async fn next_pending_revocation(&self) -> Option<RevocationCommand> {
        self.revocation_state.pending.lock().await.pop_front()
    }

    async fn poll_revocations_for_tenant(
        &self,
        mapping: ScrydonTenantMapping,
        after_sequence: u64,
    ) -> ProviderResult<(Uuid, u64, Vec<RevocationCommand>)> {
        let source = RequestContext {
            version: CONTRACT_VERSION,
            community_id: mapping.community_id,
            tenant_host: TenantHost::new(mapping.tenant_host.clone())
                .map_err(|_| ProviderError::Internal)?,
            correlation_id: Uuid::new_v4(),
            connection_id: None,
            observed_at_unix_ms: now_unix_ms()?,
        };
        let context = self.contexts.bootstrap(
            &source,
            OperationDescriptor::REVOCATION_STREAM.operation,
            format!(
                "revocation-stream:{}:{after_sequence}",
                mapping.community_id
            ),
            None,
        )?;
        let result: RevocationStreamResult = self
            .client
            .invoke(
                OperationDescriptor::REVOCATION_STREAM,
                RequestEnvelope {
                    context,
                    input: RevocationStreamInput {
                        after_sequence,
                        limit: STREAM_LIMIT,
                        wait_milliseconds: STREAM_WAIT_MILLISECONDS,
                    },
                },
                None,
            )
            .await?;
        let (next_sequence, commands) = match result {
            RevocationStreamResult::Available {
                next_sequence,
                commands,
            } => (next_sequence, commands),
            RevocationStreamResult::Unavailable { failure } => return unavailable(failure),
        };
        if commands.len() > usize::from(STREAM_LIMIT) {
            return Err(ProviderError::InvalidResponse);
        }

        let mut previous_sequence = after_sequence;
        let mut validated = Vec::with_capacity(commands.len());
        for command in commands {
            if command.sequence <= previous_sequence {
                return Err(ProviderError::InvalidResponse);
            }
            previous_sequence = command.sequence;
            validated.push(command_from_wire(command, &mapping)?);
        }
        if next_sequence != previous_sequence {
            return Err(ProviderError::InvalidResponse);
        }
        Ok((mapping.community_id, next_sequence, validated))
    }
}

#[async_trait]
impl RevocationProvider for ScrydonProvider {
    async fn check(&self, request: &RevocationCheckRequest) -> ProviderResult<RevocationDecision> {
        let resource = community_resource(&request.context);
        validate_tenant_binding(&request.context, &request.principal, &resource)?;
        let context = self.contexts.protected(
            &request.context,
            &request.principal,
            &resource,
            OperationDescriptor::REVOCATION_CHECK.operation,
            digest_idempotency("revocation", request)?,
            None,
        )?;
        let input = RevocationCheckInput {
            selector: WireRevocationSelector {
                subject_id: Some(request.principal.subject_id.as_str().to_owned()),
                principal_id: Some(request.principal.principal_id.as_str().to_owned()),
                session_ref: request
                    .principal
                    .session_id
                    .as_ref()
                    .map(|value| value.as_str().to_owned()),
                verified_pubkey: Some(hex::encode(request.principal.verified_pubkey)),
                connection_id: request.context.connection_id.map(|id| id.to_string()),
            },
        };
        let result: RevocationCheckResult = self
            .client
            .invoke(
                OperationDescriptor::REVOCATION_CHECK,
                RequestEnvelope { context, input },
                None,
            )
            .await?;
        match result {
            RevocationCheckResult::Current {
                generations,
                valid_until_unix_ms,
            } => {
                validate_generations(generations, &request.principal)?;
                if valid_until_unix_ms <= request.context.observed_at_unix_ms {
                    return Err(ProviderError::InvalidResponse);
                }
                Ok(RevocationDecision::Current {
                    version: CONTRACT_VERSION,
                    valid_until_unix_ms: Some(valid_until_unix_ms),
                })
            }
            RevocationCheckResult::Revoked {
                decision_id,
                generations,
                reason_code,
                revoked_at_unix_ms,
            } => {
                validate_generations(generations, &request.principal)?;
                if revoked_at_unix_ms < 0 {
                    return Err(ProviderError::InvalidResponse);
                }
                Ok(RevocationDecision::Revoked {
                    version: CONTRACT_VERSION,
                    decision_id: bounded(decision_id)?,
                    code: safe_code(reason_code)?,
                })
            }
            RevocationCheckResult::Unavailable { failure } => unavailable(failure),
        }
    }

    async fn wait_for_command(&self) -> ProviderResult<RevocationCommand> {
        if let Some(command) = self.next_pending_revocation().await {
            return Ok(command);
        }

        let _poll = self.revocation_state.poll.lock().await;
        if let Some(command) = self.next_pending_revocation().await {
            return Ok(command);
        }

        loop {
            let cursors = self.revocation_state.cursors.lock().await.clone();
            let mut mappings = self.config.tenants.values().cloned().collect::<Vec<_>>();
            mappings.sort_by_key(|mapping| mapping.community_id);
            if mappings.is_empty() {
                return Err(ProviderError::Internal);
            }

            let mut polls = FuturesUnordered::new();
            for mapping in mappings {
                let after_sequence = cursors.get(&mapping.community_id).copied().unwrap_or(0);
                polls.push(self.poll_revocations_for_tenant(mapping, after_sequence));
            }

            while let Some(result) = polls.next().await {
                let (community_id, next_sequence, commands) = result?;
                if commands.is_empty() {
                    continue;
                }
                self.revocation_state
                    .cursors
                    .lock()
                    .await
                    .insert(community_id, next_sequence);
                self.revocation_state.pending.lock().await.extend(commands);
                return self
                    .next_pending_revocation()
                    .await
                    .ok_or(ProviderError::Internal);
            }
        }
    }
}

fn command_from_wire(
    command: WireRevocationCommand,
    mapping: &ScrydonTenantMapping,
) -> ProviderResult<RevocationCommand> {
    Uuid::parse_str(&command.command_id).map_err(|_| ProviderError::InvalidResponse)?;
    let organization_id =
        Uuid::parse_str(&command.organization_id).map_err(|_| ProviderError::InvalidResponse)?;
    let community_id =
        Uuid::parse_str(&command.community_id).map_err(|_| ProviderError::InvalidResponse)?;
    if organization_id != mapping.organization_id
        || community_id != mapping.community_id
        || !command.disconnect
        || command.issued_at_unix_ms < 0
        || !valid_decision_id(&command.decision_id)
    {
        return Err(ProviderError::InvalidResponse);
    }

    let selector = RevocationSelector {
        community_id,
        connection_id: command
            .selector
            .connection_id
            .map(|value| Uuid::parse_str(&value).map_err(|_| ProviderError::InvalidResponse))
            .transpose()?,
        subject_id: command
            .selector
            .subject_id
            .map(SubjectId::new)
            .transpose()
            .map_err(|_| ProviderError::InvalidResponse)?,
        principal_id: command
            .selector
            .principal_id
            .map(PrincipalId::new)
            .transpose()
            .map_err(|_| ProviderError::InvalidResponse)?,
        session_id: command
            .selector
            .session_ref
            .map(SessionId::new)
            .transpose()
            .map_err(|_| ProviderError::InvalidResponse)?,
        verified_pubkey: command
            .selector
            .verified_pubkey
            .map(|value| lower_hex_32(&value))
            .transpose()?,
    };
    selector.validate()?;
    let converted = RevocationCommand {
        version: CONTRACT_VERSION,
        selector,
        minimum_session_generation: command.generations.session,
        minimum_device_generation: command.generations.device,
        minimum_member_generation: command.generations.membership,
        decision_id: bounded(command.decision_id)?,
        code: safe_code(command.reason_code)?,
    };
    converted.validate()?;
    Ok(converted)
}

fn valid_decision_id(value: &str) -> bool {
    Uuid::parse_str(value).is_ok() || lower_hex_32(value).is_ok()
}
