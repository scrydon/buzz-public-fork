//! Runtime workers for generic policy-provider control signals.

use std::sync::Arc;
use std::time::Duration;

use tracing::{info, warn};

use buzz_db::event_commit::EventCommitFuture;
use buzz_provider::{
    BoundedVec, Classification, ClassificationContext, DecisionId, RequestContext,
    ResolvedPrincipal, ResourceDescriptor, MAX_CLASSIFICATIONS,
};

use crate::state::AppState;

/// Bounded policy evidence associated with one newly accepted event.
///
/// This record contains identifiers, generations, classification labels, and
/// server-derived resource context, but never the signed event body or an
/// identity assertion. An enterprise adapter can persist it to an additive
/// outbox table in the same transaction as the Buzz event.
#[derive(Clone, Debug)]
pub struct AcceptedEventEvidence {
    /// Stable idempotency key for the transactional commit outcome.
    pub outcome_id: uuid::Uuid,
    /// Server-derived tenant, connection, and correlation context.
    pub context: RequestContext,
    /// Verified, tenant-bound principal and current revocation generations.
    pub principal: ResolvedPrincipal,
    /// Server-derived event resource.
    pub resource: ResourceDescriptor,
    /// Exact signed event identifier.
    pub event_id: [u8; 32],
    /// Authorization provider decision identifier.
    pub authorization_decision_id: DecisionId,
    /// Content-admission provider decision identifier.
    pub content_admission_decision_id: DecisionId,
    /// Authoritative classification used by pre-persistence admission.
    pub classification: Option<ClassificationContext>,
    /// Digest of the authoritative resource projection.
    pub projection_digest: Option<[u8; 32]>,
    /// Classification labels returned by content admission.
    pub classifications: BoundedVec<Classification, MAX_CLASSIFICATIONS>,
    /// Upstream Agentic output-admission decision, for internal agent events.
    pub source_agent_decision_id: Option<DecisionId>,
    /// Digest of the upstream Agentic result projection, for internal agent events.
    pub source_agent_projection_digest: Option<[u8; 32]>,
}

/// Adapter-owned persistence for accepted-event compliance evidence.
///
/// Implementations run inside the event's PostgreSQL transaction. They may
/// write only additive adapter-owned tables and must return an error when
/// durable evidence cannot be recorded. Stock Buzz configures no committer and
/// therefore retains its existing database behavior.
pub trait AcceptedEventCommitter: Send + Sync {
    /// Persist evidence before the newly inserted event transaction commits.
    fn before_event_commit<'a>(
        &'a self,
        tx: &'a mut sqlx::Transaction<'_, sqlx::Postgres>,
        evidence: &'a AcceptedEventEvidence,
    ) -> EventCommitFuture<'a>;
}

/// Consumes validated revocation commands and disconnects matching local sockets.
///
/// The configured provider owns cluster distribution. A Redis, Dapr, or other
/// adapter must expose every command to every relay node; this worker performs
/// only the deterministic pod-local enforcement step.
pub async fn run_revocation_worker(state: Arc<AppState>) {
    loop {
        match state.providers.revocation.wait_for_command().await {
            Ok(command) => {
                if let Err(error) = command.validate() {
                    warn!(error = %error, "revocation provider returned an invalid command");
                    metrics::counter!(
                        "buzz_provider_revocation_commands_total",
                        "outcome" => "invalid"
                    )
                    .increment(1);
                    continue;
                }
                let disconnected = state.conn_manager.apply_revocation_command(&command).await;
                info!(
                    community_id = %command.selector.community_id,
                    decision_id = %command.decision_id,
                    disconnected,
                    "provider revocation command applied"
                );
                metrics::counter!(
                    "buzz_provider_revocation_commands_total",
                    "outcome" => "applied"
                )
                .increment(1);
                metrics::counter!("buzz_provider_revocation_disconnects_total")
                    .increment(disconnected as u64);
            }
            Err(error) => {
                warn!(error = %error, "revocation provider command stream failed");
                metrics::counter!(
                    "buzz_provider_revocation_commands_total",
                    "outcome" => "provider_error"
                )
                .increment(1);
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}
