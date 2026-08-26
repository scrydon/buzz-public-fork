//! Thin relay composition for Scrydon's accepted-event evidence outbox.

use std::sync::Arc;

use buzz_db::event_commit::EventCommitFuture;
use buzz_db::{Db, DbError, Result as DbResult};
use buzz_provider::{ComplianceRecord, DecisionEffect, Operation, OutcomeCode, ProviderSet};
use buzz_provider_scrydon::{ScrydonEvidenceOutbox, EVIDENCE_OUTBOX_MIGRATION_SQL};

use crate::provider_runtime::{AcceptedEventCommitter, AcceptedEventEvidence};

/// Scrydon-profile evidence committer and durable delivery worker.
pub struct ScrydonEvidenceRuntime {
    outbox: Arc<ScrydonEvidenceOutbox>,
}

impl ScrydonEvidenceRuntime {
    /// Installs or verifies the isolated extension schema before serving traffic.
    pub async fn prepare(
        db: &Db,
        providers: &ProviderSet,
        auto_migrate: bool,
    ) -> DbResult<Arc<Self>> {
        if auto_migrate {
            db.run_additive_extension_migration(EVIDENCE_OUTBOX_MIGRATION_SQL)
                .await?;
        }
        let outbox = Arc::new(ScrydonEvidenceOutbox::new(
            db.extension_writer_pool(),
            Arc::clone(&providers.compliance),
        ));
        outbox.verify_schema().await?;
        Ok(Arc::new(Self { outbox }))
    }

    /// Returns the transaction hook installed into [`crate::state::AppState`].
    pub fn committer(self: &Arc<Self>) -> Arc<dyn AcceptedEventCommitter> {
        self.clone()
    }

    /// Drains committed rows until the relay shutdown flag is raised.
    pub async fn run(self: Arc<Self>, shutting_down: Arc<std::sync::atomic::AtomicBool>) {
        self.outbox.run(shutting_down).await;
    }
}

impl AcceptedEventCommitter for ScrydonEvidenceRuntime {
    fn before_event_commit<'a>(
        &'a self,
        tx: &'a mut sqlx::Transaction<'_, sqlx::Postgres>,
        evidence: &'a AcceptedEventEvidence,
    ) -> EventCommitFuture<'a> {
        Box::pin(async move {
            let record = committed_record(evidence)?;
            self.outbox.append_in_transaction(tx, &record).await
        })
    }
}

fn committed_record(evidence: &AcceptedEventEvidence) -> DbResult<ComplianceRecord> {
    let outcome_code = OutcomeCode::new("event_committed")
        .map_err(|_| DbError::InvalidData("Scrydon event outcome code is invalid".into()))?;
    Ok(ComplianceRecord {
        outcome_id: evidence.outcome_id,
        context: evidence.context.clone(),
        principal: evidence.principal.clone(),
        operation: Operation::EventWrite,
        resource: evidence.resource.clone(),
        effect: DecisionEffect::Accepted,
        authorization_decision_id: Some(evidence.authorization_decision_id.clone()),
        content_decision_id: Some(evidence.content_admission_decision_id.clone()),
        revocation_decision_id: None,
        agent_decision_id: evidence.source_agent_decision_id.clone(),
        event_id: Some(evidence.event_id),
        outcome_code,
        classification: evidence.classification.clone(),
        resource_projection_digest: evidence.projection_digest,
        classifications: evidence.classifications.clone(),
        source_agent_projection_digest: evidence.source_agent_projection_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use buzz_provider::{
        ActorKind, BoundedVec, ClassificationAudience, ClassificationContext,
        ClassificationSchemeId, DecisionId, PrincipalId, RequestContext, ResolvedPrincipal,
        ResourceDescriptor, ResourceKind, ScopeName, SubjectId, TenantHost, CONTRACT_VERSION,
    };
    use uuid::Uuid;

    #[test]
    fn committed_record_retains_authoritative_agent_linkage() {
        let community_id = Uuid::new_v4();
        let tenant_host = TenantHost::new("tenant.example.test").expect("tenant host");
        let classification = ClassificationContext {
            scheme_id: ClassificationSchemeId::new("scrydon").expect("scheme"),
            rank: 3,
            compartments: BoundedVec::default(),
            audience: ClassificationAudience::Channel,
        };
        let outcome_id = Uuid::new_v4();
        let evidence = AcceptedEventEvidence {
            outcome_id,
            context: RequestContext {
                version: CONTRACT_VERSION,
                community_id,
                tenant_host: tenant_host.clone(),
                correlation_id: Uuid::new_v4(),
                connection_id: None,
                observed_at_unix_ms: 1_800_000_000_000,
            },
            principal: ResolvedPrincipal {
                version: CONTRACT_VERSION,
                community_id,
                tenant_host,
                principal_id: PrincipalId::new("agent:test").expect("principal"),
                subject_id: SubjectId::new("agent-test").expect("subject"),
                actor_kind: ActorKind::Agent,
                verified_pubkey: [1; 32],
                authority_binding: None,
                scopes: BoundedVec::<ScopeName, 64>::default(),
                session_id: None,
                session_generation: 1,
                device_generation: 2,
                member_generation: 3,
                valid_until_unix_ms: None,
            },
            resource: ResourceDescriptor {
                kind: ResourceKind::Event,
                community_id,
                channel_id: Some(Uuid::new_v4()),
                resource_id: None,
                event_kind: Some(44_210),
            },
            event_id: [2; 32],
            authorization_decision_id: DecisionId::new("authorization:test")
                .expect("authorization decision"),
            content_admission_decision_id: DecisionId::new("content:test")
                .expect("content decision"),
            classification: Some(classification.clone()),
            projection_digest: Some([3; 32]),
            classifications: BoundedVec::new(vec![buzz_provider::Classification::new(
                "restricted",
            )
            .expect("classification")])
            .expect("classifications"),
            source_agent_decision_id: Some(DecisionId::new("agent:test").expect("agent decision")),
            source_agent_projection_digest: Some([4; 32]),
        };

        let record = committed_record(&evidence).expect("committed record");
        assert_eq!(record.outcome_id, outcome_id);
        assert_eq!(record.event_id, Some([2; 32]));
        assert_eq!(record.classification, Some(classification));
        assert_eq!(record.resource_projection_digest, Some([3; 32]));
        assert_eq!(
            record
                .agent_decision_id
                .as_ref()
                .map(|value| value.as_str()),
            Some("agent:test")
        );
        assert_eq!(record.source_agent_projection_digest, Some([4; 32]));
        assert_eq!(record.classifications[0].as_str(), "restricted");
        assert_eq!(record.outcome_code.as_str(), "event_committed");
    }
}
