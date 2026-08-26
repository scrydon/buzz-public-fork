//! Scrydon-owned transactional evidence outbox for accepted Buzz events.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use buzz_db::{DbError, Result as DbResult};
use buzz_provider::{ComplianceRecord, ComplianceRecorder, ProviderError};
use futures_util::future::join_all;
use serde_json::Value;
use sqlx::{PgPool, Postgres, Row, Transaction};
use tracing::{error, info, warn};
use uuid::Uuid;

/// Static additive migration owned by the Scrydon provider profile.
pub const EVIDENCE_OUTBOX_MIGRATION_SQL: &str =
    include_str!("../migrations/0001_accepted_event_evidence_outbox.sql");

const CLAIM_LIMIT: i64 = 16;
const CLAIM_LEASE_SECONDS: i32 = 30;
const MAX_ATTEMPTS: i32 = 12;
const MAX_PAYLOAD_BYTES: usize = 65_536;
const IDLE_POLL_FLOOR: Duration = Duration::from_millis(250);
const IDLE_POLL_CEILING: Duration = Duration::from_secs(2);
const OBSERVE_INTERVAL: Duration = Duration::from_secs(30);
const PRUNE_INTERVAL: Duration = Duration::from_secs(3600);

/// Durable Scrydon evidence queue sharing Buzz's writer pool.
pub struct ScrydonEvidenceOutbox {
    pool: PgPool,
    recorder: Arc<dyn ComplianceRecorder>,
}

#[derive(Debug)]
struct ClaimedEvidence {
    id: Uuid,
    claim_id: Uuid,
    attempt: i32,
    payload: Value,
}

impl ScrydonEvidenceOutbox {
    /// Creates an outbox over the consistency-critical Buzz writer pool.
    pub fn new(pool: PgPool, recorder: Arc<dyn ComplianceRecorder>) -> Self {
        Self { pool, recorder }
    }

    /// Fails startup unless the separately owned Scrydon schema is installed.
    pub async fn verify_schema(&self) -> DbResult<()> {
        let row = sqlx::query(
            r#"
            SELECT
                to_regclass('scrydon_buzz.accepted_event_evidence_outbox')::text AS table_name,
                to_regclass('scrydon_buzz.accepted_event_evidence_outbox_due')::text AS due_index,
                to_regclass('scrydon_buzz.accepted_event_evidence_outbox_recovery')::text AS recovery_index,
                (
                    SELECT count(*) = 12
                    FROM information_schema.columns
                    WHERE table_schema = 'scrydon_buzz'
                      AND table_name = 'accepted_event_evidence_outbox'
                      AND column_name = ANY(ARRAY[
                          'id', 'community_id', 'event_id', 'payload', 'state', 'attempts',
                          'next_attempt_at', 'lease_until', 'claim_id', 'last_error_code',
                          'created_at', 'delivered_at'
                      ])
                ) AS columns_present
            "#,
        )
        .fetch_one(&self.pool)
        .await?;
        let table_name: Option<String> = row.try_get("table_name")?;
        let due_index: Option<String> = row.try_get("due_index")?;
        let recovery_index: Option<String> = row.try_get("recovery_index")?;
        let columns_present: bool = row.try_get("columns_present")?;
        if table_name.is_none()
            || due_index.is_none()
            || recovery_index.is_none()
            || !columns_present
        {
            return Err(DbError::InvalidData(
                "Scrydon accepted-event evidence outbox schema is missing or incomplete".into(),
            ));
        }
        Ok(())
    }

    /// Inserts one bounded compliance record inside the event transaction.
    pub async fn append_in_transaction(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        record: &ComplianceRecord,
    ) -> DbResult<()> {
        let event_id = record.event_id.ok_or_else(|| {
            DbError::InvalidData("accepted-event evidence requires an event id".into())
        })?;
        let payload = serde_json::to_value(record).map_err(|_| {
            DbError::InvalidData("accepted-event evidence serialization failed".into())
        })?;
        let payload_bytes = serde_json::to_vec(&payload).map_err(|_| {
            DbError::InvalidData("accepted-event evidence serialization failed".into())
        })?;
        if payload_bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(DbError::InvalidData(
                "accepted-event evidence exceeded its storage budget".into(),
            ));
        }

        let inserted = sqlx::query(
            r#"
            INSERT INTO scrydon_buzz.accepted_event_evidence_outbox (
                id, community_id, event_id, payload
            )
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (community_id, event_id) DO NOTHING
            "#,
        )
        .bind(record.outcome_id)
        .bind(record.context.community_id)
        .bind(event_id.as_slice())
        .bind(&payload)
        .execute(&mut **tx)
        .await?;
        if inserted.rows_affected() == 1 {
            metrics::counter!("buzz_scrydon_evidence_outbox_appended_total").increment(1);
            return Ok(());
        }

        let existing = sqlx::query(
            r#"
            SELECT id, payload
            FROM scrydon_buzz.accepted_event_evidence_outbox
            WHERE community_id = $1 AND event_id = $2
            "#,
        )
        .bind(record.context.community_id)
        .bind(event_id.as_slice())
        .fetch_optional(&mut **tx)
        .await?;
        let Some(existing) = existing else {
            return Err(DbError::InvalidData(
                "accepted-event evidence insert resolved no durable row".into(),
            ));
        };
        let existing_id: Uuid = existing.try_get("id")?;
        let existing_payload: Value = existing.try_get("payload")?;
        if existing_id != record.outcome_id || existing_payload != payload {
            return Err(DbError::InvalidData(
                "accepted-event evidence conflicts with an existing event row".into(),
            ));
        }
        Ok(())
    }

    /// Drains committed evidence until relay shutdown.
    pub async fn run(&self, shutting_down: Arc<AtomicBool>) {
        let mut idle_delay = IDLE_POLL_FLOOR;
        let mut last_observation = tokio::time::Instant::now() - OBSERVE_INTERVAL;
        let mut last_prune = tokio::time::Instant::now();
        while !shutting_down.load(Ordering::Relaxed) {
            if last_observation.elapsed() >= OBSERVE_INTERVAL {
                if let Err(error) = self.observe_backlog().await {
                    warn!(%error, "Scrydon evidence outbox observation failed");
                }
                last_observation = tokio::time::Instant::now();
            }
            if last_prune.elapsed() >= PRUNE_INTERVAL {
                if let Err(error) = self.prune_delivered().await {
                    warn!(%error, "Scrydon evidence outbox prune failed");
                }
                last_prune = tokio::time::Instant::now();
            }

            match self.claim_due().await {
                Ok(claims) if claims.is_empty() => {
                    tokio::time::sleep(idle_delay).await;
                    idle_delay = (idle_delay * 2).min(IDLE_POLL_CEILING);
                }
                Ok(claims) => {
                    idle_delay = IDLE_POLL_FLOOR;
                    join_all(claims.into_iter().map(|claim| self.deliver(claim))).await;
                }
                Err(error) => {
                    error!(%error, "Scrydon evidence outbox claim failed");
                    metrics::counter!(
                        "buzz_scrydon_evidence_outbox_operations_total",
                        "outcome" => "claim_error"
                    )
                    .increment(1);
                    tokio::time::sleep(IDLE_POLL_CEILING).await;
                }
            }
        }
        info!("Scrydon evidence outbox worker stopped");
    }

    async fn claim_due(&self) -> DbResult<Vec<ClaimedEvidence>> {
        let claim_id = Uuid::new_v4();
        let rows = sqlx::query(
            r#"
            WITH candidates AS (
                SELECT id
                FROM scrydon_buzz.accepted_event_evidence_outbox
                WHERE next_attempt_at <= now()
                  AND (
                      state = 'pending'
                      OR (state = 'sending' AND lease_until < now())
                  )
                ORDER BY next_attempt_at, created_at, id
                FOR UPDATE SKIP LOCKED
                LIMIT $1
            )
            UPDATE scrydon_buzz.accepted_event_evidence_outbox outbox
            SET state = 'sending',
                attempts = attempts + 1,
                claim_id = $2,
                lease_until = now() + ($3 * interval '1 second')
            FROM candidates
            WHERE outbox.id = candidates.id
            RETURNING outbox.id, outbox.claim_id, outbox.attempts, outbox.payload
            "#,
        )
        .bind(CLAIM_LIMIT)
        .bind(claim_id)
        .bind(CLAIM_LEASE_SECONDS)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(ClaimedEvidence {
                    id: row.try_get("id")?,
                    claim_id: row.try_get("claim_id")?,
                    attempt: row.try_get("attempts")?,
                    payload: row.try_get("payload")?,
                })
            })
            .collect()
    }

    async fn deliver(&self, claim: ClaimedEvidence) {
        let record = match serde_json::from_value::<ComplianceRecord>(claim.payload) {
            Ok(record) => record,
            Err(_) => {
                self.fail_claim(claim.id, claim.claim_id, "decode_invalid")
                    .await;
                return;
            }
        };
        match self.recorder.record(&record).await {
            Ok(()) => match self.complete_claim(claim.id, claim.claim_id).await {
                Ok(true) => {
                    metrics::counter!(
                        "buzz_scrydon_evidence_outbox_operations_total",
                        "outcome" => "delivered"
                    )
                    .increment(1);
                }
                Ok(false) => warn!(
                    outcome_id = %claim.id,
                    "Scrydon evidence completion lost its claim fence"
                ),
                Err(error) => warn!(
                    outcome_id = %claim.id,
                    %error,
                    "Scrydon evidence completion failed"
                ),
            },
            Err(error) => {
                let (code, retryable) = provider_error_disposition(error);
                if retryable && claim.attempt < MAX_ATTEMPTS {
                    match self
                        .retry_claim(
                            claim.id,
                            claim.claim_id,
                            retry_delay_seconds(claim.attempt),
                            code,
                        )
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => warn!(
                            outcome_id = %claim.id,
                            "Scrydon evidence retry lost its claim fence"
                        ),
                        Err(error) => warn!(
                            outcome_id = %claim.id,
                            %error,
                            "Scrydon evidence retry scheduling failed"
                        ),
                    }
                } else {
                    self.fail_claim(claim.id, claim.claim_id, code).await;
                }
            }
        }
    }

    async fn complete_claim(&self, id: Uuid, claim_id: Uuid) -> DbResult<bool> {
        let updated = sqlx::query(
            r#"
            UPDATE scrydon_buzz.accepted_event_evidence_outbox
            SET state = 'delivered', claim_id = NULL, lease_until = NULL,
                delivered_at = now(), last_error_code = NULL
            WHERE id = $1 AND claim_id = $2 AND state = 'sending'
            "#,
        )
        .bind(id)
        .bind(claim_id)
        .execute(&self.pool)
        .await?;
        Ok(updated.rows_affected() == 1)
    }

    async fn retry_claim(
        &self,
        id: Uuid,
        claim_id: Uuid,
        delay_seconds: i32,
        error_code: &'static str,
    ) -> DbResult<bool> {
        let updated = sqlx::query(
            r#"
            UPDATE scrydon_buzz.accepted_event_evidence_outbox
            SET state = 'pending', claim_id = NULL, lease_until = NULL,
                next_attempt_at = now() + ($3 * interval '1 second'),
                last_error_code = $4
            WHERE id = $1 AND claim_id = $2 AND state = 'sending'
            "#,
        )
        .bind(id)
        .bind(claim_id)
        .bind(delay_seconds)
        .bind(error_code)
        .execute(&self.pool)
        .await?;
        metrics::counter!(
            "buzz_scrydon_evidence_outbox_operations_total",
            "outcome" => "retry"
        )
        .increment(updated.rows_affected());
        Ok(updated.rows_affected() == 1)
    }

    async fn fail_claim(&self, id: Uuid, claim_id: Uuid, error_code: &'static str) {
        match sqlx::query(
            r#"
            UPDATE scrydon_buzz.accepted_event_evidence_outbox
            SET state = 'failed', claim_id = NULL, lease_until = NULL,
                last_error_code = $3
            WHERE id = $1 AND claim_id = $2 AND state = 'sending'
            "#,
        )
        .bind(id)
        .bind(claim_id)
        .bind(error_code)
        .execute(&self.pool)
        .await
        {
            Ok(result) if result.rows_affected() == 1 => {
                error!(outcome_id = %id, error_code, "Scrydon evidence outbox row failed");
                metrics::counter!(
                    "buzz_scrydon_evidence_outbox_operations_total",
                    "outcome" => "failed"
                )
                .increment(1);
            }
            Ok(_) => warn!(
                outcome_id = %id,
                "Scrydon evidence failure update lost its claim fence"
            ),
            Err(error) => error!(
                outcome_id = %id,
                %error,
                "Scrydon evidence failure update failed"
            ),
        }
    }

    async fn observe_backlog(&self) -> DbResult<()> {
        let rows = sqlx::query(
            r#"
            SELECT state, count(*) AS count
            FROM scrydon_buzz.accepted_event_evidence_outbox
            WHERE state <> 'delivered'
            GROUP BY state
            "#,
        )
        .fetch_all(&self.pool)
        .await?;
        for state in ["pending", "sending", "failed"] {
            let count = rows
                .iter()
                .find_map(|row| {
                    let row_state = row.try_get::<String, _>("state").ok()?;
                    (row_state == state)
                        .then(|| row.try_get::<i64, _>("count").ok())
                        .flatten()
                })
                .unwrap_or(0);
            metrics::gauge!(
                "buzz_scrydon_evidence_outbox_rows",
                "state" => state.to_string()
            )
            .set(count as f64);
        }
        Ok(())
    }

    async fn prune_delivered(&self) -> DbResult<()> {
        let deleted = sqlx::query(
            r#"
            DELETE FROM scrydon_buzz.accepted_event_evidence_outbox
            WHERE state = 'delivered'
              AND delivered_at < now() - interval '7 days'
            "#,
        )
        .execute(&self.pool)
        .await?
        .rows_affected();
        if deleted > 0 {
            info!(deleted, "pruned delivered Scrydon evidence outbox rows");
        }
        Ok(())
    }
}

fn provider_error_disposition(error: ProviderError) -> (&'static str, bool) {
    match error {
        ProviderError::Unavailable => ("provider_unavailable", true),
        ProviderError::Timeout => ("provider_timeout", true),
        ProviderError::Internal => ("provider_internal", true),
        ProviderError::InvalidResponse => ("provider_invalid_response", false),
        ProviderError::UnsupportedVersion { .. } => ("provider_unsupported_version", false),
    }
}

fn retry_delay_seconds(attempt: i32) -> i32 {
    let exponent = attempt.saturating_sub(1).clamp(0, 8) as u32;
    (1_i32 << exponent).min(300)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;

    use async_trait::async_trait;
    use buzz_provider::{
        ActorKind, BoundedVec, DecisionEffect, Operation, OutcomeCode, PrincipalId, RequestContext,
        ResolvedPrincipal, ResourceDescriptor, ResourceKind, ScopeName, SubjectId, TenantHost,
        CONTRACT_VERSION,
    };

    #[derive(Default)]
    struct FlakyRecorder {
        failures_remaining: AtomicUsize,
        outcome_ids: Mutex<Vec<Uuid>>,
    }

    #[async_trait]
    impl ComplianceRecorder for FlakyRecorder {
        async fn record(&self, record: &ComplianceRecord) -> buzz_provider::ProviderResult<()> {
            self.outcome_ids
                .lock()
                .expect("outcome capture mutex")
                .push(record.outcome_id);
            if self
                .failures_remaining
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                    remaining.checked_sub(1)
                })
                .is_ok()
            {
                Err(ProviderError::Unavailable)
            } else {
                Ok(())
            }
        }
    }

    fn record(community_id: Uuid, outcome_id: Uuid, event_id: [u8; 32]) -> ComplianceRecord {
        let tenant_host = TenantHost::new("tenant.example.test").expect("tenant host");
        ComplianceRecord {
            outcome_id,
            context: RequestContext {
                version: CONTRACT_VERSION,
                community_id,
                tenant_host: tenant_host.clone(),
                correlation_id: Uuid::new_v4(),
                connection_id: Some(Uuid::new_v4()),
                observed_at_unix_ms: 1_800_000_000_000,
            },
            principal: ResolvedPrincipal {
                version: CONTRACT_VERSION,
                community_id,
                tenant_host,
                principal_id: PrincipalId::new("human:test-user").expect("principal id"),
                subject_id: SubjectId::new("test-user").expect("subject id"),
                actor_kind: ActorKind::Human,
                verified_pubkey: [7; 32],
                authority_binding: None,
                scopes: BoundedVec::<ScopeName, 64>::default(),
                session_id: None,
                session_generation: 1,
                device_generation: 2,
                member_generation: 3,
                valid_until_unix_ms: None,
            },
            operation: Operation::EventWrite,
            resource: ResourceDescriptor {
                kind: ResourceKind::Event,
                community_id,
                channel_id: Some(Uuid::new_v4()),
                resource_id: None,
                event_kind: Some(9),
            },
            effect: DecisionEffect::Accepted,
            authorization_decision_id: Some(
                buzz_provider::DecisionId::new("authorization:test")
                    .expect("authorization decision"),
            ),
            content_decision_id: Some(
                buzz_provider::DecisionId::new("content:test").expect("content decision"),
            ),
            revocation_decision_id: None,
            agent_decision_id: None,
            event_id: Some(event_id),
            outcome_code: OutcomeCode::new("event_committed").expect("outcome code"),
            classification: None,
            resource_projection_digest: Some([8; 32]),
            classifications: BoundedVec::default(),
            source_agent_projection_digest: None,
        }
    }

    async fn scratch_pool() -> (PgPool, PgPool, String) {
        let admin_url = std::env::var("TEST_DATABASE_URL")
            .unwrap_or_else(|_| "postgres://buzz:buzz_dev@localhost:5432/buzz".into());
        let admin = PgPool::connect(&admin_url).await.expect("connect admin DB");
        let name = format!("scrydon_outbox_{}", Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&admin)
            .await
            .expect("create scratch DB");
        let mut scratch_url = url::Url::parse(&admin_url).expect("parse test DB URL");
        scratch_url.set_path(&format!("/{name}"));
        let pool = PgPool::connect(scratch_url.as_str())
            .await
            .expect("connect scratch DB");
        sqlx::raw_sql(EVIDENCE_OUTBOX_MIGRATION_SQL)
            .execute(&pool)
            .await
            .expect("apply Scrydon outbox migration");
        (admin, pool, name)
    }

    async fn drop_scratch_pool(admin: PgPool, pool: PgPool, name: String) {
        pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE {name}")))
            .execute(&admin)
            .await
            .expect("drop scratch DB");
        admin.close().await;
    }

    #[test]
    fn retry_backoff_is_bounded() {
        assert_eq!(retry_delay_seconds(1), 1);
        assert_eq!(retry_delay_seconds(2), 2);
        assert_eq!(retry_delay_seconds(9), 256);
        assert_eq!(retry_delay_seconds(i32::MAX), 256);
    }

    #[test]
    fn provider_failures_have_stable_retry_dispositions() {
        assert_eq!(
            provider_error_disposition(ProviderError::Unavailable),
            ("provider_unavailable", true)
        );
        assert_eq!(
            provider_error_disposition(ProviderError::InvalidResponse),
            ("provider_invalid_response", false)
        );
        assert_eq!(
            provider_error_disposition(ProviderError::UnsupportedVersion {
                expected: 1,
                actual: 2,
            }),
            ("provider_unsupported_version", false)
        );
    }

    #[test]
    fn migration_is_isolated_and_claim_safe() {
        assert!(EVIDENCE_OUTBOX_MIGRATION_SQL.contains("CREATE SCHEMA IF NOT EXISTS scrydon_buzz"));
        assert!(EVIDENCE_OUTBOX_MIGRATION_SQL.contains("UNIQUE (community_id, event_id)"));
        assert!(EVIDENCE_OUTBOX_MIGRATION_SQL.contains("accepted_event_evidence_outbox_due"));
        assert!(EVIDENCE_OUTBOX_MIGRATION_SQL.contains("accepted_event_evidence_outbox_recovery"));
        assert!(!EVIDENCE_OUTBOX_MIGRATION_SQL.contains("ALTER TABLE events"));
    }

    #[tokio::test]
    #[ignore = "requires Postgres"]
    async fn transaction_rollback_and_retry_preserve_one_idempotent_outcome() {
        let (admin, pool, name) = scratch_pool().await;
        let recorder = Arc::new(FlakyRecorder {
            failures_remaining: AtomicUsize::new(1),
            outcome_ids: Mutex::new(Vec::new()),
        });
        let outbox = ScrydonEvidenceOutbox::new(pool.clone(), recorder.clone());
        outbox.verify_schema().await.expect("verify outbox schema");

        let outcome_id = Uuid::new_v4();
        let event_id = [9; 32];
        let record = record(Uuid::new_v4(), outcome_id, event_id);

        let mut rolled_back = pool.begin().await.expect("begin rollback transaction");
        outbox
            .append_in_transaction(&mut rolled_back, &record)
            .await
            .expect("append rollback candidate");
        rolled_back.rollback().await.expect("roll back evidence");
        let after_rollback: i64 =
            sqlx::query_scalar("SELECT count(*) FROM scrydon_buzz.accepted_event_evidence_outbox")
                .fetch_one(&pool)
                .await
                .expect("count rolled-back evidence");
        assert_eq!(after_rollback, 0);

        let mut committed = pool.begin().await.expect("begin commit transaction");
        outbox
            .append_in_transaction(&mut committed, &record)
            .await
            .expect("append committed evidence");
        committed.commit().await.expect("commit evidence");

        let mut duplicate = pool.begin().await.expect("begin duplicate transaction");
        outbox
            .append_in_transaction(&mut duplicate, &record)
            .await
            .expect("same outcome is idempotent");
        duplicate.commit().await.expect("commit duplicate check");
        let after_duplicate: i64 =
            sqlx::query_scalar("SELECT count(*) FROM scrydon_buzz.accepted_event_evidence_outbox")
                .fetch_one(&pool)
                .await
                .expect("count idempotent evidence");
        assert_eq!(after_duplicate, 1);

        let first_claim = outbox.claim_due().await.expect("claim first attempt");
        assert_eq!(first_claim.len(), 1);
        outbox
            .deliver(first_claim.into_iter().next().expect("first claim"))
            .await;
        let first_state: (String, i32, Option<String>) = sqlx::query_as(
            "SELECT state, attempts, last_error_code FROM scrydon_buzz.accepted_event_evidence_outbox",
        )
        .fetch_one(&pool)
        .await
        .expect("load retry state");
        assert_eq!(
            first_state,
            ("pending".into(), 1, Some("provider_unavailable".into()))
        );

        sqlx::query(
            "UPDATE scrydon_buzz.accepted_event_evidence_outbox SET next_attempt_at = now()",
        )
        .execute(&pool)
        .await
        .expect("make retry due");
        let second_claim = outbox.claim_due().await.expect("claim retry");
        assert_eq!(second_claim.len(), 1);
        outbox
            .deliver(second_claim.into_iter().next().expect("second claim"))
            .await;
        let final_state: (String, i32, bool) = sqlx::query_as(
            "SELECT state, attempts, delivered_at IS NOT NULL FROM scrydon_buzz.accepted_event_evidence_outbox",
        )
        .fetch_one(&pool)
        .await
        .expect("load delivered state");
        assert_eq!(final_state, ("delivered".into(), 2, true));
        assert_eq!(
            recorder.outcome_ids.lock().expect("outcome ids").as_slice(),
            [outcome_id, outcome_id]
        );

        drop_scratch_pool(admin, pool, name).await;
    }
}
