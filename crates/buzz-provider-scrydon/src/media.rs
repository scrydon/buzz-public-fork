//! Scrydon-owned governed media lifecycle and durable locator index.

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use buzz_db::{DbError, Result as DbResult};
use buzz_provider::{
    validate_tenant_binding, ClassificationAudience, ClassificationContext, GovernedMediaObject,
    MediaAccessDecision, MediaFilename, MediaLifecycleProvider, MediaObjectId, MediaReadDecision,
    MediaReadRequest, MediaResolveRequest, MediaType, MediaUploadDecision, MediaUploadRequest,
    OutcomeCode, ProviderError, ProviderResult, PublicMessage, ResourceKind, CONTRACT_VERSION,
};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::client::{OperationDescriptor, ScrydonClient};
use crate::config::ScrydonProviderConfig;
use crate::context::{now_unix_ms, ContextFactory};
use crate::media_wire::{
    MediaAllocateInput, MediaAllocateResult, MediaReadStreamRequest, MediaReadStreamResult,
    MediaReleaseInput, MediaReleaseResult, MediaScanInput, MediaScanResult, MediaStreamScope,
    MediaUploadStreamResult,
};
use crate::wire::{self, RequestEnvelope};

/// Maximum exact object size accepted by the current Scrydon scanner boundary.
pub const SCRYDON_GOVERNED_MEDIA_MAX_BYTES: u64 = 100 * 1024 * 1024;

/// Static additive migration for the adapter-owned media locator index.
pub const GOVERNED_MEDIA_MIGRATION_SQL: &str =
    include_str!("../migrations/0002_governed_media_index.sql");

const MAX_SCAN_WAIT: Duration = Duration::from_secs(90);
const MAX_SCAN_RETRY_DELAY: Duration = Duration::from_secs(5);

/// Opt-in Scrydon media provider backed by API Platform and an additive locator index.
pub struct ScrydonMediaLifecycle {
    pool: PgPool,
    client: ScrydonClient,
    contexts: ContextFactory,
}

#[derive(Debug, Clone)]
struct StoredMediaObject {
    object: GovernedMediaObject,
    allocation_id: Uuid,
    scan_evidence_id: String,
}

struct ReleaseGrant {
    scope: MediaStreamScope,
    allocation_id: String,
    read_stream_id: String,
    read_stream_expires_at_unix_ms: i64,
    principal_record_id: String,
    request_id: String,
}

impl ScrydonMediaLifecycle {
    /// Creates a provider over Buzz's consistency-critical writer pool.
    pub fn new(pool: PgPool, config: ScrydonProviderConfig) -> ProviderResult<Self> {
        let config = Arc::new(config);
        Ok(Self {
            pool,
            client: ScrydonClient::new(Arc::clone(&config))?,
            contexts: ContextFactory::new(config),
        })
    }

    /// Fails startup unless the separately owned locator schema is installed.
    pub async fn verify_schema(&self) -> DbResult<()> {
        let row = sqlx::query(
            r#"
            SELECT
                to_regclass('scrydon_buzz.governed_media_index')::text AS table_name,
                to_regclass('scrydon_buzz.governed_media_index_lookup')::text AS lookup_index,
                (
                    SELECT count(*) = 9
                    FROM information_schema.columns
                    WHERE table_schema = 'scrydon_buzz'
                      AND table_name = 'governed_media_index'
                      AND column_name = ANY(ARRAY[
                          'allocation_id', 'community_id', 'channel_id', 'content_sha256',
                          'content_length', 'media_type', 'display_filename',
                          'scan_evidence_id', 'uploaded_at_unix_ms'
                      ])
                ) AS columns_valid,
                EXISTS (
                    SELECT 1
                    FROM scrydon_buzz.schema_migrations
                    WHERE version = 2 AND migration_id = 'governed-media-index-v1'
                ) AS migration_valid
            "#,
        )
        .fetch_one(&self.pool)
        .await?;
        let valid = row.try_get::<Option<String>, _>("table_name")?.is_some()
            && row.try_get::<Option<String>, _>("lookup_index")?.is_some()
            && row.try_get::<bool, _>("columns_valid")?
            && row.try_get::<bool, _>("migration_valid")?;
        if valid {
            Ok(())
        } else {
            Err(DbError::InvalidData(
                "Scrydon governed media schema is missing or incompatible".into(),
            ))
        }
    }

    async fn find_by_locator(
        &self,
        community_id: Uuid,
        object_id: &MediaObjectId,
        content_sha256: [u8; 32],
    ) -> ProviderResult<Option<StoredMediaObject>> {
        let allocation_id =
            Uuid::parse_str(object_id.as_str()).map_err(|_| ProviderError::InvalidResponse)?;
        let row = sqlx::query(
            r#"
            SELECT allocation_id, community_id, channel_id, content_sha256,
                   content_length, media_type, display_filename,
                   scan_evidence_id, uploaded_at_unix_ms
            FROM scrydon_buzz.governed_media_index
            WHERE community_id = $1 AND allocation_id = $2 AND content_sha256 = $3
            "#,
        )
        .bind(community_id)
        .bind(allocation_id)
        .bind(content_sha256.as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| ProviderError::Unavailable)?;
        row.map(stored_object_from_row).transpose()
    }

    async fn record_released(
        &self,
        request: &MediaUploadRequest,
        allocation_id: Uuid,
        scan_evidence_id: &str,
        uploaded_at_unix_ms: i64,
    ) -> ProviderResult<GovernedMediaObject> {
        let channel_id = request
            .resource
            .channel_id
            .ok_or(ProviderError::InvalidResponse)?;
        let content_length =
            i64::try_from(request.bytes.len()).map_err(|_| ProviderError::InvalidResponse)?;
        sqlx::query(
            r#"
            INSERT INTO scrydon_buzz.governed_media_index (
                allocation_id, community_id, channel_id, content_sha256,
                content_length, media_type, display_filename,
                scan_evidence_id, uploaded_at_unix_ms
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            ON CONFLICT (allocation_id) DO NOTHING
            "#,
        )
        .bind(allocation_id)
        .bind(request.context.community_id)
        .bind(channel_id)
        .bind(request.content_sha256.as_slice())
        .bind(content_length)
        .bind(request.media_type.as_str())
        .bind(request.display_filename.as_str())
        .bind(scan_evidence_id)
        .bind(uploaded_at_unix_ms)
        .execute(&self.pool)
        .await
        .map_err(|_| ProviderError::Unavailable)?;

        let object_id =
            MediaObjectId::new(allocation_id.to_string()).map_err(|_| ProviderError::Internal)?;
        self.find_by_locator(
            request.context.community_id,
            &object_id,
            request.content_sha256,
        )
        .await?
        .map(|stored| stored.object)
        .ok_or(ProviderError::InvalidResponse)
    }

    async fn release_for_viewer(
        &self,
        request: &MediaReadRequest,
        stored: &StoredMediaObject,
    ) -> ProviderResult<Result<ReleaseGrant, MediaAccessDecision>> {
        validate_media_read_request(request)?;
        if request.object != stored.object {
            return Err(ProviderError::InvalidResponse);
        }
        let context = self.contexts.protected(
            &request.context,
            &request.principal,
            &request.resource,
            OperationDescriptor::MEDIA_RELEASE.operation,
            format!(
                "media-release:{}:{}:{}",
                stored.allocation_id,
                request.principal.principal_id.as_str(),
                request.context.correlation_id
            ),
            None,
        )?;
        let request_id = context.request_id.clone();
        let scope = MediaStreamScope {
            tenant: context.tenant.clone(),
        };
        let principal_record_id = request
            .principal
            .authority_binding
            .as_ref()
            .ok_or(ProviderError::InvalidResponse)?
            .principal_record_id
            .as_str()
            .to_owned();
        let result: MediaReleaseResult = self
            .client
            .invoke(
                OperationDescriptor::MEDIA_RELEASE,
                RequestEnvelope {
                    context,
                    input: MediaReleaseInput {
                        allocation_id: stored.allocation_id.to_string(),
                        scan_evidence_id: stored.scan_evidence_id.clone(),
                    },
                },
                None,
            )
            .await?;
        match result {
            MediaReleaseResult::Released {
                media_href,
                read_stream_id,
                read_stream_expires_at_unix_ms,
                content_sha256,
                classification,
            } => {
                validate_release(
                    &request.context,
                    &request.resource_projection.classification,
                    stored,
                    &media_href,
                    &content_sha256,
                    &classification,
                    read_stream_expires_at_unix_ms,
                )?;
                bounded_nonempty(&read_stream_id, 256)?;
                Ok(Ok(ReleaseGrant {
                    scope,
                    allocation_id: stored.allocation_id.to_string(),
                    read_stream_id,
                    read_stream_expires_at_unix_ms,
                    principal_record_id,
                    request_id,
                }))
            }
            MediaReleaseResult::Rejected { failure } => {
                validate_failure(&failure)?;
                Ok(Err(MediaAccessDecision::Rejected))
            }
            MediaReleaseResult::Unavailable { failure } => {
                validate_failure(&failure)?;
                Err(ProviderError::Unavailable)
            }
        }
    }
}

#[async_trait]
impl MediaLifecycleProvider for ScrydonMediaLifecycle {
    fn max_upload_bytes(&self) -> u64 {
        SCRYDON_GOVERNED_MEDIA_MAX_BYTES
    }

    async fn upload(&self, request: &MediaUploadRequest) -> ProviderResult<MediaUploadDecision> {
        validate_media_upload_request(request)?;
        let allocate_context = self.contexts.protected(
            &request.context,
            &request.principal,
            &request.resource,
            OperationDescriptor::MEDIA_ALLOCATE.operation,
            media_allocate_idempotency_key(request),
            None,
        )?;
        let scope = MediaStreamScope {
            tenant: allocate_context.tenant.clone(),
        };
        let content_sha256 = hex::encode(request.content_sha256);
        let allocate: MediaAllocateResult = self
            .client
            .invoke(
                OperationDescriptor::MEDIA_ALLOCATE,
                RequestEnvelope {
                    context: allocate_context,
                    input: MediaAllocateInput {
                        display_filename: request.display_filename.as_str().to_owned(),
                        media_type: request.media_type.as_str().to_owned(),
                        content_length: request.bytes.len() as u64,
                        content_sha256: content_sha256.clone(),
                        classification: classification_to_wire(
                            &request.resource_projection.classification,
                        ),
                    },
                },
                None,
            )
            .await?;
        let (allocation_id, upload_stream_id) = match allocate {
            MediaAllocateResult::Allocated {
                allocation_id,
                upload_stream_id,
                expires_at_unix_ms,
            } => {
                let allocation_id =
                    Uuid::parse_str(&allocation_id).map_err(|_| ProviderError::InvalidResponse)?;
                bounded_nonempty(&upload_stream_id, 256)?;
                if expires_at_unix_ms <= now_unix_ms()? {
                    return Err(ProviderError::InvalidResponse);
                }
                (allocation_id, upload_stream_id)
            }
            MediaAllocateResult::Rejected { failure } => {
                return rejection(failure).map(upload_rejection)
            }
            MediaAllocateResult::Unavailable { failure } => {
                validate_failure(&failure)?;
                return Err(ProviderError::Unavailable);
            }
        };

        match self
            .client
            .upload_media(
                &scope,
                &allocation_id.to_string(),
                &upload_stream_id,
                request.media_type.as_str(),
                &content_sha256,
                Arc::clone(&request.bytes),
            )
            .await?
        {
            MediaUploadStreamResult::Uploaded {
                stored_object_sha256,
            } if stored_object_sha256 == content_sha256 => {}
            MediaUploadStreamResult::Uploaded { .. } => return Err(ProviderError::InvalidResponse),
            MediaUploadStreamResult::Rejected {
                code,
                public_message,
                retryable,
            } => {
                if retryable {
                    return Err(ProviderError::InvalidResponse);
                }
                return Ok(MediaUploadDecision::Rejected {
                    code: outcome_code(code)?,
                    public_message: public_message_value(public_message)?,
                });
            }
            MediaUploadStreamResult::Unavailable {
                code,
                public_message,
                retryable,
            } => {
                bounded_nonempty(&code, 64)?;
                bounded_nonempty(&public_message, 512)?;
                if !retryable {
                    return Err(ProviderError::InvalidResponse);
                }
                return Err(ProviderError::Unavailable);
            }
        }

        let started = Instant::now();
        let scan_evidence_id = loop {
            let scan_context = self.contexts.protected(
                &request.context,
                &request.principal,
                &request.resource,
                OperationDescriptor::MEDIA_SCAN.operation,
                format!("media-scan:{allocation_id}:{content_sha256}"),
                None,
            )?;
            let scan: MediaScanResult = self
                .client
                .invoke(
                    OperationDescriptor::MEDIA_SCAN,
                    RequestEnvelope {
                        context: scan_context,
                        input: MediaScanInput {
                            allocation_id: allocation_id.to_string(),
                            stored_object_sha256: content_sha256.clone(),
                        },
                    },
                    None,
                )
                .await?;
            match scan {
                MediaScanResult::Pending {
                    retry_after_milliseconds,
                } => {
                    let delay =
                        Duration::from_millis(retry_after_milliseconds).min(MAX_SCAN_RETRY_DELAY);
                    if started.elapsed().saturating_add(delay) > MAX_SCAN_WAIT {
                        return Err(ProviderError::Timeout);
                    }
                    tokio::time::sleep(delay).await;
                }
                MediaScanResult::Clean {
                    scan_evidence_id,
                    content_decision_id,
                } => {
                    bounded_nonempty(&scan_evidence_id, 256)?;
                    bounded_nonempty(&content_decision_id, 256)?;
                    break scan_evidence_id;
                }
                MediaScanResult::Blocked {
                    scan_evidence_id,
                    reason_code,
                    public_message,
                } => {
                    bounded_nonempty(&scan_evidence_id, 256)?;
                    return Ok(MediaUploadDecision::Rejected {
                        code: outcome_code(reason_code)?,
                        public_message: public_message_value(public_message)?,
                    });
                }
                MediaScanResult::Failed { failure } if failure.retryable => {
                    validate_failure(&failure)?;
                    return Err(ProviderError::Unavailable);
                }
                MediaScanResult::Failed { failure } => {
                    return rejection(failure).map(upload_rejection)
                }
            }
        };

        let release_context = self.contexts.protected(
            &request.context,
            &request.principal,
            &request.resource,
            OperationDescriptor::MEDIA_RELEASE.operation,
            format!(
                "media-release-upload:{allocation_id}:{}",
                request.principal.principal_id.as_str()
            ),
            None,
        )?;
        let released: MediaReleaseResult = self
            .client
            .invoke(
                OperationDescriptor::MEDIA_RELEASE,
                RequestEnvelope {
                    context: release_context,
                    input: MediaReleaseInput {
                        allocation_id: allocation_id.to_string(),
                        scan_evidence_id: scan_evidence_id.clone(),
                    },
                },
                None,
            )
            .await?;
        match released {
            MediaReleaseResult::Released {
                media_href,
                read_stream_id,
                read_stream_expires_at_unix_ms,
                content_sha256: released_sha256,
                classification,
            } => {
                bounded_nonempty(&read_stream_id, 256)?;
                validate_initial_release(
                    &request.context,
                    &request.resource_projection.classification,
                    &content_sha256,
                    &media_href,
                    &released_sha256,
                    &classification,
                    read_stream_expires_at_unix_ms,
                )?;
            }
            MediaReleaseResult::Rejected { failure } => {
                return rejection(failure).map(upload_rejection)
            }
            MediaReleaseResult::Unavailable { failure } => {
                validate_failure(&failure)?;
                return Err(ProviderError::Unavailable);
            }
        }

        let object = self
            .record_released(request, allocation_id, &scan_evidence_id, now_unix_ms()?)
            .await?;
        Ok(MediaUploadDecision::Released(object))
    }

    async fn resolve(
        &self,
        request: &MediaResolveRequest,
    ) -> ProviderResult<Option<GovernedMediaObject>> {
        request.context.validate_version()?;
        self.contexts.tenant_mapping(&request.context)?;
        self.find_by_locator(
            request.context.community_id,
            &request.object_id,
            request.content_sha256,
        )
        .await
        .map(|stored| stored.map(|stored| stored.object))
    }

    async fn authorize_read(
        &self,
        request: &MediaReadRequest,
    ) -> ProviderResult<MediaAccessDecision> {
        let stored = match self
            .find_by_locator(
                request.context.community_id,
                &request.object.object_id,
                request.object.content_sha256,
            )
            .await?
        {
            Some(stored) => stored,
            None => return Ok(MediaAccessDecision::NotFound),
        };
        match self.release_for_viewer(request, &stored).await? {
            Ok(_) => Ok(MediaAccessDecision::Allowed),
            Err(decision) => Ok(decision),
        }
    }

    async fn read(&self, request: &MediaReadRequest) -> ProviderResult<MediaReadDecision> {
        let stored = match self
            .find_by_locator(
                request.context.community_id,
                &request.object.object_id,
                request.object.content_sha256,
            )
            .await?
        {
            Some(stored) => stored,
            None => return Ok(MediaReadDecision::NotFound),
        };
        let grant = match self.release_for_viewer(request, &stored).await? {
            Ok(grant) => grant,
            Err(MediaAccessDecision::NotFound) => return Ok(MediaReadDecision::NotFound),
            Err(MediaAccessDecision::Rejected) => return Ok(MediaReadDecision::Rejected),
            Err(MediaAccessDecision::Allowed) => return Err(ProviderError::InvalidResponse),
        };
        let expected_sha256 = hex::encode(stored.object.content_sha256);
        let stream_request = MediaReadStreamRequest {
            allocation_id: &grant.allocation_id,
            read_stream_id: &grant.read_stream_id,
            read_stream_expires_at_unix_ms: grant.read_stream_expires_at_unix_ms,
            principal_record_id: &grant.principal_record_id,
            request_id: &grant.request_id,
            expected_content_sha256: &expected_sha256,
        };
        match self
            .client
            .read_media(
                &grant.scope,
                &stream_request,
                usize::try_from(SCRYDON_GOVERNED_MEDIA_MAX_BYTES)
                    .map_err(|_| ProviderError::Internal)?,
            )
            .await?
        {
            MediaReadStreamResult::Ready {
                bytes,
                content_sha256,
                media_type,
            } => {
                if content_sha256 != expected_sha256
                    || media_type != stored.object.media_type.as_str()
                    || bytes.len() as u64 != stored.object.content_length
                    || <[u8; 32]>::from(Sha256::digest(&bytes)) != stored.object.content_sha256
                {
                    return Err(ProviderError::InvalidResponse);
                }
                Ok(MediaReadDecision::Ready(Arc::from(bytes)))
            }
            MediaReadStreamResult::Rejected => Ok(MediaReadDecision::NotFound),
            MediaReadStreamResult::Unavailable => Err(ProviderError::Unavailable),
        }
    }
}

fn upload_rejection((code, public_message): (OutcomeCode, PublicMessage)) -> MediaUploadDecision {
    MediaUploadDecision::Rejected {
        code,
        public_message,
    }
}

fn validate_media_upload_request(request: &MediaUploadRequest) -> ProviderResult<()> {
    validate_tenant_binding(&request.context, &request.principal, &request.resource)?;
    request.context.validate_version()?;
    let expected_resource = format!("media:{}", hex::encode(request.content_sha256));
    if request.resource.kind != ResourceKind::Media
        || request.resource.channel_id.is_none()
        || request
            .resource
            .resource_id
            .as_ref()
            .is_none_or(|value| value.as_str() != expected_resource)
        || request.bytes.is_empty()
        || request.bytes.len() as u64 > SCRYDON_GOVERNED_MEDIA_MAX_BYTES
        || <[u8; 32]>::from(Sha256::digest(request.bytes.as_ref())) != request.content_sha256
        || request.resource_projection.projection_digest == [0; 32]
        || !valid_media_type(request.media_type.as_str())
        || !valid_filename(request.display_filename.as_str())
    {
        return Err(ProviderError::InvalidResponse);
    }
    Ok(())
}

fn validate_media_read_request(request: &MediaReadRequest) -> ProviderResult<()> {
    validate_tenant_binding(&request.context, &request.principal, &request.resource)?;
    request.object.validate_version()?;
    let expected_resource = format!("media:{}", hex::encode(request.object.content_sha256));
    if request.resource.kind != ResourceKind::Media
        || request.resource.channel_id != Some(request.object.channel_id)
        || request
            .resource
            .resource_id
            .as_ref()
            .is_none_or(|value| value.as_str() != expected_resource)
        || request.resource_projection.projection_digest == [0; 32]
    {
        return Err(ProviderError::InvalidResponse);
    }
    Ok(())
}

fn stored_object_from_row(row: sqlx::postgres::PgRow) -> ProviderResult<StoredMediaObject> {
    let allocation_id = row
        .try_get::<Uuid, _>("allocation_id")
        .map_err(|_| ProviderError::InvalidResponse)?;
    let channel_id = row
        .try_get::<Uuid, _>("channel_id")
        .map_err(|_| ProviderError::InvalidResponse)?;
    let content_sha256 = row
        .try_get::<Vec<u8>, _>("content_sha256")
        .map_err(|_| ProviderError::InvalidResponse)?
        .try_into()
        .map_err(|_| ProviderError::InvalidResponse)?;
    let content_length = row
        .try_get::<i64, _>("content_length")
        .ok()
        .and_then(|value| u64::try_from(value).ok())
        .filter(|value| *value > 0 && *value <= SCRYDON_GOVERNED_MEDIA_MAX_BYTES)
        .ok_or(ProviderError::InvalidResponse)?;
    let media_type = MediaType::new(
        row.try_get::<String, _>("media_type")
            .map_err(|_| ProviderError::InvalidResponse)?,
    )
    .map_err(|_| ProviderError::InvalidResponse)?;
    let display_filename = MediaFilename::new(
        row.try_get::<String, _>("display_filename")
            .map_err(|_| ProviderError::InvalidResponse)?,
    )
    .map_err(|_| ProviderError::InvalidResponse)?;
    if !valid_media_type(media_type.as_str()) || !valid_filename(display_filename.as_str()) {
        return Err(ProviderError::InvalidResponse);
    }
    let scan_evidence_id = row
        .try_get::<String, _>("scan_evidence_id")
        .map_err(|_| ProviderError::InvalidResponse)?;
    bounded_nonempty(&scan_evidence_id, 256)?;
    let uploaded_at_unix_ms = row
        .try_get::<i64, _>("uploaded_at_unix_ms")
        .ok()
        .filter(|value| *value >= 0)
        .ok_or(ProviderError::InvalidResponse)?;
    Ok(StoredMediaObject {
        object: GovernedMediaObject {
            version: CONTRACT_VERSION,
            object_id: MediaObjectId::new(allocation_id.to_string())
                .map_err(|_| ProviderError::Internal)?,
            channel_id,
            content_sha256,
            content_length,
            media_type,
            display_filename,
            uploaded_at_unix_ms,
        },
        allocation_id,
        scan_evidence_id,
    })
}

fn media_allocate_idempotency_key(request: &MediaUploadRequest) -> String {
    let mut digest = Sha256::new();
    digest.update(b"scrydon.buzz.media.allocate.v1\0");
    digest.update(request.context.community_id.as_bytes());
    if let Some(channel_id) = request.resource.channel_id {
        digest.update(channel_id.as_bytes());
    }
    digest.update(request.principal.principal_id.as_str().as_bytes());
    digest.update(request.content_sha256);
    digest.update(request.media_type.as_str().as_bytes());
    digest.update(request.display_filename.as_str().as_bytes());
    digest.update(request.resource_projection.projection_digest);
    format!("media-allocate:{}", hex::encode(digest.finalize()))
}

fn classification_to_wire(classification: &ClassificationContext) -> wire::ClassificationContext {
    wire::ClassificationContext {
        classification: wire::ClassificationRef {
            scheme_id: classification.scheme_id.as_str().to_owned(),
            rank: classification.rank,
        },
        compartments: classification
            .compartments
            .iter()
            .map(|value| value.as_str().to_owned())
            .collect(),
        audience: match classification.audience {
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

fn same_classification(
    expected: &ClassificationContext,
    actual: &wire::ClassificationContext,
) -> bool {
    let expected = classification_to_wire(expected);
    expected.classification.scheme_id == actual.classification.scheme_id
        && expected.classification.rank == actual.classification.rank
        && expected.compartments == actual.compartments
        && expected.audience == actual.audience
}

fn validate_initial_release(
    context: &buzz_provider::RequestContext,
    expected_classification: &ClassificationContext,
    expected_sha256: &str,
    media_href: &str,
    actual_sha256: &str,
    actual_classification: &wire::ClassificationContext,
    expires_at_unix_ms: i64,
) -> ProviderResult<()> {
    if actual_sha256 != expected_sha256
        || expires_at_unix_ms <= now_unix_ms()?
        || !same_classification(expected_classification, actual_classification)
        || !valid_media_href(context.tenant_host.as_str(), expected_sha256, media_href)
    {
        return Err(ProviderError::InvalidResponse);
    }
    Ok(())
}

fn validate_release(
    context: &buzz_provider::RequestContext,
    expected_classification: &ClassificationContext,
    stored: &StoredMediaObject,
    media_href: &str,
    actual_sha256: &str,
    actual_classification: &wire::ClassificationContext,
    expires_at_unix_ms: i64,
) -> ProviderResult<()> {
    validate_initial_release(
        context,
        expected_classification,
        &hex::encode(stored.object.content_sha256),
        media_href,
        actual_sha256,
        actual_classification,
        expires_at_unix_ms,
    )
}

fn valid_media_href(tenant_host: &str, sha256: &str, value: &str) -> bool {
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    let authority = match url.port() {
        Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
        None => url.host_str().unwrap_or_default().to_owned(),
    };
    url.scheme() == "https"
        && authority == tenant_host
        && url.path() == format!("/media/{sha256}")
        && url.query().is_none()
        && url.fragment().is_none()
}

fn valid_media_type(value: &str) -> bool {
    let Some((kind, subtype)) = value.split_once('/') else {
        return false;
    };
    !kind.is_empty()
        && !subtype.is_empty()
        && value.len() <= 255
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'/' | b'.' | b'+' | b'-')
        })
}

fn valid_filename(value: &str) -> bool {
    value == value.trim()
        && !value.is_empty()
        && value.len() <= 512
        && !value.chars().any(char::is_control)
}

fn bounded_nonempty(value: &str, max: usize) -> ProviderResult<()> {
    if value.is_empty() || value.len() > max {
        Err(ProviderError::InvalidResponse)
    } else {
        Ok(())
    }
}

fn validate_failure(failure: &wire::Failure) -> ProviderResult<()> {
    bounded_nonempty(&failure.code, 64)?;
    bounded_nonempty(&failure.public_message, 512)?;
    if failure
        .remediation
        .as_ref()
        .is_some_and(|value| value.is_empty() || value.len() > 512)
    {
        return Err(ProviderError::InvalidResponse);
    }
    Ok(())
}

fn rejection(failure: wire::Failure) -> ProviderResult<(OutcomeCode, PublicMessage)> {
    validate_failure(&failure)?;
    if failure.retryable {
        return Err(ProviderError::InvalidResponse);
    }
    Ok((
        outcome_code(failure.code)?,
        public_message_value(failure.public_message)?,
    ))
}

fn outcome_code(value: String) -> ProviderResult<OutcomeCode> {
    OutcomeCode::new(value).map_err(|_| ProviderError::InvalidResponse)
}

fn public_message_value(value: String) -> ProviderResult<PublicMessage> {
    PublicMessage::new(value).map_err(|_| ProviderError::InvalidResponse)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_is_isolated_and_locator_scoped() {
        assert!(GOVERNED_MEDIA_MIGRATION_SQL.contains("scrydon_buzz.governed_media_index"));
        assert!(GOVERNED_MEDIA_MIGRATION_SQL.contains("allocation_id UUID PRIMARY KEY"));
        assert!(GOVERNED_MEDIA_MIGRATION_SQL.contains("governed-media-index-v1"));
        assert!(!GOVERNED_MEDIA_MIGRATION_SQL.contains("ALTER TABLE events"));
    }

    #[test]
    fn media_href_must_be_exact_same_tenant_hash_url() {
        let hash = "a".repeat(64);
        assert!(valid_media_href(
            "tenant.example.test",
            &hash,
            &format!("https://tenant.example.test/media/{hash}")
        ));
        assert!(!valid_media_href(
            "tenant.example.test",
            &hash,
            &format!("https://other.example.test/media/{hash}")
        ));
        assert!(!valid_media_href(
            "tenant.example.test",
            &hash,
            &format!("https://tenant.example.test/media/{hash}?token=secret")
        ));
    }

    #[test]
    fn media_metadata_is_strictly_bounded() {
        assert!(valid_media_type("application/pdf"));
        assert!(!valid_media_type("Application/PDF"));
        assert!(valid_filename("report.pdf"));
        assert!(!valid_filename(" report.pdf"));
        assert!(!valid_filename("report\n.pdf"));
    }
}
